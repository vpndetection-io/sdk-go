// What a middleware says of a failed lookup and of a missing key.

package middleware_test

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	vpndetection "github.com/vpndetection-io/sdk-go/v6"
	"github.com/vpndetection-io/sdk-go/v6/middleware"
)

type logLine struct{ level, msg string }

// A slog handler that keeps each line's level and message.
type journal struct {
	mu    sync.Mutex
	lines []logLine
}

func (j *journal) Enabled(context.Context, slog.Level) bool { return true }

func (j *journal) Handle(_ context.Context, record slog.Record) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.lines = append(j.lines, logLine{level: record.Level.String(), msg: record.Message})
	return nil
}

func (j *journal) WithAttrs([]slog.Attr) slog.Handler { return j }

func (j *journal) WithGroup(string) slog.Handler { return j }

func (j *journal) seen() []logLine {
	j.mu.Lock()
	defer j.mu.Unlock()
	return slices.Clone(j.lines)
}

type failureCase struct {
	Name    string            `json:"name"`
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers"`
	Body    map[string]string `json:"body"`
	Log     *struct {
		Level string `json:"level"`
		Names string `json:"names"`
		Per   int    `json:"atMostPerSeconds"`
	} `json:"log"`
}

type failureCorpus struct {
	Middleware struct {
		FailedLookups struct {
			Why       string          `json:"why"`
			Condition json.RawMessage `json:"condition"`
			Cases     []failureCase   `json:"cases"`
			Expect    struct {
				FailOpen struct {
					Passes   bool `json:"passes"`
					Attached bool `json:"attached"`
				} `json:"failOpen"`
				FailClosed struct {
					Passes bool `json:"passes"`
				} `json:"failClosed"`
			} `json:"expect"`
		} `json:"failedLookups"`
		NoKey struct {
			Keys     []*string `json:"keys"`
			Warnings int       `json:"warnings"`
			Names    string    `json:"names"`
		} `json:"noKey"`
	} `json:"middleware"`
}

func failures(t *testing.T) failureCorpus {
	t.Helper()
	var data failureCorpus
	raw, err := os.ReadFile("../testdata/testdata.json")
	if err != nil {
		t.Fatalf("reading the corpus: %v", err)
	}
	if err := json.Unmarshal(raw, &data); err != nil {
		t.Fatalf("parsing the corpus: %v", err)
	}
	if len(data.Middleware.FailedLookups.Cases) == 0 || len(data.Middleware.NoKey.Keys) == 0 {
		t.Fatal("the corpus has no failedLookups or noKey cases")
	}
	return data
}

func respond(w http.ResponseWriter, c failureCase) {
	for name, value := range c.Headers {
		w.Header().Set(name, value)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(c.Status)
	_ = json.NewEncoder(w).Encode(c.Body)
}

// Each line names the kind and what became of the request, and holds no word of
// the answer's body.
func checkLine(t *testing.T, got logLine, level, kind, outcome string) {
	t.Helper()
	if got.level != strings.ToUpper(level) || !strings.Contains(got.msg, kind) ||
		!strings.Contains(got.msg, outcome) {
		t.Errorf("logged %q, want a %s line naming %s and %q", got, level, kind, outcome)
	}
}

func TestCorpusAFailedLookupIsSaidOnceAMinute(t *testing.T) {
	data := failures(t).Middleware.FailedLookups
	for _, c := range data.Cases {
		for _, failClosed := range []bool{false, true} {
			t.Run(c.Name+map[bool]string{false: " fail open", true: " fail closed"}[failClosed], func(t *testing.T) {
				origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					respond(w, c)
				}))
				t.Cleanup(origin.Close)
				log := &journal{}
				core, err := middleware.New(middleware.Options[string]{
					APIKey:         "key",
					BaseURL:        origin.URL,
					BlockCondition: toConditions(t, data.Condition),
					FailClosed:     failClosed,
					Logger:         slog.New(log),
				}, func(string) string { return "146.70.116.130" })
				if err != nil {
					t.Fatalf("New: %v", err)
				}

				for range 5 {
					lookup, err := core.Evaluate(t.Context(), "request")
					if err != nil || lookup.Err == nil {
						t.Fatalf("Evaluate = %+v, %v, want a failed lookup", lookup, err)
					}
					if attached := lookup.Result != nil; attached != data.Expect.FailOpen.Attached {
						t.Errorf("attached = %v (%s)", attached, data.Why)
					}
					want := data.Expect.FailOpen.Passes
					if failClosed {
						want = data.Expect.FailClosed.Passes
					}
					if passes := !lookup.Blocked; passes != want {
						t.Errorf("passes = %v, want %v (%s)", passes, want, data.Why)
					}
				}

				got := log.seen()
				if c.Log == nil {
					if len(got) != 0 {
						t.Errorf("logged %q, want nothing (%s)", got, data.Why)
					}
					return
				}
				if c.Log.Per != 60 || len(got) != 1 {
					t.Fatalf("logged %q, want one line a minute (%s)", got, data.Why)
				}
				outcome := map[bool]string{false: "let through", true: "refused"}[failClosed]
				checkLine(t, got[0], c.Log.Level, c.Log.Names, outcome)
				for _, said := range c.Body {
					if strings.Contains(got[0].msg, said) {
						t.Errorf("the line holds the answer's text: %q", got[0].msg)
					}
				}
			})
		}
	}
}

// Each of the three limiters is its own, so one kind of failure never hides
// another, and two kinds on one limiter are one line.
func TestEachSortOfFailureKeepsItsOwnClock(t *testing.T) {
	var mu sync.Mutex
	answers := []failureCase{
		{Status: 401}, {Status: 503}, {Status: 403}, {Status: 429, Headers: map[string]string{"Retry-After": "2"}},
		{Status: 429}, {Status: 401},
	}
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		respond(w, answers[0])
		answers = answers[1:]
	}))
	t.Cleanup(origin.Close)
	log := &journal{}
	core, err := middleware.New(middleware.Options[string]{
		APIKey: "key", BaseURL: origin.URL, Logger: slog.New(log),
	}, func(string) string { return "146.70.116.130" })
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	for range 6 {
		if lookup, err := core.Evaluate(t.Context(), "request"); err != nil || lookup.Err == nil {
			t.Fatalf("Evaluate = %+v, %v, want a failed lookup", lookup, err)
		}
	}
	got := log.seen()
	if len(got) != 3 {
		t.Fatalf("logged %q, want the refused key, the server error and the spent quota once each", got)
	}
	checkLine(t, got[0], "error", "unauthorized", "let through")
	checkLine(t, got[1], "warn", "server_error", "let through")
	checkLine(t, got[2], "error", "quota_exceeded", "lookup failed")
}

// The wrong base URL is on the refused key's clock, so the two are one line.
func TestAWrongBaseURLSharesTheRefusedKeysClock(t *testing.T) {
	var requests atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		status := http.StatusNotFound
		if requests.Add(1) > 1 {
			status = http.StatusUnauthorized
		}
		respond(w, failureCase{Status: status})
	}))
	t.Cleanup(origin.Close)
	log := &journal{}
	core, err := middleware.New(middleware.Options[string]{
		APIKey: "key", BaseURL: origin.URL, Logger: slog.New(log),
	}, func(string) string { return "146.70.116.130" })
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	for range 2 {
		if lookup, err := core.Evaluate(t.Context(), "request"); err != nil || lookup.Err == nil {
			t.Fatalf("Evaluate = %+v, %v, want a failed lookup", lookup, err)
		}
	}
	got := log.seen()
	if len(got) != 1 {
		t.Fatalf("logged %q, want the 404's line alone", got)
	}
	checkLine(t, got[0], "error", "404", "let through")
}

// A visitor who writes the header an address is read from chooses its zone, which
// is sent with it, so a 404 to it says nothing of the base URL.
func TestA404ToAZonedAddressIsNotLogged(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		respond(w, failureCase{Status: http.StatusNotFound})
	}))
	t.Cleanup(origin.Close)
	log := &journal{}
	core, err := middleware.New(middleware.Options[string]{
		APIKey: "key", BaseURL: origin.URL, Logger: slog.New(log),
	}, func(ip string) string { return ip })
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	evaluate := func(ip string) {
		if lookup, err := core.Evaluate(t.Context(), ip); err != nil || lookup.Err == nil {
			t.Fatalf("Evaluate(%q) = %+v, %v, want a failed lookup", ip, lookup, err)
		}
	}
	evaluate("2606:4700:4700::1111%x/y")
	if got := log.seen(); len(got) != 0 {
		t.Errorf("logged %q for a zoned address", got)
	}
	evaluate("2606:4700:4700::1111")
	if got := log.seen(); len(got) != 1 {
		t.Errorf("logged %q, want the plain address's 404 said", got)
	}
}

func TestAnUnreachableAPIIsAWarning(t *testing.T) {
	log := &journal{}
	core, err := middleware.New(middleware.Options[string]{
		APIKey: "key", BaseURL: "http://127.0.0.1:1", Logger: slog.New(log),
	}, func(string) string { return "146.70.116.130" })
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, err := core.Evaluate(t.Context(), "request"); err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	got := log.seen()
	if len(got) != 1 {
		t.Fatalf("logged %q, want one warning", got)
	}
	checkLine(t, got[0], "warn", "network", "let through")
}

// A visitor who goes away cancels their own lookup, and nothing failed.
func TestAVisitorWhoLeavesIsNoFailureToSay(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(origin.Close)
	log := &journal{}
	core, err := middleware.New(middleware.Options[string]{
		APIKey: "key", BaseURL: origin.URL, Logger: slog.New(log),
	}, func(string) string { return "146.70.116.130" })
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	gone, cancel := context.WithCancel(t.Context())
	cancel()
	if lookup, err := core.Evaluate(gone, "request"); err != nil || lookup.Err == nil {
		t.Fatalf("Evaluate = %+v, %v, want a failed lookup", lookup, err)
	}
	if got := log.seen(); len(got) != 0 {
		t.Errorf("logged %q", got)
	}
}

func TestCorpusAMissingKeyIsSaidWhenTheMiddlewareIsBuilt(t *testing.T) {
	data := failures(t).Middleware.NoKey
	build := func(t *testing.T, options middleware.Options[string]) []logLine {
		t.Helper()
		log := &journal{}
		options.Logger = slog.New(log)
		if _, err := middleware.New(options, func(ip string) string { return ip }); err != nil {
			t.Fatalf("New: %v", err)
		}
		return log.seen()
	}
	for _, key := range data.Keys {
		given := ""
		if key != nil {
			given = *key
		}
		got := build(t, middleware.Options[string]{APIKey: given})
		if len(got) != data.Warnings || got[0].level != "WARN" {
			t.Fatalf("key %q: logged %q, want %d warning", given, got, data.Warnings)
		}
		for _, words := range []string{data.Names, "APIKey", "https://app.vpndetection.io", "never match"} {
			if !strings.Contains(got[0].msg, words) {
				t.Errorf("key %q: the warning lacks %q: %s", given, words, got[0].msg)
			}
		}
	}
	if got := build(t, middleware.Options[string]{APIKey: "key"}); len(got) != 0 {
		t.Errorf("with a key: logged %q", got)
	}
	client, err := vpndetection.New()
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if got := build(t, middleware.Options[string]{Client: client}); len(got) != 0 {
		t.Errorf("with a client of the caller's: logged %q", got)
	}
}
