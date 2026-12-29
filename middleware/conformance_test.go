// Asserts the middleware half of the shared conformance corpus, which every
// framework middleware in every language asserts. A behavior that drifts here
// fails here rather than surfacing as two adapters quietly disagreeing about
// the same answer.

package middleware_test

import (
	"encoding/json"
	"errors"
	"fmt"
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

// A failed lookup the middleware logs as quota_exceeded: the capped answer, and
// the spent quota's 429 that replaced it (Status and Headers are the latter's).
type quotaCase struct {
	Why       string            `json:"why"`
	Status    int               `json:"status"`
	Headers   map[string]string `json:"headers"`
	Body      json.RawMessage   `json:"body"`
	Condition json.RawMessage   `json:"condition"`
	Expect    struct {
		FailOpen struct {
			Passes   bool `json:"passes"`
			Attached bool `json:"attached"`
		} `json:"failOpen"`
		FailClosed struct {
			Passes bool `json:"passes"`
		} `json:"failClosed"`
		Log struct {
			Level            string `json:"level"`
			Names            string `json:"names"`
			AtMostPerSeconds int    `json:"atMostPerSeconds"`
		} `json:"log"`
	} `json:"expect"`
}

type corpusData struct {
	CrawlerAgents struct {
		Terms    []string `json:"terms"`
		Crawlers []string `json:"crawlers"`
		Others   []string `json:"others"`
	} `json:"crawlerAgents"`
	IPv6Spellings []struct {
		Carries string   `json:"carries"`
		IPs     []string `json:"ips"`
	} `json:"ipv6Spellings"`
	Middleware struct {
		Conditions []struct {
			Name      string          `json:"name"`
			Why       string          `json:"why"`
			Bogon     string          `json:"bogon"`
			Body      json.RawMessage `json:"body"`
			Condition json.RawMessage `json:"condition"`
			Expect    struct {
				Blocked bool     `json:"blocked"`
				Missing []string `json:"missing"`
			} `json:"expect"`
		} `json:"conditions"`
		InvalidConditions []struct {
			Name      string          `json:"name"`
			Why       string          `json:"why"`
			Condition json.RawMessage `json:"condition"`
		} `json:"invalidConditions"`
		ForwardedPort forwardedPort `json:"forwardedPort"`
		Capped        quotaCase     `json:"capped"`
		QuotaSpent    quotaCase     `json:"quotaSpent"`
		BogonWarning  struct {
			Why      string   `json:"why"`
			IPs      []string `json:"ips"`
			Warnings int      `json:"warnings"`
		} `json:"bogonWarning"`
	} `json:"middleware"`
}

func TestCorpusConditions(t *testing.T) {
	for _, c := range corpus(t).Middleware.Conditions {
		t.Run(c.Name, func(t *testing.T) {
			result := resultFor(t, c.Bogon, c.Body)
			conditions := toConditions(t, c.Condition)

			if got := middleware.Matches(conditions, result); got != c.Expect.Blocked {
				t.Errorf("Matches = %v, want %v (%s)", got, c.Expect.Blocked, c.Why)
			}
			missing := middleware.MissingMembers(conditions, result)
			slices.Sort(missing)
			want := slices.Clone(c.Expect.Missing)
			slices.Sort(want)
			if len(missing) != len(want) || !slices.Equal(missing, want) {
				t.Errorf("MissingMembers = %v, want %v (%s)", missing, want, c.Why)
			}
		})
	}
}

// A capped lookup is a failed one: nothing is attached and no condition is
// evaluated, so a condition the basics cannot answer is no misconfiguration
// here. It fails open, refuses under FailClosed, and logs at error level naming
// quota_exceeded, once however many requests are capped.
func TestCorpusACappedLookupIsAFailedLookup(t *testing.T) {
	c := corpus(t).Middleware.Capped
	if c.Expect.Log.Level != "error" || c.Expect.Log.Names != "quota_exceeded" {
		t.Fatalf("the corpus expects a %q log naming %q, want an error naming quota_exceeded", c.Expect.Log.Level,
			c.Expect.Log.Names)
	}
	for _, failClosed := range []bool{false, true} {
		t.Run(fmt.Sprintf("failClosed %v", failClosed), func(t *testing.T) {
			var logged syncBuilder
			var requests atomic.Int32
			origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				requests.Add(1)
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(c.Body)
			}))
			t.Cleanup(origin.Close)
			core, err := middleware.New(middleware.Options[string]{
				APIKey:         "key",
				BaseURL:        origin.URL,
				BlockCondition: toConditions(t, c.Condition),
				FailClosed:     failClosed,
				OnMissingField: middleware.MissingFieldError,
				Logger:         slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelDebug})),
			}, selectorOf(publicIP))
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			for range 5 {
				lookup, err := core.Evaluate(t.Context(), "request")
				if err != nil {
					t.Fatalf("Evaluate = %v, want no error: no condition is evaluated on a capped lookup", err)
				}
				var apiErr *vpndetection.Error
				if !errors.As(lookup.Err, &apiErr) || apiErr.Kind != vpndetection.KindQuotaExceeded {
					t.Fatalf("Lookup.Err = %v, want quota_exceeded", lookup.Err)
				}
				if attached := lookup.Result != nil; attached != c.Expect.FailOpen.Attached {
					t.Errorf("a result attached = %v, want %v (%s)", attached, c.Expect.FailOpen.Attached, c.Why)
				}
				want := c.Expect.FailOpen.Passes
				if failClosed {
					want = c.Expect.FailClosed.Passes
				}
				if passes := !lookup.Blocked; passes != want {
					t.Errorf("passes = %v with failClosed %v, want %v", passes, failClosed, want)
				}
			}
			if lines := strings.Count(logged.String(), "\n"); lines != 1 {
				t.Errorf("logged %d lines for 5 capped requests, want 1: %q", lines, logged.String())
			}
			line := logged.String()
			if !strings.Contains(line, "level=ERROR") || !strings.Contains(line, c.Expect.Log.Names) {
				t.Errorf("logged %q, want an ERROR line naming %s", line, c.Expect.Log.Names)
			}
			if got := requests.Load(); got != 1 {
				t.Errorf("the origin got %d requests, want 1: the capped answer is cached", got)
			}
		})
	}
}

// A spent quota is the capped lookup with no answer to carry: a 429 quota_exceeded
// with no Retry-After. It is the same failed lookup, fails open or refuses the
// same, and is logged the same: an error naming quota_exceeded, once however many
// requests the spent quota refuses. A site whose key ran out learns of it here.
func TestCorpusASpentQuotaIsAFailedLookupLoggedOnce(t *testing.T) {
	c := corpus(t).Middleware.QuotaSpent
	if c.Status != http.StatusTooManyRequests || len(c.Headers) != 0 || c.Expect.Log.Level != "error" ||
		c.Expect.Log.Names != "quota_exceeded" || c.Expect.Log.AtMostPerSeconds != 60 {
		t.Fatalf("the corpus carries %+v, want a bare 429 logged as an error naming quota_exceeded once a minute", c)
	}
	for _, failClosed := range []bool{false, true} {
		t.Run(fmt.Sprintf("failClosed %v", failClosed), func(t *testing.T) {
			var logged syncBuilder
			var requests atomic.Int32
			origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				requests.Add(1)
				for name, value := range c.Headers {
					w.Header().Set(name, value)
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(c.Status)
				_, _ = w.Write(c.Body)
			}))
			t.Cleanup(origin.Close)
			core, err := middleware.New(middleware.Options[string]{
				APIKey:         "key",
				BaseURL:        origin.URL,
				BlockCondition: toConditions(t, c.Condition),
				FailClosed:     failClosed,
				OnMissingField: middleware.MissingFieldError,
				Logger:         slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelDebug})),
			}, selectorOf(publicIP))
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			for range 5 {
				lookup, err := core.Evaluate(t.Context(), "request")
				if err != nil {
					t.Fatalf("Evaluate = %v, want no error: no condition is evaluated on a spent quota", err)
				}
				var apiErr *vpndetection.Error
				if !errors.As(lookup.Err, &apiErr) || apiErr.Kind != vpndetection.KindQuotaExceeded {
					t.Fatalf("Lookup.Err = %v, want quota_exceeded", lookup.Err)
				}
				if attached := lookup.Result != nil; attached != c.Expect.FailOpen.Attached {
					t.Errorf("a result attached = %v, want %v (%s)", attached, c.Expect.FailOpen.Attached, c.Why)
				}
				want := c.Expect.FailOpen.Passes
				if failClosed {
					want = c.Expect.FailClosed.Passes
				}
				if passes := !lookup.Blocked; passes != want {
					t.Errorf("passes = %v with failClosed %v, want %v", passes, failClosed, want)
				}
			}
			if lines := strings.Count(logged.String(), "\n"); lines != 1 {
				t.Errorf("logged %d lines for 5 refused requests, want 1: %q", lines, logged.String())
			}
			line := logged.String()
			if !strings.Contains(line, "level=ERROR") || !strings.Contains(line, c.Expect.Log.Names) {
				t.Errorf("logged %q, want an ERROR line naming %s", line, c.Expect.Log.Names)
			}
			if got := requests.Load(); got != 5 {
				t.Errorf("the origin got %d requests, want 5: a refusal is never cached", got)
			}
		})
	}
}

// Only a quota_exceeded or a refused key writes at error level: a server error, a
// rate limit that asks for a wait and a bad request write nothing there.
func TestAFailedLookupThatIsNotAQuotaNorARefusedKeyLogsNothingAtErrorLevel(t *testing.T) {
	for name, serve := range map[string]func(w http.ResponseWriter){
		"a server error": func(w http.ResponseWriter) { w.WriteHeader(http.StatusInternalServerError) },
		"a rate limit": func(w http.ResponseWriter) {
			w.Header().Set("Retry-After", "30")
			w.WriteHeader(http.StatusTooManyRequests)
		},
		"a bad request": func(w http.ResponseWriter) { w.WriteHeader(http.StatusBadRequest) },
	} {
		t.Run(name, func(t *testing.T) {
			var logged syncBuilder
			origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				serve(w)
				_, _ = w.Write([]byte(`{"error":"no"}`))
			}))
			t.Cleanup(origin.Close)
			core, err := middleware.New(middleware.Options[string]{
				APIKey:  "key",
				BaseURL: origin.URL,
				Logger:  slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelDebug})),
			}, selectorOf(publicIP))
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			for range 3 {
				lookup, err := core.Evaluate(t.Context(), "request")
				if err != nil || lookup.Err == nil || lookup.Blocked {
					t.Fatalf("Evaluate = %+v, %v, want a failed lookup that passes", lookup, err)
				}
			}
			if strings.Contains(logged.String(), "level=ERROR") {
				t.Errorf("logged %q, want no error: it is neither a spent quota nor a refused key", logged.String())
			}
		})
	}
}

// A request whose answer is not capped logs nothing, a full answer and a
// keyless one alike.
func TestAnUncappedLookupLogsNothing(t *testing.T) {
	for name, body := range map[string]string{
		"a keyless answer": keylessBody(``),
		"a full answer":    keylessBody(`"type":"hosting",`),
	} {
		t.Run(name, func(t *testing.T) {
			var logged syncBuilder
			var requests atomic.Int32
			core, err := middleware.New(middleware.Options[string]{
				APIKey:         "key",
				BaseURL:        serves(t, body, &requests).URL,
				BlockCondition: middleware.Conditions{{"is_vpn": true}},
				Logger:         slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelDebug})),
			}, selectorOf(publicIP))
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			lookup, err := core.Evaluate(t.Context(), "request")
			if err != nil || lookup.Err != nil || lookup.Result == nil {
				t.Fatalf("Evaluate = %+v, %v, want the answer attached", lookup, err)
			}
			if logged.Len() != 0 {
				t.Errorf("logged %q, want nothing", logged.String())
			}
		})
	}
}

// A visitor can write a different private address into a header on every
// request, so the warning about one is once per middleware, naming the first,
// and leaves a warning of another kind to come out.
func TestCorpusTheBogonWarningIsOnceWhateverTheAddress(t *testing.T) {
	c := corpus(t).Middleware.BogonWarning
	if len(c.IPs) < 2 || c.Warnings != 1 {
		t.Fatalf("the corpus carries %+v, want several addresses and one warning", c)
	}
	var logged syncBuilder
	var requests atomic.Int32
	selectors := middleware.BindSelectors(func(header http.Header) middleware.RequestView {
		return middleware.RequestView{Header: header.Get, FrameworkIP: func() string { return "" }}
	})
	core, err := middleware.New(middleware.Options[http.Header]{
		APIKey:         "key",
		BaseURL:        serves(t, keylessBody(``), &requests).URL,
		BlockCondition: middleware.Conditions{{"is_bot": true}},
		Logger:         slog.New(slog.NewTextHandler(&logged, nil)),
	}, selectors.Header("X-Client-IP"))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	evaluate := func(ip string) {
		t.Helper()
		header := http.Header{}
		header.Set("X-Client-IP", ip)
		lookup, err := core.Evaluate(t.Context(), header)
		if err != nil || lookup.Err != nil || lookup.IP != ip {
			t.Fatalf("%s: Evaluate = %+v, %v", ip, lookup, err)
		}
	}
	for _, ip := range c.IPs {
		evaluate(ip)
	}
	if got := strings.Count(logged.String(), "\n"); got != c.Warnings {
		t.Errorf("warned %d times for %d addresses, want %d (%s): %s", got, len(c.IPs), c.Warnings, c.Why, logged.String())
	}
	if first := logged.String(); !strings.Contains(first, "not a public address") || !strings.Contains(first, c.IPs[0]) {
		t.Errorf("warned %q, want the first address named as not a public address", first)
	}
	if got := requests.Load(); got != 0 {
		t.Errorf("the origin got %d requests, want none for a bogon", got)
	}
	evaluate(publicIP)
	if got := logged.String(); strings.Count(got, "\n") != c.Warnings+1 || !strings.Contains(got, "is_bot") {
		t.Errorf("warned %q, want the plan gap naming is_bot after the bogon warning", got)
	}
}

// Any text may follow a zone's %, and a visitor can write the header it is in.
func TestTheBogonWarningNamesTheAddressWithoutItsZone(t *testing.T) {
	const zoned = "fe80::1%\x1b[2J forged log text"
	var logged syncBuilder
	var requests atomic.Int32
	core, err := middleware.New(middleware.Options[string]{
		APIKey:  "key",
		BaseURL: serves(t, keylessBody(``), &requests).URL,
		Logger:  slog.New(slog.NewTextHandler(&logged, nil)),
	}, selectorOf(zoned))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	lookup, err := core.Evaluate(t.Context(), "request")
	if err != nil || lookup.Err != nil || lookup.IP != zoned || lookup.Result == nil || lookup.Result.IP != zoned {
		t.Fatalf("Evaluate = %+v, %v, want an answer under the text as passed", lookup, err)
	}
	got := logged.String()
	if !strings.Contains(got, "as fe80::1, which is not a public address") {
		t.Errorf("warned %q, want the address named as fe80::1", got)
	}
	for _, part := range []string{"forged", "%", `\x1b`, "\x1b", "[2J"} {
		if strings.Contains(got, part) {
			t.Errorf("warned %q, which holds %q from the zone", got, part)
		}
	}
	if requests.Load() != 0 {
		t.Errorf("the origin got %d requests, want none for a bogon", requests.Load())
	}
}

func TestCorpusRefusesAConditionThatConstrainsNothing(t *testing.T) {
	for _, c := range corpus(t).Middleware.InvalidConditions {
		t.Run(c.Name, func(t *testing.T) {
			if err := middleware.Validate(toConditions(t, c.Condition)); err == nil {
				t.Errorf("Validate accepted a condition that constrains nothing (%s)", c.Why)
			}
		})
	}
}

func resultFor(t *testing.T, bogon string, body json.RawMessage) *vpndetection.Result {
	t.Helper()
	if bogon != "" {
		// Answered locally, so this needs no transport and pins the
		// synthesized shape rather than a fixture's idea of it.
		client, err := vpndetection.New()
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		result, err := client.Lookup(t.Context(), bogon)
		if err != nil {
			t.Fatalf("Lookup(%q): %v", bogon, err)
		}
		return result
	}
	// Served and read by the client, since what an answer left out of a member
	// whose Go type cannot say so (asn.type, a string) is known to the decoder
	// alone.
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}))
	t.Cleanup(origin.Close)
	client, err := vpndetection.New(vpndetection.WithBaseURL(origin.URL), vpndetection.WithRetries(0))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	result, err := client.Lookup(t.Context(), publicIP)
	if err != nil {
		t.Fatalf("Lookup: %v (the fixture body must be an answer the client reads)", err)
	}
	return result
}

// The corpus is language-neutral JSON, so a bound arrives as an object with
// gte/gt/lte/lt keys and an any-of as an array. Rebuilding them into the Go
// types here is what keeps the corpus readable by twelve languages instead of
// carrying one language's spelling.
func toConditions(t *testing.T, raw json.RawMessage) middleware.Conditions {
	t.Helper()
	var value any
	if err := json.Unmarshal(raw, &value); err != nil {
		t.Fatalf("parsing the condition: %v", err)
	}
	if list, ok := value.([]any); ok {
		out := make(middleware.Conditions, 0, len(list))
		for _, entry := range list {
			out = append(out, toCondition(t, entry))
		}
		return out
	}
	return middleware.Conditions{toCondition(t, value)}
}

func toCondition(t *testing.T, value any) middleware.BlockCondition {
	t.Helper()
	object, ok := value.(map[string]any)
	if !ok {
		t.Fatalf("a condition must be an object, got %T", value)
	}
	out := middleware.BlockCondition{}
	for key, entry := range object {
		out[key] = toValue(t, entry)
	}
	return out
}

var boundKeys = []string{"gte", "gt", "lte", "lt"}

func toValue(t *testing.T, value any) any {
	t.Helper()
	switch v := value.(type) {
	case []any:
		return middleware.AnyOf(v...)
	case map[string]any:
		if isBound(v) {
			bound := middleware.Bound{}
			for key, n := range v {
				switch key {
				case "gte":
					bound = bound.Gte(n.(float64))
				case "gt":
					bound = bound.Gt(n.(float64))
				case "lte":
					bound = bound.Lte(n.(float64))
				case "lt":
					bound = bound.Lt(n.(float64))
				}
			}
			return bound
		}
		return toCondition(t, v)
	default:
		return value
	}
}

func isBound(object map[string]any) bool {
	if len(object) == 0 {
		return false
	}
	for key := range object {
		if !slices.Contains(boundKeys, key) {
			return false
		}
	}
	return true
}

func corpus(t *testing.T) corpusData {
	t.Helper()
	raw, err := os.ReadFile("../testdata/testdata.json")
	if err != nil {
		t.Fatalf("reading the corpus: %v", err)
	}
	var data corpusData
	if err := json.Unmarshal(raw, &data); err != nil {
		t.Fatalf("parsing the corpus: %v", err)
	}
	if len(data.Middleware.Conditions) == 0 {
		t.Fatal("no middleware corpus in testdata/")
	}
	return data
}

// A log sink the middleware may write from any request's goroutine.
type syncBuilder struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *syncBuilder) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuilder) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func (s *syncBuilder) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Len()
}
