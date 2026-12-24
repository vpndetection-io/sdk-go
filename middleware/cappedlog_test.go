package middleware

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	vpndetection "github.com/vpndetection-io/sdk-go/v6"
)

const cappedBody = `{"ip":"9.9.9.9","is_relay":false,"is_tor":false,"is_anycast":false,` +
	`"asn":{"asn":19281,"name":"Quad9","domain":"quad9.net","prefix":"9.9.9.0/24",` +
	`"country":"US","rpki_status":"valid"},"cap_reached":true}`

// Once a minute per middleware instance: a second instance has its own minute,
// and the first logs again once its minute has passed.
func TestACappedLookupIsLoggedOnceAMinutePerMiddleware(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(cappedBody))
	}))
	t.Cleanup(origin.Close)
	build := func(logged *strings.Builder) *Core[string] {
		core, err := New(Options[string]{
			APIKey:  "key",
			BaseURL: origin.URL,
			Logger:  slog.New(slog.NewTextHandler(logged, nil)),
		}, func(string) string { return "9.9.9.9" })
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		return core
	}
	var first, second strings.Builder
	core, other := build(&first), build(&second)
	clock := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	core.now = func() time.Time { return clock }
	other.now = core.now

	evaluate := func(c *Core[string]) {
		t.Helper()
		if _, err := c.Evaluate(t.Context(), "request"); err != nil {
			t.Fatalf("Evaluate: %v", err)
		}
	}
	lines := func(logged *strings.Builder) int { return strings.Count(logged.String(), "\n") }

	evaluate(core)
	clock = clock.Add(59 * time.Second)
	evaluate(core)
	evaluate(other)
	if lines(&first) != 1 || lines(&second) != 1 {
		t.Errorf("logged %d and %d lines within the minute, want 1 each", lines(&first), lines(&second))
	}
	clock = clock.Add(time.Second)
	evaluate(core)
	if lines(&first) != 2 {
		t.Errorf("logged %d lines a minute after the first, want 2", lines(&first))
	}
	if !strings.Contains(first.String(), "level=ERROR") || !strings.Contains(first.String(), "quota_exceeded") {
		t.Errorf("logged %q, want an ERROR naming quota_exceeded", first.String())
	}
}

// A spent quota's 429 shares the capped answer's limiter, so the two never log
// twice within a minute, and a spent quota logs again once the minute has passed.
func TestASpentQuotaAndACappedAnswerShareTheMinute(t *testing.T) {
	var spent atomic.Bool
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if spent.Load() {
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":"this organization's quota is used until it resets"}`))
			return
		}
		_, _ = w.Write([]byte(cappedBody))
	}))
	t.Cleanup(origin.Close)
	// Uncached, or the capped answer is served again from the client's cache
	// and the spent quota's 429 never reaches the origin.
	client, err := vpndetection.New(vpndetection.WithBaseURL(origin.URL), vpndetection.WithoutCache())
	if err != nil {
		t.Fatalf("vpndetection.New: %v", err)
	}
	var logged strings.Builder
	core, err := New(Options[string]{
		Client: client,
		Logger: slog.New(slog.NewTextHandler(&logged, nil)),
	}, func(string) string { return "9.9.9.9" })
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	clock := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	core.now = func() time.Time { return clock }

	evaluate := func() {
		t.Helper()
		if _, err := core.Evaluate(t.Context(), "request"); err != nil {
			t.Fatalf("Evaluate: %v", err)
		}
	}
	lines := func() int { return strings.Count(logged.String(), "\n") }

	evaluate()
	spent.Store(true)
	clock = clock.Add(59 * time.Second)
	evaluate()
	evaluate()
	if lines() != 1 {
		t.Errorf("logged %d lines within the minute, want 1: the capped answer's", lines())
	}
	clock = clock.Add(time.Second)
	evaluate()
	evaluate()
	if lines() != 2 {
		t.Errorf("logged %d lines a minute after the first, want 2", lines())
	}
	written := strings.Split(strings.TrimSuffix(logged.String(), "\n"), "\n")
	if last := written[len(written)-1]; !strings.Contains(last, "level=ERROR") ||
		!strings.Contains(last, "quota_exceeded") || !strings.Contains(last, "quota is used") {
		t.Errorf("the second line is %q, want an ERROR naming quota_exceeded and the spent quota's message", last)
	}
}
