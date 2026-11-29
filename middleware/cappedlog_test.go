package middleware

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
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
