// How often, and in which order, a plan gap is named.

package middleware_test

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/vpndetection-io/sdk-go/v6/middleware"
)

func TestEachMissingMemberIsNamedOnceInOneOrder(t *testing.T) {
	// The first answer lacks both members and the second lacks only one.
	bodies := []map[string]any{
		{"is_vpn": false},
		{"is_vpn": false, "vpn": map[string]any{}},
	}
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := bodies[0]
		if strings.HasSuffix(r.URL.Path, "/9.9.9.9") {
			body = bodies[1]
		}
		body["ip"] = strings.TrimPrefix(r.URL.Path, "/")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(body)
	}))
	t.Cleanup(origin.Close)
	for range 20 {
		var logged strings.Builder
		core, err := middleware.New(middleware.Options[string]{
			APIKey:  "key",
			BaseURL: origin.URL,
			BlockCondition: middleware.Conditions{
				{"is_vpn": true, "vpn": middleware.BlockCondition{"provider": "x"}},
				{"is_vpn": true, "hosting": middleware.BlockCondition{"provider": "y"}},
			},
			Logger: slog.New(slog.NewTextHandler(&logged, nil)),
		}, func(ip string) string { return ip })
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		for _, ip := range []string{"8.8.8.8", "9.9.9.9"} {
			lookup, err := core.Evaluate(t.Context(), ip)
			if err != nil || lookup.Err != nil {
				t.Fatalf("Evaluate = %+v, %v", lookup, err)
			}
		}
		if got := strings.Count(logged.String(), "does not include"); got != 1 {
			t.Fatalf("warned %d times, want once: %s", got, logged.String())
		}
		if !strings.Contains(logged.String(), "names hosting, vpn,") {
			t.Fatalf("members out of order: %s", logged.String())
		}
	}
}
