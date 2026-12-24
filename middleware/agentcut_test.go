// How much of a long User-Agent a middleware sends.

package middleware_test

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/vpndetection-io/sdk-go/v6/middleware"
)

func TestCorpusALongAgentIsCutAndStillBlocked(t *testing.T) {
	var data struct {
		Middleware struct {
			LongAgent struct {
				IP        string          `json:"ip"`
				Condition json.RawMessage `json:"condition"`
				Agents    []struct {
					Prefix    string `json:"prefix"`
					Repeat    string `json:"repeat"`
					Times     int    `json:"times"`
					SentBytes int    `json:"sentBytes"`
				} `json:"agents"`
				Expect struct {
					Blocked  bool `json:"blocked"`
					Requests int  `json:"requests"`
				} `json:"expect"`
			} `json:"longAgent"`
		} `json:"middleware"`
	}
	raw, err := os.ReadFile("../testdata/testdata.json")
	if err != nil {
		t.Fatalf("reading the corpus: %v", err)
	}
	if err := json.Unmarshal(raw, &data); err != nil {
		t.Fatalf("parsing the corpus: %v", err)
	}
	long := data.Middleware.LongAgent
	if len(long.Agents) == 0 {
		t.Fatal("the corpus has no longAgent cases")
	}
	for _, c := range long.Agents {
		t.Run(c.Repeat, func(t *testing.T) {
			agent := c.Prefix + strings.Repeat(c.Repeat, c.Times)
			var mu sync.Mutex
			var sent []string
			origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				sent = append(sent, r.URL.Query().Get("user_agent"))
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"ip": long.IP, "is_vpn": true})
			}))
			t.Cleanup(origin.Close)
			core, err := middleware.New(middleware.Options[string]{
				APIKey:         "key",
				BaseURL:        origin.URL,
				BlockCondition: toConditions(t, long.Condition),
				AllowBots:      true,
				Logger:         slog.New(&journal{}),
			}, func(string) string { return long.IP })
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			lookup, err := core.EvaluateAgent(t.Context(), "request", agent)
			if err != nil {
				t.Fatalf("Evaluate: %v", err)
			}
			if lookup.Blocked != long.Expect.Blocked {
				t.Errorf("blocked = %v, want %v", lookup.Blocked, long.Expect.Blocked)
			}
			if len(sent) != long.Expect.Requests {
				t.Fatalf("sent %d requests, want %d", len(sent), long.Expect.Requests)
			}
			if sent[0] != agent[:c.SentBytes] {
				t.Errorf("sent an agent of %d bytes, want the first %d", len(sent[0]), c.SentBytes)
			}
		})
	}
}

// Bytes that are no UTF-8 are cut too, within a character's width of the bound.
func TestAnAgentThatIsNoUTF8IsCutNearTheBound(t *testing.T) {
	var sent string
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sent = r.URL.Query().Get("user_agent")
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(origin.Close)
	core, err := middleware.New(middleware.Options[string]{
		APIKey: "key", BaseURL: origin.URL, AllowBots: true, Logger: slog.New(&journal{}),
	}, func(string) string { return "146.70.116.130" })
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, err := core.EvaluateAgent(t.Context(), "request", "bot "+strings.Repeat("\x80", 3000)); err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if len(sent) < 1020 || len(sent) > 1024 {
		t.Errorf("sent %d bytes, want the first 1020 to 1024", len(sent))
	}
}
