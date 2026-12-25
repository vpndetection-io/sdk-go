// The corpus's Retry-After values and unreadable answers, each served whole by a
// local origin, so net/http reads it as it would the API's.

package vpndetection

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// An origin that answers every request alike, and a count of what it was asked.
func answeringOrigin(t *testing.T, status int, header http.Header, body []byte) (string, *atomic.Int32) {
	t.Helper()
	var requests atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		for name, values := range header {
			w.Header()[name] = values
		}
		w.WriteHeader(status)
		_, _ = w.Write(body)
	}))
	t.Cleanup(origin.Close)
	return origin.URL, &requests
}

func TestCorpusRetryAfterIsReadAsHTTPWritesIt(t *testing.T) {
	section := corpus(t).RetryAfter
	if len(section.Cases) == 0 {
		t.Fatal("no retryAfter in the corpus")
	}
	for _, c := range section.Cases {
		t.Run(c.Value, func(t *testing.T) {
			url, requests := answeringOrigin(t, section.Status, http.Header{"Retry-After": {c.Value}}, section.Body)
			client, err := New(WithBaseURL(url), WithRetries(1))
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			want, sent := KindRateLimited, int32(2)
			if c.Expect == "quota" {
				want, sent = KindQuotaExceeded, 1
			}
			// A header waited out as given would hold the call for weeks.
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()

			start := time.Now()
			_, err = client.Lookup(ctx, "1.1.1.1")

			var apiErr *Error
			if !errors.As(err, &apiErr) || apiErr.Kind != want {
				t.Errorf("retryAfter/%s: %v, want %s", c.Value, err, want)
			}
			if got := requests.Load(); got != sent {
				t.Errorf("retryAfter/%s: sent %d request(s), want %d", c.Value, got, sent)
			}
			if took := time.Since(start); took > 5*time.Second {
				t.Errorf("retryAfter/%s: took %v, want the header never waited out", c.Value, took)
			}
		})
	}
}

func TestCorpusAnAnswerThatCannotBeReadIsAServerError(t *testing.T) {
	section := corpus(t).Unreadable
	if len(section.Controls) == 0 || len(section.Cases) == 0 {
		t.Fatal("no unreadable in the corpus")
	}
	lookup := func(t *testing.T, text string) (*Result, error, int32) {
		t.Helper()
		header := http.Header{"Content-Type": {"application/json"}}
		url, requests := answeringOrigin(t, section.Status, header, []byte(text))
		client, err := New(WithBaseURL(url), WithRetries(1))
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		result, err := client.Lookup(t.Context(), "8.8.8.8")
		return result, err, requests.Load()
	}
	// The controls answer, so a refusal below is the body's doing.
	for _, c := range section.Controls {
		t.Run(c.Name, func(t *testing.T) {
			t.Parallel()
			if result, err, _ := lookup(t, c.Text); err != nil || result.IP != "8.8.8.8" {
				t.Errorf("unreadable/%s: %+v, %v, want it to answer", c.Name, result, err)
			}
		})
	}
	for _, c := range section.Cases {
		t.Run(c.Name, func(t *testing.T) {
			t.Parallel()
			_, err, sent := lookup(t, c.Text)
			if err == nil {
				t.Errorf("unreadable/%s: answered, want %s", c.Name, section.Expect.Kind)
				return
			}
			var apiErr *Error
			if !errors.As(err, &apiErr) || string(apiErr.Kind) != section.Expect.Kind ||
				apiErr.Retryable() != section.Expect.Retryable || apiErr.StatusCode != section.Status {
				t.Errorf("unreadable/%s: %v, want a %s of status %d", c.Name, err, section.Expect.Kind, section.Status)
			}
			if sent != 2 {
				t.Errorf("unreadable/%s: sent %d request(s) with 1 retry, want 2", c.Name, sent)
			}
		})
	}
}

// The spec lets no member of a lookup's answer be null, so one that is would
// read as a member the plan leaves out: through v6.3.0 it did.
func TestANullAtAnyDepthOfALookupsAnswerIsUnreadable(t *testing.T) {
	members := []string{
		`"is_tor":null`, `"location":null`, `"hostname":null`, `"user_agent":null`, `"vpn":{"provider":null}`,
		`"bot":{"agents":null}`,
	}
	for _, member := range members {
		t.Run(member, func(t *testing.T) {
			body := `{"ip":"8.8.8.8",` + member + `}`
			header := http.Header{"Content-Type": {"application/json"}}
			url, _ := answeringOrigin(t, http.StatusOK, header, []byte(body))
			client, err := New(WithBaseURL(url), WithRetries(0))
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			_, err = client.Lookup(t.Context(), "8.8.8.8")
			assertKind(t, err, KindServerError, http.StatusOK)

			url, _ = answeringOrigin(t, http.StatusOK, header, []byte(`{"results":{"8.8.8.8":`+body+`},"errors":{}}`))
			batched, err := New(WithBaseURL(url), WithRetries(0))
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			results, err := batched.LookupBatch(t.Context(), []string{"8.8.8.8"})
			if err != nil {
				t.Fatalf("LookupBatch: %v", err)
			}
			assertKind(t, results["8.8.8.8"].Err, KindServerError, http.StatusOK)
		})
	}
}
