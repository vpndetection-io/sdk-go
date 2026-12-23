package vpndetection

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

const spentMessage = "this address's quota without an API key is used until it resets; " +
	"a free key answers on: https://app.vpndetection.io/auth/signup" +
	"?utm_source=api&utm_medium=referral&utm_campaign=keyless-limit"

// An origin that answers every request with a 429 and no Retry-After, as the
// API does a lookup with no key past its address's quota, and keeps what it was
// asked.
func spentOrigin(t *testing.T) (url string, paths func() []string) {
	t.Helper()
	var mu sync.Mutex
	var seen []string
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		mu.Lock()
		seen = append(seen, r.Method+" "+r.URL.Path)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, `{"error":"`+spentMessage+`"}`)
	}))
	t.Cleanup(origin.Close)
	return origin.URL, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), seen...)
	}
}

func assertSpent(t *testing.T, err error) {
	t.Helper()
	var apiErr *Error
	if !errors.As(err, &apiErr) {
		t.Fatalf("error was %v, want a *vpndetection.Error", err)
	}
	if apiErr.Kind != KindQuotaExceeded || apiErr.Retryable() || apiErr.StatusCode != http.StatusTooManyRequests {
		t.Errorf("error = %+v, want quota_exceeded, not retryable, status 429", apiErr)
	}
	if apiErr.Message != spentMessage {
		t.Errorf("Message = %q, want the API's: %q", apiErr.Message, spentMessage)
	}
}

// A lookup with no key past its address's quota is a 429 with no
// Retry-After: sent once however many retries the client has, classified
// quota_exceeded, and its message reaches the caller.
func TestAKeylessLookupPastItsQuotaIsSentOnce(t *testing.T) {
	for _, call := range []string{"Lookup", "MyIP"} {
		t.Run(call, func(t *testing.T) {
			url, paths := spentOrigin(t)
			client, err := New(WithBaseURL(url), WithRetries(5), WithoutCache())
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			assertSpent(t, answeringCalls[call](t.Context(), client))
			if got := paths(); len(got) != 1 {
				t.Errorf("origin got %v, want one request", got)
			}
		})
	}
}

// The same 429 refuses a batch whole: every address carries it, and one request
// went out for the chunk, never one per address or a retry.
func TestAKeylessBatchPastItsQuotaIsSentOnce(t *testing.T) {
	for _, addresses := range [][]string{{"9.9.9.9"}, {"9.9.9.9", "8.8.8.8"}} {
		t.Run(strings.Join(addresses, ","), func(t *testing.T) {
			url, paths := spentOrigin(t)
			client, err := New(WithBaseURL(url), WithRetries(5), WithoutCache())
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			answers, err := client.LookupBatch(t.Context(), addresses)
			if err != nil {
				t.Fatalf("LookupBatch: %v", err)
			}
			for _, ip := range addresses {
				assertSpent(t, answers[ip].Err)
			}
			if got := paths(); len(got) != 1 {
				t.Errorf("origin got %v, want one request", got)
			}
		})
	}
}
