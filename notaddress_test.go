// Text that is no IP address never leaves the client: the address is a path of
// its own on the API, where "myip" answers for the caller.

package vpndetection

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
)

func TestCorpusTextThatIsNoAddressIsRefusedWithNothingSent(t *testing.T) {
	refusal := corpus(t).NotAddresses
	if len(refusal.Texts) == 0 {
		t.Fatal("no notAddresses in the corpus")
	}
	// Answers any path as a lookup, as the API answers /myip for the caller.
	var mu sync.Mutex
	var sent []string
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		sent = append(sent, r.Method+" "+r.URL.EscapedPath())
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ip":"9.9.9.9"}`)
	}))
	t.Cleanup(origin.Close)
	requests := func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), sent...)
	}
	client, err := New(WithBaseURL(origin.URL))
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	for _, text := range refusal.Texts {
		t.Run(strconv.Quote(text), func(t *testing.T) {
			before := len(requests())
			result, err := client.Lookup(t.Context(), text)
			if got := requests()[before:]; len(got) != refusal.Expect.Requests {
				t.Errorf("sent %q, want %d request(s)", got, refusal.Expect.Requests)
			}
			var apiErr *Error
			if !errors.As(err, &apiErr) {
				t.Fatalf("Lookup = %+v, %v, want a *vpndetection.Error", result, err)
			}
			if string(apiErr.Kind) != refusal.Expect.Kind || apiErr.Retryable() != refusal.Expect.Retryable ||
				apiErr.StatusCode != 0 {
				t.Errorf("got %s, retryable %v, status %d; want %s, retryable %v, no status", apiErr.Kind,
					apiErr.Retryable(), apiErr.StatusCode, refusal.Expect.Kind, refusal.Expect.Retryable)
			}
			if !strings.HasPrefix(apiErr.Message, refusal.Expect.Message) {
				t.Errorf("Message = %q, want it to start %q", apiErr.Message, refusal.Expect.Message)
			}
			// A visitor may have written the text.
			if strings.TrimSpace(text) != "" && strings.Contains(apiErr.Message, text) {
				t.Errorf("Message = %q, which holds the text", apiErr.Message)
			}
		})
	}

	// A batch sends such an entry on, and the API's error comes back under it.
	stub := newStub(nil)
	batch, err := newTestClient(t, stub).LookupBatch(t.Context(), []string{"myip", "example.com"})
	if err != nil {
		t.Fatalf("LookupBatch: %v", err)
	}
	for _, text := range []string{"myip", "example.com"} {
		var entry *Error
		if !errors.As(batch[text].Err, &entry) || entry.Kind != KindBadRequest ||
			entry.StatusCode != http.StatusBadRequest {
			t.Errorf("the batch answered %q with %+v, want the API's bad_request", text, batch[text])
		}
	}
	if _, batched := stub.sent(); len(batched) != 1 || len(batched[0]) != 2 {
		t.Errorf("the batch sent %q, want both entries in one request", batched)
	}
	// The per-call options are still judged first.
	var apiErr *Error
	if _, err := client.Lookup(t.Context(), "myip", Retries(-1)); !errors.As(err, &apiErr) ||
		!strings.Contains(apiErr.Message, "retries") {
		t.Errorf("Lookup with Retries(-1) = %v, want the retries refused", err)
	}
	// A zoned public address is an address, and is sent as passed.
	before := len(requests())
	if _, err := client.Lookup(t.Context(), "2606:4700:4700::1111%eth0"); err != nil {
		t.Errorf("a zoned public address: %v", err)
	}
	if got := requests()[before:]; len(got) != 1 || got[0] != "GET /2606:4700:4700::1111%25eth0" {
		t.Errorf("a zoned public address sent %q, want it as passed", got)
	}
}
