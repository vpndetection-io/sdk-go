// A capped answer is returned as a *CappedError, in place of the bare *Error,
// which it still unwraps to: a catch written for either finds it.

package vpndetection

import (
	"errors"
	"net/http"
	"testing"
	"time"
)

// A capped answer's error, read both ways a caller can: by its own name, and
// as the *Error the README taught before the name existed.
func assertCappedError(t *testing.T, what string, err error) {
	t.Helper()
	capped, direct := err.(*CappedError)
	if !direct {
		t.Errorf("%s: error is %T (%v), want a *CappedError in place of the bare *Error", what, err, err)
		return
	}
	var byName *CappedError
	if !errors.As(err, &byName) || byName != capped {
		t.Errorf("%s: errors.As to a *CappedError found %v, want the error itself", what, byName)
	}
	var apiErr *Error
	if !errors.As(err, &apiErr) || errors.Unwrap(capped) != apiErr {
		t.Fatalf("%s: %v does not unwrap to an *Error", what, err)
	}
	if apiErr.Kind != KindQuotaExceeded || apiErr.StatusCode != http.StatusOK || apiErr.RetryAfter != 0 ||
		apiErr.Retryable() || capped.Retryable() || apiErr.Message != cappedMessage {
		t.Errorf("%s: error = %v retryable %v/%v, want quota_exceeded, HTTP 200, not retryable, no Retry-After",
			what, apiErr, apiErr.Retryable(), capped.Retryable())
	}
	if capped.Error() != apiErr.Error() {
		t.Errorf("%s: Error() = %q, want the unwrapped error's %q", what, capped.Error(), apiErr.Error())
	}
	if capped.Result == nil || capped.Result.IP != "45.83.91.1" || !BoolValue(capped.Result.CapReached) {
		t.Fatalf("%s: Result = %+v, want the answer, with cap_reached true", what, capped.Result)
	}
	if apiErr.Result != capped.Result {
		t.Errorf("%s: Error.Result = %+v, want the CappedError's answer %+v", what, apiErr.Result, capped.Result)
	}
}

func TestACappedLookupAndMyIPReturnACappedError(t *testing.T) {
	for _, cache := range []Option{WithoutCache(), WithCache(10, time.Minute)} {
		client := fixedClient(t, fixedAnswer(cappedBasics), cache)
		result, err := client.Lookup(t.Context(), "45.83.91.1")
		if result != nil {
			t.Errorf("Lookup returned the answer %+v beside its error", result.LookupResponse)
		}
		assertCappedError(t, "Lookup", err)
		result, err = client.MyIP(t.Context())
		if result != nil {
			t.Errorf("MyIP returned the answer %+v beside its error", result.LookupResponse)
		}
		assertCappedError(t, "MyIP", err)
	}
}

func TestACappedBatchEntryIsACappedError(t *testing.T) {
	batch := fixedAnswer(`{"results":{"45.83.91.1":` + cappedBasics + `,"45.83.91.2":` + withIsVpn(`"is_vpn":true,`) +
		`},"errors":{}}`)
	answers, err := fixedClient(t, batch).LookupBatch(t.Context(), []string{"45.83.91.1", "45.83.91.2"})
	if err != nil {
		t.Fatalf("LookupBatch: %v", err)
	}
	assertCappedError(t, "the capped entry", answers["45.83.91.1"].Err)
	if answers["45.83.91.1"].Result != nil {
		t.Errorf("the capped entry carries a Result beside its error: %+v", answers["45.83.91.1"].Result)
	}
	if got := answers["45.83.91.2"]; got.Err != nil || got.Result == nil {
		t.Errorf("45.83.91.2 = %+v, want its answer", got)
	}
}

func TestACappedCacheHitReturnsACappedErrorAgain(t *testing.T) {
	transport := fixedAnswer(cappedBasics)
	client := fixedClient(t, transport, WithCache(10, time.Minute))

	_, err := client.Lookup(t.Context(), "45.83.91.1")
	assertCappedError(t, "the lookup that filled the cache", err)
	for range 2 {
		_, err = client.Lookup(t.Context(), "45.83.91.1")
		assertCappedError(t, "a Lookup answered from the cache", err)
	}
	answers, err := client.LookupBatch(t.Context(), []string{"45.83.91.1"})
	if err != nil {
		t.Fatalf("LookupBatch: %v", err)
	}
	assertCappedError(t, "a batch entry answered from the cache", answers["45.83.91.1"].Err)
	if got := transport.sent(); got != 1 {
		t.Errorf("sent %d requests, want 1: every call after the first is a cache hit", got)
	}
}

// The name is the capped answer's alone: a 429 without Retry-After is the same
// kind, and carries no answer to read.
func TestAnotherQuotaExceededIsNotACappedError(t *testing.T) {
	spent := &fixedTransport{
		status: http.StatusTooManyRequests, contentType: "application/json", body: `{"error":"allowance used"}`,
	}
	_, err := fixedClient(t, spent).Lookup(t.Context(), "45.83.91.1")
	var capped *CappedError
	var apiErr *Error
	if errors.As(err, &capped) || !errors.As(err, &apiErr) || apiErr.Kind != KindQuotaExceeded ||
		apiErr.StatusCode != http.StatusTooManyRequests || apiErr.Result != nil {
		t.Errorf("Lookup = %v, want a bare 429 quota_exceeded with no answer", err)
	}

	batch := fixedAnswer(`{"results":{},"errors":{"45.83.91.1":{"status":429,"error":"allowance used"}}}`)
	answers, err := fixedClient(t, batch).LookupBatch(t.Context(), []string{"45.83.91.1"})
	if err != nil {
		t.Fatalf("LookupBatch: %v", err)
	}
	entry := answers["45.83.91.1"].Err
	if errors.As(entry, &capped) || !errors.As(entry, &apiErr) || apiErr.Kind != KindQuotaExceeded || apiErr.Result != nil {
		t.Errorf("the batch entry = %v, want a bare quota_exceeded with no answer", entry)
	}
}
