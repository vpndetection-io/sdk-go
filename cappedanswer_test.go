// An answer with cap_reached true raises quota_exceeded from every call that
// returns one, cached or not; nothing else does. The corpus pins the lookup,
// the batch entry and the cache hit; these are what it cannot say.

package vpndetection

import (
	"errors"
	"net/http"
	"strings"
	"testing"
)

func TestACappedAnswerRaisesWithoutACacheToo(t *testing.T) {
	transport := fixedAnswer(cappedBasics)
	client := fixedClient(t, transport, WithoutCache())

	_, err := client.Lookup(t.Context(), "45.83.91.1")
	assertCapped(t, "Lookup", err)
	_, err = client.MyIP(t.Context())
	assertCapped(t, "MyIP", err)
	if err != nil && (!strings.Contains(err.Error(), cappedMessage) || !strings.Contains(err.Error(), "HTTP 200")) {
		t.Errorf("Error() = %q, want its status and the message", err)
	}

	batch := fixedAnswer(`{"results":{"45.83.91.1":` + cappedBasics + `,"45.83.91.2":` + withIsVpn(`"is_vpn":true,`) +
		`},"errors":{}}`)
	answers, err := fixedClient(t, batch, WithoutCache()).LookupBatch(t.Context(), []string{"45.83.91.1", "45.83.91.2"})
	if err != nil {
		t.Fatalf("LookupBatch: %v", err)
	}
	assertCapped(t, "the capped entry", answers["45.83.91.1"].Err)
	if answers["45.83.91.1"].Result != nil {
		t.Errorf("the capped entry carries a Result beside its error: %+v", answers["45.83.91.1"].Result)
	}
	if got := answers["45.83.91.2"]; got.Err != nil || got.Result == nil {
		t.Errorf("45.83.91.2 = %+v, want its answer", got)
	}
}

// An answer is capped by cap_reached alone: a full answer with it false, a
// keyless one with none, and a bogon, which carries none, are answers.
func TestAnAnswerThatIsNotCappedNeverRaises(t *testing.T) {
	full := withIsVpn(`"is_vpn":true,`)
	for name, body := range map[string]string{
		"a keyless answer": freeKeyBasics,
		"a full answer":    strings.Replace(full, `"is_relay"`, `"cap_reached":false,"is_relay"`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			client := fixedClient(t, fixedAnswer(body))
			result, err := client.Lookup(t.Context(), "45.83.91.1")
			if err != nil || result == nil {
				t.Fatalf("Lookup = %+v, %v, want the answer", result, err)
			}
			if _, err := client.MyIP(t.Context()); err != nil {
				t.Errorf("MyIP: %v", err)
			}
		})
	}
	client := fixedClient(t, fixedAnswer(cappedBasics))
	bogon, err := client.Lookup(t.Context(), "10.0.0.1")
	if err != nil || bogon == nil || !bogon.IsBogon {
		t.Errorf("Lookup of a bogon = %+v, %v, want its local answer", bogon, err)
	}
	answers, err := client.LookupBatch(t.Context(), []string{"10.0.0.1"})
	if err != nil || answers["10.0.0.1"].Err != nil {
		t.Errorf("LookupBatch of a bogon = %+v, %v, want its local answer", answers, err)
	}
}

// The raise is the SDK's own error, never retried even where retries are asked
// for, and one a retry loop given quota_exceeded leaves alone.
func TestACappedAnswerIsNotRetryableAndNotRetried(t *testing.T) {
	transport := fixedAnswer(cappedBasics)
	client := fixedClient(t, transport, WithRetries(5))
	_, err := client.Lookup(t.Context(), "45.83.91.1", Retries(5))
	var apiErr *Error
	if !errors.As(err, &apiErr) || apiErr.Retryable() || apiErr.StatusCode != http.StatusOK || apiErr.RetryAfter != 0 {
		t.Fatalf("error = %v, want quota_exceeded, not retryable, status 200, no Retry-After", err)
	}
	if got := transport.sent(); got != 1 {
		t.Errorf("sent %d requests, want 1", got)
	}
}
