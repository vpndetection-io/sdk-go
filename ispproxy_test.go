package vpndetection

import (
	"net/http"
	"testing"
)

func ispproxyLookup(t *testing.T, body string) *Result {
	t.Helper()
	transport := &fixedTransport{status: http.StatusOK, contentType: "application/json", body: body}
	result, err := fixedClient(t, transport).Lookup(t.Context(), "45.83.91.1")
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	return result
}

// An ISP proxy's detail has its own shape: every key present, and a confidence
// where the other proxy families carry hit counts.
func TestAnIspproxyIsReadWithEveryKey(t *testing.T) {
	result := ispproxyLookup(t, `{"ip":"45.83.91.1","is_vpn":false,"is_ispproxy":true,"ispproxy":`+
		`{"provider":"brightdata","provider_name":"Bright Data","first_seen":"2026-08-11","last_seen":"2026-09-02",`+
		`"confidence":"medium"}}`)
	if !BoolValue(result.IsIspproxy) {
		t.Fatalf("IsIspproxy = %v, want true", result.IsIspproxy)
	}
	detail := result.Ispproxy
	if detail == nil || detail.Provider == nil || detail.ProviderName == nil || detail.FirstSeen == nil ||
		detail.LastSeen == nil || detail.Confidence == nil {
		t.Fatalf("Ispproxy = %+v, want every key read", detail)
	}
	if *detail.Provider != "brightdata" || *detail.ProviderName != "Bright Data" ||
		detail.FirstSeen.Format("2006-01-02") != "2026-08-11" || detail.LastSeen.Format("2006-01-02") != "2026-09-02" ||
		*detail.Confidence != "medium" {
		t.Errorf("Ispproxy = %+v, want brightdata, Bright Data, 2026-08-11, 2026-09-02, medium", detail)
	}
}

// Neither member is on a free key's answer: both read as absent, never false or empty.
func TestAnAnswerWithoutAnIspproxyReadsItAsAbsent(t *testing.T) {
	result := ispproxyLookup(t, `{"ip":"45.83.91.1","is_vpn":false}`)
	if result.IsIspproxy != nil || result.Ispproxy != nil {
		t.Errorf("IsIspproxy = %v and Ispproxy = %+v, want both nil", result.IsIspproxy, result.Ispproxy)
	}
	result = ispproxyLookup(t, `{"ip":"45.83.91.1","is_vpn":false,"is_ispproxy":false,"ispproxy":{}}`)
	if result.IsIspproxy == nil || *result.IsIspproxy || result.Ispproxy == nil || *result.Ispproxy != (IspproxyDetail{}) {
		t.Errorf("IsIspproxy = %v and Ispproxy = %+v, want false and an empty object", result.IsIspproxy, result.Ispproxy)
	}
}

// The API may add a confidence: it comes back as served, and the call never fails.
func TestAnIspproxyConfidenceNoListHoldsIsHandedBack(t *testing.T) {
	for _, confidence := range []string{"high", "medium", "low", "certain", "HIGH", ""} {
		t.Run(confidence, func(t *testing.T) {
			result := ispproxyLookup(t, `{"ip":"45.83.91.1","is_vpn":false,"is_ispproxy":true,"ispproxy":`+
				`{"provider":"","provider_name":"","first_seen":"2026-08-11","last_seen":"2026-09-02","confidence":"`+
				confidence+`"}}`)
			if got := result.Ispproxy.Confidence; got == nil || string(*got) != confidence {
				t.Errorf("Confidence = %v, want %q as served", got, confidence)
			}
		})
	}
}
