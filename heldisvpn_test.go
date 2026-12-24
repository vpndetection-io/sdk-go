package vpndetection

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

// Answers with no is_vpn and no type in their AS, the second capped.
const (
	freeKeyBasics = `{"ip":"45.83.91.1","is_relay":false,"is_tor":false,"is_anycast":false,` +
		`"asn":{"asn":9009,"name":"M247 Europe SRL","domain":"m247global.com","prefix":"45.83.91.0/24",` +
		`"country":"RO","rpki_status":"valid"}}`
	cappedBasics = `{"ip":"45.83.91.1","is_relay":false,"is_tor":false,"is_anycast":false,` +
		`"asn":{"asn":9009,"name":"M247 Europe SRL","domain":"m247global.com","prefix":"45.83.91.0/24",` +
		`"country":"RO","rpki_status":"valid"},"cap_reached":true}`
)

func withIsVpn(member string) string {
	return fmt.Sprintf(`{"ip":"45.83.91.1",%s"is_relay":false,"is_tor":false,"is_anycast":false,`+
		`"asn":{"asn":9009,"name":"M247 Europe SRL","domain":"m247global.com","type":"hosting",`+
		`"prefix":"45.83.91.0/24","country":"RO","rpki_status":"valid"}}`, member)
}

func fixedAnswer(body string) *fixedTransport {
	return &fixedTransport{status: http.StatusOK, contentType: "application/json", body: body}
}

// An answer carries no is_vpn when it is not the full one, and a client that
// required it refused every one. Absent is nil, never false, so a caller cannot
// read "not in this answer" as "not a VPN".
func TestAnAnswerWithoutIsVpnReadsItAbsent(t *testing.T) {
	for _, call := range []string{"Lookup", "MyIP"} {
		t.Run(call, func(t *testing.T) {
			client := fixedClient(t, fixedAnswer(freeKeyBasics))
			var result *Result
			var err error
			if call == "Lookup" {
				result, err = client.Lookup(t.Context(), "45.83.91.1")
			} else {
				result, err = client.MyIP(t.Context())
			}
			if err != nil {
				t.Fatalf("%s of an answer without is_vpn: %v", call, err)
			}
			if result.IsVpn != nil || result.Asn.Type != nil || result.IP != "45.83.91.1" {
				t.Errorf("result = %+v, want its IP, IsVpn nil and no AS type", result.LookupResponse)
			}
		})
	}
}

// The basics a capped lookup raises with have no is_vpn and no AS type either.
func TestACappedAnswerRaisesBasicsWithoutIsVpnOrTheASType(t *testing.T) {
	for _, call := range []string{"Lookup", "MyIP"} {
		t.Run(call, func(t *testing.T) {
			transport := fixedAnswer(cappedBasics)
			client := fixedClient(t, transport)
			var err error
			if call == "Lookup" {
				_, err = client.Lookup(t.Context(), "45.83.91.1")
			} else {
				_, err = client.MyIP(t.Context())
			}
			var apiErr *Error
			if !errors.As(err, &apiErr) || apiErr.Kind != KindQuotaExceeded || apiErr.Result == nil {
				t.Fatalf("%s = %v, want quota_exceeded carrying the answer", call, err)
			}
			basics := apiErr.Result
			if basics.IsVpn != nil || basics.Asn.Type != nil || basics.IP != "45.83.91.1" || !BoolValue(basics.CapReached) {
				t.Errorf("Result = %+v, want the basics: IsVpn nil, no AS type, cap_reached true", basics.LookupResponse)
			}
			if got := transport.sent(); got != 1 {
				t.Errorf("sent %d requests, want 1: a capped answer is never retried", got)
			}
		})
	}
}

func TestABatchEntryWithoutIsVpnIsReadAndItsNeighbourKeepsIts(t *testing.T) {
	transport := fixedAnswer(`{"results":{"45.83.91.1":` + freeKeyBasics +
		`,"45.83.91.2":` + withIsVpn(`"is_vpn":true,`) + `},"errors":{}}`)
	answers, err := fixedClient(t, transport).LookupBatch(t.Context(), []string{"45.83.91.1", "45.83.91.2"})
	if err != nil {
		t.Fatalf("LookupBatch: %v", err)
	}
	if basics := answers["45.83.91.1"]; basics.Err != nil || basics.Result.IsVpn != nil {
		t.Errorf("45.83.91.1 = %+v, want its answer with IsVpn nil", basics)
	}
	if full := answers["45.83.91.2"]; full.Err != nil || full.Result.IsVpn == nil || !*full.Result.IsVpn {
		t.Errorf("45.83.91.2 = %+v, want its answer with the is_vpn it carries", full)
	}
	if got := transport.sent(); got != 1 {
		t.Errorf("sent %d requests, want 1", got)
	}
}

// A cached answer is as absent as the one that was served, by a lookup or a batch.
func TestACachedAnswerKeepsIsVpnAbsent(t *testing.T) {
	transport := fixedAnswer(freeKeyBasics)
	client, err := New(WithHTTPClient(&http.Client{Transport: transport}), WithRetries(0))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, err := client.Lookup(t.Context(), "45.83.91.1"); err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	again, err := client.Lookup(t.Context(), "45.83.91.1")
	if err != nil {
		t.Fatalf("Lookup again: %v", err)
	}
	batch, err := client.LookupBatch(t.Context(), []string{"45.83.91.1"})
	if err != nil || batch["45.83.91.1"].Err != nil {
		t.Fatalf("LookupBatch: %v, %+v", err, batch)
	}
	if got := transport.sent(); got != 1 {
		t.Fatalf("sent %d requests, want 1: the later calls are cache hits", got)
	}
	for name, result := range map[string]*Result{"lookup": again, "batch": batch["45.83.91.1"].Result} {
		if result.IsVpn != nil {
			t.Errorf("cached %s: IsVpn = %v, want nil", name, *result.IsVpn)
		}
	}
}

// An is_vpn that is present is read as served, false included, and one that is
// null or not a boolean is an answer the client refuses, as a null AS type is.
// Through v6.2.3 either null was read as absent.
func TestAPresentIsVpnIsReadAsServedAndAWrongOneIsUnreadable(t *testing.T) {
	for member, want := range map[string]bool{`"is_vpn":true,`: true, `"is_vpn":false,`: false} {
		result, err := fixedClient(t, fixedAnswer(withIsVpn(member))).Lookup(t.Context(), "45.83.91.1")
		if err != nil || result.IsVpn == nil || *result.IsVpn != want {
			t.Fatalf("%s: Lookup = %+v, %v, want IsVpn %v", member, result, err, want)
		}
	}
	bodies := map[string]string{
		`"type":null`: strings.Replace(withIsVpn(""), `"type":"hosting"`, `"type":null`, 1),
	}
	for _, member := range []string{`"is_vpn":null,`, `"is_vpn":"true",`, `"is_vpn":1,`, `"is_vpn":{},`,
		`"is_vpn":[false],`} {
		bodies[member] = withIsVpn(member)
	}
	for member, body := range bodies {
		t.Run(member, func(t *testing.T) {
			for _, call := range []string{"Lookup", "MyIP"} {
				transport := fixedAnswer(body)
				assertKind(t, answeringCalls[call](t.Context(), fixedClient(t, transport)), KindServerError, http.StatusOK)
				if got := transport.sent(); got != 2 {
					t.Errorf("%s sent %d requests, want 2", call, got)
				}
			}
			transport := fixedAnswer(`{"results":{"45.83.91.1":` + body + `,"45.83.91.2":` + freeKeyBasics + `},"errors":{}}`)
			answers, err := fixedClient(t, transport).LookupBatch(t.Context(), []string{"45.83.91.1", "45.83.91.2"})
			if err != nil {
				t.Fatalf("LookupBatch: %v", err)
			}
			assertKind(t, answers["45.83.91.1"].Err, KindServerError, http.StatusOK)
			if got := answers["45.83.91.2"]; got.Err != nil {
				t.Errorf("45.83.91.2 = %+v, want its answer", got)
			}
		})
	}
}
