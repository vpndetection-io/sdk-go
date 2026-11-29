package vpndetection

import (
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"testing"
)

// A free-plan key's answer past its organization's full answers for the day:
// the basics, with no is_vpn and no type in its AS, and trial_expired true.
const freeKeyBasics = `{"ip":"45.83.91.1","is_relay":false,"is_tor":false,"is_anycast":false,` +
	`"asn":{"asn":9009,"name":"M247 Europe SRL","domain":"m247global.com","prefix":"45.83.91.0/24",` +
	`"country":"RO","rpki_status":"valid"},"trial_expired":true}`

func withIsVpn(member string) string {
	return fmt.Sprintf(`{"ip":"45.83.91.1",%s"is_relay":false,"is_tor":false,"is_anycast":false,`+
		`"asn":{"asn":9009,"name":"M247 Europe SRL","domain":"m247global.com","type":"hosting",`+
		`"prefix":"45.83.91.0/24","country":"RO","rpki_status":"valid"}}`, member)
}

func fixedAnswer(body string) *fixedTransport {
	return &fixedTransport{status: http.StatusOK, contentType: "application/json", body: body}
}

// The basics carry no is_vpn, and a client that required it refused every
// answer a free key got past the day's full ones. is_vpn keeps the plain bool
// it had, so its absence reads false, and the result says the wire left it out.
func TestAnAnswerWithoutIsVpnIsRead(t *testing.T) {
	for _, call := range []string{"Lookup", "MyIP"} {
		t.Run(call, func(t *testing.T) {
			transport := fixedAnswer(freeKeyBasics)
			client := fixedClient(t, transport)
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
			if result.IsVpn || !BoolValue(result.TrialExpired) || result.IP != "45.83.91.1" {
				t.Errorf("result = %+v, want IsVpn false, TrialExpired true and its IP", result.LookupResponse)
			}
			if !slices.Contains(result.unserved, "is_vpn") {
				t.Errorf("unserved = %v, want it to name is_vpn", result.unserved)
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
	basics := answers["45.83.91.1"]
	if basics.Err != nil || basics.Result.IsVpn || !slices.Contains(basics.Result.unserved, "is_vpn") {
		t.Errorf("45.83.91.1 = %+v, want its answer, IsVpn false and is_vpn left out", basics)
	}
	full := answers["45.83.91.2"]
	if full.Err != nil || !full.Result.IsVpn || slices.Contains(full.Result.unserved, "is_vpn") {
		t.Errorf("45.83.91.2 = %+v, want its answer with the is_vpn it carries", full)
	}
	if got := transport.sent(); got != 1 {
		t.Errorf("sent %d requests, want 1", got)
	}
}

// A cached answer still says what the wire left out, by a lookup or a batch.
func TestACachedAnswerKeepsIsVpnAmongTheMembersTheWireLeftOut(t *testing.T) {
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
		if result.IsVpn || !slices.Contains(result.unserved, "is_vpn") {
			t.Errorf("cached %s = %+v, unserved %v, want IsVpn false and is_vpn left out", name, result.LookupResponse, result.unserved)
		}
	}
}

// The public type is the plain bool it was, so a caller reading it keeps compiling.
func TestIsVpnKeepsItsPublicType(t *testing.T) {
	field, ok := reflect.TypeFor[LookupResponse]().FieldByName("IsVpn")
	if !ok || field.Type.Kind() != reflect.Bool {
		t.Errorf("LookupResponse.IsVpn = %v, want a plain bool", field.Type)
	}
}

// An is_vpn that is present is read as served, and one that is null or not a
// boolean is still an answer the client refuses, as any member the spec lists.
func TestAPresentIsVpnIsReadAsServedAndAWrongOneIsUnreadable(t *testing.T) {
	for member, want := range map[string]bool{`"is_vpn":true,`: true, `"is_vpn":false,`: false} {
		result, err := fixedClient(t, fixedAnswer(withIsVpn(member))).Lookup(t.Context(), "45.83.91.1")
		if err != nil || result.IsVpn != want || slices.Contains(result.unserved, "is_vpn") {
			t.Fatalf("%s: Lookup = %+v, %v, want IsVpn %v and nothing left out", member, result, err, want)
		}
	}
	for _, member := range []string{`"is_vpn":null,`, `"is_vpn":"true",`, `"is_vpn":1,`, `"is_vpn":{},`, `"is_vpn":[false],`} {
		t.Run(member, func(t *testing.T) {
			body := withIsVpn(member)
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
