// How a residential or mobile proxy matched is read as served.

package vpndetection

import (
	"encoding/json"
	"maps"
	"net/http"
	"testing"
)

// A value this release was not built with is handed back, and a wrong type or
// null is refused. An answer without it reads nil, as a datacenter proxy's
// always does.
func TestAProxysMatchIsReadAsServed(t *testing.T) {
	var full map[string]any
	for _, c := range corpus(t).Lookup {
		if c.Name == "max-proxy-match" {
			if err := json.Unmarshal(c.Body, &full); err != nil {
				t.Fatal(err)
			}
		}
	}
	if full == nil {
		t.Fatal("the corpus has no lookup case named max-proxy-match")
	}
	lookup := func(member string, change func(map[string]any)) (*Result, error) {
		body := maps.Clone(full)
		detail := maps.Clone(body[member].(map[string]any))
		change(detail)
		body[member] = detail
		encoded, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		transport := &fixedTransport{status: http.StatusOK, contentType: "application/json", body: string(encoded)}
		return fixedClient(t, transport, WithRetries(0)).Lookup(t.Context(), "2a02:8388:1a02:9d80::7a")
	}

	for member, detail := range map[string]func(*Result) *ProxyDetail{
		"resproxy": func(r *Result) *ProxyDetail { return r.Resproxy },
		"mobproxy": func(r *Result) *ProxyDetail { return r.Mobproxy },
	} {
		for _, match := range []string{"address", "block", "range"} {
			result, err := lookup(member, func(d map[string]any) { d["match"] = match })
			if err != nil {
				t.Fatalf("%s.match %q: %v", member, match, err)
			}
			if got := detail(result).Match; got == nil || *got != match {
				t.Errorf("%s.match = %v, want %q", member, got, match)
			}
			if result.Dcproxy.Match != nil {
				t.Errorf("dcproxy.match = %q, want none", *result.Dcproxy.Match)
			}
		}
		result, err := lookup(member, func(d map[string]any) { delete(d, "match") })
		if err != nil || detail(result).Match != nil {
			t.Errorf("%s without match: %v, want it read with none", member, err)
		}
		for _, wrong := range []any{7, true, nil, []string{"address"}} {
			_, err := lookup(member, func(d map[string]any) { d["match"] = wrong })
			assertKind(t, err, KindServerError, http.StatusOK)
		}
	}
}
