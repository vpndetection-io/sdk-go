// Asserts the shared conformance corpus that every VPNDetection SDK asserts.
//
// The corpus is generated into testdata/ and is identical across languages, so
// a behavior that drifts here fails here rather than surfacing as two client
// libraries quietly disagreeing about the same address.

package vpndetection

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestIsBogonMatchesTheCanonicalRanges(t *testing.T) {
	for _, c := range corpus(t).IsBogon {
		if got := IsBogon(c.IP); got != c.Expect {
			t.Errorf("IsBogon(%q) = %v, want %v (%s)", c.IP, got, c.Expect, c.Why)
		}
	}
}

// A server listening on :: can see an IPv4 visitor as ::ffff:a.b.c.d, which
// read whole is inside ::ffff:0:0/96: through v5.4.1 each was answered as a
// bogon with no request made.
func TestAnIPv4MappedAddressIsTheIPv4AddressItCarries(t *testing.T) {
	for _, c := range corpus(t).IPv4Mapped {
		t.Run(c.IP, func(t *testing.T) {
			if got := IsBogon(c.IP); got != c.Expect {
				t.Fatalf("IsBogon(%q) = %v, want %v (%s)", c.IP, got, c.Expect, c.Why)
			}
			wantSent := []string{c.Carries}
			if c.Expect {
				wantSent = nil
			}

			stub := newStub(okRoutes(c.Carries))
			client := newTestClient(t, stub)
			r, err := client.Lookup(t.Context(), c.IP)
			if err != nil {
				t.Fatalf("Lookup(%q): %v", c.IP, err)
			}
			if r.IsBogon != c.Expect || r.IP != c.Carries {
				t.Errorf("Lookup(%q) answered %s, bogon %v; want %s, bogon %v", c.IP, r.IP, r.IsBogon, c.Carries, c.Expect)
			}
			if _, err := client.Lookup(t.Context(), c.Carries); err != nil {
				t.Fatalf("Lookup(%q): %v", c.Carries, err)
			}
			if stub.count() != len(wantSent) {
				t.Errorf("issued %d request(s), want %d: one, cached under the carried address", stub.count(), len(wantSent))
			}

			batchStub := newStub(okRoutes(c.Carries))
			uncached := newTestClient(t, batchStub, WithoutCache())
			asked := dedupe([]string{c.IP, c.Carries})
			results, err := uncached.LookupBatch(t.Context(), asked)
			if err != nil {
				t.Fatalf("LookupBatch: %v", err)
			}
			if len(results) != len(asked) {
				t.Errorf("batch answered %d address(es), want %d, keyed as asked", len(results), len(asked))
			}
			if got := results[c.IP]; got.Err != nil || got.Result == nil || got.Result.IP != c.Carries {
				t.Errorf("batch answered %q with %+v, want %s", c.IP, got, c.Carries)
			}
			var sent []string
			for _, addrs := range batchStub.batched {
				sent = append(sent, addrs...)
			}
			if !slices.Equal(sent, wantSent) {
				t.Errorf("batch sent %v, want %v", sent, wantSent)
			}
		})
	}
}

func TestBogonIsAnsweredLocallyInTheFullMaxShape(t *testing.T) {
	data := corpus(t)
	stub := newStub(nil)
	client := newTestClient(t, stub)

	result, err := client.Lookup(t.Context(), "10.0.0.1")
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}

	if !result.IsBogon {
		t.Error("IsBogon should mark a locally computed answer")
	}
	if result.IP != "10.0.0.1" {
		t.Errorf("IP = %q, want 10.0.0.1", result.IP)
	}
	for _, name := range data.BogonResponse.FlagsFalse {
		assertFlag(t, result, name, false)
	}
	for _, name := range data.BogonResponse.EmptyObjects {
		assertEmptyObject(t, result, name)
	}
	for name, want := range data.BogonResponse.Members {
		assertObject(t, result, name, want)
	}
	if stub.count() != 0 {
		t.Errorf("a bogon must not reach the network, got %d request(s)", stub.count())
	}
}

func TestLookupPreservesAbsentVersusFalseAcrossEveryPlanShape(t *testing.T) {
	for _, c := range corpus(t).Lookup {
		t.Run(c.Name, func(t *testing.T) {
			var wire struct {
				IP string `json:"ip"`
			}
			if err := json.Unmarshal(c.Body, &wire); err != nil {
				t.Fatalf("fixture body: %v", err)
			}
			stub := newStub(map[string]stubRoute{
				wire.IP: {status: c.Status, body: json.RawMessage(c.Body)},
			})
			client := newTestClient(t, stub)

			result, err := client.Lookup(t.Context(), wire.IP)
			if c.Expect.Raises != nil {
				result = assertRaised(t, result, err, *c.Expect.Raises)
				if stub.count() != 1 {
					t.Errorf("issued %d request(s), want 1: a capped answer is never retried", stub.count())
				}
			} else if err != nil {
				t.Fatalf("Lookup: %v", err)
			}
			if result == nil {
				return
			}

			if result.IP != c.Expect.IP {
				t.Errorf("IP = %q, want %q", result.IP, c.Expect.IP)
			}
			if result.IsBogon != c.Expect.IsBogon {
				t.Errorf("IsBogon = %v, want %v", result.IsBogon, c.Expect.IsBogon)
			}
			for name, want := range c.Expect.Present {
				assertFlag(t, result, name, want)
			}
			for _, name := range c.Expect.Absent {
				assertAbsent(t, result, name)
			}
			for _, name := range c.Expect.EmptyPresent {
				assertEmptyObject(t, result, name)
			}
			for name, want := range c.Expect.Members {
				assertObject(t, result, name, want)
			}
			for _, path := range c.Expect.HeldAbsent {
				assertHeldAbsent(t, result, path)
			}
		})
	}
}

// A capped lookup is an error, and the error carries the answer, typed as the
// call's own, so a catch still has the basics.
func assertRaised(t *testing.T, result *Result, err error, want corpusRaises) *Result {
	t.Helper()
	var apiErr *Error
	if !errors.As(err, &apiErr) {
		t.Fatalf("Lookup = %+v, %v, want a *vpndetection.Error", result, err)
	}
	if string(apiErr.Kind) != want.Kind || apiErr.Retryable() != want.Retryable || apiErr.StatusCode != want.Status {
		t.Errorf("error = %s retryable %v status %d, want %s retryable %v status %d",
			apiErr.Kind, apiErr.Retryable(), apiErr.StatusCode, want.Kind, want.Retryable, want.Status)
	}
	if apiErr.Message != cappedMessage {
		t.Errorf("Message = %q, want %q", apiErr.Message, cappedMessage)
	}
	if result != nil {
		t.Errorf("a raised call returned the answer %+v beside its error", result.LookupResponse)
	}
	if apiErr.Result == nil || !BoolValue(apiErr.Result.CapReached) {
		t.Fatalf("Error.Result = %+v, want the answer, with cap_reached true", apiErr.Result)
	}
	return apiErr.Result
}

const cappedMessage = "the organization's quota is used up; this answer has the basics"

func TestA429IsClassifiedByRetryAfterNotByItsStatus(t *testing.T) {
	for _, c := range corpus(t).Errors {
		t.Run(c.Name, func(t *testing.T) {
			stub := newStub(map[string]stubRoute{
				"1.1.1.1": {status: c.Status, body: json.RawMessage(c.Body), headers: c.Headers},
			})
			// No retries, so a retryable failure surfaces rather than looping.
			client := newTestClient(t, stub, WithRetries(0))

			_, err := client.Lookup(t.Context(), "1.1.1.1")
			var apiErr *Error
			if !errors.As(err, &apiErr) {
				t.Fatalf("error was %v, want a *vpndetection.Error", err)
			}
			if string(apiErr.Kind) != c.Expect.Kind {
				t.Errorf("Kind = %q, want %q", apiErr.Kind, c.Expect.Kind)
			}
			if apiErr.Retryable() != c.Expect.Retryable {
				t.Errorf("Retryable() = %v, want %v", apiErr.Retryable(), c.Expect.Retryable)
			}
			if c.Expect.Message != "" && apiErr.Message != c.Expect.Message {
				t.Errorf("Message = %q, want %q", apiErr.Message, c.Expect.Message)
			}
			if c.Expect.RetryAfterSeconds != nil {
				want := *c.Expect.RetryAfterSeconds
				if got := int(apiErr.RetryAfter.Seconds()); got != want {
					t.Errorf("RetryAfter = %ds, want %ds", got, want)
				}
			}
		})
	}
}

func TestBatchDedupesShortCircuitsBogonsAndKeysByAddress(t *testing.T) {
	c := batchCase(t, "dedup-bogon-and-order-free-keying")
	stub := newStub(okRoutes("1.1.1.1", "8.8.8.8"))
	client := newTestClient(t, stub)

	got, err := client.LookupBatch(t.Context(), c.Input)
	if err != nil {
		t.Fatalf("LookupBatch: %v", err)
	}

	// Keyed by address, not positional. A Go map has no order of its own, so
	// the corpus's key list is asserted as a set.
	assertKeys(t, got, c.Expect.Keys)
	if stub.count() != *c.Expect.HTTPRequests {
		t.Errorf("issued %d request(s), want %d", stub.count(), *c.Expect.HTTPRequests)
	}
	// The keys collapse duplicates whatever was sent, and one chunk is one request
	// however many times an address is in it, so only the body shows a duplicate.
	var sent []string
	stub.mu.Lock()
	for _, body := range stub.batched {
		sent = append(sent, body...)
	}
	stub.mu.Unlock()
	slices.Sort(sent)
	if want := []string{"1.1.1.1", "8.8.8.8"}; !slices.Equal(sent, want) {
		t.Errorf("the batch carried %v, want each servable address once: %v", sent, want)
	}
	for _, ip := range c.Expect.BogonKeys {
		if !got[ip].Result.IsBogon {
			t.Errorf("%s should be a local answer", ip)
		}
	}
}

func TestOneBadAddressDoesNotLoseTheRestOfTheBatch(t *testing.T) {
	c := batchCase(t, "partial-failure-does-not-fail-the-batch")
	stub := newStub(okRoutes("1.1.1.1"))
	client := newTestClient(t, stub, WithRetries(0))

	got, err := client.LookupBatch(t.Context(), c.Input)
	if err != nil {
		t.Fatalf("LookupBatch: %v", err)
	}

	assertKeys(t, got, c.Expect.Keys)
	for _, ip := range c.Expect.ErrorKeys {
		var apiErr *Error
		if !errors.As(got[ip].Err, &apiErr) {
			t.Errorf("%s should carry its own error, got %v", ip, got[ip].Err)
			continue
		}
		if want := c.Expect.ErrorKinds[ip]; string(apiErr.Kind) != want {
			t.Errorf("%s: Kind = %q, want %q", ip, apiErr.Kind, want)
		}
	}
	if good := got["1.1.1.1"]; good.Err != nil || BoolValue(good.Result.IsVpn) {
		t.Errorf("the good address should still have answered, got %+v", good)
	}
}

// A capped entry is that address's error, as a failing address's is, and the
// batch returns with the other entries answered.
func TestACappedBatchEntryIsThatEntrysError(t *testing.T) {
	c := batchCase(t, "a-capped-entry-is-that-entrys-error")
	stub := newStub(servedRoutes(c))
	client := newTestClient(t, stub)

	got, err := client.LookupBatch(t.Context(), c.Input)
	if err != nil {
		t.Fatalf("LookupBatch: %v", err)
	}
	assertKeys(t, got, c.Expect.Keys)
	assertCappedEntries(t, got, c)
	for _, ip := range c.Input {
		if !slices.Contains(c.Expect.ErrorKeys, ip) && (got[ip].Err != nil || got[ip].Result == nil) {
			t.Errorf("%s = %+v, want its answer", ip, got[ip])
		}
	}
	if stub.count() != *c.Expect.HTTPRequests {
		t.Errorf("issued %d request(s), want %d: nothing is retried", stub.count(), *c.Expect.HTTPRequests)
	}
}

// The cache keeps a capped answer a minute at most and raises on every hit,
// from a lookup and from a batch entry alike.
func TestACappedAnswerRaisesAgainFromTheCache(t *testing.T) {
	c := batchCase(t, "a-capped-answer-raises-again-from-cache")
	for _, how := range []string{"Lookup", "LookupBatch"} {
		t.Run(how, func(t *testing.T) {
			stub := newStub(servedRoutes(c))
			client := newTestClient(t, stub)
			ip := c.Input[0]
			for range c.Repeat {
				if how == "Lookup" {
					result, err := client.Lookup(t.Context(), ip)
					assertRaised(t, result, err, corpusRaises{
						Kind: c.Expect.ErrorKinds[ip], Retryable: false, Status: http.StatusOK,
					})
					continue
				}
				got, err := client.LookupBatch(t.Context(), c.Input)
				if err != nil {
					t.Fatalf("LookupBatch: %v", err)
				}
				var apiErr *Error
				if !errors.As(got[ip].Err, &apiErr) || string(apiErr.Kind) != c.Expect.ErrorKinds[ip] ||
					apiErr.Result == nil || got[ip].Result != nil {
					t.Errorf("%s = %+v, want that entry's quota_exceeded with its answer", ip, got[ip])
				}
			}
			if stub.count() != *c.Expect.HTTPRequests {
				t.Errorf("issued %d request(s), want %d: every call after the first is a cache hit",
					stub.count(), *c.Expect.HTTPRequests)
			}
			held, ok := client.cache.lru.Peek(answerKey{ip: ip})
			if !ok {
				t.Fatal("the capped answer was not cached")
			}
			limit := time.Duration(c.Expect.MaxTTLSeconds) * time.Second
			if life := time.Until(held.expires); life > limit {
				t.Errorf("the capped answer is held %s, want at most %s", life, limit)
			}
		})
	}
}

func servedRoutes(c corpusBatch) map[string]stubRoute {
	routes := make(map[string]stubRoute, len(c.Served))
	for ip, body := range c.Served {
		routes[ip] = stubRoute{body: body}
	}
	return routes
}

func assertCappedEntries(t *testing.T, got map[string]BatchResult, c corpusBatch) {
	t.Helper()
	for _, ip := range c.Expect.ErrorKeys {
		var apiErr *Error
		if !errors.As(got[ip].Err, &apiErr) {
			t.Errorf("%s should carry its own error, got %v", ip, got[ip].Err)
			continue
		}
		if string(apiErr.Kind) != c.Expect.ErrorKinds[ip] || apiErr.Retryable() != c.Expect.ErrorRetryable[ip] ||
			apiErr.StatusCode != c.Expect.ErrorStatus[ip] || apiErr.Message != cappedMessage {
			t.Errorf("%s: error = %v retryable %v, want %s retryable %v status %d", ip, apiErr, apiErr.Retryable(),
				c.Expect.ErrorKinds[ip], c.Expect.ErrorRetryable[ip], c.Expect.ErrorStatus[ip])
		}
		if got[ip].Result != nil || apiErr.Result == nil || apiErr.Result.IP != c.Expect.ErrorResultIP[ip] {
			t.Errorf("%s: result = %+v, error's result = %+v, want only the error's, for %s",
				ip, got[ip].Result, apiErr.Result, c.Expect.ErrorResultIP[ip])
		}
	}
}

func TestACacheHitIssuesNoSecondRequest(t *testing.T) {
	c := batchCase(t, "cache-hit-issues-no-second-request")
	stub := newStub(okRoutes("1.1.1.1"))
	client := newTestClient(t, stub)

	for range c.Repeat {
		if _, err := client.LookupBatch(t.Context(), c.Input); err != nil {
			t.Fatalf("LookupBatch: %v", err)
		}
	}
	if stub.count() != *c.Expect.HTTPRequests {
		t.Errorf("issued %d request(s), want %d", stub.count(), *c.Expect.HTTPRequests)
	}
}

// The boundary, and the absence of any cap: 2,500 addresses are three requests.
func TestALargeBatchIsSentInChunksOfAThousand(t *testing.T) {
	for _, name := range []string{"chunks-of-one-thousand", "uncapped-input-is-chunked"} {
		t.Run(name, func(t *testing.T) {
			c := batchCase(t, name)
			stub := newStub(okRoutes(c.Input...))
			client := newTestClient(t, stub, WithoutCache())

			got, err := client.LookupBatch(t.Context(), c.Input)
			if err != nil {
				t.Fatalf("LookupBatch: %v", err)
			}
			if len(got) != c.Expect.KeyCount {
				t.Errorf("batch has %d key(s), want %d", len(got), c.Expect.KeyCount)
			}
			if stub.count() != *c.Expect.HTTPRequests {
				t.Errorf("issued %d request(s), want %d", stub.count(), *c.Expect.HTTPRequests)
			}
			for _, url := range stub.calls {
				if !strings.HasSuffix(url, "/batch") {
					t.Errorf("requested %s, want only POST /batch", url)
				}
			}
			for _, ip := range c.Input {
				if answer := got[ip]; answer.Err != nil || answer.Result == nil || answer.Result.IP != ip {
					t.Fatalf("%s: %+v, want a served answer for itself", ip, answer)
				}
			}
		})
	}
}

// A per-entry failure carries no headers, so its 429 can only be a spent
// quota, and a 500 is the server's; neither is retried per entry, because
// retries belong to the call and the call succeeded.
func TestAnEntryErrorIsClassifiedByItsStatus(t *testing.T) {
	c := batchCase(t, "an-entry-error-is-classified-by-its-status")
	routes := okRoutes("1.1.1.1")
	routes["8.8.8.8"] = stubRoute{
		status: http.StatusTooManyRequests,
		body:   map[string]string{"error": "overage cap reached; raise or remove it in Billing"},
	}
	routes["9.9.9.9"] = stubRoute{
		status: http.StatusInternalServerError,
		body:   map[string]string{"error": "lookup failed"},
	}
	stub := newStub(routes)
	client := newTestClient(t, stub, WithRetries(3))

	got, err := client.LookupBatch(t.Context(), c.Input)
	if err != nil {
		t.Fatalf("LookupBatch: %v", err)
	}
	assertKeys(t, got, c.Expect.Keys)
	for ip, kind := range c.Expect.ErrorKinds {
		var apiErr *Error
		if !errors.As(got[ip].Err, &apiErr) || string(apiErr.Kind) != kind {
			t.Errorf("%s: error = %v, want kind %q", ip, got[ip].Err, kind)
		}
	}
	if stub.count() != *c.Expect.HTTPRequests {
		t.Errorf("issued %d request(s), want %d", stub.count(), *c.Expect.HTTPRequests)
	}
}

func TestTwoClientsNeverShareACachedAnswer(t *testing.T) {
	stub := newStub(okRoutes("1.1.1.1"))
	a := newTestClient(t, stub, WithAPIKey("key-a"))
	b := newTestClient(t, stub, WithAPIKey("key-b"))

	if _, err := a.Lookup(t.Context(), "1.1.1.1"); err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	if _, err := b.Lookup(t.Context(), "1.1.1.1"); err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	// Two keys can be on different plans and so entitled to different fields; a
	// shared cache would serve one of them the other's shape.
	if stub.count() != 2 {
		t.Errorf("issued %d request(s), want 2", stub.count())
	}
}

func TestCachingCanBeTurnedOff(t *testing.T) {
	stub := newStub(okRoutes("1.1.1.1"))
	client := newTestClient(t, stub, WithoutCache())

	for range 2 {
		if _, err := client.Lookup(t.Context(), "1.1.1.1"); err != nil {
			t.Fatalf("Lookup: %v", err)
		}
	}
	if stub.count() != 2 {
		t.Errorf("issued %d request(s), want 2", stub.count())
	}
}

// The compiled-in table and the corpus are emitted by the same generator run,
// so a mismatch means one of the two was regenerated without the other.
func TestBogonTableMatchesTheCorpus(t *testing.T) {
	data := corpus(t)
	if !slices.Equal(bogonV4, data.Bogons.V4) {
		t.Errorf("bogonV4 differs from the corpus:\n got %v\nwant %v", bogonV4, data.Bogons.V4)
	}
	if !slices.Equal(bogonV6, data.Bogons.V6) {
		t.Errorf("bogonV6 differs from the corpus:\n got %v\nwant %v", bogonV6, data.Bogons.V6)
	}
}

// Guards the panic in parsePrefixes: it can only ever fire on a broken build.
func TestBogonTableParses(t *testing.T) {
	for _, cidr := range slices.Concat(bogonV4, bogonV6) {
		if _, err := netip.ParsePrefix(cidr); err != nil {
			t.Errorf("bogon range %q does not parse: %v", cidr, err)
		}
	}
	if len(bogonPrefixesV4()) != len(bogonV4) || len(bogonPrefixesV6()) != len(bogonV6) {
		t.Error("the parsed tables do not cover every generated range")
	}
}

func newTestClient(t *testing.T, stub *stubTransport, opts ...Option) *Client {
	t.Helper()
	client, err := New(append([]Option{WithHTTPClient(stub.client())}, opts...)...)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return client
}

func assertFlag(t *testing.T, result *Result, wire string, want bool) {
	t.Helper()
	field := wireField(t, result, wire)
	if field.Kind() != reflect.Ptr {
		if field.Bool() != want {
			t.Errorf("%s = %v, want %v", wire, field.Bool(), want)
		}
		return
	}
	if field.IsNil() {
		t.Errorf("%s must be present and %v, but is absent", wire, want)
		return
	}
	if got := field.Elem().Bool(); got != want {
		t.Errorf("%s = %v, want %v", wire, got, want)
	}
}

func assertAbsent(t *testing.T, result *Result, wire string) {
	t.Helper()
	field := wireField(t, result, wire)
	if field.Kind() != reflect.Ptr {
		t.Errorf("%s is a %s, want a pointer, nil when the answer leaves it out", wire, field.Type())
		return
	}
	if !field.IsNil() {
		t.Errorf("%s must be ABSENT, not %v", wire, field.Elem().Interface())
	}
}

// A held member, one whose absence once read as a value (is_vpn false, an
// empty AS type), is the language's absence at any depth.
func assertHeldAbsent(t *testing.T, result *Result, path string) {
	t.Helper()
	value := reflect.ValueOf(result.LookupResponse)
	for _, step := range strings.Split(path, ".") {
		if value.Kind() == reflect.Ptr {
			if value.IsNil() {
				t.Errorf("%s: the object holding %s is absent", path, step)
				return
			}
			value = value.Elem()
		}
		field, ok := fieldByWire(value, step)
		if !ok {
			t.Fatalf("%s: no member tagged %q", path, step)
		}
		value = field
	}
	if value.Kind() != reflect.Ptr || !value.IsNil() {
		t.Errorf("%s = %v (%s), want a nil pointer: absent, never false or empty", path, value.Interface(), value.Type())
	}
}

func fieldByWire(value reflect.Value, wire string) (reflect.Value, bool) {
	for i := range value.NumField() {
		tag, _, _ := strings.Cut(value.Type().Field(i).Tag.Get("json"), ",")
		if tag == wire {
			return value.Field(i), true
		}
	}
	return reflect.Value{}, false
}

func assertEmptyObject(t *testing.T, result *Result, wire string) {
	t.Helper()
	field := wireField(t, result, wire)
	if field.IsNil() {
		t.Errorf("%s must be present and empty, but is absent", wire)
		return
	}
	empty := reflect.New(field.Type().Elem()).Elem().Interface()
	if !reflect.DeepEqual(field.Elem().Interface(), empty) {
		t.Errorf("%s must be present and EMPTY, got %+v", wire, field.Elem().Interface())
	}
}

func assertObject(t *testing.T, result *Result, wire string, want json.RawMessage) {
	t.Helper()
	if len(want) == 0 {
		return
	}
	got, err := json.Marshal(wireField(t, result, wire).Interface())
	if err != nil {
		t.Fatalf("%s: %v", wire, err)
	}
	var gotAny, wantAny any
	if err := json.Unmarshal(got, &gotAny); err != nil {
		t.Fatalf("%s: %v", wire, err)
	}
	if err := json.Unmarshal(want, &wantAny); err != nil {
		t.Fatalf("%s fixture: %v", wire, err)
	}
	if !reflect.DeepEqual(gotAny, wantAny) {
		t.Errorf("%s = %s, want %s", wire, got, want)
	}
}

func assertKeys(t *testing.T, got map[string]BatchResult, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Errorf("batch has %d key(s), want %d: %v", len(got), len(want), got)
	}
	for _, ip := range want {
		if _, ok := got[ip]; !ok {
			t.Errorf("batch is missing the key %q", ip)
		}
	}
}

// Looks a field up by its WIRE name, so the corpus asserts the names the API
// actually serves rather than whatever the generator called them.
func wireField(t *testing.T, result *Result, wire string) reflect.Value {
	t.Helper()
	field, ok := fieldByWire(reflect.ValueOf(result.LookupResponse), wire)
	if !ok {
		t.Fatalf("LookupResponse has no field tagged %q", wire)
	}
	return field
}

func batchCase(t *testing.T, name string) corpusBatch {
	t.Helper()
	for _, c := range corpus(t).Batch {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("the corpus has no batch case named %q", name)
	return corpusBatch{}
}

func corpus(t *testing.T) corpusData {
	t.Helper()
	raw, err := os.ReadFile("testdata/testdata.json")
	if err != nil {
		t.Fatalf("reading the corpus: %v", err)
	}
	var data corpusData
	if err := json.Unmarshal(raw, &data); err != nil {
		t.Fatalf("parsing the corpus: %v", err)
	}
	return data
}

// A named answer body, served byte for byte.
type corpusText struct {
	Name string `json:"name"`
	Text string `json:"text"`
}

type corpusData struct {
	IsBogon []struct {
		IP     string `json:"ip"`
		Expect bool   `json:"expect"`
		Why    string `json:"why"`
	} `json:"isBogon"`
	IPv4Mapped []struct {
		IP      string `json:"ip"`
		Carries string `json:"carries"`
		Expect  bool   `json:"expect"`
		Why     string `json:"why"`
	} `json:"ipv4Mapped"`
	IPv6Spellings []struct {
		Carries string   `json:"carries"`
		IPs     []string `json:"ips"`
		Why     string   `json:"why"`
	} `json:"ipv6Spellings"`
	NotAddresses struct {
		Texts  []string `json:"texts"`
		Expect struct {
			Kind      string `json:"kind"`
			Retryable bool   `json:"retryable"`
			Requests  int    `json:"requests"`
			Message   string `json:"message"`
		} `json:"expect"`
	} `json:"notAddresses"`
	RetryAfter struct {
		Status int             `json:"status"`
		Body   json.RawMessage `json:"body"`
		Cases  []struct {
			Value  string `json:"value"`
			Expect string `json:"expect"`
		} `json:"cases"`
	} `json:"retryAfter"`
	Unreadable struct {
		Status int `json:"status"`
		Expect struct {
			Kind      string `json:"kind"`
			Retryable bool   `json:"retryable"`
		} `json:"expect"`
		Controls []corpusText `json:"controls"`
		Cases    []corpusText `json:"cases"`
	} `json:"unreadable"`
	BogonResponse corpusBogon `json:"bogonResponse"`
	Lookup        []struct {
		Name   string          `json:"name"`
		Status int             `json:"status"`
		Body   json.RawMessage `json:"body"`
		Expect corpusExpect    `json:"expect"`
	} `json:"lookup"`
	Errors []struct {
		Name    string            `json:"name"`
		Status  int               `json:"status"`
		Headers map[string]string `json:"headers"`
		Body    json.RawMessage   `json:"body"`
		Expect  struct {
			Kind              string `json:"kind"`
			Retryable         bool   `json:"retryable"`
			Message           string `json:"message"`
			RetryAfterSeconds *int   `json:"retryAfterSeconds"`
		} `json:"expect"`
	} `json:"errors"`
	Batch      []corpusBatch `json:"batch"`
	Vocabulary struct {
		Cases []struct {
			Name   string          `json:"name"`
			Call   string          `json:"call"`
			Target string          `json:"target"`
			Answer json.RawMessage `json:"answer"`
			Expect map[string]any  `json:"expect"`
		} `json:"cases"`
	} `json:"vocabulary"`
	Bogons struct {
		V4 []string `json:"v4"`
		V6 []string `json:"v6"`
	} `json:"bogons"`
}

// The bogon answer's lists, and in Members every other key the corpus gives it
// (location, asn, web, hostname, company, abuse and whatever it gains), each a
// wire member the answer must hold as written.
type corpusBogon struct {
	FlagsFalse   []string                   `json:"flagsFalse"`
	EmptyObjects []string                   `json:"emptyObjects"`
	Members      map[string]json.RawMessage `json:"-"`
}

func (b *corpusBogon) UnmarshalJSON(raw []byte) error {
	type lists corpusBogon
	if err := json.Unmarshal(raw, (*lists)(b)); err != nil {
		return err
	}
	var err error
	b.Members, err = membersBeyond(raw, "why", "flagsFalse", "emptyObjects")
	return err
}

// A lookup case's expectation: the keys naming a role, and in Members every
// other key, each a wire member the answer must hold as written. Reading them
// all, rather than a list of the ones known when this was written, is what
// keeps a member the corpus gains from passing unasserted: one the answer has
// no field for fails in wireField.
type corpusExpect struct {
	IP           string                     `json:"ip"`
	IsBogon      bool                       `json:"isBogon"`
	Present      map[string]bool            `json:"present"`
	Absent       []string                   `json:"absent"`
	EmptyPresent []string                   `json:"emptyPresent"`
	Raises       *corpusRaises              `json:"raises"`
	HeldAbsent   []string                   `json:"heldAbsent"`
	Members      map[string]json.RawMessage `json:"-"`
}

// What a capped lookup raises.
type corpusRaises struct {
	Kind      string `json:"kind"`
	Retryable bool   `json:"retryable"`
	Status    int    `json:"status"`
}

func (e *corpusExpect) UnmarshalJSON(raw []byte) error {
	type roles corpusExpect
	if err := json.Unmarshal(raw, (*roles)(e)); err != nil {
		return err
	}
	var err error
	e.Members, err = membersBeyond(raw, "ip", "isBogon", "present", "absent", "emptyPresent", "raises", "heldAbsent")
	return err
}

func membersBeyond(raw []byte, roles ...string) (map[string]json.RawMessage, error) {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil {
		return nil, err
	}
	for _, role := range roles {
		delete(members, role)
	}
	return members, nil
}

type corpusBatch struct {
	Name   string   `json:"name"`
	Input  []string `json:"input"`
	Repeat int      `json:"repeat"`
	// The body each address is answered with, where a case serves its own.
	Served map[string]json.RawMessage `json:"served"`
	Expect struct {
		Keys           []string          `json:"keys"`
		HTTPRequests   *int              `json:"httpRequests"`
		BogonKeys      []string          `json:"bogonKeys"`
		ErrorKeys      []string          `json:"errorKeys"`
		KeyCount       int               `json:"keyCount"`
		ErrorKinds     map[string]string `json:"errorKinds"`
		ErrorRetryable map[string]bool   `json:"errorRetryable"`
		ErrorStatus    map[string]int    `json:"errorStatus"`
		ErrorResultIP  map[string]string `json:"errorResultIp"`
		MaxTTLSeconds  int               `json:"maxTtlSeconds"`
	} `json:"expect"`
}

func TestAServedIsBogonReachesTheResult(t *testing.T) {
	routes := map[string]stubRoute{
		"8.8.8.8": {body: map[string]any{"ip": "8.8.8.8", "is_bogon": true, "is_vpn": false}},
		"8.8.4.4": {body: map[string]any{"ip": "8.8.4.4", "is_bogon": false, "is_vpn": false}},
	}
	client := newTestClient(t, newStub(routes), WithoutCache())

	single, err := client.Lookup(t.Context(), "8.8.8.8")
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	if !single.IsBogon {
		t.Errorf("Lookup: IsBogon = false, want the served true")
	}
	batch, err := client.LookupBatch(t.Context(), []string{"8.8.8.8", "8.8.4.4"})
	if err != nil {
		t.Fatalf("LookupBatch: %v", err)
	}
	if !batch["8.8.8.8"].Result.IsBogon || batch["8.8.4.4"].Result.IsBogon {
		t.Errorf("LookupBatch: IsBogon = %v and %v, want the served true and false",
			batch["8.8.8.8"].Result.IsBogon, batch["8.8.4.4"].Result.IsBogon)
	}
}

// Each case serves a well-formed answer carrying a value no published list
// holds, and the call hands it back as served. The typed answer is written back
// out as JSON so the corpus's paths, wire names throughout, read through it:
// a value the decoder refused, or dropped, cannot come back.
func TestAClosedVocabularyHandsBackAValueItWasNotBuiltWith(t *testing.T) {
	cases := corpus(t).Vocabulary.Cases
	if len(cases) < 6 {
		t.Fatalf("the corpus carries %d vocabulary cases, want one per vocabulary", len(cases))
	}
	calls := map[string]struct {
		path string
		call func(*Client) (any, error)
	}{
		// The one call with a target, which is its path, filled in below.
		"lookup":        {"", nil},
		"myEntitlement": {"/api/v1/entitlement", func(c *Client) (any, error) { return c.MyEntitlement(t.Context()) }},
		"listDatabases": {"/api/v1/database/list", func(c *Client) (any, error) {
			list, err := c.Database.List(t.Context())
			return map[string]any{"databases": list}, err
		}},
		"listDownloads": {"/api/v1/database/downloads", func(c *Client) (any, error) {
			list, err := c.Database.Downloads(t.Context(), 0)
			return map[string]any{"downloads": list}, err
		}},
	}
	for _, c := range cases {
		t.Run(c.Name, func(t *testing.T) {
			call, ok := calls[c.Call]
			if !ok {
				t.Fatalf("no call for %q", c.Call)
			}
			if c.Call == "lookup" {
				call.path = c.Target
				call.call = func(client *Client) (any, error) { return client.Lookup(t.Context(), c.Target) }
			}
			var body any
			if err := json.Unmarshal(c.Answer, &body); err != nil {
				t.Fatal(err)
			}
			stub := newStub(map[string]stubRoute{call.path: {body: body}})
			client := newTestClient(t, stub, WithAPIKey("k"), WithRetries(0))
			answer, err := call.call(client)
			if err != nil {
				t.Fatalf("the answer did not read: %v", err)
			}
			raw, err := json.Marshal(answer)
			if err != nil {
				t.Fatal(err)
			}
			var served any
			if err := json.Unmarshal(raw, &served); err != nil {
				t.Fatal(err)
			}
			for member, want := range c.Expect {
				got := served
				for _, step := range strings.Split(member, ".") {
					if i, err := strconv.Atoi(step); err == nil {
						got = got.([]any)[i]
					} else {
						got = got.(map[string]any)[step]
					}
				}
				if !reflect.DeepEqual(got, want) {
					t.Errorf("%s = %#v, want %#v", member, got, want)
				}
			}
		})
	}
}
