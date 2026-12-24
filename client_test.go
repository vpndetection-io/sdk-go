// The Go-specific API surface, as distinct from the shared conformance corpus
// in conformance_test.go.

package vpndetection

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Enough addresses for seven chunks of the batch endpoint's 1000, so a
// concurrency bound has something to bound: one request per chunk, and only
// the chunks overlap.
var manyAddrs = func() []string {
	addrs := make([]string, 6001)
	for i := range addrs {
		addrs[i] = fmt.Sprintf("9.%d.%d.%d", 1+i/65536, (i/256)%256, i%256)
	}
	return addrs
}()

// Peak in-flight is the only measurement that tells a real limit from an option
// that was accepted and ignored.
func TestBatchConcurrencyIsConfigurablePerCall(t *testing.T) {
	stub := newStub(okRoutes(manyAddrs...))
	stub.delay = 20 * time.Millisecond
	client := newTestClient(t, stub, WithoutCache())

	if _, err := client.LookupBatch(t.Context(), manyAddrs, Concurrency(3)); err != nil {
		t.Fatalf("LookupBatch: %v", err)
	}

	if stub.count() != 7 {
		t.Errorf("issued %d request(s), want 7 chunks for %d addresses", stub.count(), len(manyAddrs))
	}
	if peak := stub.peakInFlight(); peak > 3 {
		t.Errorf("peak in flight was %d, want at most 3", peak)
	}
	if peak := stub.peakInFlight(); peak <= 1 {
		t.Errorf("peak in flight was %d, so requests never overlapped", peak)
	}
}

func TestAPerCallConcurrencyOverridesTheClientDefault(t *testing.T) {
	stub := newStub(okRoutes(manyAddrs...))
	stub.delay = 20 * time.Millisecond
	client := newTestClient(t, stub, WithoutCache(), WithConcurrency(2))

	if _, err := client.LookupBatch(t.Context(), manyAddrs, Concurrency(6)); err != nil {
		t.Fatalf("LookupBatch: %v", err)
	}

	peak := stub.peakInFlight()
	if peak <= 2 {
		t.Errorf("override ignored: peak in flight was %d, want above 2", peak)
	}
	if peak > 6 {
		t.Errorf("peak in flight was %d, want at most 6", peak)
	}
}

func TestWithoutAnOverrideTheClientConcurrencyStillApplies(t *testing.T) {
	stub := newStub(okRoutes(manyAddrs...))
	stub.delay = 20 * time.Millisecond
	client := newTestClient(t, stub, WithoutCache(), WithConcurrency(2))

	if _, err := client.LookupBatch(t.Context(), manyAddrs); err != nil {
		t.Fatalf("LookupBatch: %v", err)
	}

	if peak := stub.peakInFlight(); peak > 2 {
		t.Errorf("peak in flight was %d, want at most 2", peak)
	}
}

// errgroup reads a limit of 0 as admitting nothing, so an unrefused
// Concurrency(0) waited forever, deaf even to its context.
func TestABatchRefusesAConcurrencyBelowOneBeforeAnyRequest(t *testing.T) {
	for _, n := range []int{0, -1} {
		stub := newStub(okRoutes("9.9.9.9"))
		client := newTestClient(t, stub, WithoutCache())

		// In a goroutine, so a batch that took the bound and then waited on it forever
		// fails this test rather than hanging the whole run until go test's timeout.
		var got map[string]BatchResult
		var err error
		done := make(chan struct{})
		go func() {
			defer close(done)
			got, err = client.LookupBatch(t.Context(), []string{"9.9.9.9"}, Concurrency(n))
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatalf("Concurrency(%d): still running after 5s; want it refused before any request", n)
		}
		var apiErr *Error
		if !errors.As(err, &apiErr) || apiErr.Kind != KindBadRequest || got != nil {
			t.Fatalf("Concurrency(%d): got %v, %v; want a bad_request *Error", n, got, err)
		}
		if stub.count() != 0 {
			t.Errorf("Concurrency(%d): issued %d request(s), want none", n, stub.count())
		}
	}
}

// The per-call Timeout has to be the bound that fires, not the client's, and it
// has to fail as every transport failure does. Retries(1) makes it per ATTEMPT:
// a deadline over the whole call would expire during the backoff and never send
// the second request.
func TestAPerCallTimeoutBoundsEachAttemptBelowTheClients(t *testing.T) {
	cases := []struct {
		name string
		call func(context.Context, *Client, ...LookupOption) error
	}{
		{"Lookup", func(ctx context.Context, c *Client, opts ...LookupOption) error {
			_, err := c.Lookup(ctx, "9.9.9.9", opts...)
			return err
		}},
		{"MyIP", func(ctx context.Context, c *Client, opts ...LookupOption) error {
			_, err := c.MyIP(ctx, opts...)
			return err
		}},
		{"MyEntitlement", func(ctx context.Context, c *Client, opts ...LookupOption) error {
			_, err := c.MyEntitlement(ctx, opts...)
			return err
		}},
		{"LookupBatch", func(ctx context.Context, c *Client, opts ...LookupOption) error {
			batchOpts := make([]BatchOption, len(opts))
			for i, opt := range opts {
				batchOpts[i] = opt
			}
			got, err := c.LookupBatch(ctx, []string{"9.9.9.9"}, batchOpts...)
			if err != nil {
				return err
			}
			return got["9.9.9.9"].Err
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			api := newSlowAPI(t, 0)
			client, err := New(WithBaseURL(api.URL), WithoutCache(),
				WithHTTPClient(&http.Client{Timeout: 5 * time.Second}))
			if err != nil {
				t.Fatalf("New: %v", err)
			}

			start := time.Now()
			err = c.call(t.Context(), client, Timeout(100*time.Millisecond), Retries(1))
			elapsed := time.Since(start)

			var apiErr *Error
			if !errors.As(err, &apiErr) || apiErr.Kind != KindNetwork || !apiErr.Retryable() {
				t.Fatalf("error was %v, want a retryable network *Error", err)
			}
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("error was %v, want one that reports a deadline", err)
			}
			if n := api.requests.Load(); n != 2 {
				t.Errorf("sent %d request(s), want 2: each attempt gets the whole timeout", n)
			}
			if elapsed > 2500*time.Millisecond {
				t.Errorf("gave up after %s, so the client's 5s bound fired rather than the call's", elapsed)
			}
		})
	}
}

// The override replaces the client's bound rather than racing it, so a call
// that is expected to be slow can be given longer than the client allows.
func TestAPerCallTimeoutCanLoosenTheClients(t *testing.T) {
	api := newSlowAPI(t, 300*time.Millisecond)
	client, err := New(WithBaseURL(api.URL), WithoutCache(), WithRetries(0),
		WithHTTPClient(&http.Client{Timeout: 50 * time.Millisecond}))
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	if _, err := client.Lookup(t.Context(), "9.9.9.9"); err == nil {
		t.Fatal("a 300ms answer should have outlasted the client's 50ms")
	}
	result, err := client.Lookup(t.Context(), "9.9.9.9", Timeout(5*time.Second))
	if err != nil {
		t.Fatalf("Lookup with a 5s timeout: %v", err)
	}
	if result.IP != "9.9.9.9" {
		t.Errorf("IP = %q, want 9.9.9.9", result.IP)
	}
}

// An API that answers every request after a delay, or with a zero delay never:
// it holds each request until the client abandons it. A real server rather
// than the stub transport, because a timeout is only honest against a transport
// that honors cancellation.
type slowAPI struct {
	*httptest.Server
	requests atomic.Int32
}

func newSlowAPI(t *testing.T, delay time.Duration) *slowAPI {
	t.Helper()
	api := &slowAPI{}
	release := make(chan struct{})
	api.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		api.requests.Add(1)
		// Draining the body is what lets the server notice the client leave.
		_, _ = io.Copy(io.Discard, r.Body)
		var answer <-chan time.Time
		if delay > 0 {
			answer = time.After(delay)
		}
		select {
		case <-answer:
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"ip":"9.9.9.9","is_vpn":false}`)
		case <-r.Context().Done():
		case <-release:
		}
	}))
	// Cleanups run last-in first-out, so the held handlers return before Close
	// waits on them.
	t.Cleanup(api.Close)
	t.Cleanup(func() { close(release) })
	return api
}

func TestRetriesAreConfigurablePerCall(t *testing.T) {
	stub := newStub(map[string]stubRoute{
		"9.9.9.9": {status: http.StatusInternalServerError, body: map[string]string{"error": "lookup failed"}},
	})
	client := newTestClient(t, stub, WithoutCache(), WithRetries(0))

	if _, err := client.Lookup(t.Context(), "9.9.9.9", Retries(2)); err == nil {
		t.Fatal("a 500 should have failed the lookup")
	}
	// One initial attempt plus two retries, rather than the client's zero.
	if stub.count() != 3 {
		t.Errorf("issued %d request(s), want 3", stub.count())
	}
}

// A negative per-call count is refused where it is set, as WithRetries refuses
// one, before a bogon, a cached address or a bogon-only batch can answer it.
// Through v5.10.1 it was read as none, and those answered it.
func TestANegativePerCallRetryCountIsRefusedBeforeAnythingAnswers(t *testing.T) {
	stub := newStub(map[string]stubRoute{"9.9.9.9": {status: http.StatusOK, body: map[string]any{"ip": "9.9.9.9", "is_vpn": false}}})
	client := newTestClient(t, stub)
	if _, err := client.Lookup(t.Context(), "9.9.9.9"); err != nil {
		t.Fatal(err)
	}
	calls := map[string]func(ctx context.Context) error{
		"a bogon": func(ctx context.Context) error {
			_, err := client.Lookup(ctx, "10.0.0.1", Retries(-1))
			return err
		},
		"a cached address": func(ctx context.Context) error {
			_, err := client.Lookup(ctx, "9.9.9.9", Retries(-1))
			return err
		},
		"an address not yet asked": func(ctx context.Context) error {
			_, err := client.Lookup(ctx, "45.83.91.1", Retries(-1))
			return err
		},
		"MyIP": func(ctx context.Context) error {
			_, err := client.MyIP(ctx, Retries(-1))
			return err
		},
		"MyEntitlement": func(ctx context.Context) error {
			_, err := client.MyEntitlement(ctx, Retries(-1))
			return err
		},
		"a bogon-only batch": func(ctx context.Context) error {
			_, err := client.LookupBatch(ctx, []string{"10.0.0.1"}, Retries(-1))
			return err
		},
		"a batch": func(ctx context.Context) error {
			_, err := client.LookupBatch(ctx, []string{"9.9.9.9", "45.83.91.1"}, Retries(-1))
			return err
		},
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			sent := stub.count()
			assertKind(t, call(t.Context()), KindBadRequest, 0)
			if stub.count() != sent {
				t.Errorf("sent %d request(s), want none", stub.count()-sent)
			}
		})
	}
	if _, err := client.Lookup(t.Context(), "10.0.0.1", Retries(0)); err != nil {
		t.Errorf("Retries(0): %v", err)
	}
}

// A 429 with no Retry-After is a spent quota, and retrying it is hammering one
// that will not recover until it resets.
func TestASpentQuotaIsNeverRetried(t *testing.T) {
	stub := newStub(map[string]stubRoute{
		"9.9.9.9": {
			status: http.StatusTooManyRequests,
			body:   map[string]string{"error": "request quota used until it resets"},
		},
	})
	client := newTestClient(t, stub, WithoutCache(), WithRetries(5))

	_, err := client.Lookup(t.Context(), "9.9.9.9")
	var apiErr *Error
	if !errors.As(err, &apiErr) || apiErr.Kind != KindQuotaExceeded {
		t.Fatalf("error was %v, want a quota_exceeded *Error", err)
	}
	if stub.count() != 1 {
		t.Errorf("issued %d request(s), want 1", stub.count())
	}
}

func TestARateLimitIsRetriedAfterTheServerSuppliedWait(t *testing.T) {
	stub := newStub(map[string]stubRoute{
		"9.9.9.9": {
			status:  http.StatusTooManyRequests,
			body:    map[string]string{"error": "rate limit exceeded"},
			headers: map[string]string{"Retry-After": "1"},
		},
	})
	client := newTestClient(t, stub, WithoutCache(), WithRetries(1))

	start := time.Now()
	if _, err := client.Lookup(t.Context(), "9.9.9.9"); err == nil {
		t.Fatal("the lookup should still have failed after its retry")
	}
	if stub.count() != 2 {
		t.Errorf("issued %d request(s), want 2", stub.count())
	}
	// The header, not the backoff schedule, decides the wait.
	if waited := time.Since(start); waited < time.Second {
		t.Errorf("waited %s before retrying, want at least the 1s Retry-After", waited)
	}
}

// Seconds as digits, or an HTTP date in any of its three forms, in GMT, and
// nothing else: through v5.5.0 ParseInt read +1 as a second.
func TestARetryAfterIsDigitsOrAnHTTPDate(t *testing.T) {
	at := time.Now().UTC().Add(time.Hour)
	cases := map[string]ErrorKind{
		"+1": KindQuotaExceeded, "0x10": KindQuotaExceeded, "1_0": KindQuotaExceeded, "1e3": KindQuotaExceeded,
		"1.5": KindQuotaExceeded, "-1": KindQuotaExceeded, "x": KindQuotaExceeded, "tomorrow": KindQuotaExceeded,
		"120": KindRateLimited, at.Format(http.TimeFormat): KindRateLimited,
		"0": KindRateLimited, "Thu, 01 Jan 2026 00:00:00 GMT": KindRateLimited,
		"99999999999999999999":                      KindRateLimited,
		at.Format("Monday, 02-Jan-06 15:04:05 GMT"): KindRateLimited, at.Format(time.ANSIC): KindRateLimited,
		// Through v5.9.0 RFC 850's form was read in any zone.
		at.Format("Monday, 02-Jan-06 15:04:05 PST"):  KindQuotaExceeded,
		at.Format("Monday, 02-Jan-06 15:04:05 XYZ"):  KindQuotaExceeded,
		at.Format("Mon, 02 Jan 2006 15:04:05 PST"):   KindQuotaExceeded,
		at.Format("Mon, 02 Jan 2006 15:04:05 +0000"): KindQuotaExceeded,
	}
	for value, want := range cases {
		got := errorFromResponse(http.StatusTooManyRequests, http.Header{"Retry-After": {value}}, nil)
		if got.Kind != want {
			t.Errorf("Retry-After %q read as %s, want %s", value, got.Kind, want)
		}
	}
}

// A Retry-After of 0, or a date already past, asks for no particular wait and
// is still a throttle, retried on the client's own backoff. Through v6.2.3 it
// read as a spent quota, never retried.
func TestARetryAfterOfNoTimeIsARateLimitRetriedOnTheBackoff(t *testing.T) {
	for _, header := range []string{"0", "Thu, 01 Jan 2026 00:00:00 GMT"} {
		t.Run(header, func(t *testing.T) {
			stub := newStub(map[string]stubRoute{
				"9.9.9.9": {
					status:  http.StatusTooManyRequests,
					body:    map[string]string{"error": "rate limit exceeded"},
					headers: map[string]string{"Retry-After": header},
				},
			})
			client := newTestClient(t, stub, WithoutCache(), WithRetries(1))

			start := time.Now()
			_, err := client.Lookup(t.Context(), "9.9.9.9")

			var apiErr *Error
			if !errors.As(err, &apiErr) || apiErr.Kind != KindRateLimited || !apiErr.Retryable() {
				t.Fatalf("error was %v, want a retryable rate_limited *Error", err)
			}
			if n := stub.count(); n != 2 {
				t.Errorf("sent %d request(s), want the first and one retry", n)
			}
			if waited := time.Since(start); waited < retryBaseDelay {
				t.Errorf("retried after %s, want the backoff of %s", waited, retryBaseDelay)
			}
		})
	}
}

// A Retry-After past 2^31 - 1 ms is still a throttle, but the server's word is
// not held to: the call waits the client's own backoff and stays rate_limited.
// Through v5.3.3 2147484 held a call ~24.8 days and a year-9999 date for good,
// 2^63 - 1 seconds multiplied out wrapped to -1s, a spent quota, and
// 18446744074 to a 290ms wait. Through v5.4.0 the generated parser bound the
// header as the spec's integer before anything classified it, so a date failed
// the call as a network error, and so did every value here but 2147484 where
// int is 32 bits.
func TestARetryAfterTooLongToHoldWaitsTheBackoff(t *testing.T) {
	for _, header := range []string{
		"2147484", "9223372036", "9223372036854775807", "18446744074", "Fri, 31 Dec 9999 23:59:59 GMT",
	} {
		t.Run(header, func(t *testing.T) {
			stub := newStub(map[string]stubRoute{
				"9.9.9.9": {
					status:  http.StatusTooManyRequests,
					body:    map[string]string{"error": "rate limit exceeded"},
					headers: map[string]string{"Retry-After": header},
				},
			})
			client := newTestClient(t, stub, WithoutCache(), WithRetries(1))
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()

			_, err := client.Lookup(ctx, "9.9.9.9")

			var apiErr *Error
			if !errors.As(err, &apiErr) || apiErr.Kind != KindRateLimited {
				t.Fatalf("error was %v, want rate_limited after one retry", err)
			}
			if stub.count() != 2 {
				t.Errorf("issued %d request(s), want 2", stub.count())
			}
		})
	}
}

// A batch chunk's 429 is read from the response as a lookup's is: through v5.4.0
// its generated parser failed a date, and anything past 2^31 - 1 where int is
// 32 bits, as a network error.
func TestABatchChunksRetryAfterIsReadFromTheResponse(t *testing.T) {
	for _, header := range []string{"9223372036", "Fri, 31 Dec 9999 23:59:59 GMT"} {
		t.Run(header, func(t *testing.T) {
			var requests atomic.Int32
			transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
				requests.Add(1)
				return &http.Response{
					StatusCode: http.StatusTooManyRequests,
					Header:     http.Header{"Content-Type": {"application/json"}, "Retry-After": {header}},
					Body:       io.NopCloser(strings.NewReader(`{"error":"rate limit exceeded"}`)),
					Request:    req,
				}, nil
			})
			client, err := New(WithHTTPClient(&http.Client{Transport: transport}), WithoutCache(), WithRetries(1))
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()

			results, err := client.LookupBatch(ctx, []string{"9.9.9.9"})
			if err != nil {
				t.Fatalf("LookupBatch: %v", err)
			}
			var apiErr *Error
			if got := results["9.9.9.9"].Err; !errors.As(got, &apiErr) || apiErr.Kind != KindRateLimited {
				t.Fatalf("error was %v, want rate_limited after one retry", got)
			}
			if requests.Load() != 2 {
				t.Errorf("issued %d request(s), want 2", requests.Load())
			}
		})
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

// Every path the client appends starts with a slash. The generated client kept
// one trailing slash off it, but through v5.3.3 a second doubled into every
// call's path (//8.8.8.8, //api/v1/database/download), which the API answers
// with a redirect this client never follows, so every call failed.
func TestEveryTrailingSlashOnTheBaseURLIsDropped(t *testing.T) {
	for _, suffix := range []string{"/", "//", "///"} {
		t.Run(suffix, func(t *testing.T) {
			routes := okRoutes("8.8.8.8", "9.9.9.9")
			routes["myip"] = stubRoute{body: map[string]any{"ip": "8.8.4.4", "is_vpn": false}}
			routes["/api/v1/database/download"] = stubRoute{
				status:  http.StatusFound,
				headers: map[string]string{"Location": "https://s3.example.test/x?signature=abc"},
			}
			routes[".well-known/oauth-authorization-server"] = stubRoute{body: map[string]string{
				"issuer":                 "https://api.example.test",
				"authorization_endpoint": "https://api.example.test/oauth/authorize",
				"token_endpoint":         "https://api.example.test/oauth/token",
			}}
			stub := newStub(routes)
			client := newTestClient(t, stub,
				WithBaseURL("https://api.example.test"+suffix), WithAPIKey("key"), WithRetries(0))

			if _, err := client.Lookup(t.Context(), "8.8.8.8"); err != nil {
				t.Errorf("Lookup: %v", err)
			}
			if _, err := client.LookupBatch(t.Context(), []string{"9.9.9.9"}); err != nil {
				t.Errorf("LookupBatch: %v", err)
			}
			if _, err := client.MyIP(t.Context()); err != nil {
				t.Errorf("MyIP: %v", err)
			}
			if _, err := client.Database.DownloadURL(t.Context(), "vpn_ip_v1", FormatCSVGZ); err != nil {
				t.Errorf("DownloadURL: %v", err)
			}
			if _, err := client.Oauth.Metadata(t.Context()); err != nil {
				t.Errorf("Oauth.Metadata: %v", err)
			}
			stub.mu.Lock()
			defer stub.mu.Unlock()
			for _, call := range stub.calls {
				if parsed, err := url.Parse(call); err != nil || strings.HasPrefix(parsed.Path, "//") {
					t.Errorf("sent %s", call)
				}
			}
		})
	}
}

func TestIsBogonIsOnTheClientAndAgreesWithTheStandaloneFunction(t *testing.T) {
	client := newTestClient(t, newStub(nil))
	for _, c := range corpus(t).IsBogon {
		if got := client.IsBogon(c.IP); got != c.Expect {
			t.Errorf("client.IsBogon(%q) = %v, want %v (%s)", c.IP, got, c.Expect, c.Why)
		}
		if client.IsBogon(c.IP) != IsBogon(c.IP) {
			t.Errorf("%s: the client and the standalone function disagree", c.IP)
		}
	}
}

// Go has no `??`, so these readers are the only ergonomic way to ask "flagged
// or not" without losing the absent-versus-false distinction elsewhere.
func TestBoolValueCoalescesAnAbsentFlag(t *testing.T) {
	absent := &Result{}
	if BoolValue(absent.IsHosting) || BoolValue(absent.IsDcproxy) {
		t.Error("an absent flag should read as false")
	}
	if absent.IsHosting != nil {
		t.Error("the reader must not populate the field it reads")
	}

	present := &Result{LookupResponse: LookupResponse{IsHosting: ptr(true), IsTor: ptr(false)}}
	if !BoolValue(present.IsHosting) {
		t.Error("a present true flag should read as true")
	}
	if BoolValue(present.IsTor) {
		t.Error("a present false flag should read as false")
	}
}

func TestDownloadURLReturnsTheRedirectRatherThanFollowingIt(t *testing.T) {
	const location = "https://s3.example.test/vpn_ip_extended_v1.mmdb?signature=abc"
	stub := newStub(map[string]stubRoute{
		"/api/v1/database/download": {
			status:  http.StatusFound,
			headers: map[string]string{"Location": location},
		},
	})
	client := newTestClient(t, stub, WithAPIKey("key"))

	url, err := client.Database.DownloadURL(t.Context(), "vpn_ip_extended_v1", FormatMMDB)
	if err != nil {
		t.Fatalf("DownloadURL: %v", err)
	}
	if url != location {
		t.Errorf("DownloadURL = %q, want %q", url, location)
	}
	// Following it would have streamed the dataset itself into memory.
	if stub.count() != 1 {
		t.Errorf("issued %d request(s), want 1", stub.count())
	}
}

func TestNewRejectsUnusableOptions(t *testing.T) {
	cases := []struct {
		name   string
		option Option
	}{
		{"zero concurrency", WithConcurrency(0)},
		{"negative retries", WithRetries(-1)},
		{"empty cache", WithCache(0, time.Hour)},
		{"expired cache", WithCache(10, 0)},
		{"nil http client", WithHTTPClient(nil)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if _, err := New(c.option); err == nil {
				t.Error("New should have rejected the option")
			}
		})
	}
}

// The expirable LRU sweeps every ttl/100, so a TTL under 100ns used to make New
// succeed and a goroutine panic a moment later, taking the process with it. A
// bare 60, as in WithCache(1000, 60), is 60ns.
func TestNewRefusesACacheTTLTheLRUCannotRun(t *testing.T) {
	for _, ttl := range []time.Duration{-time.Second, 0, 1, time.Nanosecond, 60, 99 * time.Nanosecond} {
		client, err := New(WithCache(1000, ttl))
		if err == nil {
			t.Errorf("WithCache(1000, %s) was accepted", ttl)
		}
		if client != nil {
			t.Errorf("WithCache(1000, %s) built a client beside its error", ttl)
		}
	}
	// A cache that was built would have started its sweep, and panicked, by now.
	time.Sleep(100 * time.Millisecond)
}

func TestMyIPAsksTheServerWhichAddressYouAre(t *testing.T) {
	stub := newStub(map[string]stubRoute{
		"myip": {body: map[string]any{"ip": "203.0.113.9", "is_vpn": true}},
	})
	client := newTestClient(t, stub)

	result, err := client.MyIP(t.Context())
	if err != nil {
		t.Fatalf("MyIP: %v", err)
	}
	if result.IP != "203.0.113.9" {
		t.Errorf("got %q, want 203.0.113.9", result.IP)
	}
	if !BoolValue(result.IsVpn) {
		t.Error("is_vpn did not survive")
	}
}

// The cache is keyed by ADDRESS, and which address this is IS the question, so
// a second call has to ask again. A laptop that moved networks would otherwise
// be told where it used to be.
func TestMyIPIsNotCached(t *testing.T) {
	stub := newStub(map[string]stubRoute{
		"myip": {body: map[string]any{"ip": "203.0.113.9", "is_vpn": false}},
	})
	client := newTestClient(t, stub)

	for i := 0; i < 3; i++ {
		if _, err := client.MyIP(t.Context()); err != nil {
			t.Fatalf("MyIP: %v", err)
		}
	}
	if stub.count() != 3 {
		t.Errorf("issued %d request(s), want 3 - the answer was cached", stub.count())
	}
}

func TestMyIPSurfacesAnError(t *testing.T) {
	stub := newStub(map[string]stubRoute{
		"myip": {status: 401, body: map[string]string{"error": "invalid API key"}},
	})
	client := newTestClient(t, stub)

	_, err := client.MyIP(t.Context())
	var apiErr *Error
	if !errors.As(err, &apiErr) || apiErr.Kind != KindUnauthorized {
		t.Fatalf("got %v, want an unauthorized *Error", err)
	}
}

func TestMyEntitlementReportsThePlanAndTheUsage(t *testing.T) {
	stub := newStub(map[string]stubRoute{
		"/api/v1/entitlement": {body: map[string]any{
			"org_id": "85bb51e4-2eb6-4a31-8e4d-02ba8b98fe61",
			"apikey": map[string]any{"id": "0ab424cc-7619-4dad-b027-afacdc2cedb0", "expires": nil, "allowed_cidrs": []string{}},
			"plan":   map[string]any{"key": "max", "name": "Max", "tier": "max"},
			"usage": map[string]any{
				"requests": 580, "quota": 5000000, "hard_limit": nil,
				"window_start": "2026-09-04T07:00:00Z", "window_end": "2026-10-04T07:00:00Z",
			},
		}},
	})
	client := newTestClient(t, stub)

	acct, err := client.MyEntitlement(t.Context())
	if err != nil {
		t.Fatalf("MyEntitlement: %v", err)
	}
	if acct.Plan.Key != "max" {
		t.Errorf("plan = %q, want max", acct.Plan.Key)
	}
	if acct.Usage.Requests != 580 {
		t.Errorf("requests = %d, want 580", acct.Usage.Requests)
	}
	// An uncapped plan reports NULL, which is not zero: zero would read as
	// "stop serving immediately".
	if acct.Usage.HardLimit != nil {
		t.Errorf("hard_limit = %v, want nil for an uncapped plan", *acct.Usage.HardLimit)
	}
}

// Usage is the whole point, so a cached answer is a wrong one within seconds.
func TestMyEntitlementIsNotCached(t *testing.T) {
	stub := newStub(map[string]stubRoute{
		"/api/v1/entitlement": {body: map[string]any{
			"org_id": "f32191d0-ef02-450e-a505-eb5814c35cab", "apikey": map[string]any{"id": "10c2b437-3aa2-4a63-bd17-8e7c8c7f0def", "expires": nil, "allowed_cidrs": []string{}},
			"plan":  map[string]any{"key": "free", "name": "Free", "tier": "free"},
			"usage": map[string]any{"requests": 1, "quota": 2, "hard_limit": 2, "window_start": "2026-09-01T00:00:00Z", "window_end": "2026-10-01T00:00:00Z"},
		}},
	})
	client := newTestClient(t, stub)
	for i := 0; i < 3; i++ {
		if _, err := client.MyEntitlement(t.Context()); err != nil {
			t.Fatalf("MyEntitlement: %v", err)
		}
	}
	if stub.count() != 3 {
		t.Errorf("issued %d request(s), want 3 - the answer was cached", stub.count())
	}
}

// A key pasted with blanks around it, a line ending above all, is the key; a key
// of blanks alone is no key. Through v5.5.2 a blank key went out as a bare
// "Bearer" and a padded one padded.
func TestTheKeyIsTrimmedAndBlanksAloneAreNoKey(t *testing.T) {
	cases := map[string]string{
		" a-real-key\r\n": "Bearer a-real-key",
		"\ta-real-key ":   "Bearer a-real-key",
		"   ":             "",
		"\r\n":            "",
	}
	for key, want := range cases {
		t.Run(key, func(t *testing.T) {
			transport := &fixedTransport{status: http.StatusOK, contentType: "application/json", body: `{"ip":"45.83.91.1","is_vpn":false}`}
			if _, err := fixedClient(t, transport, WithAPIKey(key)).Lookup(t.Context(), "45.83.91.1"); err != nil {
				t.Fatalf("Lookup: %v", err)
			}
			if got := transport.auth[0]; got != want {
				t.Errorf("Authorization = %q, want %q", got, want)
			}
		})
	}
}

// A control character inside the key is refused where it is set, before any
// request is built from it. Through v5.5.2 a tab went out on the wire, and a
// CR, LF, NUL or DEL failed every call as a retried network error with nothing
// sent.
func TestNewRefusesAKeyHoldingAControlCharacter(t *testing.T) {
	for _, key := range []string{"key\r\nX-Injected: 1", "ke\ty", "key\x00", "key\x7f", "k\ney"} {
		t.Run(key, func(t *testing.T) {
			_, err := New(WithAPIKey(key))
			if err == nil {
				t.Fatal("New should have refused the key")
			}
			if strings.Contains(err.Error(), "key\r") || strings.Contains(err.Error(), "ke\t") {
				t.Errorf("the error quotes the key: %v", err)
			}
		})
	}
}
