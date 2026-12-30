// The account calls: database delivery, usage, API keys and billing.

package vpndetection

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	destinationID   = "0b0c6c1e-52f4-4a43-9c55-7d2f3f0c9a11"
	alertID         = "7f9a2c44-1d3e-4b8a-8c11-5e6d7f8a9b0c"
	destinationBase = "/api/v1/iam/delivery/destinations/" + destinationID

	fixtureDestination = `{"id":"` + destinationID + `","kind":"webhook","name":"hook","state":"draft",` +
		`"next":null,"target":"example.com","config":{"url":"https://example.com/hook"},"mode":null,` +
		`"retention_days":null,"host_key_fingerprints":[],"files":[{"dataset_id":"tor_ip","format":"csvgz","build":null,` +
		`"sha256":null,"path":null,"delivered":null}],"paused_reason":null,"failing_since":null,` +
		`"last_error":null,"last_success":null,"verified":null,"set_up_by":null,` +
		`"created":"2026-12-29T10:00:00Z","updated":"2026-12-29T10:00:00Z"}`
	fixtureResult  = `{"rc":"OK","destination":` + fixtureDestination + `,"setup":{},"signing_secret":"whsec_SECRET1"}`
	fixtureHistory = `{"rc":"OK","total":1,"attempts":[{"id":"42","destination_id":"` + destinationID + `",` +
		`"destination_name":"hook","kind":"webhook","dataset_id":null,"format":null,"build":null,` +
		`"outcome":"a_new_outcome","trigger":"a_new_trigger","error_code":null,"error":null,"bytes":null,` +
		`"duration_ms":null,"created":"2026-12-29T10:00:00Z"}]}`
	fixtureAttempts = `{"rc":"OK","next":null,"attempts":[{"id":"a","msg_id":"msg_1","event_type":null,` +
		`"dataset":null,"status_code":200,"status":0,"response":"ok","created":"2026-12-29T10:00:00Z"}]}`
	fixtureUsage = `{"rc":"OK","since":"2026-12-01T00:00:00Z","until":"2026-12-02T00:00:00Z",` +
		`"grain":"a_new_grain","exact":true,"total":5000000000,"series":[{"value":"","label":"All",` +
		`"total":5000000000,"points":[{"time":"2026-12-01T00:00:00Z","count":5000000000}]}]}`
	fixtureRanking = `{"rc":"OK","since":"2026-12-01T00:00:00Z","until":"2026-12-02T00:00:00Z",` +
		`"by":"client_ip","total":null,"through":null,"rows":[{"value":"1.1.1.1","label":"1.1.1.1","count":3}]}`
	fixtureAlert = `{"id":"` + alertID + `","name":"half","label":"half","threshold_pct":50,` +
		`"created":"2026-12-29T10:00:00Z","updated":"2026-12-29T10:00:00Z"}`
	fixtureKey   = `{"rc":"OK","id":"` + alertID + `","key":"vpnd_SECRET2","expires":null}`
	fixturePlans = `{"rc":"OK","currency":"usd","current":{"key":"a","name":"A","interval":null},` +
		`"scheduled":null,"blocked_by":null,"plans":[{"key":"a","name":"A","tier":"new_tier",` +
		`"requests_per_month":5000000000,"overage_cents_per_1000":0.1,` +
		`"prices":[{"interval":"month","amount_cents":1,"payment_url":null}]}]}`
)

type accountCall struct {
	name   string
	call   func(context.Context, *Client) (any, error)
	method string
	path   string
	query  string
	// The body sent, "" for none.
	body   string
	answer string
	read   bool
}

func accountCalls() []accountCall {
	since := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	until := since.Add(24 * time.Hour)
	span := "since=2026-12-01T00%3A00%3A00Z&until=2026-12-02T00%3A00%3A00Z"
	request := DeliveryCreateRequest{Kind: "webhook", Name: "hook", Config: map[string]any{"url": "u"},
		Secret: map[string]string{"k": "v"}, SASURL: "s", Mode: "archive", RetentionDays: Set(7),
		Files: []DeliveryFileChoice{{DatasetID: "tor_ip", Format: "csvgz"}}}
	sent := `{"kind":"webhook","name":"hook","config":{"url":"u"},"secret":{"k":"v"},"sas_url":"s",` +
		`"mode":"archive","retention_days":7,"files":[{"dataset_id":"tor_ip","format":"csvgz"}]}`
	change := func(f func(*DeliveryAPI, context.Context, string) (*DeliveryDestinationResult, error)) func(context.Context, *Client) (any, error) {
		return func(ctx context.Context, c *Client) (any, error) { return f(c.Delivery, ctx, destinationID) }
	}
	return []accountCall{
		{"Delivery.List", func(ctx context.Context, c *Client) (any, error) { return c.Delivery.List(ctx) },
			"GET", "/api/v1/iam/delivery/destinations", "", "",
			`{"rc":"OK","destinations":[` + fixtureDestination + `],"limits":{"webhook":{"max":2,"used":1}}}`, true},
		{"Delivery.Get", change((*DeliveryAPI).Get), "GET", destinationBase, "", "", fixtureResult, true},
		{"Delivery.Create", func(ctx context.Context, c *Client) (any, error) { return c.Delivery.Create(ctx, request) },
			"POST", "/api/v1/iam/delivery/destinations", "", sent, fixtureResult, false},
		{"Delivery.Update", func(ctx context.Context, c *Client) (any, error) {
			return c.Delivery.Update(ctx, destinationID, DeliveryUpdateRequest{
				RetentionDays: Null[int](), Files: []DeliveryFileChoice{}, ResetHostKey: true})
		}, "PUT", destinationBase, "", `{"retention_days":null,"files":[],"reset_host_key":true}`, fixtureResult, false},
		{"Delivery.Delete", func(ctx context.Context, c *Client) (any, error) { return nil, c.Delivery.Delete(ctx, destinationID) },
			"DELETE", destinationBase, "", "", `{"rc":"OK"}`, false},
		{"Delivery.Test", func(ctx context.Context, c *Client) (any, error) { return c.Delivery.Test(ctx, destinationID) },
			"POST", destinationBase + "/test", "", "", `{"rc":"OK","ok":false,"steps":[{"step":"new_step","ok":false}]}`, false},
		{"Delivery.Activate", change((*DeliveryAPI).Activate), "POST", destinationBase + "/activate", "", "", fixtureResult, false},
		{"Delivery.Pause", change((*DeliveryAPI).Pause), "POST", destinationBase + "/pause", "", "", fixtureResult, false},
		{"Delivery.Resume", change((*DeliveryAPI).Resume), "POST", destinationBase + "/resume", "", "", fixtureResult, false},
		{"Delivery.DeliverNow", func(ctx context.Context, c *Client) (any, error) {
			return c.Delivery.DeliverNow(ctx, destinationID, DeliverNowOptions{Full: true})
		},
			"POST", destinationBase + "/deliver", "", `{"full":true}`, `{"rc":"OK","due":2}`, false},
		{"Delivery.History", func(ctx context.Context, c *Client) (any, error) {
			return c.Delivery.History(ctx, DeliveryHistoryQuery{})
		}, "GET", "/api/v1/iam/delivery/history", "", "", fixtureHistory, true},
		{"Delivery.History of one", func(ctx context.Context, c *Client) (any, error) {
			return c.Delivery.History(ctx, DeliveryHistoryQuery{DestinationID: destinationID, Page: 2, PageSize: 5})
		}, "GET", destinationBase + "/history", "page=2&page_size=5", "", fixtureHistory, true},
		{"Delivery.WebhookAttempts", func(ctx context.Context, c *Client) (any, error) {
			return c.Delivery.WebhookAttempts(ctx, destinationID, WebhookAttemptsQuery{Limit: 3, Iterator: "it"})
		}, "GET", destinationBase + "/webhook-attempts", "limit=3&iterator=it", "", fixtureAttempts, true},
		{"Delivery.ResendWebhook", func(ctx context.Context, c *Client) (any, error) {
			return nil, c.Delivery.ResendWebhook(ctx, destinationID, "msg..x?y#z%2F")
		}, "POST", destinationBase + "/webhook-attempts/msg..x%3Fy%23z%252F/resend", "", "", `{"rc":"OK"}`, false},
		{"Delivery.Secret", func(ctx context.Context, c *Client) (any, error) { return c.Delivery.Secret(ctx, destinationID) },
			"GET", destinationBase + "/secret", "", "", `{"rc":"OK","secret":"whsec_SECRET1"}`, true},
		{"Delivery.RotateSecret", func(ctx context.Context, c *Client) (any, error) { return c.Delivery.RotateSecret(ctx, destinationID) },
			"POST", destinationBase + "/secret/rotate", "", "", `{"rc":"OK","signing_secret":"whsec_SECRET1"}`, false},
		{"Usage.Series", func(ctx context.Context, c *Client) (any, error) {
			return c.Usage.Series(ctx, UsageQuery{Since: since, Until: until, By: "key"})
		}, "GET", "/api/v1/iam/usage", span + "&by=key", "", fixtureUsage, true},
		{"Usage.Top", func(ctx context.Context, c *Client) (any, error) {
			return c.Usage.Top(ctx, UsageTopQuery{By: "client_ip"})
		}, "GET", "/api/v1/iam/usage/top", "by=client_ip", "", fixtureRanking, true},
		{"Usage.ListAlerts", func(ctx context.Context, c *Client) (any, error) { return c.Usage.ListAlerts(ctx) },
			"GET", "/api/v1/iam/usage/alerts", "", "", `{"rc":"OK","max":5,"alerts":[` + fixtureAlert + `]}`, true},
		{"Usage.CreateAlert", func(ctx context.Context, c *Client) (any, error) {
			return c.Usage.CreateAlert(ctx, UsageAlertCreateRequest{ThresholdPct: 50})
		}, "POST", "/api/v1/iam/usage/alerts", "", `{"threshold_pct":50}`, `{"rc":"OK","alert":` + fixtureAlert + `}`, false},
		{"Usage.UpdateAlert", func(ctx context.Context, c *Client) (any, error) {
			return c.Usage.UpdateAlert(ctx, alertID, UsageAlertUpdateRequest{Name: new("half")})
		}, "PUT", "/api/v1/iam/usage/alerts/" + alertID, "", `{"name":"half"}`, `{"rc":"OK","alert":` + fixtureAlert + `}`, false},
		{"Usage.UpdateAlert clearing its name", func(ctx context.Context, c *Client) (any, error) {
			return c.Usage.UpdateAlert(ctx, alertID, UsageAlertUpdateRequest{Name: new("")})
		}, "PUT", "/api/v1/iam/usage/alerts/" + alertID, "", `{"name":""}`, `{"rc":"OK","alert":` + fixtureAlert + `}`, false},
		{"Usage.DeleteAlert", func(ctx context.Context, c *Client) (any, error) { return nil, c.Usage.DeleteAlert(ctx, alertID) },
			"DELETE", "/api/v1/iam/usage/alerts/" + alertID, "", "", `{"rc":"OK"}`, false},
		{"APIKeys.Create", func(ctx context.Context, c *Client) (any, error) {
			return c.APIKeys.Create(ctx, APIKeyCreateRequest{Name: "n", AllowedScopes: []string{"ip.lookup"},
				AllowedCIDRs: []string{}, Expires: Null[time.Time]()})
		}, "POST", "/api/v1/iam/apikeys", "", `{"name":"n","allowed_scopes":["ip.lookup"],"allowed_cidrs":[],"expires":null}`, fixtureKey, false},
		{"APIKeys.Create with an end", func(ctx context.Context, c *Client) (any, error) {
			return c.APIKeys.Create(ctx, APIKeyCreateRequest{Name: "n", Expires: Set(until)})
		}, "POST", "/api/v1/iam/apikeys", "", `{"name":"n","expires":"2026-12-02T00:00:00Z"}`, fixtureKey, false},
		{"APIKeys.Create taking the key's end", func(ctx context.Context, c *Client) (any, error) {
			return c.APIKeys.Create(ctx, APIKeyCreateRequest{Name: "n"})
		}, "POST", "/api/v1/iam/apikeys", "", `{"name":"n"}`, fixtureKey, false},
		{"APIKeys.RotateSelf", func(ctx context.Context, c *Client) (any, error) { return c.APIKeys.RotateSelf(ctx) },
			"POST", "/api/v1/iam/apikeys/self/rotate", "", "", fixtureKey, false},
		{"APIKeys.RevokeSelf", func(ctx context.Context, c *Client) (any, error) { return nil, c.APIKeys.RevokeSelf(ctx) },
			"POST", "/api/v1/iam/apikeys/self/revoke", "", "", `{"rc":"OK"}`, false},
		{"Billing.Plans", func(ctx context.Context, c *Client) (any, error) { return c.Billing.Plans(ctx) },
			"GET", "/api/v1/iam/billing/plans", "", "", fixturePlans, true},
	}
}

// An origin answering every request alike, recording what it was sent.
type origin struct {
	mu     sync.Mutex
	sent   []*http.Request
	bodies []string
	status int
	header map[string]string
	answer string
	delay  time.Duration
	drop   bool
}

func (o *origin) client(t *testing.T, opts ...Option) *Client {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		o.mu.Lock()
		o.sent, o.bodies = append(o.sent, r), append(o.bodies, string(body))
		o.mu.Unlock()
		if o.drop {
			panic(http.ErrAbortHandler)
		}
		time.Sleep(o.delay)
		for name, value := range o.header {
			w.Header().Set(name, value)
		}
		w.WriteHeader(max(o.status, 200))
		_, _ = io.WriteString(w, o.answer)
	}))
	t.Cleanup(server.Close)
	client, err := New(append([]Option{WithBaseURL(server.URL), WithAPIKey("vpnd_SECRET3")}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func (o *origin) count() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return len(o.sent)
}

func TestEachAccountCallSendsItsRequest(t *testing.T) {
	for _, c := range accountCalls() {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			o := &origin{answer: c.answer}
			if _, err := c.call(t.Context(), o.client(t)); err != nil {
				t.Fatal(err)
			}
			if o.count() != 1 {
				t.Fatalf("sent %d requests", o.count())
			}
			r := o.sent[0]
			if r.Method != c.method || r.URL.EscapedPath() != c.path || r.URL.RawQuery != c.query {
				t.Errorf("sent %s %s?%s, want %s %s?%s",
					r.Method, r.URL.EscapedPath(), r.URL.RawQuery, c.method, c.path, c.query)
			}
			if o.bodies[0] != c.body {
				t.Errorf("body %s, want %s", o.bodies[0], c.body)
			}
			if got := r.Header.Get("Authorization"); got != "Bearer vpnd_SECRET3" {
				t.Errorf("Authorization %q", got)
			}
			if c.body != "" && r.Header.Get("Content-Type") != "application/json" {
				t.Errorf("Content-Type %q", r.Header.Get("Content-Type"))
			}
		})
	}
}

// A read is retried; anything that changes something is sent once, whether the
// server fails or the connection drops.
func TestOnlyTheAccountCallsThatReadAreRetried(t *testing.T) {
	for _, c := range accountCalls() {
		for name, failing := range map[string]*origin{
			"500": {status: 500, answer: `{}`}, "drop": {drop: true},
		} {
			t.Run(c.name+" "+name, func(t *testing.T) {
				t.Parallel()
				o := &origin{status: failing.status, answer: failing.answer, drop: failing.drop}
				if _, err := c.call(t.Context(), o.client(t)); err == nil {
					t.Fatal("no error")
				}
				want := 1
				if c.read {
					want = 3
				}
				if o.count() != want {
					t.Errorf("sent %d requests, want %d", o.count(), want)
				}
			})
		}
	}
}

func TestATooSoonIsHandedBackAtOnce(t *testing.T) {
	for _, c := range accountCalls() {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			o := &origin{status: 429, header: map[string]string{"Retry-After": "1"},
				answer: `{"rc":"TOO_SOON","retry_after":"2027-01-01T00:00:00Z"}`}
			start := time.Now()
			_, err := c.call(t.Context(), o.client(t))
			var refused *Error
			if !errors.As(err, &refused) || refused.Kind != KindRateLimited || refused.RetryAfter != time.Second {
				t.Fatalf("got %v", err)
			}
			if o.count() != 1 || time.Since(start) > 900*time.Millisecond {
				t.Errorf("sent %d requests over %s", o.count(), time.Since(start))
			}
		})
	}
	// One that says no time is a rate limit all the same, never a spent quota.
	bare := &origin{status: 429, answer: `{"rc":"TOO_SOON"}`}
	_, bareErr := bare.client(t).Delivery.List(t.Context())
	var waiting *Error
	if !errors.As(bareErr, &waiting) || waiting.Kind != KindRateLimited || bare.count() != 1 {
		t.Errorf("TOO_SOON with no time: %v, %d requests", bareErr, bare.count())
	}
	// A lookup handed one does not wait it out either.
	o := &origin{status: 429, header: map[string]string{"Retry-After": "1"}, answer: `{"rc":"TOO_SOON"}`}
	if _, err := o.client(t).Lookup(t.Context(), "45.83.91.1"); err == nil || o.count() != 1 {
		t.Errorf("sent %d requests, err %v", o.count(), err)
	}
}

func TestARefusalSaysWhatItNamed(t *testing.T) {
	cases := []struct {
		status int
		body   string
		kind   ErrorKind
		errors []string
		limit  int
		text   string
	}{
		{400, `{"rc":"INVALID","errors":["url:BAD_URL","name:REQUIRED"]}`, KindBadRequest,
			[]string{"url:BAD_URL", "name:REQUIRED"}, 0,
			"vpndetection: bad_request (HTTP 400): INVALID (url:BAD_URL, name:REQUIRED)"},
		{403, `{"rc":"EXCEEDS_KEY","errors":["allowed_scopes:delivery.manage"]}`, KindForbidden,
			[]string{"allowed_scopes:delivery.manage"}, 0,
			"vpndetection: forbidden (HTTP 403): EXCEEDS_KEY (allowed_scopes:delivery.manage)"},
		{409, `{"rc":"LIMIT_REACHED","limit":5}`, KindBadRequest, nil, 5,
			"vpndetection: bad_request (HTTP 409): LIMIT_REACHED"},
		{400, `{"rc":"INVALID","errors":"url","limit":"5","retry_after":7}`, KindBadRequest, nil, 0,
			"vpndetection: bad_request (HTTP 400): INVALID"},
		{429, `{"rc":"LIMIT_REACHED","errors":{},"retry_after":7}`, KindQuotaExceeded, nil, 0,
			"vpndetection: quota_exceeded (HTTP 429): LIMIT_REACHED"},
		{429, `{"rc":"X","retry_after":"soon"}`, KindQuotaExceeded, nil, 0,
			"vpndetection: quota_exceeded (HTTP 429): X"},
	}
	for _, c := range cases {
		o := &origin{status: c.status, answer: c.body}
		_, err := o.client(t).Delivery.List(t.Context())
		var refused *Error
		if !errors.As(err, &refused) {
			t.Fatalf("%s: %v", c.body, err)
		}
		if refused.Kind != c.kind || !slices.Equal(refused.Errors, c.errors) || refused.Limit != c.limit ||
			err.Error() != c.text || o.count() != 1 {
			t.Errorf("%s: %+v (%d requests)", c.body, refused, o.count())
		}
	}
}

func TestA429sBodySaysWhenToTryAgain(t *testing.T) {
	when := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	body := `{"rc":"TOO_SOON","retry_after":"` + when + `"}`
	for _, c := range []struct {
		header    string
		low, high time.Duration
	}{
		{"", 59 * time.Minute, time.Hour},
		{"7", 7 * time.Second, 7 * time.Second},
		{"not a wait", 59 * time.Minute, time.Hour},
	} {
		o := &origin{status: 429, answer: body}
		if c.header != "" {
			o.header = map[string]string{"Retry-After": c.header}
		}
		client := o.client(t)
		_, err := client.Delivery.Test(t.Context(), destinationID)
		var refused *Error
		if !errors.As(err, &refused) || refused.Kind != KindRateLimited ||
			refused.RetryAfter < c.low || refused.RetryAfter > c.high {
			t.Errorf("header %q: %+v", c.header, refused)
		}
	}
	// A read handed a time to try again does not wait for it, whatever its code.
	soon := time.Now().Add(3 * time.Second).UTC().Format(time.RFC3339)
	dated := &origin{status: 429, answer: `{"rc":"ANOTHER_CODE","retry_after":"` + soon + `"}`}
	if _, err := dated.client(t).Delivery.List(t.Context()); err == nil || dated.count() != 1 {
		t.Errorf("a dated refusal was waited out: %d requests, %v", dated.count(), err)
	}
	// A lookup's 429 reads as it did: by its header alone.
	o := &origin{status: 429, answer: `{"error":"quota","retry_after":"` + when + `"}`}
	_, err := o.client(t).Lookup(t.Context(), "45.83.91.1")
	var refused *Error
	if !errors.As(err, &refused) || refused.Kind != KindQuotaExceeded || refused.RetryAfter != 0 || o.count() != 1 {
		t.Errorf("lookup: %+v", refused)
	}
}

func TestATestIsGivenTwoMinutes(t *testing.T) {
	answer := `{"rc":"OK","ok":true,"steps":[]}`
	o := &origin{answer: answer, delay: 300 * time.Millisecond}
	client := o.client(t, WithHTTPClient(&http.Client{Timeout: 50 * time.Millisecond}), WithRetries(0))
	if _, err := client.Delivery.Test(t.Context(), destinationID); err != nil {
		t.Errorf("a slow test: %v", err)
	}
	if _, err := client.Delivery.Pause(t.Context(), destinationID); err == nil {
		t.Error("another call outlived the client's timeout")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if _, err := client.Delivery.Test(ctx, destinationID); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("ctx did not end a test: %v", err)
	}
	for timeout, want := range map[time.Duration]time.Duration{
		0: 0, time.Second: deliveryTestTimeout, 30 * time.Second: deliveryTestTimeout, time.Hour: time.Hour,
	} {
		var bound time.Duration
		var bounded bool
		transport := roundTrip(func(r *http.Request) (*http.Response, error) {
			deadline, ok := r.Context().Deadline()
			bound, bounded = time.Until(deadline), ok
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(answer)), Header: http.Header{}}, nil
		})
		c := o.client(t, WithHTTPClient(&http.Client{Timeout: timeout, Transport: transport}))
		if _, err := c.Delivery.Test(t.Context(), destinationID); err != nil {
			t.Fatal(err)
		}
		if bounded != (want > 0) || bounded && (bound > want || bound < want-5*time.Second) {
			t.Errorf("a client timeout of %s bounded a test by %s (%t), want %s", timeout, bound, bounded, want)
		}
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestAnIDThatIsNoUUIDIsNotSent(t *testing.T) {
	o := &origin{answer: `{"rc":"OK"}`}
	c, ctx := o.client(t), t.Context()
	bad := []string{"", "..", "a/b", "history", destinationID + "/", "{" + destinationID + "}", " " + destinationID}
	for _, id := range bad {
		calls := []func() error{
			func() error { _, err := c.Delivery.Get(ctx, id); return err },
			func() error { _, err := c.Delivery.Update(ctx, id, DeliveryUpdateRequest{}); return err },
			func() error { return c.Delivery.Delete(ctx, id) },
			func() error { _, err := c.Delivery.Test(ctx, id); return err },
			func() error { _, err := c.Delivery.Activate(ctx, id); return err },
			func() error { _, err := c.Delivery.Pause(ctx, id); return err },
			func() error { _, err := c.Delivery.Resume(ctx, id); return err },
			func() error { _, err := c.Delivery.DeliverNow(ctx, id, DeliverNowOptions{}); return err },
			func() error { _, err := c.Delivery.WebhookAttempts(ctx, id, WebhookAttemptsQuery{}); return err },
			func() error { return c.Delivery.ResendWebhook(ctx, id, "m") },
			func() error { _, err := c.Delivery.Secret(ctx, id); return err },
			func() error { _, err := c.Delivery.RotateSecret(ctx, id); return err },
			func() error { _, err := c.Usage.UpdateAlert(ctx, id, UsageAlertUpdateRequest{}); return err },
			func() error { return c.Usage.DeleteAlert(ctx, id) },
		}
		if id != "" {
			calls = append(calls, func() error {
				_, err := c.Delivery.History(ctx, DeliveryHistoryQuery{DestinationID: id})
				return err
			})
		}
		for i, call := range calls {
			var refused *Error
			if err := call(); !errors.As(err, &refused) || refused.Kind != KindBadRequest || refused.StatusCode != 0 {
				t.Errorf("call %d with %q: %v", i, id, err)
			}
		}
	}
	for _, msgID := range []string{"", ".", "..", "a/b"} {
		if err := c.Delivery.ResendWebhook(ctx, destinationID, msgID); err == nil {
			t.Errorf("message ID %q was taken", msgID)
		}
	}
	if o.count() != 0 {
		t.Errorf("sent %d requests", o.count())
	}
}

func TestNoSecretIsPrinted(t *testing.T) {
	ctx := t.Context()
	o := &origin{answer: strings.Replace(fixtureResult, `"setup":{}`, `"setup":{"external_id":"SECRET0"}`, 1)}
	client := o.client(t)
	result, err := client.Delivery.Get(ctx, destinationID)
	if err != nil {
		t.Fatal(err)
	}
	o.answer = fixtureKey
	key, err := client.APIKeys.RotateSelf(ctx)
	if err != nil {
		t.Fatal(err)
	}
	o.status, o.answer = 400, `{"rc":"INVALID","errors":["secret:BAD_VALUE"]}`
	secrets := map[string]string{"password": "SECRET4"}
	created := DeliveryCreateRequest{Secret: secrets, SASURL: "https://x/?sig=SECRET5"}
	updated := DeliveryUpdateRequest{Secret: secrets, SASURL: "https://x/?sig=SECRET5"}
	_, refused := client.Delivery.Create(ctx, created)

	if *result.SigningSecret != "whsec_SECRET1" || result.Setup["external_id"] != "SECRET0" ||
		key.Key != "vpnd_SECRET2" || secrets["password"] != "SECRET4" || updated.SASURL != "https://x/?sig=SECRET5" {
		t.Fatal("a field does not read as it was")
	}
	for _, answer := range []any{result, key} {
		encoded, err := json.Marshal(answer)
		if err != nil || !strings.Contains(string(encoded), "SECRET") {
			t.Errorf("json.Marshal dropped the secret: %s %v", encoded, err)
		}
	}
	values := []any{client, client.Delivery, client.APIKeys, result, *result, key, *key, created, &created,
		updated, &updated, refused, struct{ R DeliveryCreateRequest }{created}, []CreatedAPIKey{*key}}
	for i, value := range values {
		var printed strings.Builder
		for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
			fmt.Fprintf(&printed, verb, value)
		}
		slog.New(slog.NewTextHandler(&printed, nil)).Info("m", "v", value)
		slog.New(slog.NewJSONHandler(&printed, nil)).Info("m", "v", value)
		// A struct or slice around one is marshaled whole by the JSON handler,
		// which is the json.Marshal an answer keeps its secret through.
		out := printed.String()
		if i >= len(values)-2 {
			out = fmt.Sprintf("%v %+v %#v", value, value, value)
		}
		if strings.Contains(out, "SECRET") {
			t.Errorf("value %d (%T) printed a secret: %s", i, value, out)
		}
	}
}

// A member the spec lets be null reads nil, and one it requires is refused
// absent. A new word in a string the API may extend is read.
func TestAccountAnswersAreReadByTheirRequiredMembers(t *testing.T) {
	o := &origin{answer: fixtureRanking}
	client := o.client(t, WithRetries(0))
	ranking, err := client.Usage.Top(t.Context(), UsageTopQuery{By: "client_ip"})
	if err != nil || ranking.Total != nil || ranking.Through != nil {
		t.Fatalf("%+v %v", ranking, err)
	}
	o.answer = fixtureUsage
	usage, err := client.Usage.Series(t.Context(), UsageQuery{})
	if err != nil || usage.Grain != "a_new_grain" || usage.Total != 5000000000 {
		t.Fatalf("%+v %v", usage, err)
	}
	o.answer = fixturePlans
	plans, err := client.Billing.Plans(t.Context())
	if err != nil || plans.BlockedBy != nil || plans.Scheduled != nil || plans.Plans[0].Tier != "new_tier" ||
		*plans.Plans[0].OverageCentsPer1000 != 0.1 || plans.Plans[0].Prices[0].PaymentURL != nil {
		t.Fatalf("%+v %v", plans, err)
	}
	for _, c := range accountCalls() {
		for _, member := range []string{"next", "total", "through", "scheduled", "blocked_by", "interval",
			"overage_cents_per_1000", "payment_url", "set_up_by", "error_code", "event_type", "rc"} {
			var whole any
			if err := json.Unmarshal([]byte(c.answer), &whole); err != nil {
				t.Fatal(err)
			}
			if !without(whole, member) {
				continue
			}
			short, _ := json.Marshal(whole)
			o := &origin{answer: string(short)}
			_, err := c.call(t.Context(), o.client(t, WithRetries(0)))
			var refused *Error
			if !errors.As(err, &refused) || refused.Kind != KindServerError || refused.StatusCode != 200 {
				t.Errorf("%s without %s: %v", c.name, member, err)
			}
		}
	}
}

// Removes the member wherever it is, reporting whether it was anywhere.
func without(value any, member string) bool {
	found := false
	switch value := value.(type) {
	case map[string]any:
		if _, ok := value[member]; ok {
			delete(value, member)
			found = true
		}
		for _, inner := range value {
			found = without(inner, member) || found
		}
	case []any:
		for _, inner := range value {
			found = without(inner, member) || found
		}
	}
	return found
}
