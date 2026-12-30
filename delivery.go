package vpndetection

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"time"

	"github.com/vpndetection-io/sdk-go/v6/internal/api"
)

// DeliveryAPI is database delivery: a webhook told about each new build of the
// databases you are licensed for, or storage of yours that each is written to.
// Reached through Client.Delivery.
//
// Every call needs a key with the delivery.manage scope: in the console, under
// API, Keys, tick "Manage database delivery" on it. List, Get, History,
// WebhookAttempts and Secret are retried as other reads are. Every other call is
// sent once, since a repeat would do it twice: after a network or server error,
// read the destination before you try again. A TOO_SOON refusal is a
// KindRateLimited *Error whose RetryAfter says when, and no call waits it out.
//
// A destination's ID is a UUID, as List returns it. Other text is a bad_request
// *Error and nothing is sent.
type DeliveryAPI struct {
	api     *api.ClientWithResponses
	retries int
	// testBound replaces the HTTP client's Timeout on Test, zero to leave it.
	testBound time.Duration
}

// DeliveryRequest is what Create and Update send. A zero field is left out, so
// an Update changes what you set and nothing else. An empty slice or map that
// is not nil is sent.
//
// Printing one, with fmt or log/slog, hides Secret's values and SASURL.
type DeliveryRequest struct {
	// Kind is webhook or a kind of storage, such as s3, gcs or sftp. Create
	// takes it, and it does not change afterwards.
	Kind string
	Name string
	// Config is the destination's settings, whose members depend on Kind.
	Config map[string]any
	// Secret is the storage credentials, by member name.
	Secret map[string]string
	SASURL string
	// Mode is mirror or archive, for storage.
	Mode string
	// RetentionDays is how long an archive keeps a build. Leave it nil and set
	// KeepEveryBuild to keep every one; setting both is a bad_request.
	RetentionDays *int
	// KeepEveryBuild sends retention_days as null.
	KeepEveryBuild bool
	// Files is the databases to send, each in one format.
	Files []DeliveryFileChoice
	// ResetHostKey forgets an SFTP server's pinned host key.
	ResetHostKey bool
}

// DeliveryHistoryOptions narrows History. A zero field is left out.
type DeliveryHistoryOptions struct {
	// DestinationID keeps one destination's attempts; empty is every one's.
	DestinationID string
	// Page is counted from 1, and PageSize is at most 100 (25 unless you say).
	Page     int
	PageSize int
}

// WebhookAttemptsOptions narrows WebhookAttempts. A zero field is left out.
type WebhookAttemptsOptions struct {
	// Limit is at most 250, 50 unless you say.
	Limit int
	// Iterator is a previous page's Next.
	Iterator string
}

// The delivery shapes, re-exported so a consumer never has to name an internal
// package.
type (
	DeliveryDestination       = api.DeliveryDestination
	DeliveryDestinationList   = api.DeliveryDestinationList
	DeliveryDestinationResult = api.DeliveryDestinationResult
	DeliveryLimit             = api.DeliveryLimit
	DeliveryFile              = api.DeliveryFile
	DeliveryFileChoice        = api.DeliveryFileChoice
	DeliverySetUpBy           = api.DeliverySetUpBy
	DeliveryTestResult        = api.DeliveryTestResult
	DeliveryTestStep          = api.DeliveryTestStep
	DeliveryNowResult         = api.DeliveryNowResult
	DeliveryHistory           = api.DeliveryHistory
	DeliveryAttempt           = api.DeliveryAttempt
	DeliveryWebhookAttempts   = api.DeliveryWebhookAttempts
	DeliveryWebhookAttempt    = api.DeliveryWebhookAttempt
	DeliverySecret            = api.DeliverySecret
	DeliveryRotatedSecret     = api.DeliveryRotatedSecret
)

// List is your organization's destinations, and how many of each kind it may
// have.
func (d *DeliveryAPI) List(ctx context.Context) (*DeliveryDestinationList, error) {
	return withRetry(ctx, d.retries, func() (*DeliveryDestinationList, error) {
		return decodeAnswer[DeliveryDestinationList](d.api.DeliveryListDestinations(ctx))
	})
}

// Get is one destination, and what to set up on your side for it.
func (d *DeliveryAPI) Get(ctx context.Context, id string) (*DeliveryDestinationResult, error) {
	if err := checkID(id); err != nil {
		return nil, err
	}
	return withRetry(ctx, d.retries, func() (*DeliveryDestinationResult, error) {
		return decodeAnswer[DeliveryDestinationResult](d.api.DeliveryGetDestination(ctx, id))
	})
}

// Create makes a destination, as a draft until Activate. A new webhook's answer
// carries its SigningSecret.
func (d *DeliveryAPI) Create(ctx context.Context, r DeliveryRequest) (*DeliveryDestinationResult, error) {
	body, err := r.body()
	if err != nil {
		return nil, err
	}
	return decodeAnswer[DeliveryDestinationResult](
		d.api.DeliveryCreateDestinationWithBody(ctx, jsonContentType, body))
}

// Update changes the settings r sets.
func (d *DeliveryAPI) Update(
	ctx context.Context, id string, r DeliveryRequest,
) (*DeliveryDestinationResult, error) {
	if err := checkID(id); err != nil {
		return nil, err
	}
	body, err := r.body()
	if err != nil {
		return nil, err
	}
	return decodeAnswer[DeliveryDestinationResult](
		d.api.DeliveryUpdateDestinationWithBody(ctx, id, jsonContentType, body))
}

// Delete stops sending to a destination and forgets it. The files it already
// received stay where they are.
func (d *DeliveryAPI) Delete(ctx context.Context, id string) error {
	if err := checkID(id); err != nil {
		return err
	}
	_, err := decodeAnswer[api.AccountRc](d.api.DeliveryDeleteDestination(ctx, id))
	return err
}

// Test writes a small file to the destination and deletes it, or posts a test
// event to a webhook. A test that fails is an answer with Ok false, not an
// error. It can take a minute and a half, so it is given at least two minutes
// where the HTTP client's Timeout is shorter; ctx still ends it.
func (d *DeliveryAPI) Test(ctx context.Context, id string) (*DeliveryTestResult, error) {
	if err := checkID(id); err != nil {
		return nil, err
	}
	if d.testBound > 0 {
		ctx = context.WithValue(ctx, timeoutKey{}, d.testBound)
	}
	return decodeAnswer[DeliveryTestResult](d.api.DeliveryTestDestination(ctx, id))
}

// Activate starts sending. It needs a passed test of the settings as they are,
// and at least one database chosen.
func (d *DeliveryAPI) Activate(ctx context.Context, id string) (*DeliveryDestinationResult, error) {
	return d.change(ctx, id, d.api.DeliveryActivateDestination)
}

// Pause stops sending until Resume.
func (d *DeliveryAPI) Pause(ctx context.Context, id string) (*DeliveryDestinationResult, error) {
	return d.change(ctx, id, d.api.DeliveryPauseDestination)
}

// Resume starts sending again, beginning with what changed in the meantime.
func (d *DeliveryAPI) Resume(ctx context.Context, id string) (*DeliveryDestinationResult, error) {
	return d.change(ctx, id, d.api.DeliveryResumeDestination)
}

// DeliverNow sends what has changed now rather than at the next build, or with
// full every file again, which can be asked once an hour.
func (d *DeliveryAPI) DeliverNow(ctx context.Context, id string, full bool) (*DeliveryNowResult, error) {
	if err := checkID(id); err != nil {
		return nil, err
	}
	return decodeAnswer[DeliveryNowResult](
		d.api.DeliveryDeliverNow(ctx, id, api.DeliveryNowRequest{Full: &full}))
}

// History is the attempts at delivering, to every destination or to one.
func (d *DeliveryAPI) History(ctx context.Context, opts DeliveryHistoryOptions) (*DeliveryHistory, error) {
	page, pageSize := positive(opts.Page), positive(opts.PageSize)
	if opts.DestinationID == "" {
		return withRetry(ctx, d.retries, func() (*DeliveryHistory, error) {
			return decodeAnswer[DeliveryHistory](
				d.api.DeliveryHistory(ctx, &api.DeliveryHistoryParams{Page: page, PageSize: pageSize}))
		})
	}
	if err := checkID(opts.DestinationID); err != nil {
		return nil, err
	}
	return withRetry(ctx, d.retries, func() (*DeliveryHistory, error) {
		return decodeAnswer[DeliveryHistory](d.api.DeliveryDestinationHistory(ctx, opts.DestinationID,
			&api.DeliveryDestinationHistoryParams{Page: page, PageSize: pageSize}))
	})
}

// WebhookAttempts is what a webhook's endpoint answered, newest first.
func (d *DeliveryAPI) WebhookAttempts(
	ctx context.Context, id string, opts WebhookAttemptsOptions,
) (*DeliveryWebhookAttempts, error) {
	if err := checkID(id); err != nil {
		return nil, err
	}
	params := &api.DeliveryWebhookAttemptsParams{Limit: positive(opts.Limit)}
	if opts.Iterator != "" {
		params.Iterator = &opts.Iterator
	}
	return withRetry(ctx, d.retries, func() (*DeliveryWebhookAttempts, error) {
		return decodeAnswer[DeliveryWebhookAttempts](d.api.DeliveryWebhookAttempts(ctx, id, params))
	})
}

// ResendWebhook posts one event to the webhook again, named by an attempt's
// MsgID.
func (d *DeliveryAPI) ResendWebhook(ctx context.Context, id, msgID string) error {
	if err := checkID(id); err != nil {
		return err
	}
	// Escaped, a dot segment is still resolved away, and reaches another call.
	if msgID == "" || msgID == "." || msgID == ".." {
		return &Error{Kind: KindBadRequest, Message: "a message ID is an attempt's MsgID"}
	}
	_, err := decodeAnswer[api.AccountRc](d.api.DeliveryResendWebhook(ctx, id, msgID))
	return err
}

// Secret is the secret a webhook's events are signed with.
func (d *DeliveryAPI) Secret(ctx context.Context, id string) (*DeliverySecret, error) {
	if err := checkID(id); err != nil {
		return nil, err
	}
	return withRetry(ctx, d.retries, func() (*DeliverySecret, error) {
		return decodeAnswer[DeliverySecret](d.api.DeliveryRevealSecret(ctx, id))
	})
}

// RotateSecret gives a webhook a new signing secret; the old one goes on
// verifying for 24 hours. A nil SigningSecret means the change was made all the
// same: read it with Secret.
func (d *DeliveryAPI) RotateSecret(ctx context.Context, id string) (*DeliveryRotatedSecret, error) {
	if err := checkID(id); err != nil {
		return nil, err
	}
	return decodeAnswer[DeliveryRotatedSecret](d.api.DeliveryRotateSecret(ctx, id))
}

func (d *DeliveryAPI) change(
	ctx context.Context, id string,
	call func(context.Context, string, ...api.RequestEditorFn) (*http.Response, error),
) (*DeliveryDestinationResult, error) {
	if err := checkID(id); err != nil {
		return nil, err
	}
	return decodeAnswer[DeliveryDestinationResult](call(ctx, id))
}

// The longest a delivery test is given where the HTTP client would end it
// sooner.
const deliveryTestTimeout = 2 * time.Minute

// testBound is what replaces a client Timeout on a delivery test: nothing where
// there is none, or one long enough.
func testBound(timeout time.Duration) time.Duration {
	if timeout <= 0 || timeout >= deliveryTestTimeout {
		return 0
	}
	return deliveryTestTimeout
}

func (r DeliveryRequest) body() (io.Reader, error) {
	if r.RetentionDays != nil && r.KeepEveryBuild {
		return nil, &Error{Kind: KindBadRequest, Message: "set RetentionDays or KeepEveryBuild, not both"}
	}
	members := members{}
	members.put("kind", r.Kind, r.Kind != "")
	members.put("name", r.Name, r.Name != "")
	members.put("config", r.Config, r.Config != nil)
	members.put("secret", r.Secret, r.Secret != nil)
	members.put("sas_url", r.SASURL, r.SASURL != "")
	members.put("mode", r.Mode, r.Mode != "")
	members.put("retention_days", r.RetentionDays, r.RetentionDays != nil || r.KeepEveryBuild)
	members.put("files", r.Files, r.Files != nil)
	members.put("reset_host_key", true, r.ResetHostKey)
	return members.body()
}

// Format prints the request with Secret's values and SASURL hidden.
func (r DeliveryRequest) Format(state fmt.State, verb rune) {
	// The same fields without these methods, or printing them would come back here.
	type request DeliveryRequest
	_, _ = fmt.Fprintf(state, fmt.FormatString(state, verb), request(r.redacted()))
}

// LogValue keeps the same out of log/slog.
func (r DeliveryRequest) LogValue() slog.Value {
	type request DeliveryRequest
	return slog.AnyValue(request(r.redacted()))
}

func (r DeliveryRequest) redacted() DeliveryRequest {
	if r.Secret != nil {
		shown := make(map[string]string, len(r.Secret))
		for name := range r.Secret {
			shown[name] = hidden
		}
		r.Secret = shown
	}
	if r.SASURL != "" {
		r.SASURL = hidden
	}
	return r
}

const (
	jsonContentType = "application/json"
	hidden          = "[redacted]"
)

// A request's body, holding only the members that are set.
type members map[string]any

func (m members) put(name string, value any, set bool) {
	if set {
		m[name] = value
	}
}

func (m members) body() (io.Reader, error) {
	body, err := json.Marshal(m)
	if err != nil {
		return nil, &Error{Kind: KindBadRequest, Message: "the request does not encode as JSON"}
	}
	return bytes.NewReader(body), nil
}

var uuidForm = regexp.MustCompile(
	`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// An ID goes in the path, so nothing but a UUID is sent: "", ".." or a slash
// would reach another call.
func checkID(id string) error {
	if !uuidForm.MatchString(id) {
		return &Error{Kind: KindBadRequest, Message: "an ID is a UUID, as List or Alerts returns it"}
	}
	return nil
}

func positive(n int) *int {
	if n <= 0 {
		return nil
	}
	return &n
}
