package middleware

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	vpndetection "github.com/vpndetection-io/sdk-go/v6"
)

// Defaults set for a request path rather than for a script: failing open
// quickly beats holding a visitor while we try again.
const (
	DefaultTimeout = 2500 * time.Millisecond
	DefaultRetries = 0
)

// failureLogEvery is how often a kind of failed lookup is logged: once a minute
// is a signal, and one line per request would be an outage of its own.
const failureLogEvery = time.Minute

// maxAgentBytes is the most of a User-Agent the API reads. A lookup carries it in
// its URL, so a longer one can make the URL too long and fail the lookup.
const maxAgentBytes = 1024

// RequestView is enough of an incoming request for a selector to work with,
// whatever framework it came from. An adapter supplies one of these per request.
type RequestView struct {
	// Header returns a request header by name, case-insensitively, with every
	// line of a repeated one joined by commas: XFF counts from the right, and
	// the first line alone may be the visitor's own.
	Header func(name string) string
	// FrameworkIP returns the framework's own client-address accessor,
	// whatever that resolves to here.
	FrameworkIP func() string
}

// IPSelector decides the client address.
//
// There is no portable answer: a framework's own accessor may return the socket
// peer, or may already have walked a proxy chain, depending on the framework
// and on how the application configured it. You know your framework and your
// edge, so this is yours to choose.
type IPSelector[Req any] func(request Req) string

// Lookup is what a middleware attached to the request, whether or not it
// succeeded.
type Lookup struct {
	// IP is the address that was classified, as the selector resolved it,
	// without the port or brackets a proxy wrote it with.
	IP string
	// Result is the answer. Nil when the lookup failed, one whose CapReached is
	// true included.
	Result *vpndetection.Result
	// Err is why the lookup failed. Nil when it succeeded. A spent quota (a 429
	// quota_exceeded) and an answer whose CapReached is true (none is today) are
	// failed lookups: a quota_exceeded error, which fails open with nothing
	// attached and is logged at error level at most once a minute.
	Err error
	// Blocked reports whether the condition matched. Always false when no
	// condition was configured.
	Blocked bool
	// AgentWithheld reports that AllowBots is on, the address is public and the
	// request's User-Agent named a crawler, but the lookup went without it: the
	// address was past MaxAgentsPerAddress crawler agents this hour, or the name
	// came after the 1,024 bytes an agent is cut to. A header over 16 KB counts
	// as naming one, unread past the cut.
	// Read it before taking an answer with no UserAgent for a plan that serves no
	// verdict, since here none was asked for.
	AgentWithheld bool
}

// MissingFieldAction says what to do when a condition names a member the plan
// does not serve.
type MissingFieldAction string

const (
	MissingFieldWarn   MissingFieldAction = "warn"
	MissingFieldError  MissingFieldAction = "error"
	MissingFieldIgnore MissingFieldAction = "ignore"
)

// Options configure a middleware. Everything is optional.
type Options[Req any] struct {
	// Client is an existing client to use. Prefer this if you already hold
	// one: two clients mean two caches, and a cache is per instance because
	// two keys can be on different plans and entitled to different fields.
	Client *vpndetection.Client
	// APIKey is ignored when Client is set.
	APIKey string
	// BaseURL is ignored when Client is set. Defaults to
	// vpndetection.DefaultBaseURL.
	BaseURL string
	// Timeout is how long a lookup may hold the request. Defaults to 2500ms,
	// a much tighter bound than the client's own 30s.
	Timeout time.Duration
	// Retries for a transient failure. Defaults to 0, unlike the client's 2.
	// New refuses a negative count.
	Retries *int
	// IPSelector decides the client address. Defaults to the framework's own
	// accessor.
	IPSelector IPSelector[Req]
	// BlockCondition is what to block on. Leave it empty to only enrich the
	// request and leave the decision to your own code.
	BlockCondition Conditions
	// FailClosed blocks when the lookup itself fails, a spent quota included.
	// Defaults to false, so our outage does not become yours.
	FailClosed bool
	// OnMissingField says what to do when the condition names a member your
	// plan does not serve. Defaults to warning once.
	OnMissingField MissingFieldAction
	// Skip claims a request, so it is never classified.
	Skip func(request Req) bool
	// Logger receives the warnings, and a line for a failed lookup: at error
	// level a spent quota or capped answer (quota_exceeded), a refused key
	// (unauthorized, forbidden) and a base URL that answers 404, and as a
	// warning a network, server_error or rate_limited failure. Each of those
	// three is logged at most once a minute. Defaults to slog.Default().
	Logger *slog.Logger
	// AllowBots sends the request's own User-Agent header, its first 1,024
	// bytes, with its lookup when it names a crawler and the client address is
	// a public one, and never refuses a request whose answer's UserAgent
	// verdict is verified, whatever BlockCondition matches; the answer is still
	// attached. Any other agent, or none, is not sent, since its verdict could
	// only be not_bot. One address is looked up with at most
	// MaxAgentsPerAddress crawler agents an hour: past those its lookup sends
	// none, and a request passes as a crawler only where the answer's
	// Bot.Verified is true. Only an answer from a plan that includes user_agent
	// carries a verdict, so on any other key nothing is let through and
	// OnMissingField says so once. Off by default, so the cache holds one
	// answer per address rather than one per agent.
	AllowBots bool
}

// Core is the framework-agnostic half of a middleware.
type Core[Req any] struct {
	client         *vpndetection.Client
	selector       IPSelector[Req]
	condition      Conditions
	timeout        time.Duration
	retries        int
	failClosed     bool
	onMissingField MissingFieldAction
	skip           func(Req) bool
	agents         *agentLedger
	warned         warnedKinds
	logger         *slog.Logger
	now            func() time.Time

	// The three limiters a failed lookup's lines run on.
	capped, refused, failed window

	// The bogon warning is once per middleware rather than once per message:
	// the message names the address, which a visitor can write.
	bogonWarned sync.Once
}

// New builds a Core, or refuses a condition that could never be what anyone
// meant.
//
// defaultIPSelector is the framework's own accessor, supplied by the adapter
// and used when the caller named none.
func New[Req any](options Options[Req], defaultIPSelector IPSelector[Req]) (*Core[Req], error) {
	if err := Validate(options.BlockCondition); err != nil {
		return nil, err
	}
	client := options.Client
	if client == nil {
		// WithBaseURL refuses an empty URL, so an unset BaseURL must leave the
		// client's default alone. Through v5.5.0 it was always passed, and New
		// failed for every caller who set only an APIKey.
		clientOptions := []vpndetection.Option{vpndetection.WithAPIKey(options.APIKey)}
		if options.BaseURL != "" {
			clientOptions = append(clientOptions, vpndetection.WithBaseURL(options.BaseURL))
		}
		var err error
		client, err = vpndetection.New(clientOptions...)
		if err != nil {
			return nil, err
		}
	}
	selector := options.IPSelector
	if selector == nil {
		selector = defaultIPSelector
	}
	timeout := options.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	retries := DefaultRetries
	if options.Retries != nil {
		retries = *options.Retries
	}
	// Refused here, as WithRetries refuses one: every lookup would refuse it
	// instead, and the middleware fail open on every request.
	if retries < 0 {
		return nil, fmt.Errorf("vpndetection: retries cannot be negative, got %d", retries)
	}
	action := options.OnMissingField
	if action == "" {
		action = MissingFieldWarn
	}
	logger := options.Logger
	if logger == nil {
		logger = slog.Default()
	}
	var agents *agentLedger
	if options.AllowBots {
		agents = newAgentLedger()
	}
	// An environment variable nobody set reads as no key at all, and every
	// lookup then succeeds or fails without saying why nothing matches.
	if options.Client == nil && strings.TrimSpace(options.APIKey) == "" {
		logger.Warn("vpndetection: no API key is set, so a block condition may never match. Set " +
			"Options.APIKey, or pass your own Client; create a key at https://app.vpndetection.io")
	}
	return &Core[Req]{
		client:         client,
		selector:       selector,
		condition:      options.BlockCondition,
		timeout:        timeout,
		retries:        retries,
		failClosed:     options.FailClosed,
		onMissingField: action,
		skip:           options.Skip,
		agents:         agents,
		logger:         logger,
		now:            time.Now,
	}, nil
}

// Blocking reports whether a condition was configured at all.
func (c *Core[Req]) Blocking() bool { return len(c.condition) > 0 }

// Evaluate classifies one request. It answers nil when Skip claimed it.
//
// The error return is a MISCONFIGURATION - a condition naming a member the plan
// does not serve, with OnMissingField set to error. A failed LOOKUP is not an
// error here: it lands on Lookup.Err and the request is let through, unless
// FailClosed is set. A spent quota and an answer whose CapReached is true are
// failed lookups. A failed lookup is logged by its kind, as Options.Logger
// describes.
func (c *Core[Req]) Evaluate(ctx context.Context, request Req) (*Lookup, error) {
	return c.EvaluateAgent(ctx, request, "")
}

// EvaluateAgent is Evaluate for an adapter that reads the request's own
// User-Agent header, which AllowBots sends with the lookup. Off, the agent is
// never sent.
func (c *Core[Req]) EvaluateAgent(ctx context.Context, request Req, userAgent string) (*Lookup, error) {
	if c.skip != nil && c.skip(request) {
		return nil, nil
	}
	// Here rather than in a selector, so that the framework's accessor and a
	// caller's own selector are covered too.
	ip := bareAddress(strings.TrimSpace(c.selector(request)))
	if ip == "" {
		c.warnOnce("no-address", "could not resolve a client address from this request; pass an IPSelector "+
			"that knows where yours comes from")
		return &Lookup{
			Err:     errors.New("vpndetection: no client address on the request"),
			Blocked: c.failClosed,
		}, nil
	}
	if vpndetection.IsBogon(ip) {
		// Expected in local development. Anywhere else it means a proxy sits
		// in front and its own address is what reached us. The zone is left
		// out: any text may follow its %, a visitor's included.
		address, _, _ := strings.Cut(ip, "%")
		c.bogonWarned.Do(func() {
			c.logger.Warn(fmt.Sprintf("resolved the client address as %s, which is not a public address. "+
				"If this application runs behind a proxy or load balancer, configure its "+
				"trusted-proxy setting or pass an IPSelector that reads your edge's header.", address))
		})
	}

	lookupCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	options := []vpndetection.LookupOption{vpndetection.Retries(c.retries)}
	var claim agentClaim
	if c.agents != nil {
		claim = c.agents.claim(ip, strings.TrimSpace(userAgent))
	}
	if claim.sent != "" {
		options = append(options, vpndetection.UserAgent(claim.sent))
	}
	result, err := c.client.Lookup(lookupCtx, ip, options...)
	if err != nil {
		// A visitor who went away canceled their own lookup: nothing failed,
		// and a visitor can do that at will.
		if !errors.Is(ctx.Err(), context.Canceled) {
			c.logFailure(ctx, ip, err)
		}
		return &Lookup{IP: ip, Err: err, Blocked: c.failClosed, AgentWithheld: claim.withheld}, nil
	}
	if len(c.condition) > 0 {
		if err := c.reportMissing(result, c.agents != nil && claim.sent == ""); err != nil {
			return nil, err
		}
	}
	if claim.sent != "" && !result.IsBogon && result.UserAgent == nil {
		if err := c.reportNoVerdict(); err != nil {
			return nil, err
		}
	}
	verified := false
	switch {
	case claim.sent != "":
		verified = result.UserAgent != nil && result.UserAgent.Verdict == vpndetection.VerdictVerified
	case claim.named:
		verified = result.Bot != nil && vpndetection.BoolValue(result.Bot.Verified)
	}
	return &Lookup{
		IP:            ip,
		Result:        result,
		Blocked:       len(c.condition) > 0 && !verified && Matches(c.condition, result),
		AgentWithheld: claim.withheld,
	}, nil
}

// An address with its port, or an IPv6 one in brackets with or without.
var addressAndPort = regexp.MustCompile(`^(?:\[([^\]]*)\](?::[0-9]{1,5})?|([0-9.]+):[0-9]{1,5})$`)

// No address with its brackets, zone and port is as long as this. A visitor can
// write megabytes, so a longer text is left as it stands, unread.
const maxAddressBytes = 100

// bareAddress is what a selector answered without the port and brackets a proxy
// wrote an address with: 45.83.91.1:51234 is 45.83.91.1, and [2001:db8::1]:443
// is 2001:db8::1. Anything else stands as it is, a bare IPv6 address included,
// whose last group can look like a port.
func bareAddress(text string) string {
	if len(text) > maxAddressBytes {
		return text
	}
	parts := addressAndPort.FindStringSubmatch(text)
	if parts == nil {
		return text
	}
	bracketed, dotted := parts[1], parts[2]
	address, err := netip.ParseAddr(bracketed + dotted)
	// Brackets hold IPv6 alone, and a port follows a bare IPv4 address alone.
	if err != nil || address.Is4() != (dotted != "") {
		return text
	}
	// A mapped address is the IPv4 one it carries, which is what is looked up.
	if address.Is4In6() {
		return address.Unmap().String()
	}
	return bracketed + dotted
}

// logFailure is the one signal a site that fails open gets that its requests are
// not being checked. Beyond a spent quota's own message, a line names the kind
// of failure, and a 404's status, alone: never the error's text, the address or
// anything of the request. A bad_request is logged nowhere else, since a
// visitor can cause one.
func (c *Core[Req]) logFailure(ctx context.Context, ip string, err error) {
	var apiErr *vpndetection.Error
	if !errors.As(err, &apiErr) {
		return
	}
	outcome := "let through"
	if c.failClosed {
		outcome = "refused"
	}
	switch apiErr.Kind {
	case vpndetection.KindQuotaExceeded:
		if c.capped.open(c.now()) {
			c.logger.ErrorContext(ctx, "vpndetection: lookup failed with quota_exceeded: "+apiErr.Message)
		}
	case vpndetection.KindUnauthorized, vpndetection.KindForbidden:
		if c.refused.open(c.now()) {
			c.logger.ErrorContext(ctx, fmt.Sprintf("vpndetection: a lookup failed with %s: the API refused "+
				"this API key, so requests are not being checked. This one was %s, with nothing attached. "+
				"Set a key that works (logged at most once a minute).", apiErr.Kind, outcome))
		}
	case vpndetection.KindBadRequest:
		// The API answers no address with a 404, so the base URL is wrong and
		// nobody is checked. A zoned address is sent with its zone, free text a
		// visitor may write, and a gateway may answer that path 404.
		if apiErr.StatusCode == http.StatusNotFound && !strings.Contains(ip, "%") && c.refused.open(c.now()) {
			c.logger.ErrorContext(ctx, fmt.Sprintf("vpndetection: a lookup failed with %s: it was answered "+
				"with a 404, which the API answers no address with, so requests are not being checked. This "+
				"one was %s, with nothing attached. Check the base URL (logged at most once a minute).",
				apiErr.Kind, outcome))
		}
	case vpndetection.KindNetwork, vpndetection.KindServerError, vpndetection.KindRateLimited:
		if c.failed.open(c.now()) {
			c.logger.WarnContext(ctx, fmt.Sprintf("vpndetection: a lookup failed with %s, so this request "+
				"was %s without being checked (logged at most once a minute).", apiErr.Kind, outcome))
		}
	}
}

// cutAgent is the agent's first maxAgentBytes bytes, cut between two characters.
// A header holding no UTF-8 is cut within a character's width of the bound.
func cutAgent(agent string) string {
	if len(agent) <= maxAgentBytes {
		return agent
	}
	end := maxAgentBytes
	for end > maxAgentBytes-utf8.UTFMax && !utf8.RuneStart(agent[end]) {
		end--
	}
	return agent[:end]
}

func (c *Core[Req]) reportMissing(result *vpndetection.Result, sentNoAgent bool) error {
	if c.onMissingField == MissingFieldIgnore {
		return nil
	}
	missing := MissingMembers(c.condition, result)
	if sentNoAgent {
		// A request that sent no agent has no verdict to lack, whatever the plan serves.
		missing = slices.DeleteFunc(missing, func(member string) bool { return member == "user_agent" })
	}
	if len(missing) == 0 {
		return nil
	}
	slices.Sort(missing)
	if c.onMissingField == MissingFieldError {
		return errors.New("vpndetection: " + planGap(missing))
	}
	// Each member is named once, whichever others an answer lacks beside it.
	unnamed := slices.DeleteFunc(missing, func(member string) bool { return !c.warned.first("missing " + member) })
	if len(unnamed) > 0 {
		c.logger.Warn(planGap(unnamed))
	}
	return nil
}

func planGap(members []string) string {
	return fmt.Sprintf("block condition names %s, which your plan does not include, so "+
		"those terms can never match; an absent member means \"not in your plan\", not "+
		"\"checked, and no\"", strings.Join(members, ", "))
}

// reportNoVerdict says, as OnMissingField asks, that an agent was sent and no
// verdict came back.
func (c *Core[Req]) reportNoVerdict() error {
	const message = "AllowBots sent the request's user agent, and the answer carries no " +
		"user_agent verdict, so no crawler is let through: only an answer from a plan " +
		"that includes it carries one"
	switch c.onMissingField {
	case MissingFieldIgnore:
		return nil
	case MissingFieldError:
		return errors.New("vpndetection: " + message)
	}
	c.warnOnce("no-verdict", message)
	return nil
}

// warnOnce logs the first warning of its kind and no later one.
func (c *Core[Req]) warnOnce(kind, message string) {
	if c.warned.first(kind) {
		c.logger.Warn(message)
	}
}

// Selectors are the shared implementations, bound to one framework's request
// type so a caller writing a custom selector still works with the object they
// know.
type Selectors[Req any] struct {
	// Default is the framework's own client-address accessor. What that
	// resolves to depends on the framework and on how you configured it.
	Default IPSelector[Req]
	// XFF reads X-Forwarded-For.
	//
	// The LEFT-MOST entry is whatever the caller sent, because proxies append,
	// so a visitor who sets the header themselves appears first and this
	// returns their forgery. It is only trustworthy when an edge you control
	// overwrites the header. When you know how many proxies sit in front,
	// count from the right with depth: 1 is the address your nearest proxy saw.
	XFF func(depth int) IPSelector[Req]
	// Header reads a single-value header by name, for an edge that writes one
	// - Header("CF-Connecting-IP") behind Cloudflare. Falls back to the
	// framework's accessor when the header is absent.
	Header func(name string) IPSelector[Req]
}

// BindSelectors gives an adapter the shared selectors under its own request
// type. The adapter passes a function exposing its request once.
func BindSelectors[Req any](view func(Req) RequestView) Selectors[Req] {
	return Selectors[Req]{
		Default: func(request Req) string { return view(request).FrameworkIP() },
		XFF: func(depth int) IPSelector[Req] {
			return func(request Req) string {
				v := view(request)
				var chain []string
				for _, entry := range strings.Split(v.Header("X-Forwarded-For"), ",") {
					if trimmed := strings.TrimSpace(entry); trimmed != "" {
						chain = append(chain, trimmed)
					}
				}
				if len(chain) == 0 {
					return v.FrameworkIP()
				}
				if depth <= 0 {
					return chain[0]
				}
				if depth > len(chain) {
					return chain[0]
				}
				return chain[len(chain)-depth]
			}
		},
		Header: func(name string) IPSelector[Req] {
			return func(request Req) string {
				v := view(request)
				if value := strings.TrimSpace(v.Header(name)); value != "" {
					return value
				}
				return v.FrameworkIP()
			}
		},
	}
}

// window lets one call through every failureLogEvery.
type window struct {
	mu   sync.Mutex
	last time.Time
}

func (w *window) open(now time.Time) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.last.IsZero() && now.Sub(w.last) < failureLogEvery {
		return false
	}
	w.last = now
	return true
}

// warnedKinds remembers which warnings were logged. A misconfiguration is the
// same on every request, so saying so once is a warning and saying so a million
// times is an outage of its own.
type warnedKinds struct {
	mu   sync.Mutex
	seen map[string]bool
}

// first reports whether kind has not been warned of, and remembers it.
func (w *warnedKinds) first(kind string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.seen[kind] {
		return false
	}
	if w.seen == nil {
		w.seen = map[string]bool{}
	}
	w.seen[kind] = true
	return true
}
