// Package vpndetection is the official Go client library for the VPNDetection
// API: anonymity detection covering VPNs, residential proxies, Tor nodes,
// hosting servers, CDNs and relays.
//
// Start with New, WithAPIKey and Client.Lookup. Create a free key in the
// console at https://app.vpndetection.io: it answers the core answer on its
// organization's quota, with ip, is_vpn, the Tor and relay members, is_anycast,
// hostname, location to the country and asn without its type. Past the quota
// each lookup returns a quota_exceeded Error until the quota resets. A paid
// plan answers more fields. An answer whose cap_reached is true (none does
// today) is returned as a *CappedError, a quota_exceeded error whose Result is
// that answer. A batch needs a paid plan.
package vpndetection

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/vpndetection-io/sdk-go/v6/internal/api"
)

// DefaultBaseURL is the production API. Override it with WithBaseURL.
const DefaultBaseURL = "https://api.vpndetection.io"

const (
	defaultCacheSize   = 10_000
	defaultCacheTTL    = time.Hour
	defaultConcurrency = 8
	defaultRetries     = 2
	defaultTimeout     = 30 * time.Second
	retryBaseDelay     = 250 * time.Millisecond
	// The longest Retry-After waited out as given, 2^31 - 1 ms (about 24.8
	// days). A longer one is still a throttle, but it is the server's word, so
	// the wait falls back to the client's own backoff rather than holding the
	// call for years.
	maxRetryAfter = (1<<31 - 1) * time.Millisecond
	// batchMax is the most addresses POST /batch takes in one call; a larger
	// batch is sent in chunks of this size.
	batchMax = 1000
	// The longest body POST /batch reads, 3 MB: a longer one is refused whole,
	// with a 413.
	batchMaxBytes = 3 << 20
	// A batch's body before any entry is in it.
	batchEnvelope = len(`{"ips":[],"user_agents":{}}`)
)

// Client is a client for the VPNDetection API. It is safe for concurrent use.
//
// The cache is per instance and never global: two clients holding different API
// keys are on different plans and entitled to different fields, so a shared
// cache would serve one of them the other's shape.
type Client struct {
	// Database is the licensed dataset downloads, for keys that carry the
	// db.download scope.
	Database *DatabaseAPI
	// Oauth is the device sign-in, which hands a program one of a person's API
	// keys. Its requests never carry this client's key.
	Oauth *OauthAPI
	// Delivery sends each new database build to a webhook or to storage of
	// yours, for keys that carry the delivery.manage scope.
	Delivery *DeliveryAPI
	// Usage is your organization's requests and its usage alerts.
	Usage *UsageAPI
	// APIKeys makes a narrower API key, and rotates or revokes the client's own.
	APIKeys *APIKeysAPI
	// Billing is the plans on sale.
	Billing *BillingAPI

	api   *api.ClientWithResponses
	cache *answerCache
	// The addresses with a request in flight, shared by Lookup and LookupBatch.
	// Only a client that caches shares them: without a cache every lookup is
	// served, as WithoutCache promises.
	flights     flights
	concurrency int
	retries     int
}

// New builds a client for the production API. Pass WithAPIKey to authenticate.
func New(opts ...Option) (*Client, error) {
	cfg := config{
		baseURL:     DefaultBaseURL,
		cacheSize:   defaultCacheSize,
		cacheTTL:    defaultCacheTTL,
		concurrency: defaultConcurrency,
		retries:     defaultRetries,
		httpClient:  &http.Client{Timeout: defaultTimeout},
	}
	for _, opt := range opts {
		if err := opt(&cfg); err != nil {
			return nil, fmt.Errorf("vpndetection: %w", err)
		}
	}

	httpClient := redirectControlled(cfg.httpClient)
	apiOpts := []api.ClientOption{api.WithHTTPClient(timedDoer{client: httpClient})}
	if cfg.apiKey != "" {
		apiOpts = append(apiOpts, api.WithRequestEditorFn(bearer(cfg.apiKey)))
	}
	inner, err := api.NewClientWithResponses(cfg.baseURL, apiOpts...)
	if err != nil {
		return nil, fmt.Errorf("vpndetection: %w", err)
	}
	// The same transport without the key's request editor, which is client-wide.
	keyless, err := api.NewClientWithResponses(cfg.baseURL, apiOpts[0])
	if err != nil {
		return nil, fmt.Errorf("vpndetection: %w", err)
	}

	client := &Client{
		Database: &DatabaseAPI{api: inner, transfer: untimed(httpClient), retries: cfg.retries},
		Oauth: &OauthAPI{
			api: keyless, baseURL: withoutLogin(cfg.baseURL), retries: cfg.retries, sleep: sleep, now: time.Now,
		},
		Delivery:    &DeliveryAPI{api: inner, retries: cfg.retries, timeout: cfg.httpClient.Timeout},
		Usage:       &UsageAPI{api: inner, retries: cfg.retries},
		APIKeys:     &APIKeysAPI{api: inner},
		Billing:     &BillingAPI{api: inner, retries: cfg.retries},
		api:         inner,
		concurrency: cfg.concurrency,
		retries:     cfg.retries,
	}
	if !cfg.cacheOff {
		client.cache = newAnswerCache(cfg.cacheSize, cfg.cacheTTL)
	}
	return client, nil
}

// Lookup classifies one address.
//
// A bogon is answered locally and never reaches the network. Any other IPv4 or
// IPv6 address is served, then cached for this client. Treat the answer as read
// only: repeat lookups of one address hand back the same cached pointers.
//
// Text that is no IP address, such as a host name, a range or an address with
// its port, is a KindBadRequest *Error whose StatusCode is 0: nothing is sent.
//
// Calls that miss the cache while a request for their address is in flight, a
// batch's included, await that request rather than sending their own, and take
// its answer, sent under the options of the call that led it. The request runs
// detached from any one caller's context, so a caller giving up fails nobody
// else: it returns at once, and the answer is cached for the next. A request
// waiting out a Retry-After or a backoff is given up once no caller awaits it,
// and a batch's chunk not sent yet leaves out the addresses nobody awaits, so
// the next call for one sends its own.
//
// An IPv4-mapped address (::ffff:8.8.8.8) is the IPv4 address it carries:
// judged, sent and cached as that, so the answer names 8.8.8.8. Any other IPv6
// address is sent and cached as its RFC 5952 text, so 2A00:1450:0:0:0:0:0:1 and
// 2a00:1450::1 are one cache entry and one request. A zoned bogon
// (fe80::1%eth0) is answered under the text as passed.
//
// With UserAgent, the answer is cached and shared on the address and that
// agent together: apart from the address's plain answer and from another
// agent's. A bogon's answer carries no UserAgent verdict.
//
// A key past its organization's quota is refused with a 429 without
// Retry-After, a KindQuotaExceeded *Error that is never retried. An answer with
// CapReached true (none is today), fresh or cached, is returned as a
// *CappedError carrying it as Result, never retried. It unwraps to a
// KindQuotaExceeded *Error.
func (c *Client) Lookup(ctx context.Context, ip string, opts ...LookupOption) (*Result, error) {
	return raiseCapped(c.lookup(ctx, ip, opts))
}

func (c *Client) lookup(ctx context.Context, ip string, opts []LookupOption) (*Result, error) {
	call := c.callConfig()
	for _, opt := range opts {
		opt.applyLookup(&call)
	}
	if err := call.refused(); err != nil {
		return nil, err
	}
	ip = canonical(ip)
	if IsBogon(ip) {
		return bogonResult(ip), nil
	}
	// The address is a path of its own on the API, so other text reaches another
	// call, and "myip" answers for the caller.
	if _, err := netip.ParseAddr(ip); err != nil {
		return nil, &Error{Kind: KindBadRequest, Message: "not a valid IP address"}
	}
	key := answerKey{ip: ip, agent: call.agent}
	ctx = call.carry(ctx)
	if c.cache == nil {
		return c.serve(ctx, key, call.retries)
	}
	if hit, ok := c.cache.Get(key); ok {
		return &hit, nil
	}

	led, joined := c.flights.board([]answerKey{key})
	fl, leads := led[key]
	if leads {
		flyCtx, done, _ := c.flights.send(context.WithoutCancel(ctx), led, []answerKey{key})
		go func() {
			defer done()
			c.fly(flyCtx, key, fl, call.retries)
		}()
	} else {
		fl = joined[key]
	}
	select {
	case <-fl.done:
		return fl.answer()
	case <-ctx.Done():
		c.flights.leave(fl)
		return nil, errorFromTransport(ctx.Err())
	}
}

// fly sends one address's request and lands it. A request that landed between
// the caller's miss and its boarding cached its answer first, so it is found
// here rather than asked for again.
func (c *Client) fly(ctx context.Context, key answerKey, fl *flight, retries int) {
	if hit, ok := c.cache.Get(key); ok {
		c.flights.land(key, fl, &hit, nil)
		return
	}
	result, err := c.serve(ctx, key, retries)
	if err == nil {
		c.cache.Add(key, *result)
	}
	c.flights.land(key, fl, result, err)
}

func (c *Client) serve(ctx context.Context, key answerKey, retries int) (*Result, error) {
	params := &api.LookupIPParams{UserAgent: agentParam(key.agent)}
	return withRetry(ctx, retries, func() (*Result, error) {
		return decodeLookup(c.api.LookupIP(ctx, key.ip, params))
	})
}

// MyIP classifies the address this client is calling from.
//
// The answer is the one Lookup would give for that address, and it costs the
// same against your quota. The address is the one our edge observed, so a
// call made through a proxy or a VPN reports the exit it left through rather
// than the machine that made it - usually the point of asking.
//
// Deliberately NOT cached. The cache is keyed by address, and the whole question
// here is which address that is: a laptop that moves between networks would
// otherwise be told where it used to be.
//
// A capped answer is raised as Lookup raises it.
func (c *Client) MyIP(ctx context.Context, opts ...LookupOption) (*Result, error) {
	return raiseCapped(c.myIP(ctx, opts))
}

func (c *Client) myIP(ctx context.Context, opts []LookupOption) (*Result, error) {
	call := c.callConfig()
	for _, opt := range opts {
		opt.applyLookup(&call)
	}
	if err := call.refused(); err != nil {
		return nil, err
	}
	ctx = call.carry(ctx)
	params := &api.LookupMyIPParams{UserAgent: agentParam(call.agent)}
	return withRetry(ctx, call.retries, func() (*Result, error) {
		return decodeLookup(c.api.LookupMyIP(ctx, params))
	})
}

// LookupBatch classifies many addresses in as few requests as possible.
//
// Bogons are answered locally and cached answers are reused, and an address
// with a request already in flight, a Lookup's or another batch's, awaits that
// request; whatever is left goes to POST /batch in chunks of up to 1000
// addresses and 3 MB of body, so an over-long line never fails the others, with
// at most `concurrency` chunks in flight, and a Lookup arriving meanwhile awaits
// this batch's answer for its address. An entry too long to fit a body on its
// own is sent alone, and the API's 413 is its error. The answers are keyed by
// address rather than positional,
// so duplicates in the input collapse to a single entry and the caller never
// has to line two lists up. An address that fails carries its error as its
// value, so one bad entry cannot lose the rest of the answers: the API reports
// a per-entry failure with the status the single lookup would have answered,
// and a chunk that fails as a whole marks every address in it. POST /batch
// needs a paid plan: a free-plan key's request of two or more is a
// KindBadRequest (HTTP 402). A request of one address is answered as its lookup
// would be. The returned error is reserved for the batch as a
// whole failing: the context canceled, or a Concurrency below 1 or negative
// Retries, refused before any request.
//
// UserAgents sends each address's agent, and UserAgent one for every address
// UserAgents does not name. Each address's answer is cached and shared on the
// address and its agent together, as Lookup's is. An address is sent and cached
// as Lookup does, so one IPv6 address passed in several spellings is sent once
// and answered under each spelling as passed.
//
// An entry the API answers with a 429 is its own KindQuotaExceeded *Error, and
// one whose CapReached is true (none is today) is that address's error, as
// Lookup raises it: a *CappedError carrying the answer. The other entries still
// answer.
func (c *Client) LookupBatch(
	ctx context.Context, ips []string, opts ...BatchOption,
) (map[string]BatchResult, error) {
	call := c.callConfig()
	for _, opt := range opts {
		opt.applyBatch(&call)
	}
	// errgroup reads a limit of 0 as "admit nothing", which would wait forever.
	if call.concurrency < 1 {
		return nil, &Error{
			Kind: KindBadRequest, Message: fmt.Sprintf("concurrency must be at least 1, got %d", call.concurrency),
		}
	}
	if err := call.refused(); err != nil {
		return nil, err
	}
	ctx = call.carry(ctx)

	// An IPv4-mapped address is looked up as the IPv4 address it carries, and
	// any other IPv6 address as its RFC 5952 text, with the agent named for
	// the address as the caller passed it, once per pair, and its answer keyed
	// as the caller passed it.
	asked := dedupe(ips)
	keys := make([]answerKey, len(asked))
	for i, ip := range asked {
		keys[i] = answerKey{ip: canonical(ip), agent: call.agentFor(ip)}
	}
	parts := rounds(keys)
	if len(parts) == 0 {
		parts = [][]answerKey{nil}
	}
	results := make(map[answerKey]BatchResult, len(keys))
	var err error
	for _, part := range parts {
		var answers map[answerKey]BatchResult
		answers, err = c.lookupBatch(ctx, call, part)
		maps.Copy(results, answers)
		if err != nil {
			break
		}
	}
	out := make(map[string]BatchResult, len(asked))
	for i, ip := range asked {
		if answer, ok := results[keys[i]]; ok {
			answer.Result, answer.Err = raiseCapped(answer.Result, answer.Err)
			out[ip] = answer
		}
	}
	return out, err
}

// rounds splits a batch's pairs so that no round holds one address twice, once
// each pair is deduplicated: a request keys user_agents by address, so 8.8.8.8
// and ::ffff:8.8.8.8 passed with different agents take two. Almost every batch
// is one round.
func rounds(keys []answerKey) [][]answerKey {
	var parts [][]answerKey
	var held []map[string]bool
	seen := make(map[answerKey]bool, len(keys))
	for _, key := range keys {
		if seen[key] {
			continue
		}
		seen[key] = true
		i := 0
		for i < len(parts) && held[i][key.ip] {
			i++
		}
		if i == len(parts) {
			parts = append(parts, nil)
			held = append(held, map[string]bool{})
		}
		parts[i] = append(parts[i], key)
		held[i][key.ip] = true
	}
	return parts
}

// lookupBatch answers LookupBatch's pairs, each address already the form it is
// sent in and none twice.
func (c *Client) lookupBatch(
	ctx context.Context, call callConfig, unique []answerKey,
) (map[answerKey]BatchResult, error) {
	results := make(map[answerKey]BatchResult, len(unique))
	var pending []answerKey
	for _, key := range unique {
		if IsBogon(key.ip) {
			results[key] = BatchResult{Result: bogonResult(key.ip)}
			continue
		}
		if c.cache != nil {
			if hit, ok := c.cache.Get(key); ok {
				results[key] = BatchResult{Result: &hit}
				continue
			}
		}
		pending = append(pending, key)
	}
	if c.cache != nil {
		c.shareBatch(ctx, call, pending, results)
		if err := ctx.Err(); err != nil {
			return results, fmt.Errorf("vpndetection: batch: %w", err)
		}
		return results, nil
	}

	// One map of answers per chunk, written by index so the workers need no
	// lock, and merged afterwards.
	chunks := batchChunks(pending)
	answers := make([]map[answerKey]BatchResult, len(chunks))
	group := new(errgroup.Group)
	group.SetLimit(call.concurrency)
	for i, addrs := range chunks {
		group.Go(func() error {
			answers[i] = c.lookupChunk(ctx, addrs, call.retries)
			return nil
		})
	}
	// Every unit records its own outcome and returns nil, so this only waits.
	_ = group.Wait()
	for _, chunkAnswers := range answers {
		maps.Copy(results, chunkAnswers)
	}

	if err := ctx.Err(); err != nil {
		return results, fmt.Errorf("vpndetection: batch: %w", err)
	}
	return results, nil
}

// shareBatch answers a caching client's pending addresses through the board:
// each joins the request in flight for it, or this batch leads one. The chunks
// run detached from ctx, as a Lookup's request does, so a batch given up part
// way fails no Lookup that joined it; ctx ends only this call's wait, and an
// address still unanswered then carries that error. A chunk not sent by then
// carries only the addresses somebody else still awaits.
func (c *Client) shareBatch(
	ctx context.Context, call callConfig, pending []answerKey, results map[answerKey]BatchResult,
) {
	led, joined := c.flights.board(pending)
	var send []answerKey
	for _, key := range pending {
		fl, ok := led[key]
		if !ok {
			continue
		}
		// Landed since the cache was read, and cached before it landed.
		if hit, ok := c.cache.Get(key); ok {
			c.flights.land(key, fl, &hit, nil)
			continue
		}
		send = append(send, key)
	}

	detached := context.WithoutCancel(ctx)
	go func() {
		group := new(errgroup.Group)
		group.SetLimit(call.concurrency)
		for _, addrs := range batchChunks(send) {
			group.Go(func() error {
				sendCtx, done, awaited := c.flights.send(detached, led, addrs)
				defer done()
				if len(awaited) == 0 {
					return nil
				}
				for key, answer := range c.lookupChunk(sendCtx, awaited, call.retries) {
					c.flights.land(key, led[key], answer.Result, answer.Err)
				}
				return nil
			})
		}
		_ = group.Wait()
	}()

	// Left together, so no queued chunk is sent between one address and the next.
	var gaveUp []*flight
	for _, key := range pending {
		fl, ok := led[key]
		if !ok {
			fl = joined[key]
		}
		select {
		case <-fl.done:
			result, err := fl.answer()
			results[key] = BatchResult{Result: result, Err: err}
		case <-ctx.Done():
			gaveUp = append(gaveUp, fl)
			results[key] = BatchResult{Err: errorFromTransport(ctx.Err())}
		}
	}
	c.flights.leave(gaveUp...)
}

// lookupChunk sends one POST /batch and maps its answer back onto the
// addresses it was asked about. A chunk-level failure - the call refused, the
// transport failing, the retries exhausted - becomes every address's error,
// exactly as it would have been had each been looked up alone.
//
// user_agents goes only with a chunk where some address carries an agent,
// keyed by the address as ips sends it, and never as an empty map.
func (c *Client) lookupChunk(ctx context.Context, keys []answerKey, retries int) map[answerKey]BatchResult {
	out := make(map[answerKey]BatchResult, len(keys))
	request := api.BatchLookupRequest{Ips: make([]string, len(keys))}
	agents := make(map[string]string)
	for i, key := range keys {
		request.Ips[i] = key.ip
		if key.agent != "" {
			agents[key.ip] = key.agent
		}
	}
	if len(agents) > 0 {
		request.UserAgents = &agents
	}
	body, err := withRetry(ctx, retries, func() (*batchAnswer, error) {
		return decodeBatch(c.api.LookupBatch(ctx, request))
	})
	if err != nil {
		for _, key := range keys {
			out[key] = BatchResult{Err: err}
		}
		return out
	}
	for _, key := range keys {
		ip := key.ip
		if raw, ok := body.Results[ip]; ok {
			result, ok := lookupResult(raw)
			if !ok {
				out[key] = BatchResult{Err: unreadable(body.status, "the batch answer for this address was not a lookup answer")}
				continue
			}
			if c.cache != nil {
				c.cache.Add(key, *result)
			}
			out[key] = BatchResult{Result: result}
			continue
		}
		if raw, ok := body.Errors[ip]; ok {
			failed, ok := decodeComplete[api.BatchLookupError](raw, false)
			if !ok {
				out[key] = BatchResult{Err: unreadable(body.status, "the batch error for this address was not one")}
				continue
			}
			out[key] = BatchResult{Err: errorFromEntry(failed.Status, failed.Error)}
			continue
		}
		out[key] = BatchResult{Err: unreadable(body.status, "the batch answer did not include this address")}
	}
	return out
}

// A batch answer, its entries kept raw so each is read on its own: one entry
// the client cannot read is that address's error alone, where through v5.5.2
// it failed every address in the chunk as a network error.
type batchAnswer struct {
	Results map[string]json.RawMessage `json:"results"`
	Errors  map[string]json.RawMessage `json:"errors"`
	status  int
}

// Reads a chunk's answer as decodeAnswer reads any other, except that only its
// envelope must be whole: an answer holding neither map, or one that is not a
// map, is unreadable, retried like a 5xx and carrying its status.
func decodeBatch(res *http.Response, err error) (*batchAnswer, error) {
	if err != nil {
		return nil, errorFromTransport(err)
	}
	body, err := readBody(res)
	if err != nil {
		return nil, err
	}
	if res.StatusCode < 200 || res.StatusCode > 299 {
		return nil, errorFromResponse(res.StatusCode, res.Header, body)
	}
	answer := batchAnswer{status: res.StatusCode}
	if json.Unmarshal(body, &answer) != nil || (answer.Results == nil && answer.Errors == nil) {
		return nil, unreadable(res.StatusCode, "the response was not a batch answer")
	}
	return &answer, nil
}

// IsBogon reports whether an address is answered locally rather than served.
// Exposed here so the check is reachable from the client you already hold; the
// package-level IsBogon is the same function.
func (c *Client) IsBogon(ip string) bool {
	return IsBogon(ip)
}

// BatchResult is one address's outcome within a batch. Exactly one of Result
// and Err is set.
type BatchResult struct {
	Result *Result
	Err    error
}

// Option configures a Client.
type Option func(*config) error

// WithAPIKey authenticates as the key's organization. Create a free key in the
// console at https://app.vpndetection.io. Which fields a lookup answers with,
// and how many lookups the organization's quota covers, follow the key's plan.
//
// The key is trimmed, and blanks alone are no key. A control character left in
// it is refused, by New.
func WithAPIKey(key string) Option {
	return func(c *config) error {
		// Untrimmed, a key of blanks went out as "Bearer" and a padded one
		// padded, and net/http refuses a CR, LF, NUL or DEL in a header, so
		// every call failed as a retried network error with nothing sent, while
		// a tab inside the key went out on the wire (v5.5.2, measured 2026-10-16).
		key = strings.TrimSpace(key)
		if strings.ContainsFunc(key, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
			return errors.New("the API key holds a control character")
		}
		c.apiKey = key
		return nil
	}
}

// WithBaseURL points the client at a different deployment of the API.
//
// A user and password in it (https://user:password@host) are sent as Basic
// auth on a request that carries no API key, and are left out of errors and of
// AuthorizationURL.
func WithBaseURL(rawURL string) Option {
	return func(c *config) error {
		parsed, err := url.Parse(rawURL)
		// Neither the URL nor what the parser says of it, which quotes parts of
		// it, is repeated: a password can show in either, with or without an @.
		// An @ past the host is what an unencoded /, ? or # in one leaves: the
		// host ends there, and requests would go to the user name.
		if err != nil || parsed.Scheme == "" || parsed.Host == "" ||
			strings.Contains(parsed.EscapedPath()+parsed.RawQuery+parsed.EscapedFragment(), "@") {
			return errors.New("the base url needs a scheme, a host, a port that is a number and no bare @ " +
				"after the host: percent-encode any /, ? or # in a password, leaving the @ before the host as " +
				"it is, and write an @ in a path as %40 (the url is not repeated, since it may hold a password)")
		}
		// Every path appended starts with a slash, and a second one is another
		// path, which the API answers with a redirect this client never follows.
		c.baseURL = strings.TrimRight(rawURL, "/")
		return nil
	}
}

// WithCache sizes the per-client answer cache. Defaults are 10000 addresses and
// a one hour TTL. An answer whose CapReached is true (none is today) stays a
// minute at most, and raises again on every hit. A TTL under 100ns is refused by
// New: a bare number such as 60 is 60ns, so write it as 60*time.Second.
func WithCache(size int, ttl time.Duration) Option {
	return func(c *config) error {
		if size < 1 {
			return fmt.Errorf("cache size must be at least 1, got %d", size)
		}
		if ttl < minCacheTTL {
			return fmt.Errorf("cache ttl must be at least %s, got %s", minCacheTTL, ttl)
		}
		c.cacheSize, c.cacheTTL, c.cacheOff = size, ttl, false
		return nil
	}
}

// WithoutCache turns caching off, so every lookup of a non-bogon address is
// served.
func WithoutCache() Option {
	return func(c *config) error {
		c.cacheOff = true
		return nil
	}
}

// WithConcurrency sets how many batch requests - chunks of up to 1000
// addresses and 3 MB - a batch keeps in flight. Default 8.
func WithConcurrency(n int) Option {
	return func(c *config) error {
		if n < 1 {
			return fmt.Errorf("concurrency must be at least 1, got %d", n)
		}
		c.concurrency = n
		return nil
	}
}

// WithRetries sets how many further attempts a transient failure gets.
// Default 2.
func WithRetries(n int) Option {
	return func(c *config) error {
		if n < 0 {
			return fmt.Errorf("retries cannot be negative, got %d", n)
		}
		c.retries = n
		return nil
	}
}

// WithHTTPClient supplies the HTTP client to send with, for a custom transport,
// proxy or timeout. Without it the SDK uses a client with a 30 second timeout.
//
// The client is copied rather than mutated, and the copy adds a CheckRedirect
// that defers to yours (see Database.DownloadURL). A dataset transfer runs on a
// second copy with Timeout cleared, and is bounded by its context instead.
//
// Every request reaches your transport already carrying User-Agent
// vpndetection-go/<version>, so a program built on the SDK can put its own name
// first there.
func WithHTTPClient(client *http.Client) Option {
	return func(c *config) error {
		if client == nil {
			return errors.New("http client cannot be nil")
		}
		c.httpClient = client
		return nil
	}
}

// LookupOption overrides a client default for one call: Lookup, MyIP,
// MyEntitlement or a batch, since every LookupOption works on a batch too.
type LookupOption interface {
	BatchOption
	applyLookup(*callConfig)
}

// BatchOption overrides a client default for one batch. Options that only mean
// something for a batch are BatchOption alone, so passing one to Lookup does
// not compile rather than being accepted and ignored.
type BatchOption interface {
	applyBatch(*callConfig)
}

// Retries overrides the client's retry count for this call. A negative count is
// refused with a bad_request *Error before anything answers the call, a bogon
// or a cached address included.
func Retries(n int) LookupOption {
	return retriesOption(n)
}

// Concurrency overrides the client's in-flight limit for this batch - how many
// chunks of up to 1000 addresses and 3 MB are sent at once - so one large batch
// does not need a second client to widen it.
func Concurrency(n int) BatchOption {
	return concurrencyOption(n)
}

// Timeout overrides the HTTP client's Timeout for this call: 30 seconds unless
// WithHTTPClient supplied another. It replaces that bound rather than capping
// it, and like it bounds each ATTEMPT, so a retried call can take longer in
// total and ctx is what bounds the whole call. On a batch it bounds each
// chunk's request. Zero or less leaves an attempt unbounded, as on http.Client.
func Timeout(d time.Duration) LookupOption {
	return timeoutOption(d)
}

// UserAgent sends the User-Agent header of the request you are deciding on with
// this call. On a plan that answers it, the answer then carries
// UserAgent: the agent it names, and whether this address bears that out. A
// free key's answer never carries one. An empty agent is none; a long one is
// sent whole, and the API reads its first 1024 characters. It travels in the
// URL, so cut one a visitor wrote to that length yourself: a very long one
// fails the call.
//
// On a batch it is every address's agent, except one UserAgents names.
// MyEntitlement refuses one with a bad_request *Error.
func UserAgent(agent string) LookupOption {
	return userAgentOption(agent)
}

// UserAgents sends each address's user agent with this batch, keyed by the
// address as you pass it to LookupBatch. An empty agent is none, and an
// address it does not name takes UserAgent's, if any.
func UserAgents(agents map[string]string) BatchOption {
	return userAgentsOption(agents)
}

type config struct {
	apiKey      string
	baseURL     string
	cacheSize   int
	cacheTTL    time.Duration
	cacheOff    bool
	concurrency int
	retries     int
	httpClient  *http.Client
}

type callConfig struct {
	retries     int
	concurrency int
	// agent is the user agent sent with the call, empty for none; on a batch,
	// every address's that agents does not name.
	agent  string
	agents map[string]string
	// timeout is meaningful only when timed is set; otherwise the HTTP client's
	// own Timeout applies.
	timeout time.Duration
	timed   bool
}

// refused is the bad_request a per-call option earns, as WithRetries refuses a
// negative count where it is set. Through v5.10.1 Retries(-1) was read as none,
// and a bogon, a cached address or a bogon-only batch answered it.
func (c callConfig) refused() error {
	if c.retries < 0 {
		return &Error{Kind: KindBadRequest, Message: fmt.Sprintf("retries cannot be negative, got %d", c.retries)}
	}
	return nil
}

// agentFor is the user agent a batch sends with ip, as the caller passed it.
func (c callConfig) agentFor(ip string) string {
	if agent := c.agents[ip]; agent != "" {
		return agent
	}
	return c.agent
}

// agentParam is the user_agent query parameter, absent for no agent: the API
// reads user_agent= as none too, but a request without it is the plain one.
func agentParam(agent string) *string {
	if agent == "" {
		return nil
	}
	return &agent
}

func (c *Client) callConfig() callConfig {
	return callConfig{retries: c.retries, concurrency: c.concurrency}
}

// carry puts a per-call timeout on the context, which is the only thing that
// reaches timedDoer through the generated client.
func (c callConfig) carry(ctx context.Context) context.Context {
	if !c.timed {
		return ctx
	}
	return context.WithValue(ctx, timeoutKey{}, c.timeout)
}

type retriesOption int

func (o retriesOption) applyLookup(c *callConfig) { c.retries = int(o) }
func (o retriesOption) applyBatch(c *callConfig)  { c.retries = int(o) }

type concurrencyOption int

func (o concurrencyOption) applyBatch(c *callConfig) { c.concurrency = int(o) }

type timeoutOption time.Duration

func (o timeoutOption) applyLookup(c *callConfig) { c.timeout, c.timed = time.Duration(o), true }
func (o timeoutOption) applyBatch(c *callConfig)  { c.timeout, c.timed = time.Duration(o), true }

type userAgentOption string

func (o userAgentOption) applyLookup(c *callConfig) { c.agent = string(o) }
func (o userAgentOption) applyBatch(c *callConfig)  { c.agent = string(o) }

type userAgentsOption map[string]string

func (o userAgentsOption) applyBatch(c *callConfig) { c.agents = o }

type timeoutKey struct{}

// timedDoer sends every API request, naming this SDK on it, and swaps a per-call
// Timeout in for the client's own. The client-level bound IS http.Client.Timeout,
// so the override sets that field on a copy: the same per-attempt meaning, the
// same coverage of the body, the same error.
type timedDoer struct {
	client *http.Client
}

func (t timedDoer) Do(req *http.Request) (*http.Response, error) {
	req.Header.Set("User-Agent", userAgent())
	sendLogin(req)
	timeout, ok := req.Context().Value(timeoutKey{}).(time.Duration)
	if !ok {
		return t.client.Do(req)
	}
	timed := *t.client
	timed.Timeout = timeout
	return timed.Do(req)
}

// A login in the base URL is sent as net/http would send it, as Basic auth
// unless the key's header is there, and leaves the request's URL, so that no
// error naming the request holds it: net/http's own keeps the user name, which
// may be a token.
func sendLogin(req *http.Request) {
	login := req.URL.User
	if login == nil {
		return
	}
	if req.Header.Get("Authorization") == "" {
		password, _ := login.Password()
		req.SetBasicAuth(login.Username(), password)
	}
	req.URL.User = nil
}

// withoutLogin is a base URL without the user and password it holds, for what
// is handed to a person: a link for their browser, or a printed client.
func withoutLogin(baseURL string) string {
	parsed, err := url.Parse(baseURL)
	if err != nil || parsed.User == nil {
		return baseURL
	}
	parsed.User = nil
	return parsed.String()
}

func bearer(key string) api.RequestEditorFn {
	return func(_ context.Context, req *http.Request) error {
		req.Header.Set("Authorization", "Bearer "+key)
		return nil
	}
}

// Database.DownloadURL wants the 302 itself rather than what it points at, and
// following that redirect would stream a multi-gigabyte dataset into memory.
// Suppressing it per request through the context keeps a caller's own
// CheckRedirect in force everywhere else.
type noRedirectKey struct{}

func withoutRedirects(ctx context.Context) context.Context {
	return context.WithValue(ctx, noRedirectKey{}, true)
}

func redirectControlled(client *http.Client) *http.Client {
	controlled := *client
	inner := client.CheckRedirect
	controlled.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.Context().Value(noRedirectKey{}) != nil {
			return http.ErrUseLastResponse
		}
		// net/http follows a 301, 302 or 303 of a write as a GET with no body,
		// whose 200 would pass for a write that never happened.
		if req.Method != via[0].Method {
			return http.ErrUseLastResponse
		}
		// The key, or a base URL's login, goes to no other origin: net/http
		// copies its header to a subdomain, another port or plain http. Nor does
		// a write, which net/http sends again on a 307 or 308, an OAuth form's
		// tokens and codes with it: that server's answer would pass for the
		// API's, so the redirect is not followed.
		if !sameOrigin(via[0].URL, req.URL) {
			req.Header.Del("Authorization")
			if req.Method != http.MethodGet {
				return http.ErrUseLastResponse
			}
		}
		if inner != nil {
			return inner(req, via)
		}
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		return nil
	}
	return &controlled
}

// sameOrigin reports whether a redirect stays with the server it left: the same
// host and port, letter case and a port written out aside, and never from https
// to anything else. A move from http to https on their own ports is one too.
func sameOrigin(from, to *url.URL) bool {
	if !strings.EqualFold(from.Hostname(), to.Hostname()) || from.Scheme == "https" && to.Scheme != "https" {
		return false
	}
	left, right := portOf(from), portOf(to)
	return left == right || from.Scheme == "http" && to.Scheme == "https" && left == "80" && right == "443"
}

func portOf(u *url.URL) string {
	if port := u.Port(); port != "" {
		return port
	}
	if u.Scheme == "https" {
		return "443"
	}
	return "80"
}

// A dataset transfer runs on the same transport but no whole-request Timeout,
// since one that bounds a lookup sensibly would kill a gigabyte download part
// way through. Its deadline is the context the caller passed.
func untimed(client *http.Client) *http.Client {
	transfer := *client
	transfer.Timeout = 0
	return &transfer
}

// Backs off exponentially, except that a server-supplied Retry-After wins over
// the schedule. A 429 WITHOUT that header is a spent quota rather than a
// throttle and is not retried at all, which Error.Retryable decides. Nor is a
// TOO_SOON, or a refusal dated by its body, whose wait can be an hour.
func withRetry[T any](ctx context.Context, retries int, attempt func() (T, error)) (T, error) {
	var zero T
	delay := retryBaseDelay
	for remaining := retries; ; remaining-- {
		value, err := attempt()
		if err == nil {
			return value, nil
		}
		var apiErr *Error
		if remaining <= 0 || !errors.As(err, &apiErr) || !apiErr.Retryable() || apiErr.handBack {
			return zero, err
		}
		wait := delay
		if apiErr.RetryAfter > 0 && apiErr.RetryAfter <= maxRetryAfter {
			wait = apiErr.RetryAfter
		}
		if err := sleep(ctx, wait); err != nil {
			return zero, errorFromTransport(err)
		}
		delay *= 2
	}
}

func sleep(ctx context.Context, d time.Duration) error {
	if s, ok := ctx.Value(senderKey{}).(*sender); ok {
		defer s.rest()()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func dedupe(ips []string) []string {
	seen := make(map[string]struct{}, len(ips))
	unique := make([]string, 0, len(ips))
	for _, ip := range ips {
		if _, ok := seen[ip]; ok {
			continue
		}
		seen[ip] = struct{}{}
		unique = append(unique, ip)
	}
	return unique
}

// batchChunks splits a batch's pairs, in order, into the requests they are sent
// in: each of at most batchMax addresses and a body of at most batchMaxBytes. A
// pair too long on its own goes alone. Measured one pair at a time, so sizing
// never builds a body of everything passed.
func batchChunks(keys []answerKey) [][]answerKey {
	var chunks [][]answerKey
	start, size := 0, batchEnvelope
	for i, key := range keys {
		// The address and a comma in ips, and it again beside its agent in
		// user_agents.
		entry := jsonSize(key.ip) + 1
		if key.agent != "" {
			entry += jsonSize(key.ip) + jsonSize(key.agent) + 2
		}
		if i > start && (i-start == batchMax || size+entry > batchMaxBytes) {
			chunks = append(chunks, keys[start:i])
			start, size = i, batchEnvelope
		}
		size += entry
	}
	if start < len(keys) {
		chunks = append(chunks, keys[start:])
	}
	return chunks
}

// jsonSize is the bytes text takes in a body, escaped as json.Marshal does it
// there. Text longer than any body is not encoded, since it goes alone whatever
// it comes to.
func jsonSize(text string) int {
	if len(text) > batchMaxBytes {
		return len(text)
	}
	// A string always encodes.
	encoded, _ := json.Marshal(text)
	return len(encoded)
}
