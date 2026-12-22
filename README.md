# [<img src="https://s3.vpndetection.io/vpndetection-public/brand/mark.svg" alt="VPNDetection" height="28"/>](https://vpndetection.io/?utm_source=readme&utm_medium=referral&utm_campaign=sdk-go) VPNDetection Go Client Library

[![Go Reference](https://pkg.go.dev/badge/github.com/vpndetection-io/sdk-go/v6.svg)](https://pkg.go.dev/github.com/vpndetection-io/sdk-go/v6)
[![license](https://img.shields.io/github/license/vpndetection-io/sdk-go)](LICENSE)

The official Go client library for the [VPNDetection](https://vpndetection.io/?utm_source=readme&utm_medium=referral&utm_campaign=sdk-go) API.

It tells you whether an IP address is a VPN, residential proxy, Tor node, relay or hosting server.

## Getting Started

```bash
go get github.com/vpndetection-io/sdk-go/v6
```

Requires Go 1.26 or newer. The module path ends in `sdk-go`, but the package it declares is `vpndetection`:

```go
import vpndetection "github.com/vpndetection-io/sdk-go/v6"
```

## Usage

**Start with a free API key**, no card needed: create one in the [console](https://app.vpndetection.io/?utm_source=readme&utm_medium=referral&utm_campaign=sdk-go) and pass it in. A free key returns the core fields on its organization's quota: `ip`, `is_vpn`, Tor and relay detection, `is_anycast`, `hostname` (the reverse DNS name), country-level `location` and `asn` with the AS's country and RPKI status. Past the quota, each lookup returns a `quota_exceeded` error until the quota resets ([below](#a-capped-answer)). A paid plan answers more fields, at the volume you need ([pricing](https://vpndetection.io/pricing?utm_source=readme&utm_medium=referral&utm_campaign=sdk-go)).

```go
client, err := vpndetection.New(vpndetection.WithAPIKey(os.Getenv("VPNDETECTION_API_KEY")))
if err != nil {
    log.Fatal(err)
}

result, err := client.Lookup(ctx, "45.83.91.1")
if err != nil {
    log.Fatal(err)
}
fmt.Println(vpndetection.BoolValue(result.IsVpn)) // true
if loc := result.Location; loc != nil {
    fmt.Println(loc.Country)            // the ISO 3166 country code
}
if asn := result.Asn; asn != nil {
    fmt.Println(asn.Name)               // who runs the announcing network
}
```

### On a paid plan

A paid plan answers more fields, each plan its own set ([pricing](https://vpndetection.io/pricing?utm_source=readme&utm_medium=referral&utm_campaign=sdk-go)): `is_hosting`, `is_cdn` and the five proxy flags as well (`is_resproxy`, `is_dcproxy`, `is_mobproxy`, `is_ispproxy` and `is_pubproxy`; the ISP proxies, `is_ispproxy` and its `ispproxy` detail, are proxy servers in datacenters on address space an internet service provider registers or announces), and the provider (its ID and its name), confidence and last-seen detail behind each flag; `is_carrier`, `is_satellite`, `is_ssh`, `is_smtp`, `is_web`, `is_dns_resolver` and `is_bittorrent`, with the detail behind each (`web` is a list, one row per web service seen); `is_bot` (whether a bot such as a crawler uses the address) and `bot` (whose bot it is and whether its operator vouches for the address); the AS's `type`; the `company` using the address and its `abuse` contact; and `location` down to the city, postal code and coordinates. A lookup returns `quota_exceeded` once a paid key's organization has spent its quota with overage off, or reached its overage cap ([a capped answer](#a-capped-answer)). A field your plan does not answer is absent from the answer.

```go
result, err := client.Lookup(ctx, "45.83.91.1")
fmt.Println(vpndetection.BoolValue(result.IsVpn))      // true
fmt.Println(vpndetection.BoolValue(result.IsHosting))  // true, on a plan that answers it

if vpn := result.Vpn; vpn != nil && vpn.Provider != nil {
    fmt.Println(*vpn.Provider)          // nordvpn, on a plan that answers it
}
if company := result.Company; company != nil {
    fmt.Println(company.Name)           // who uses the address, on a plan that answers it
}
if bot := result.Bot; bot != nil && bot.ProviderName != nil {
    fmt.Println(*bot.ProviderName)      // Google, for a crawler's address, on a plan that answers it
}
```

### Your own address

```go
result, err := client.MyIP(ctx)
fmt.Println(result.IP)   // the address we saw this call come from
```

Same answer `Lookup` would give for that address, and the same cost against your organization's quota. It is deliberately not cached: which address you are is the whole question, and a machine that moves between networks would otherwise be told where it used to be.

### Your plan and usage

```go
acct, err := client.MyEntitlement(ctx)
fmt.Println(acct.Plan.Name)        // the plan's name, what to show
fmt.Println(acct.Plan.Key)         // the plan's key, what to compare against
fmt.Println(acct.Usage.Requests)   // 580
fmt.Println(acct.Usage.WindowEnd)  // when the quota resets
```

Usage counts against your organization's quota, from `WindowStart` to `WindowEnd`: the same number a lookup is gated on. `HardLimit` is where answers stop (on the free plan, the quota); nil means never, the normal state of a paid plan with no overage cap, which is not the same as zero.

Show `Plan.Name` and compare against `Plan.Key`: a plan's name can change, and its key never does. A value the API adds later to a plan's `Tier`, a database's `Standing` or `LicenseType`, a format or a download's `Outcome` comes back as the string it served, so check for the values you know rather than assuming the list is complete.

### Batch lookup

Look up many addresses at once. Bogons and cached answers are handled locally, and everything else goes to the batch endpoint in chunks of up to 1000 addresses, in parallel. The batch endpoint needs a paid plan:

```go
results, err := client.LookupBatch(ctx, []string{"45.83.91.1", "8.8.8.8", "1.1.1.1"})

for ip, result := range results {
    if result.Err != nil {
        fmt.Printf("%s: %v\n", ip, result.Err)
        continue
    }
    fmt.Printf("%s: %v\n", ip, vpndetection.BoolValue(result.Result.IsVpn))
}
```

Results are keyed by address, so duplicates in your list collapse into a single entry and one address failing never loses the rest: it carries its error as its value, with the status the API would have given that address on its own. An address the API answers with a `429` carries its own `quota_exceeded`, and the rest of the batch is answered; a `429` for a whole request marks every address in it the same way. An answer whose `CapReached` is true (none is today) is that address's `*vpndetection.CappedError`, with the answer as its `Result`.

Pass as many addresses as you like; splitting them into chunks is the library's job. How many chunks are in flight at once, how many times a failed chunk is retried, and how long each attempt may take are configurable per call:

```go
results, err := client.LookupBatch(ctx, manyIPs,
    vpndetection.Concurrency(4), vpndetection.Retries(4), vpndetection.Timeout(10*time.Second))
```

`Retries` and `Timeout` work on `Lookup`, `MyIP` and `MyEntitlement` too. The timeout bounds each attempt rather than the whole call, and defaults to the HTTP client's: 30 seconds unless `WithHTTPClient` supplied another.

Every request names the SDK in its `User-Agent`, `vpndetection-go/<version>`, object storage's included. A program built on the SDK can put its own name first in the transport it passes to `WithHTTPClient`, which sees that header already set.

### A visitor's user agent

Pass the `User-Agent` of the request you are deciding on, and on a plan that answers it, the answer says whose bot it names and whether this address bears that out, so a real crawler can be told from one forging its agent:

```go
result, err := client.Lookup(ctx, ip, vpndetection.UserAgent(r.UserAgent()))
if result.UserAgent != nil && result.UserAgent.Verdict == vpndetection.VerdictVerified {
    // Googlebot, from one of Google's own addresses.
}

results, err := client.LookupBatch(ctx, ips, vpndetection.UserAgents(map[string]string{
    "66.249.66.1": "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
}))
```

The verdict is `VerdictVerified`, `VerdictSpoofed`, `VerdictUnverifiable` or `VerdictNotBot`. `UserAgent` works on `MyIP` too, and on a batch it is every address's agent except one `UserAgents` names. An empty agent sends none, and `UserAgent` is nil on a free key's answers and for a private or reserved address. An answer for an address and an agent is cached apart from that address's plain answer.

### Caching

Answers are cached by default, so repeat lookups of the same address are free:

```go
client, err := vpndetection.New(vpndetection.WithAPIKey(os.Getenv("VPNDETECTION_API_KEY")))

result, err := client.Lookup(ctx, "45.83.91.1")
fmt.Println(vpndetection.BoolValue(result.IsVpn))    // true, API request

result2, err := client.Lookup(ctx, "45.83.91.1")
fmt.Println(vpndetection.BoolValue(result2.IsVpn))   // true, no API request, result was cached
```

An answer whose `CapReached` is true (none is today) is cached for a minute at most, whatever the TTL, and raises `quota_exceeded` again on every hit, so a busy address costs one request a minute. You can change the default cache variables (max size, TTL, etc) on initialization, or even disable it:

```go
key := vpndetection.WithAPIKey(os.Getenv("VPNDETECTION_API_KEY"))

client, err := vpndetection.New(key, vpndetection.WithCache(50_000, 6*time.Hour))
clientNoCache, err := vpndetection.New(key, vpndetection.WithoutCache())
```

### Private and reserved addresses

Private, loopback, link-local, documentation and multicast addresses (and their IPv6 equivalents, including the 6to4 and Teredo ranges) can never be VPN or proxy infrastructure. The library answers them locally, so they cost no request and no quota:

```go
result, err := client.Lookup(ctx, "192.168.1.1")
result.IsBogon   // true, this answer was computed rather than served
*result.IsVpn    // false
```

A zone names one of your own network interfaces, so a zoned IPv6 address (`fe80::1%eth0`) is judged without it, and a private one is answered under the text you passed.

Because the answer is computed rather than served, it always carries every field, whatever plan you are on. Do not read your plan's shape off a private address.

The check is available on the client, which is handy when your inputs are addresses anyway:

```go
client.IsBogon("10.0.0.1")   // true
client.IsBogon("8.8.8.8")    // false
```

It is also callable on its own, if you want it without a client:

```go
vpndetection.IsBogon("10.0.0.1")   // true
```

### Errors

Failures return a `*vpndetection.Error` carrying a `Kind` and a `Retryable` flag:

```go
result, err := client.Lookup(ctx, "1.1.1.1")
var apiErr *vpndetection.Error
if errors.As(err, &apiErr) {
    fmt.Println(apiErr.Kind, apiErr.Retryable())
}
```

`Kind` is one of `bad_request`, `unauthorized`, `forbidden`, `rate_limited`, `quota_exceeded`, `server_error` or `network`.

Note that `rate_limited` and `quota_exceeded` both arrive as HTTP 429 and are not the same thing. A rate limit is when the API faces extreme traffic bursts and so retrying later works; but a spent quota lasts until the quota resets (or, on a paid plan, until overage is turned on or its cap raised). The library retries rate limits for you, but not if your quota is exceeded.

### A capped answer

A key whose organization has spent its quota, or a paid key past its overage cap, is refused with a `429` and no `Retry-After`. `Lookup` returns it as a `*vpndetection.Error` of kind `quota_exceeded`, never retried, and it lasts until the quota resets:

```go
result, err := client.Lookup(ctx, "45.83.91.1")
var apiErr *vpndetection.Error
if errors.As(err, &apiErr) && apiErr.Kind == vpndetection.KindQuotaExceeded {
    // The quota is spent: every lookup fails this way until it resets.
}
```

If an answer ever carries `CapReached` true (none does today), an integration reading it would run on without the fields it was built on. So every such answer is returned as a `*vpndetection.CappedError`, never retried, whose `Result` is the answer, so a catch still has it. It unwraps to a `*vpndetection.Error` of kind `quota_exceeded`, `Retryable()` false, `StatusCode` 200, with the same answer as `Error.Result`, so `errors.As` into either one finds it. No option turns it off. It applies to `Lookup`, `MyIP` and each `LookupBatch` entry, fresh or cached; a batch entry's value is that error, as a failing address's is, and the batch returns. A private address never raises it. A `quota_exceeded` from a 429 is a bare `*vpndetection.Error` with no answer.

```go
results, err := client.LookupBatch(ctx, ips)
for ip, entry := range results {
    var capped *vpndetection.CappedError
    if errors.As(entry.Err, &capped) {
        fmt.Println(ip, "capped:", capped.Result.IP)
    }
}
```

### Database downloads

If your key carries the `db.download` scope, the licensed databases are available through `client.Database`. `DownloadFile` fetches one to a path, streaming it straight to disk so that nothing bigger than a chunk is ever held in memory:

```go
databases, err := client.Database.List(ctx)

written, err := client.Database.DownloadFile(ctx,
    "vpn_ip_extended_v1", vpndetection.FormatMMDB, "./vpn_ip_extended_v1.mmdb")
fmt.Printf("%d bytes\n", written)
```

Or stream it into a writer of your own, take the time-limited link and run the transfer yourself, or take a small database as bytes:

```go
written, err := client.Database.Download(ctx, "vpn_ip_extended_v1", vpndetection.FormatMMDB, w)
url, err := client.Database.DownloadURL(ctx, "vpn_ip_extended_v1", vpndetection.FormatMMDB)
raw, err := client.Database.DownloadBytes(ctx, "cdn_ip_v1", vpndetection.FormatCSVGZ)
```

`DownloadBytes` holds the whole file in memory, and the catalog runs from `cdn_ip_v1` at 10 KB to `resproxy_ip_90d_v1` at 1.79 GB, so use `DownloadFile` for anything you have not measured.

From v5.11.1, `client.Database.AtBuild(build)` has the same four calls for the build a `database.updated` webhook names, so the file is the one whose `sha256` the webhook carries rather than whatever is live by the time you ask. `client.Database`'s own fetch the live build. A build is kept 7 days, and one pruned since is a `bad_request` with status 410:

```go
// dataset and build from a database.updated webhook's data
written, err := client.Database.AtBuild(build).DownloadFile(ctx,
    dataset, vpndetection.FormatMMDB, "./"+dataset+".mmdb")
```

`Format` is a defined string type, so `Format("zip")` compiles. Anything the API does not publish is refused before the request leaves, as a `bad_request` naming what is allowed; `Valid` is the same check for a format you take from a flag or a config file:

```go
if !vpndetection.Format(fromFlag).Valid() {
    // csvgz or mmdb
}
```

### Sign in with OAuth (device flow)

A program running on the person's own machine can let them sign in with a browser and pick one of their API keys, instead of asking them to paste it:

```go
client, err := vpndetection.New(vpndetection.WithAPIKey(os.Getenv("VPNDETECTION_API_KEY")))
device, err := client.Oauth.DeviceAuthorization(ctx, "your-client-id",
    vpndetection.DeviceAuthorizationOptions{Scope: "account.read apikeys.read apikeys.reveal"})
fmt.Printf("Open %s and enter %s\n", device.VerificationURI, device.UserCode)

token, err := client.Oauth.PollDeviceToken(ctx, "your-client-id", device)
if token.Apikey == nil {
    log.Fatal("no API key came back: none was picked, or it cannot be revealed")
}
keyed, err := vpndetection.New(vpndetection.WithAPIKey(*token.Apikey))
```

A denied sign-in satisfies `errors.Is(err, vpndetection.ErrOauthAccessDenied)` and a code that ran out `errors.Is(err, vpndetection.ErrOauthExpiredToken)`. `client.Oauth.Revoke(ctx, "your-client-id", *token.RefreshToken)` signs the machine out again. Only a client we registered, such as our CLI, can use the device flow: an app of your own signs people in with the authorization code flow below.

### Sign in with OAuth (authorization code)

An app that can take a browser redirect signs the person in there instead, with a PKCE pair made for that one sign-in:

```go
client, err := vpndetection.New(vpndetection.WithAPIKey(os.Getenv("VPNDETECTION_API_KEY")))
redirectURI := "http://127.0.0.1:8765/callback"
pkce := client.Oauth.CreatePkce()

authURL, err := client.Oauth.AuthorizationURL("your-client-id", redirectURI, pkce.Challenge,
    vpndetection.AuthorizationURLOptions{Scope: "apikeys.use", State: "your-state"})
// Open authURL in the browser. Its redirect to redirectURI carries code and state.
token, err := client.Oauth.ExchangeAuthorizationCode(ctx, "your-client-id", code, pkce.Verifier, redirectURI)
```

Check that `state` came back as you sent it before you exchange `code`, which works once. The client ID can also be the https URL of a client metadata document your app serves, and such an app is never handed a key, so `token.Apikey` stays nil.

### Register a client

An app with no client ID, and no client metadata document to use as one, registers itself, then signs in with the `ClientID` it gets back as the client ID for `AuthorizationURL` and `ExchangeAuthorizationCode`:

```go
client, err := vpndetection.New(vpndetection.WithAPIKey(os.Getenv("VPNDETECTION_API_KEY")))
registration, err := client.Oauth.Register(ctx, []string{"http://127.0.0.1:8765/callback"},
    vpndetection.RegisterOptions{ClientName: "Your App"})
```

Each redirect URI must be https on a public host name, or http on a loopback address, which then matches any port. Nothing is kept until a person approves the client, so an app with no client ID saved can simply register again.

### Absent is not false

Every field beyond `IP` is a pointer, because your key decides which of them the API sends, and so is each paid field inside a shared object, such as `Location.City`. A free key's answer leaves out `IsBot`, `IsHosting`, `IsCdn`, the five proxy flags and the carrier, satellite, SSH, SMTP, web, DNS resolver and BitTorrent flags, of the detail behind each flag it answers only Tor's and relay's, and it leaves out `Company`, `Abuse`, the finer `Location` members and the AS's `Type`. `CapReached` is false on every answer today. A `nil` pointer means "not in this answer", not "checked, and no".

`IsVpn` and `Asn.Type` are pointers too, so an answer that leaves either out never reads as "not a VPN" or as an empty AS type: both are `nil` where the answer leaves them out. The `middleware` package reports a condition on either as a plan gap and it never matches.

```go
vpndetection.BoolValue(result.IsHosting)  // when you only want the flag
result.IsHosting == nil                   // on a free key: not in your plan
vpndetection.BoolValue(result.IsVpn)      // false for an absent is_vpn too: check result.IsVpn == nil
vpndetection.BoolValue(result.CapReached) // true only on a capped answer, which Lookup raises (none is today)
```

## Other Libraries

There are official VPNDetection client libraries available for many languages including PHP, Python, Go, Java, Ruby, and many popular frameworks such as Django, Rails, and Laravel. See our GitHub at https://github.com/vpndetection-io for more.

## About VPNDetection

VPN Detection API: Accurate anonymity detection identifying VPNs, residential proxies, hosting servers, Tor nodes, CDNs, relays and more.

[<picture><source media="(prefers-color-scheme: dark)" srcset="https://s3.vpndetection.io/vpndetection-public/brand/logo-dark.svg"><img src="https://s3.vpndetection.io/vpndetection-public/brand/logo.svg" alt="VPNDetection" height="40"/></picture>](https://vpndetection.io/?utm_source=readme&utm_medium=referral&utm_campaign=sdk-go)

## License

This project is licensed under the [MIT License](LICENSE).
