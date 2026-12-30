# [<img src="https://s3.vpndetection.io/vpndetection-public/brand/mark.svg" alt="VPNDetection" height="28"/>](https://vpndetection.io/?utm_source=readme&utm_medium=referral&utm_campaign=sdk-go) VPNDetection Go Client Library

[![Go Reference](https://pkg.go.dev/badge/github.com/vpndetection-io/sdk-go/v6.svg)](https://pkg.go.dev/github.com/vpndetection-io/sdk-go/v6)
[![license](https://img.shields.io/github/license/vpndetection-io/sdk-go)](LICENSE)

A Go client that says whether an IP address is a VPN, a proxy, Tor, a relay or a server, safe for many goroutines and bound by your context. It's the official library for the [VPNDetection](https://vpndetection.io/?utm_source=readme&utm_medium=referral&utm_campaign=sdk-go) API.

## Getting Started

```bash
go get github.com/vpndetection-io/sdk-go/v6
```

You need Go 1.26 or newer, and an API key in `VPNDETECTION_API_KEY`. A [free one](https://app.vpndetection.io/auth/signup?utm_source=readme&utm_medium=referral&utm_campaign=sdk-go) will do, no card needed.

Suppose anyone can ask your API gateway for a key. This function looks at where the request comes from before one is handed out:

```go
package main

import (
    "context"
    "fmt"
    "log"
    "log/slog"
    "os"
    "time"

    vpndetection "github.com/vpndetection-io/sdk-go/v6"
)

// decide says what to do with a caller who asks the gateway for a key.
func decide(ctx context.Context, client *vpndetection.Client, ip string) string {
    ctx, cancel := context.WithTimeout(ctx, 800*time.Millisecond)
    defer cancel()

    result, err := client.Lookup(ctx, ip)
    if err != nil {
        slog.WarnContext(ctx, "key issued unchecked", "ip", ip, "err", err)
        return "record"
    }
    switch {
    case vpndetection.BoolValue(result.IsRelay): // an iPhone, or an office
        return "allow"
    case vpndetection.BoolValue(result.IsTor):
        return "refuse"
    case vpndetection.BoolValue(result.IsVpn):
        return "limit"
    }
    return "allow"
}

func main() {
    client, err := vpndetection.New(vpndetection.WithAPIKey(os.Getenv("VPNDETECTION_API_KEY")))
    if err != nil {
        log.Fatal(err)
    }
    fmt.Println(decide(context.Background(), client, "146.70.107.98"))
}
```

That address is a Windscribe server in Frankfurt, so the program prints `limit`, and the caller gets a key that can make fewer calls. Relays come first because the people on them hide nothing on purpose: their iPhone uses iCloud Private Relay, or their office sends all its traffic through a company gateway. If no answer comes within 800 milliseconds the caller gets a key anyway, and your log has the address to check later.

The import is named because its path ends in `sdk-go/v6` while the package is called `vpndetection`. If the address comes from `r.RemoteAddr`, take the port off with `net.SplitHostPort` first, because `146.70.107.98:51234` is refused as `not a valid IP address`. In a web server, the middleware for [net/http](https://docs.vpndetection.io/sdks/net-http?utm_source=readme&utm_medium=referral&utm_campaign=sdk-go) or [Gin](https://docs.vpndetection.io/sdks/gin?utm_source=readme&utm_medium=referral&utm_campaign=sdk-go) does this for you.

## Nil means nobody checked

Nearly every field is a pointer, because your plan decides which of them an answer has. `BoolValue` reads `nil` as `false`, which is fine in `decide`, since every key is told about relays, Tor and VPNs. Hosting is another matter. A free key's answer has no `IsHosting`, so a rule that limits callers on servers compiles, passes its review and never limits anyone. When a rule needs such a field, have the program ask for it once as it starts:

```go
probe, err := client.Lookup(ctx, "8.8.8.8")
if err == nil && probe.IsHosting == nil {
    log.Fatal("this key's plan doesn't answer is_hosting, so the hosting rule can't work")
}
```

Use a public address for that. The library answers private ones itself, with every field filled in whatever your plan is.

The objects are pointers as well, and that is where a program crashes. On a free key a VPN has `IsVpn` set and `Vpn` nil, so `*result.Vpn.ProviderName` panics. Check each step on the way down:

```go
if vpn := result.Vpn; vpn != nil && vpn.ProviderName != nil {
    slog.Info("caller on a VPN", "ip", result.IP, "provider", *vpn.ProviderName)
}
```

A residential or mobile proxy's `Match` says how the address matched: `address` is this address itself, and `block`, on IPv6 alone, another address in the same home's or phone's /64 in the last 7 days. The rest of the object then describes that block's days, so ask for more before you refuse on one.

Treat an answer as read-only, too. Two lookups of one address share the same pointers out of the cache, so a program that changes `result.Location.Country` changes it for every goroutine that asks after it.

## When your deadline passes, the lookup goes on

Left alone, a client waits up to 30 seconds and tries twice more when something breaks. That's right for a script and far too long while a caller waits, which is why `decide` sets a deadline. When it passes, `Lookup` returns at once, with an error that `errors.Is(err, context.DeadlineExceeded)` recognizes. The request goes on in the background and its answer is cached, so the next caller from that address doesn't wait for it.

Create one client and share it between all your goroutines. When 200 of them ask about the same address at the same moment, one request goes out and answers them all, and it carries on even if the first one to ask gives up. A client made `WithoutCache()` does neither: every call sends a request of its own, and the deadline ends it.

## When no answer comes

`errors.As` finds a `*vpndetection.Error` in whatever a lookup failed with:

```go
var failed *vpndetection.Error
if errors.As(err, &failed) && failed.Kind == vpndetection.KindQuotaExceeded {
    slog.Error("no caller is checked until the quota resets", "err", failed)
}
```

| `Kind` | What happened | What helps |
| --- | --- | --- |
| `KindQuotaExceeded` | your organization's quota is used | the reset, or overage on a paid plan, so tell a person |
| `KindRateLimited` | you asked too fast, and the retries met the same answer | fewer goroutines at a time; `RetryAfter` is the wait we asked for |
| `KindUnauthorized` | the API doesn't know the key, or it was revoked or has expired | another key |
| `KindForbidden` | the key may not do this, or not from this server | its permissions and allowed addresses, in the console |
| `KindBadRequest` | that was no address, or it was a list and the key is free | correcting the call |
| `KindServerError` | the API failed | carrying on without an answer |
| `KindNetwork` | nothing came back, or your deadline passed | the same |

The client has already retried whatever was worth retrying, and `Retryable()` tells you which kinds those are. There is also a `CappedError`, which wraps a `KindQuotaExceeded`, for an answer the API doesn't send today. Whether a caller goes through without an answer depends on what they're after, and [the go-live checklist](https://docs.vpndetection.io/get-started/production?utm_source=readme&utm_medium=referral&utm_campaign=sdk-go) takes that moment by moment.

## Check last night's callers in one call

`LookupBatch` takes a list of any length. It needs a [paid plan](https://vpndetection.io/pricing?utm_source=readme&utm_medium=referral&utm_campaign=sdk-go). With a free key the refusal isn't in `err`, which stays `nil`, but in the `Err` of each address.

```go
answers, err := client.LookupBatch(ctx, callers) // callers is a []string from your log
if err != nil {
    return err // ctx ended before the list did
}
for ip, answer := range answers {
    switch {
    case answer.Err != nil:
        slog.Warn("not checked", "ip", ip, "err", answer.Err)
    case vpndetection.BoolValue(answer.Result.IsTor):
        slog.Info("key was issued to a Tor user", "ip", ip)
    }
}
```

The map is keyed by the address as you wrote it, and one that appears twice in the list is looked up once. An address that fails has its own `Err` and the others keep their answers. If your quota runs out partway, you keep every answer that came before. A long list goes out in chunks of up to 1,000 addresses and 3 MB, several at a time, so one very long line in your log doesn't fail the others. `vpndetection.Concurrency(2)` as a last argument makes it gentler, and `Retries` and `Timeout` can go there too, or on a single `Lookup`.

## Ask whether a crawler is real

Anyone can call themselves Googlebot. Pass on the user agent they sent, and on a [plan that answers `user_agent`](https://vpndetection.io/pricing?utm_source=readme&utm_medium=referral&utm_campaign=sdk-go) you learn whether the crawler's owner vouches for the address:

```go
result, err := client.Lookup(ctx, ip, vpndetection.UserAgent(r.UserAgent()))
if err == nil && result.UserAgent != nil && result.UserAgent.Verdict == vpndetection.VerdictSpoofed {
    return "refuse"
}
```

A real one is `VerdictVerified`. `VerdictUnverifiable` and `VerdictNotBot` are the other two, and [the guide to crawlers](https://docs.vpndetection.io/guides/verify-crawlers?utm_source=readme&utm_medium=referral&utm_campaign=sdk-go) says what to do with each. An answer is remembered for one address and one user agent together, so a script that makes up a new one each time costs you a lookup each time. `NamesCrawler`, in this module's `middleware` package, tells you which ones claim to be a crawler, and the rest needn't be sent. In a batch, `vpndetection.UserAgents` takes a map from address to agent.

## What the client does by itself

| | Unless you change it | Change it with |
| --- | --- | --- |
| Remembers answers | 10,000 addresses, an hour each | `WithCache(50_000, 6*time.Hour)`, `WithoutCache()` |
| Tries again | twice, after a rate limit, a server error or a network failure | `WithRetries(n)`, or `Retries(n)` on one call |
| Gives up on one try | after 30 seconds | `Timeout(d)` on one call, or `WithHTTPClient` with a `Timeout` |
| Sends a list | eight chunks at a time, of up to 1,000 addresses and 3 MB | `WithConcurrency(n)`, or `Concurrency(n)` on one call |
| Answers a private address | at once, with no request and `IsBogon` true | nothing; `vpndetection.IsBogon(ip)` is the same check alone |

Write the unit in `WithCache`. A bare `3600` is 3.6 microseconds, so nothing is remembered and every call is a lookup. If you pass an `http.Client` of your own, set its `Timeout`, because your context ends only your wait and not the request behind it. Without one, a request that hangs is never dropped, and every later lookup of that address waits for the same one.

## See what is left of your quota

```go
account, err := client.MyEntitlement(ctx)
if err != nil {
    return err
}
fmt.Println(account.Plan.Name, account.Usage.Requests, "of", account.Usage.Quota, "until", account.Usage.WindowEnd)
```

`Usage.HardLimit` is where answers stop, and `nil` there means they don't. If your code depends on the plan, compare `Plan.Key`, since a plan's name can change.

`client.MyIP(ctx)` looks up the address your program calls from. On a server that's the server's own, so run it before you restrict a key to certain addresses. It counts as a lookup and is never cached.

## Refuse Tor from a file

A gateway that only turns Tor away doesn't have to ask about every caller. Every organization may download the Tor IP database, with any key that has the **Download databases** permission. This fetches it when there's a newer build:

```go
func refresh(ctx context.Context, client *vpndetection.Client, path string) error {
    published, err := client.Database.Checksums(ctx, "tor_ip_v1", vpndetection.FormatMMDB)
    if err != nil {
        return err
    }
    old, err := os.ReadFile(path)
    if err == nil && fmt.Sprintf("%x", sha256.Sum256(old)) == published.SHA256 {
        return nil
    }
    _, err = client.Database.DownloadFile(ctx, "tor_ip_v1", vpndetection.FormatMMDB, path)
    return err
}
```

Run it once a day. Then the file answers for you, here through `github.com/oschwald/maxminddb-golang/v2`:

```go
db, err := maxminddb.Open("tor_ip_v1.mmdb")
if err != nil {
    return err
}
defer db.Close()
if db.Lookup(netip.MustParseAddr("192.42.116.16")).Found() {
    fmt.Println("refuse") // a Tor node in Amsterdam
}
```

Open it again after each refresh. `DownloadFile` writes beside the old file and renames at the end, so a broken download leaves you yesterday's list. The deadline is your context's alone, since some databases are over a gigabyte. For the same reason `DownloadBytes`, which holds the file in memory, is for small ones; `Download` writes to any `io.Writer`, and `DownloadURL` gives you a link that soon expires.

`Database.List` names every database, and its `Standing` says whether you have a license. Without one a download is refused as `KindForbidden`, and [you can ask for an evaluation license](https://vpndetection.io/contact?purpose=evaluation&subject=Evaluation+license&utm_source=readme&utm_medium=referral&utm_campaign=sdk-go). `Database.Metadata` says what's in a file and when it was built. When a webhook names a build, `Database.AtBuild(build)` downloads that one, with the same four calls, for the seven days we keep it. [Fetching files by API](https://docs.vpndetection.io/integrations/database-api?utm_source=readme&utm_medium=referral&utm_campaign=sdk-go) covers checking and swapping them, and [File formats](https://docs.vpndetection.io/database/formats?utm_source=readme&utm_medium=referral&utm_campaign=sdk-go) how the CSV ones are laid out.

## Hear about a new database instead of asking

The same files can come to you. This makes a webhook that's told about each new build, and tries it, with a key that has the **Manage database delivery** permission, which you tick on it in the console under API, Keys:

```go
client, err := vpndetection.New(vpndetection.WithAPIKey(os.Getenv("VPNDETECTION_API_KEY")))
if err != nil {
    return err
}
made, err := client.Delivery.Create(ctx, vpndetection.DeliveryCreateRequest{
    Kind:   "webhook",
    Name:   "new builds",
    Config: map[string]any{"url": "https://example.com/hook"},
})
if err != nil {
    return err
}
test, err := client.Delivery.Test(ctx, made.Destination.ID)
if err != nil {
    return err
}
fmt.Println(test.OK) // false if your endpoint didn't accept the test event
```

It stays a draft until you choose its databases with `Update` and call `Activate`. A call that changes something is sent once, so after a network error look with `List` before you make another. The same client reads your usage and sets alerts (`client.Usage`), makes narrower keys (`client.APIKeys`) and lists the plans (`client.Billing`).

## For apps that sign people in

These calls are for a program whose users have VPNDetection accounts of their own, and none of them sends your API key. [Keys and sign-in](https://docs.vpndetection.io/api/auth?utm_source=readme&utm_medium=referral&utm_campaign=sdk-go#oauth-tokens) explains the flows, the scopes and what each token is good for.

### Sign in with OAuth (device flow)

A terminal can't be sent a redirect, so the person opens a page themselves, types a code there and picks one of their keys. We have to have registered the program first, as we did our own command line tool.

```go
device, err := client.Oauth.DeviceAuthorization(ctx, "your-client-id",
    vpndetection.DeviceAuthorizationOptions{Scope: "account.read apikeys.read apikeys.reveal"})
if err != nil {
    return err
}
fmt.Printf("Open %s and enter %s\n", device.VerificationURI, device.UserCode)
token, err := client.Oauth.PollDeviceToken(ctx, "your-client-id", device)
```

`PollDeviceToken` returns once they've decided. A no is `vpndetection.ErrOauthAccessDenied` to `errors.Is`, and a code nobody typed in time is `ErrOauthExpiredToken`. The key is in `token.Apikey`, which is `nil` if they picked none or aren't allowed to show it. `client.Oauth.Revoke` signs the program out again.

### Sign in with OAuth (authorization code)

For an app of yours that can open a browser and be sent back to. Make a PKCE pair for each sign-in:

```go
pkce := client.Oauth.CreatePkce()
page, err := client.Oauth.AuthorizationURL(clientID, redirectURI, pkce.Challenge,
    vpndetection.AuthorizationURLOptions{Scope: "apikeys.use", State: state})
// Send the browser to page. It returns to redirectURI with a code and your state.
token, err := client.Oauth.ExchangeAuthorizationCode(ctx, clientID, code, pkce.Verifier, redirectURI)
```

Compare the state with the one you sent before you use the code, which works once. `clientID` can be the https address where your app publishes its metadata. This token never comes with a key. It works at our [MCP server](https://docs.vpndetection.io/integrations/mcp?utm_source=readme&utm_medium=referral&utm_campaign=sdk-go), which looks addresses up with the key that person picked.

### Register a client

An app with no such address asks for an ID:

```go
app, err := client.Oauth.Register(ctx, []string{"http://127.0.0.1:8765/callback"},
    vpndetection.RegisterOptions{ClientName: "Your app"})
```

`app.ClientID` goes into the two calls above. Redirects are https, or http to a loopback address, whose port may differ each time. An ID that nobody has approved yet isn't kept anywhere, so there's no harm in asking for another.

## Fields your plan leaves out

A `nil` field wasn't in the answer, because your plan doesn't include it, and that says nothing about the address. [Plans and fields](https://docs.vpndetection.io/get-started/plans-and-fields?utm_source=readme&utm_medium=referral&utm_campaign=sdk-go#a-missing-field-is-not-false) shows which rule needs which plan.

## Other Libraries

There are official VPNDetection client libraries available for many languages including PHP, Python, Go, Java, Ruby, and many popular frameworks such as Django, Rails, and Laravel. See our GitHub at https://github.com/vpndetection-io for more.

## About VPNDetection

VPN Detection API: Accurate anonymity detection identifying VPNs, residential proxies, hosting servers, Tor nodes, CDNs, relays and more.

[<picture><source media="(prefers-color-scheme: dark)" srcset="https://s3.vpndetection.io/vpndetection-public/brand/logo-dark.svg"><img src="https://s3.vpndetection.io/vpndetection-public/brand/logo.svg" alt="VPNDetection" height="40"/></picture>](https://vpndetection.io/?utm_source=readme&utm_medium=referral&utm_campaign=sdk-go)

## License

This project is licensed under the [MIT License](LICENSE).
