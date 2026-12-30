# Changelog

What each release changed for you, newest first. Each line is a commit's summary, linked to its full description and diff. Releases before 5.3.2 are described by their release commits.

## 6.7.0 - 2026-12-30

### Features

- Add database delivery, usage, API key and billing plan calls ([`290c2eb`](https://github.com/vpndetection-io/sdk-go/commit/290c2ebced3b5857db5baf2d189a42fae8767eab))
- Name the refused fields in errors, and read a dated 429 as a rate limit ([`e319ce1`](https://github.com/vpndetection-io/sdk-go/commit/e319ce16d66d3b6124685fb046bbf56094eedb1c))
- Take API spec 2026.12.30 ([`90d5026`](https://github.com/vpndetection-io/sdk-go/commit/90d50260c3852ac89662fa130fa4f4b4d6b0523f))

### Fixes

- Do not follow a redirect that would turn a write into a read ([`b4a64bd`](https://github.com/vpndetection-io/sdk-go/commit/b4a64bd27b5df5323c6bda9754c4bce9b377086f))
- Send no write to another origin on a redirect ([`ccbe339`](https://github.com/vpndetection-io/sdk-go/commit/ccbe339811868be97e420238462e7351c44819d9))
- Middleware: hide a numeric password that reads as a port when options print ([`70274e3`](https://github.com/vpndetection-io/sdk-go/commit/70274e37fc8cc08739501be6561d2bef16b53b20))
- Stop a batch entry's error repeating the address as typed ([`235bd42`](https://github.com/vpndetection-io/sdk-go/commit/235bd425384f1005b766ff395abb4aa936e27cc8))
- Middleware: recognize StatusDrift and wallabag as crawlers ([`e831b61`](https://github.com/vpndetection-io/sdk-go/commit/e831b61f1fa37c3fd3a0e8ee4f40d4f4aa076d57))

## 6.6.1 - 2026-12-29

### Fixes

- Middleware: look up an address a proxy wrote with its port ([`9f6f8ef`](https://github.com/vpndetection-io/sdk-go/commit/9f6f8eff7810bec133424012a5cf1ceb5c42f4b7))
- Middleware: recognize three more crawlers ([`667bf5b`](https://github.com/vpndetection-io/sdk-go/commit/667bf5b481578c969e342d9b1a7cc727c04730b4))
- Say what to encode in a base URL that is refused for a bare @ ([`2efdc48`](https://github.com/vpndetection-io/sdk-go/commit/2efdc48abdd487fd3140e572b916ae115bdd6a7f))
- Middleware: hide a password in a base URL that holds no @ ([`51fd5bc`](https://github.com/vpndetection-io/sdk-go/commit/51fd5bc8ec1f8a0bf066e2fc9d9116820d9bd08a))

## 6.6.0 - 2026-12-28

### Features

- Take API spec 2026.12.28: how a proxy address matched ([`ca38003`](https://github.com/vpndetection-io/sdk-go/commit/ca38003865cee7c0af5fb521c9d7435fd2150a74))

### Fixes

- Middleware: recognize five more crawlers ([`580fd65`](https://github.com/vpndetection-io/sdk-go/commit/580fd654852d237f7175a8b6dcf1a51486874321))
- Keep over-long batch lines from failing the addresses sent with them ([`41249ca`](https://github.com/vpndetection-io/sdk-go/commit/41249ca5d87357773c49e18bc72a5e821981ce2b))
- Hand back a download link only when it is a whole URL ([`500b04a`](https://github.com/vpndetection-io/sdk-go/commit/500b04aa9b0cf99bce954158c070e372b5342115))
- Send no token or code to another origin on a redirect ([`a48f27b`](https://github.com/vpndetection-io/sdk-go/commit/a48f27bae46ac14ff72bec55b904ea2c32b45f64))
- Middleware: hide the API key when its options are printed ([`a1c2380`](https://github.com/vpndetection-io/sdk-go/commit/a1c23808f2e9b0cd71b69371aaabcf713c28e350))

## 6.5.1 - 2026-12-27

### Fixes

- Middleware: recognize 4 more crawlers ([`a13666e`](https://github.com/vpndetection-io/sdk-go/commit/a13666e961990e986c99b06cef7bafbdcfd62e26))
- Keep a download link out of the error when its redirect cannot be read ([`0278f57`](https://github.com/vpndetection-io/sdk-go/commit/0278f57e530c451dc3e1dd957e5c66d71f7061e6))
- Keep a base URL's login out of errors, printed clients and sign-in links ([`ea13620`](https://github.com/vpndetection-io/sdk-go/commit/ea136205c5693baad3696c23a5876846206621ca))
- Middleware: log a lookup answered with a 404, the sign of a wrong base URL ([`ea6241b`](https://github.com/vpndetection-io/sdk-go/commit/ea6241bad789cd7435fb6fbce26dd5abd0022175))
- Middleware: count a User-Agent over 16 KB as naming a withheld crawler ([`ab296cc`](https://github.com/vpndetection-io/sdk-go/commit/ab296ccf6cc31c4576ce338fb0e701a0a891251d))
- Send the API key to no other origin on a redirect ([`17b9b66`](https://github.com/vpndetection-io/sdk-go/commit/17b9b66e3921dae4dc0665260e9a607e4c01ef01))
- Refuse a base URL with an @ after its host ([`85491b7`](https://github.com/vpndetection-io/sdk-go/commit/85491b75434db6f047244425fa9f8f7c01a3b100))

## 6.5.0 - 2026-12-26

### Features

- Middleware: say when a crawler's agent was withheld from the lookup ([`17c8e88`](https://github.com/vpndetection-io/sdk-go/commit/17c8e8874fa95f7c55be3c9381ba053a3a72d720))

### Fixes

- Middleware: recognize 8 more crawlers ([`2885274`](https://github.com/vpndetection-io/sdk-go/commit/2885274d8830987794b83c9792d4eead79455187))

## 6.4.0 - 2026-12-25

### Fixes

- Refuse a lookup of text that is no IP address, sending nothing ([`90ee4f0`](https://github.com/vpndetection-io/sdk-go/commit/90ee4f0a5000c4749edde1a71b34821f757fe91b))
- Refuse a lookup answer that holds a null member ([`32e632d`](https://github.com/vpndetection-io/sdk-go/commit/32e632db25355c5f871dd14b9493b6eb703c88e1))
- Middleware: recognize 7 more crawlers ([`09524b6`](https://github.com/vpndetection-io/sdk-go/commit/09524b6c8c96fe9870bf7bb2caf1d05390213985))

## 6.3.0 - 2026-12-24

### Features

- Middleware: log a failed lookup and a missing API key ([`e4835b0`](https://github.com/vpndetection-io/sdk-go/commit/e4835b0cec55117996d61fb778858e6e2f085d9c))
- Middleware: warn of a paid member missing inside an object, by its path ([`ec0a860`](https://github.com/vpndetection-io/sdk-go/commit/ec0a860725d66a28c7a19e77f1f5f9eabd466c25))

### Fixes

- Middleware: send at most the first 1,024 bytes of a long User-Agent ([`9825cfd`](https://github.com/vpndetection-io/sdk-go/commit/9825cfdfd727a16c8543e00f3bbaec5cdeb27c0a))
- Middleware: refuse a list holding a condition that constrains nothing ([`5fcc47a`](https://github.com/vpndetection-io/sdk-go/commit/5fcc47ac75154320f609ea9dc2bf24608c2f6f70))
- Middleware: refuse a bound written as a nested condition ([`0b58d39`](https://github.com/vpndetection-io/sdk-go/commit/0b58d3955dcbc32d28ae83e624901c13dcf58f57))
- Middleware: warn of each missing member once, in one order ([`1679cf0`](https://github.com/vpndetection-io/sdk-go/commit/1679cf003935e569e3cccf09f7a6108d5109dd1c))
- Middleware: AllowBots sends the User-Agent of 8 more named crawlers ([`707133f`](https://github.com/vpndetection-io/sdk-go/commit/707133f4aaa97ca4d909a62c8278d9dbad9cb64f))
- Keep a download link out of a failed download's error ([`1312633`](https://github.com/vpndetection-io/sdk-go/commit/131263322604e946d3c9d97bd89e15efa5bb9fef))
- Read a Retry-After of 0, or a date already past, as a rate limit ([`02d397a`](https://github.com/vpndetection-io/sdk-go/commit/02d397a74eaf898ad135d6cf2c4727c4ba15db4f))
- Refuse an answer whose is_vpn or AS type is null ([`9a7649c`](https://github.com/vpndetection-io/sdk-go/commit/9a7649cdb8c2ef618c28003f75cf1d7be6cff0d1))
- Send no queued chunk for addresses nobody awaits ([`a1cff27`](https://github.com/vpndetection-io/sdk-go/commit/a1cff27ea7736498a60d2e0a0afc055c6a0c2ee5))

## 6.2.3 - 2026-12-23

### Fixes

- Middleware: allowBots remembers only a public address ([`9139a11`](https://github.com/vpndetection-io/sdk-go/commit/9139a11be27120b7d0b14b88a5d4e8c6ccab77ad))
- Middleware: name a non-public client address without its zone ([`40368b7`](https://github.com/vpndetection-io/sdk-go/commit/40368b7d0b55f8bdcfee4ad06d6195cde5db7086))
- Spec 2026.12.22.2: a spent quota, in place of an allowance ([`e0738db`](https://github.com/vpndetection-io/sdk-go/commit/e0738dbec7ad8bccfa725d5d3119278d25a94712))
- Middleware: allowBots sends the User-Agent of 14 more named crawlers ([`a30fa4b`](https://github.com/vpndetection-io/sdk-go/commit/a30fa4b7d808d43afe97aafcce387d175dd92c0f))

## 6.2.2 - 2026-12-22

### Fixes

- Spec 2026.12.22: the ISP proxy confidence levels reworded ([`a64f069`](https://github.com/vpndetection-io/sdk-go/commit/a64f06969a51b9aa13bfcd6ecb321666c6355c6b))
- Middleware: warn of a non-public client address once ([`a95b86b`](https://github.com/vpndetection-io/sdk-go/commit/a95b86b9d38e9280cf98aecd80b3830c98811408))
- Judge a zoned IPv6 address without its zone ([`09c2b61`](https://github.com/vpndetection-io/sdk-go/commit/09c2b61fecfc02a0c97ac46075cc8fc4a2f46d15))

## 6.2.1 - 2026-12-21

### Fixes

- Crawler terms: six more bots ([`8122e23`](https://github.com/vpndetection-io/sdk-go/commit/8122e230bcec1154970e6d4a546a7e76d0c59ade))
- Middleware: a NaN term is refused when built ([`0424433`](https://github.com/vpndetection-io/sdk-go/commit/04244337b7cfa1d49e2e2d019f65e8736fa87caf))
- Crawler terms: six more bots ([`9a0388a`](https://github.com/vpndetection-io/sdk-go/commit/9a0388a61e3109a86250d8272a7d80c4e7325b35))
- Crawler terms: seven more bots ([`97d50aa`](https://github.com/vpndetection-io/sdk-go/commit/97d50aaff91bff17872d098ae01b02cceae62eb4))
- Crawler terms: Adyen and AlertSite ([`05563e4`](https://github.com/vpndetection-io/sdk-go/commit/05563e4b05152cd736b72a8f593c0a75ca3a5ec1))
- Crawler terms: four more bots ([`1100cb0`](https://github.com/vpndetection-io/sdk-go/commit/1100cb0deeab64d28ab2a14be9090ce35156357e))
- Capped answer: say the organization's quota is used up ([`c8f7d5e`](https://github.com/vpndetection-io/sdk-go/commit/c8f7d5e5104a926052eb4ef5dd763d21bbe4ba2d))
- Crawler terms: nine more bots ([`4ca70e8`](https://github.com/vpndetection-io/sdk-go/commit/4ca70e8d3b319b2dc04e2941615d4805f71027c2))
- Spec 2026.12.14.3: a paid plan answers its own fields ([`5fcb8f5`](https://github.com/vpndetection-io/sdk-go/commit/5fcb8f5a47ae16faeff77b088adc639bebab7840))
- Crawler terms: daum/ and www.deadlinkchecker.com ([`be6c61a`](https://github.com/vpndetection-io/sdk-go/commit/be6c61a86a49833f325c4cbf1e7dfb79eab7d84a))
- Spec 2026.12.14: an ISP proxy's medium confidence names no confirmed seller ([`e0fa822`](https://github.com/vpndetection-io/sdk-go/commit/e0fa8225f339c4cc93781ce0791dcd47b3d1d7ee))
- Middleware: AllowBots sends the agents of 5 more crawlers ([`581954b`](https://github.com/vpndetection-io/sdk-go/commit/581954b7068d1359f4137c909e96edef99dc7f25))
- Middleware: AllowBots sends the agents of 4 more crawlers ([`764e43a`](https://github.com/vpndetection-io/sdk-go/commit/764e43a16f10e36ce319dd8933ae9394283f660c))
- Middleware: AllowBots sends the agents of 7 more crawlers ([`579299e`](https://github.com/vpndetection-io/sdk-go/commit/579299e3bc596c81d5bd5b6e03871861938cfd3b))
- Cache: one entry for every spelling of an IPv6 address ([`b125d5f`](https://github.com/vpndetection-io/sdk-go/commit/b125d5f5f05499dd08d74bf8a95f6903b58d6a5d))
- Middleware: AllowBots sends the agents of 9 more crawlers ([`f673d35`](https://github.com/vpndetection-io/sdk-go/commit/f673d359fdb3826ff58e610cde6ab5bfd9a06a26))
- Middleware: allow_bots sends the agents of 5 more crawlers ([`68e955e`](https://github.com/vpndetection-io/sdk-go/commit/68e955eaec3bb025595ad5b0019d87a432ef2f8d))
- Middleware: AllowBots sends the agents of 5 more crawlers ([`7304bd6`](https://github.com/vpndetection-io/sdk-go/commit/7304bd673aa71405634fcf7af2f450ac8d0d8dfb))
- Spec 2026.12.06: a public proxy flag turns false 90 days after the last sighting ([`9c69950`](https://github.com/vpndetection-io/sdk-go/commit/9c699508bdd13cbdf9469868b78653e74b8325c8))
- Middleware: AllowBots sends the agents of 36 more crawlers ([`f6a8c83`](https://github.com/vpndetection-io/sdk-go/commit/f6a8c8317da0aa90de3f0d421adef8c4344934ea))
- Spec 2026.12.05.2: a proxy flag turns false 90 days after the last sighting ([`cf7b3dc`](https://github.com/vpndetection-io/sdk-go/commit/cf7b3dcbb59bdd49f19c051e6c1fb624792f1130))

## 6.2.0 - 2026-12-05

### Features

- ISP Proxy IP: is_ispproxy and ispproxy on every answer ([`c8425f4`](https://github.com/vpndetection-io/sdk-go/commit/c8425f420b465c3a0393dbd02e492f84fcc9b59e))
- Middleware: log a spent quota (429 quota_exceeded) once a minute ([`7eaae24`](https://github.com/vpndetection-io/sdk-go/commit/7eaae247d950d8aabee9f8fe1830e206ec8691d7))

## 6.1.0 - 2026-11-29

### Features

- Return a capped answer as a CappedError, which unwraps to the quota_exceeded Error ([`dbb189c`](https://github.com/vpndetection-io/sdk-go/commit/dbb189ce5baf372fbf6dd21dc14052701f4d0c11))

## 6.0.0 - 2026-11-29

### Breaking changes

- Move the module path to /v6 ([`d6aec39`](https://github.com/vpndetection-io/sdk-go/commit/d6aec3918a6e5f822801efae44518ab85a1d54fe))
- Raise quota_exceeded on an answer with cap_reached true, carrying the answer ([`69fc558`](https://github.com/vpndetection-io/sdk-go/commit/69fc5584e8d74a8d552456a48e5584d6c90b8edd))
- Re-pin the spec to 2026.11.29: nil IsVpn and Asn.Type, no TrialExpired or Vpn.Method ([`29ad0c7`](https://github.com/vpndetection-io/sdk-go/commit/29ad0c7c9ceb52a1d17982604a74775fb0e579b0))

## 5.25.0 - 2026-11-29

### Fixes

- Read a free key's answer past its day's full answers, which has no is_vpn ([`332d39c`](https://github.com/vpndetection-io/sdk-go/commit/332d39c450e79d224601d5dde3120090b0556d49))
- Describe the free plan, the basics and is_vpn's absence in the README and doc comments ([`2bb4abb`](https://github.com/vpndetection-io/sdk-go/commit/2bb4abbdd22a69399b703d33690a37ede0734dee))

## 5.24.0 - 2026-11-28

### Features

- Middleware: read a list of terms as any-of, refuse a term no answer can match ([`a67d447`](https://github.com/vpndetection-io/sdk-go/commit/a67d4472494c176ef8a6c5d1d167811c639b5556))

### Fixes

- Re-pin the spec to 2026.11.27, and drop a stale word from the cache comment ([`dda95d7`](https://github.com/vpndetection-io/sdk-go/commit/dda95d719d34e6c4043898c99c8b211997021fb6))
- Give up a shared request waiting out a Retry-After once no caller awaits it ([`4969cb8`](https://github.com/vpndetection-io/sdk-go/commit/4969cb80a4a4116bed00e901de8b4e2128cc27d0))
- DownloadBytes holds a known-size body once ([`2543336`](https://github.com/vpndetection-io/sdk-go/commit/25433366ebfe0d02c5dfd92e0edbc2e1a791d587))
- Read a null in an OAuth list as an unreadable answer ([`c341e98`](https://github.com/vpndetection-io/sdk-go/commit/c341e98f19474ad1b7b9bfda51286c93f21a5f30))

## 5.23.1 - 2026-11-27

### Fixes

- Refuse a cache TTL under 100ns instead of crashing ([`be3876c`](https://github.com/vpndetection-io/sdk-go/commit/be3876ca6d2a6c870a58e9e38f91c7635bd424f8))
- Middleware: a bogon's answer reports no missing member ([`93700e6`](https://github.com/vpndetection-io/sdk-go/commit/93700e6cd9480b79a1e4e597128e1cc25406ec9e))

## 5.23.0 - 2026-11-27

### Features

- Read a keyless answer without the AS's type ([`28686c1`](https://github.com/vpndetection-io/sdk-go/commit/28686c1b008feeb952a095833557be3109a251bc))

## 5.22.1 - 2026-11-26

### Fixes

- Middleware: a condition on the verdict is no plan gap for a request that sent no agent ([`0b52097`](https://github.com/vpndetection-io/sdk-go/commit/0b5209795fa6ad8dfcb981dfb866602aaec13304))

## 5.22.0 - 2026-11-26

### Features

- Middleware: AllowBots sends only a crawler's User-Agent, at most four an address ([`f34e1c1`](https://github.com/vpndetection-io/sdk-go/commit/f34e1c1df7d80aa59729d2ae0ea94db380646c48))

## 5.21.1 - 2026-11-25

### Fixes

- Spec 2026.11.25: doc comments name a paid plan, the entitlement example the Data plan ([`706b27d`](https://github.com/vpndetection-io/sdk-go/commit/706b27d50ab6e0481903dd27f30fe3142470d113))
- README: one paid plan, Data; the entitlement example names it ([`3f94ed4`](https://github.com/vpndetection-io/sdk-go/commit/3f94ed49b4eef4214e58f356e022c05bc28ba831))

## 5.21.0 - 2026-11-24

### Fixes

- Middleware: a condition on a list member matches any element ([`1f6d02e`](https://github.com/vpndetection-io/sdk-go/commit/1f6d02ee04d999aa00c411b9a1f51f11428a32da))

## 5.20.1 - 2026-11-24

### Fixes

- Refuse a detail's first or last seen that is not a day ([`73b221f`](https://github.com/vpndetection-io/sdk-go/commit/73b221ffa4de1014998a4b82ab0750437c36d91e))
- Re-pin the spec to 2026.11.23, keeping every public type as it was ([`3269118`](https://github.com/vpndetection-io/sdk-go/commit/326911882a98da59ee9e254c081706812ce355e1))

## 5.20.0 - 2026-11-23

### Features

- Send a visitor's user agent with a lookup or a batch ([`c026ecd`](https://github.com/vpndetection-io/sdk-go/commit/c026ecd71a4ea557aa5a5a323a0000ae55fbcb1e))
- Middleware: AllowBots lets a verified crawler through ([`78d48c6`](https://github.com/vpndetection-io/sdk-go/commit/78d48c6596ca8d45286556509aed314571751f14))
- README: send a visitor's user agent, and read whose bot it names ([`a0eb48b`](https://github.com/vpndetection-io/sdk-go/commit/a0eb48b7f689d0402bfd5a2d2580cb23ad76e0b2))

### Fixes

- Re-pin the spec to 2026.11.22's published copy ([`2743133`](https://github.com/vpndetection-io/sdk-go/commit/2743133260fde526db3993911c18180574799ddb))

## 5.19.0 - 2026-11-22

### Features

- Read is_bot and bot on every answer ([`eea5a70`](https://github.com/vpndetection-io/sdk-go/commit/eea5a70f1b7e34e9db09db06d5f17f12fd64b42d))
- README: is_bot on every plan, and bot on a paid one ([`9b13b86`](https://github.com/vpndetection-io/sdk-go/commit/9b13b86c38ad7e2fa04ad376770ad549fe7128af))

### Fixes

- Refuse an answer without the AS's country or RPKI status ([`b51eaf1`](https://github.com/vpndetection-io/sdk-go/commit/b51eaf11617d5385843174d42622462befc60683))
- Re-pin the spec to 2026.11.22, keeping every public type as it was ([`c620a1b`](https://github.com/vpndetection-io/sdk-go/commit/c620a1b8cefaedac6181ba261c7fc1361994b1b3))

## 5.18.0 - 2026-11-20

### Features

- Read the network, service, company and abuse members of a paid answer ([`adf3e16`](https://github.com/vpndetection-io/sdk-go/commit/adf3e167186730bbdee061096a56d53ca92f3a66))
- Answer a bogon with every new member, as the API does ([`b942793`](https://github.com/vpndetection-io/sdk-go/commit/b942793c996639c62b52bcaf0cbe6556f5782541))

### Fixes

- Cache a spent trial's or a reached cap's answer for a minute at most ([`982ed11`](https://github.com/vpndetection-io/sdk-go/commit/982ed11c2b7c083a4868232bd4628bf63a041383))
- Describe the free plan's usage as its trial, with no period ([`0224129`](https://github.com/vpndetection-io/sdk-go/commit/02241297540b5692e8d9e8c427a7c9f3a32015d6))

## 5.17.1 - 2026-11-19

### Fixes

- Re-pin the spec to 2026.11.18: a key over plain HTTP is refused ([`ad2c90a`](https://github.com/vpndetection-io/sdk-go/commit/ad2c90a4fe515b1ad8a48d9f12b408a4b8bde7b1))

## 5.17.0 - 2026-11-18

### Features

- Read cap_reached past a paid plan's overage cap, and re-pin the spec ([`622f0c3`](https://github.com/vpndetection-io/sdk-go/commit/622f0c36491f7d1f866e7555dae5121432298b5b))

## 5.16.0 - 2026-11-16

### Features

- Read the plan's name, and pin vocabulary values handed back as served ([`8d94aff`](https://github.com/vpndetection-io/sdk-go/commit/8d94affe33b0d0c2b51d46fc130952a4e530a21b))

## 5.15.0 - 2026-11-14

### Features

- Re-pin the spec to 2026.11.14: is_bogon on every answer, and provider_name beside each provider ([`9f7a7b1`](https://github.com/vpndetection-io/sdk-go/commit/9f7a7b190a91033f5fc21736714728ffcdfb320f))

## 5.14.0 - 2026-11-13

### Features

- Name the SDK in every request's User-Agent ([`994804a`](https://github.com/vpndetection-io/sdk-go/commit/994804afad1aed0163e96b3feb33969605836131))

### Fixes

- Re-pin the spec to 2026.11.12: plainer words on the 401 and the batch rate limit ([`4fef7fa`](https://github.com/vpndetection-io/sdk-go/commit/4fef7fa6a781a6715f2d047ec794e6b40dbd3597))
- Say that a batch request of one address is answered as its lookup ([`7db09de`](https://github.com/vpndetection-io/sdk-go/commit/7db09dee5cbdccf8f3c06f1e6596aa6014063a45))

## 5.13.2 - 2026-11-11

### Fixes

- Say Unlimited, the free plan, never the Unlimited tier, and re-pin the spec ([`6054f85`](https://github.com/vpndetection-io/sdk-go/commit/6054f85a36d2babe8ca49e61ad55e9af2572d94e))

## 5.13.1 - 2026-11-11

### Fixes

- Say the free plan's daily trial, never a trial key, and re-pin the spec ([`c709291`](https://github.com/vpndetection-io/sdk-go/commit/c7092916cf5d6fcf2cbd65e3d6f6196f77d10b7e))

## 5.13.0 - 2026-11-11

### Features

- Add TrialExpired for a trial key's answers, and re-pin the spec ([`59081ec`](https://github.com/vpndetection-io/sdk-go/commit/59081ec70853d0394714725f94c19e9e9f12a926))

## 5.12.2 - 2026-11-11

### Fixes

- Name the Unlimited tier and its terms, and re-pin the spec ([`8435b7b`](https://github.com/vpndetection-io/sdk-go/commit/8435b7b4d13034212843549d4a014476428029df))

## 5.12.1 - 2026-11-11

### Fixes

- Re-pin the spec's 2026.11.11 rebuild: plainer words on lookups without a key ([`aa94adb`](https://github.com/vpndetection-io/sdk-go/commit/aa94adb158162dee6801aed6aeea2b4d32b426d0))

## 5.12.0 - 2026-11-11

### Features

- Re-pin the spec to 2026.11.11: a lookup without a key answers more ([`d51e307`](https://github.com/vpndetection-io/sdk-go/commit/d51e30735523569944107e6f322ed988bf4c3780))

## 5.11.1 - 2026-11-08

### Fixes

- Restore v5.10's download signatures, and ask for a build with AtBuild ([`91532a0`](https://github.com/vpndetection-io/sdk-go/commit/91532a0e18efe1d2706fddb847b902d85dbe3bdb))

## 5.11.0 - 2026-11-07

### Features

- Download the build a database.updated webhook names ([`552b9ef`](https://github.com/vpndetection-io/sdk-go/commit/552b9ef3f5fd78014582362855d98e8251298967))

### Fixes

- Re-pin the spec to 2026.11.05: the download's build parameter ([`a8d1264`](https://github.com/vpndetection-io/sdk-go/commit/a8d1264685ed53b8cd0b2c7a0026732342753316))
- Re-pin the spec to 2026.11.03: a proxy flag keeps its last values ([`1a6f2ef`](https://github.com/vpndetection-io/sdk-go/commit/1a6f2ef585ccaa54134d9af9318aa45934831ea1))
- Re-pin the spec to 2026.11.02: ID and IDs in its descriptions ([`70c4835`](https://github.com/vpndetection-io/sdk-go/commit/70c4835f7b3a1121b1075282cd8d19eefe17c1bd))
- Re-pin the spec to 2026.11.02: two spent-allowance messages ([`47500f9`](https://github.com/vpndetection-io/sdk-go/commit/47500f94a86e070ca363ff1f0436ec4a129e80a0))

## 5.10.2 - 2026-10-29

### Fixes

- Read a lowercase t or z in a date-time, and refuse negative per-call retries ([`213f659`](https://github.com/vpndetection-io/sdk-go/commit/213f6590d9e92ef1199725a2fbfe44f29219cd88))

## 5.10.1 - 2026-10-26

### Fixes

- Re-pin the spec to 2026.10.25: Retry-After on myip's 429 ([`411bb6c`](https://github.com/vpndetection-io/sdk-go/commit/411bb6c81364f7975c7714318e67a3f608a56835))

## 5.10.0 - 2026-10-22

### Features

- Add Oauth.Register, for RFC 7591 dynamic client registration ([`5a89877`](https://github.com/vpndetection-io/sdk-go/commit/5a89877d02c49d47758bcd9dd3abb4aa944177d7))

### Fixes

- Read a Retry-After date and a date-time only in the zones they allow ([`0968762`](https://github.com/vpndetection-io/sdk-go/commit/0968762c21c9f4805c162e61adcb7ee1ebe02acc))

## 5.9.0 - 2026-10-20

### Features

- Add Location and Asn to lookup results, a bogon's included ([`567de5d`](https://github.com/vpndetection-io/sdk-go/commit/567de5d1f2cbced4caa2bd2f0087ab8385cd39f9))
- Read open on databases and downloads, and mark vpn.method deprecated ([`4f8a532`](https://github.com/vpndetection-io/sdk-go/commit/4f8a53214ee800ac81fe4c9c7979b51e9b65fed0))

## 5.8.0 - 2026-10-19

### Features

- Re-pin the spec to 2026.10.19: num_ports and num_proxies in the pubproxy detail ([`fdc8607`](https://github.com/vpndetection-io/sdk-go/commit/fdc8607d0e10d6a381dfc3cccdbdb34b8027d112))

## 5.7.0 - 2026-10-18

### Features

- Re-pin the spec to 2026.10.18: is_pubproxy and the pubproxy detail ([`f4da8a6`](https://github.com/vpndetection-io/sdk-go/commit/f4da8a6dc9ac2268d3b5ccbb9c5d97e0d8b85594))

## 5.6.0 - 2026-10-17

### Features

- Re-pin the spec to 2026.10.16: dynamic client registration ([`40ec43a`](https://github.com/vpndetection-io/sdk-go/commit/40ec43a908163dd40fdbcf1a56cc0aa5cfed0106))

## 5.5.3 - 2026-10-16

### Fixes

- Re-pin the spec to 2026.10.15: descriptions in US spelling ([`c923fdd`](https://github.com/vpndetection-io/sdk-go/commit/c923fdd2675312a9dce7d8130c309352112ed068))
- Retry an answer a call cannot read, as a server error with its status ([`d358979`](https://github.com/vpndetection-io/sdk-go/commit/d358979d9ee8775a427e0b9c78fa912fd4fecefa))
- Trim the API key, and refuse one holding a control character ([`bbd0a53`](https://github.com/vpndetection-io/sdk-go/commit/bbd0a53333d9e408dcaaa512e7007920c8c94903))

## 5.5.2 - 2026-10-10

### Fixes

- Re-pin the spec to 2026.10.09: rotating a key needs apikeys.reveal ([`21e211c`](https://github.com/vpndetection-io/sdk-go/commit/21e211ccea9774723f73c1143b5da9ded1b0e847))

## 5.5.1 - 2026-10-10

### Fixes

- Start the middleware with only an API key ([`0fd1613`](https://github.com/vpndetection-io/sdk-go/commit/0fd1613c0e7891848710b83e829adbe06f0a7865))
- Read a Retry-After as digits or an HTTP date, and nothing else ([`d6d9e9b`](https://github.com/vpndetection-io/sdk-go/commit/d6d9e9bfbf22a8cec3f6c097913a854573f46c07))

## 5.5.0 - 2026-10-04

### Features

- Add the authorization code sign-in, with PKCE ([`6e58cfe`](https://github.com/vpndetection-io/sdk-go/commit/6e58cfe94b6b0be0f3bfc22772d59e8362baedda))

## 5.4.4 - 2026-10-04

### Fixes

- Re-pin the spec to 2026.10.03: metadata needs no license ([`51f44a9`](https://github.com/vpndetection-io/sdk-go/commit/51f44a9eebd5d44bc1b76977edd66fb9b4c23b55))

## 5.4.3 - 2026-09-29

### Fixes

- Recognize 26 more reserved ranges as bogons, as the API does ([`438f090`](https://github.com/vpndetection-io/sdk-go/commit/438f0907f6f9d009e06b34f6f521ff8878b9d995))

## 5.4.2 - 2026-09-28

### Fixes

- Judge an IPv4-mapped address as the IPv4 address it carries ([`41d1255`](https://github.com/vpndetection-io/sdk-go/commit/41d12555463afdd0430e9a44375c107abc17a3d3))

## 5.4.1 - 2026-09-28

### Fixes

- Compile on 32-bit platforms again ([`19bcb5d`](https://github.com/vpndetection-io/sdk-go/commit/19bcb5d393ffb23e7907edbe373708cbb59dbdbf))
- Read a lookup's and a batch's Retry-After from the response ([`ba31e01`](https://github.com/vpndetection-io/sdk-go/commit/ba31e010f62e88dd8b298b98630c89b2ecc46372))

## 5.4.0 - 2026-09-27

### Features

- Surface client_id_metadata_document_supported on OauthMetadata ([`6b8f639`](https://github.com/vpndetection-io/sdk-go/commit/6b8f63930b095e112385b2ceb35fbbf26f7e5e1a))

## 5.3.4 - 2026-09-27

### Fixes

- Drop every trailing slash, and bound an overlong Retry-After ([`1dd18eb`](https://github.com/vpndetection-io/sdk-go/commit/1dd18eb86cbb7efc790a24ee07cdf8a9f2fb22df))
- End the poll's sleep at its deadline, and saturate a server's values ([`d615108`](https://github.com/vpndetection-io/sdk-go/commit/d6151088a7c3cfcb9857c1337a3c29a0ee1df3c3))

## 5.3.3 - 2026-09-26

### Fixes

- Fail DownloadBytes on a length no process can hold, never panic ([`aa4a546`](https://github.com/vpndetection-io/sdk-go/commit/aa4a54695c03f1bf77dc485a8994e21468a93024))

## 5.3.2 - 2026-09-25

### Fixes

- Share one request per address between concurrent misses ([`38df1c1`](https://github.com/vpndetection-io/sdk-go/commit/38df1c18b246a958003af73593f04440b8915f8f))
