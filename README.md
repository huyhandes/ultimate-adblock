# Ultimate Adblock List

One list instead of ten. `ublist.py` reads any adblock list in any format, resolves every
conflict between them, throws out what your blocker can't use, and writes the result in 19
formats: browsers, DNS servers, hosts files, proxies, routers, firewalls, and iOS/macOS apps.
`report.md` shows what happened to every rule, so nothing is hidden.

## Use it

Every file is a release asset, rebuilt daily. Subscribe to the URL that always points
at the newest release:

`https://github.com/huyhandes/ultimate-adblock/releases/latest/download/<file>`

for example [`…/releases/latest/download/ultimate.txt`](https://github.com/huyhandes/ultimate-adblock/releases/latest/download/ultimate.txt). Every link in the table below is
such a link: subscribe once and your blocker picks up each daily build by itself. Each release also has `SHA256SUMS` and
`report.md`, which is also the release notes.

| Where | File | How |
|---|---|---|
| **uBlock Origin** (Firefox, Chromium MV2) | [`ultimate.txt`](https://github.com/huyhandes/ultimate-adblock/releases/latest/download/ultimate.txt) | Dashboard → Filter lists → *Import…* → paste the URL → Apply. Keep the **uBlock filters** group on (it carries the YouTube fixes, see below). Turn off EasyList and EasyPrivacy: they are already inside. |
| **AdGuard** extension / app, **Brave** | [`ultimate.txt`](https://github.com/huyhandes/ultimate-adblock/releases/latest/download/ultimate.txt) | AdGuard: Filters → Custom → Add. Brave: `brave://settings/shields/filters` → Add custom filter list. |
| **Adblock Plus, AdBlock**, other ABP-syntax blockers | [`ultimate-abp.txt`](https://github.com/huyhandes/ultimate-adblock/releases/latest/download/ultimate-abp.txt) | Same list without uBO/AdGuard extensions (scriptlets, `:has-text`, `$redirect`…). |
| **AdGuard Home, AdGuard DNS, Pi-hole v6, Technitium, Blocky** | [`ultimate-dns.txt`](https://github.com/huyhandes/ultimate-adblock/releases/latest/download/ultimate-dns.txt) | Add as a blocklist. It blocks for every device on your network. |
| **pfSense** (pfBlockerNG), **Pi-hole, OPNsense, NextDNS / Control D import** | [`domains.txt`](https://github.com/huyhandes/ultimate-adblock/releases/latest/download/domains.txt) | Plain domains, every subdomain listed. |
| **Technitium, Blocky, Diversion** (wildcard lists) | [`wildcard.txt`](https://github.com/huyhandes/ultimate-adblock/releases/latest/download/wildcard.txt) | `*.domain` lines. |
| **hosts file** (Windows, macOS, Linux, Android root), any router | [`hosts.txt`](https://github.com/huyhandes/ultimate-adblock/releases/latest/download/hosts.txt) | `0.0.0.0 domain`. |
| **dnsmasq** (OpenWrt, Asus Merlin, pfSense/OPNsense) | [`dnsmasq.conf`](https://github.com/huyhandes/ultimate-adblock/releases/latest/download/dnsmasq.conf) | `conf-file=/path/dnsmasq.conf`. |
| **Unbound** (pfSense/OPNsense, Linux) | [`unbound.conf`](https://github.com/huyhandes/ultimate-adblock/releases/latest/download/unbound.conf) | `include: "/path/unbound.conf"`. |
| **BIND, PowerDNS Recursor, Knot Resolver** | [`rpz.zone`](https://github.com/huyhandes/ultimate-adblock/releases/latest/download/rpz.zone) | Load as a response policy zone. |
| **Clash / mihomo** | [`clash.yaml`](https://github.com/huyhandes/ultimate-adblock/releases/latest/download/clash.yaml) | `rule-providers` with `behavior: domain`, rule `RULE-SET,ultimate,REJECT`. |
| **Surge, Shadowrocket, Loon, Stash, Egern** | [`surge.list`](https://github.com/huyhandes/ultimate-adblock/releases/latest/download/surge.list) | `RULE-SET,<url>,REJECT`. |
| **Quantumult X** | [`quantumultx.list`](https://github.com/huyhandes/ultimate-adblock/releases/latest/download/quantumultx.list) | Add as a filter resource. |
| **sing-box** | [`ultimate.srs`](https://github.com/huyhandes/ultimate-adblock/releases/latest/download/ultimate.srs) (binary), [`sing-box.json`](https://github.com/huyhandes/ultimate-adblock/releases/latest/download/sing-box.json) (source) | Remote rule-set, see below. |
| **Little Snitch** (macOS) | [`littlesnitch.lsrules`](https://github.com/huyhandes/ultimate-adblock/releases/latest/download/littlesnitch.lsrules) | Rule Group Subscriptions → Subscribe. |
| **Squid** | [`squid.acl`](https://github.com/huyhandes/ultimate-adblock/releases/latest/download/squid.acl) | `acl ads dstdomain "/path/squid.acl"` + `http_access deny ads`. |
| **Privoxy** | [`privoxy.action`](https://github.com/huyhandes/ultimate-adblock/releases/latest/download/privoxy.action) | `actionsfile /path/privoxy.action`. |
| **MikroTik RouterOS 7** | [`mikrotik.rsc`](https://github.com/huyhandes/ultimate-adblock/releases/latest/download/mikrotik.rsc) | `/import mikrotik.rsc` (big: needs a router with RAM to spare). |
| **Search** (searchbrowser.app), **Yab**, anything that chokes on the full list | [`ultimate-lite.txt`](https://github.com/huyhandes/ultimate-adblock/releases/latest/download/ultimate-lite.txt), or for Yab [`ultimate-lite-1.txt`](https://github.com/huyhandes/ultimate-adblock/releases/latest/download/ultimate-lite-1.txt), [`-2`](https://github.com/huyhandes/ultimate-adblock/releases/latest/download/ultimate-lite-2.txt), [`-3`](https://github.com/huyhandes/ultimate-adblock/releases/latest/download/ultimate-lite-3.txt) | About a third of `ultimate.txt` (~210k rules instead of ~660k). **Use it together with a DNS blocker**: `ultimate-dns.txt` (AdGuard Home, AdGuard DNS / NextDNS custom list, Pi-hole…) or `ultimate.srs` in sing-box. See [Lite](#lite) below. Search: Settings → custom filters → add the `ultimate-lite.txt` URL (one file; Search splits it for WebKit itself). Yab: Settings → Privacy → *Add List…* once per part. |
| **Yab**, without a DNS blocker | [`ultimate-1.txt`](https://github.com/huyhandes/ultimate-adblock/releases/latest/download/ultimate-1.txt), [`ultimate-2.txt`](https://github.com/huyhandes/ultimate-adblock/releases/latest/download/ultimate-2.txt)… | `ultimate.txt` split at 100k rules (under 6 MB each), because Yab rejects the whole file. Yab blocks inside WebKit, so it uses the network and element rules and skips scriptlets. Yab also silently stops at about 470k rules in total (around the middle of part 5), so the parts are ordered by priority: `my-rules.txt` first, then lists in `sources.txt` order. What gets dropped is the tail of the regional lists. |
| **Safari / iOS** content blocker apps | [`safari-1.json`](https://github.com/huyhandes/ultimate-adblock/releases/latest/download/safari-1.json), [`safari-2.json`](https://github.com/huyhandes/ultimate-adblock/releases/latest/download/safari-2.json)… | Content-blocker JSON, split at Safari's 150k rule limit. |

Only blockers that run in the browser can use cosmetic rules and scriptlets (`ultimate.txt`,
`ultimate-abp.txt`). Every other format carries the domain blocks, with each format's own
semantics handled correctly. `hosts.txt` and `domains.txt` list every subdomain, because those
formats have no wildcards. The others list only parent domains, because they cover subdomains.
List exceptions are kept where the format can express them (`ultimate-dns.txt`, dnsmasq,
Unbound, RPZ, Safari). Where it can't (Clash, Surge, sing-box, Squid…), the blocked parent of an
allowed domain is replaced by its blocked subdomains, so nothing allowed gets blocked.

For the lowest latency, use both: `ultimate-dns.txt` on your DNS server stops most ad and tracker
domains before a connection is even made, and `ultimate.txt` in the browser handles everything
DNS can't see (page elements, scriptlets, URL paths).

### sing-box

`ultimate.srs` is compiled by sing-box itself in CI. It's checked there: a listed domain's
subdomain must match. It was also tested live: sing-box 1.12 answered NXDOMAIN for a listed
domain and its subdomains, and passed clean domains on to the upstream. Config (sing-box 1.11+):

```json
{
  "dns": {
    "rules": [{ "rule_set": "ultimate", "action": "predefined", "rcode": "NXDOMAIN" }]
  },
  "route": {
    "rule_set": [{
      "tag": "ultimate", "type": "remote", "format": "binary",
      "url": "https://github.com/huyhandes/ultimate-adblock/releases/latest/download/ultimate.srs",
      "update_interval": "6h"
    }],
    "rules": [{ "rule_set": "ultimate", "action": "reject" }]
  }
}
```

### pfSense (pfBlockerNG)

Use [`domains.txt`](https://github.com/huyhandes/ultimate-adblock/releases/latest/download/domains.txt). pfBlockerNG reads it as plain domains. It does not read
`wildcard.txt` (`*.` lines fail its domain check) or `ultimate-dns.txt` (it only accepts `||x^`
from lists whose header says Adblock Plus or AdGuard).

1. **System → Package Manager → Available Packages**: install **pfBlockerNG**.
2. **Firewall → pfBlockerNG → DNSBL**: enable DNSBL. Python mode (*DNSBL Mode: Unbound python
   mode*) handles a list this size with less memory than the default mode.
3. **DNSBL → DNSBL Groups → Add**: name `ultimate`, then under *DNSBL Source Definitions* add
   `https://github.com/huyhandes/ultimate-adblock/releases/latest/download/domains.txt` with *State* `ON`. Set *Action* `Unbound`, *Update frequency* `Once a day`
   (the list is rebuilt daily), and save.
4. **Firewall → pfBlockerNG → Update**: choose *Reload* and *DNSBL*, then *Run*. The log should
   show about 290k domains.

Clients must use pfSense as their DNS server (the default when pfSense hands out DHCP). Leave
*Wildcard Blocking (TLD)* off: `domains.txt` already lists every subdomain, and wildcard mode would
also block the few subdomains the list explicitly allows. Turn off other ad lists in DNSBL that are
already inside (EasyList, EasyPrivacy, Peter Lowe, Dan Pollock, URLhaus, HaGeZi).

Without pfBlockerNG, pfSense's DNS Resolver (Unbound) can load [`unbound.conf`](https://github.com/huyhandes/ultimate-adblock/releases/latest/download/unbound.conf)
through *Custom options* (`server:` then `include: /path/unbound.conf`), but you then have to
download the file to pfSense and refresh it yourself, for example with a daily cron job.

## Lite

Half of `ultimate.txt` is plain `||domain^` blocks (HaGeZi, phishing and malware lists). A DNS
blocker does those better: before any connection, for every app, at no cost to the browser. And
about a quarter of the rest only matters on sites in languages most people never visit.
`ultimate-lite.txt` drops both:

1. every plain `||domain^` block that every DNS output blocks (`ultimate-dns.txt`, and also
   `ultimate.srs` / Clash / Surge, which have no exceptions). Rules with options (`$third-party`, `$popup`…), URL paths, cosmetic rules and
   scriptlets stay, because DNS can't do them.
2. every rule that only lists marked `regional` in `sources.txt` carry. A rule that any other
   list also has stays. The Vietnamese list (abpvn) is not marked; remove `regional` from the
   lines for languages you read, or add it to ones you don't.

Checked with uBO's engine on ~575k requests built from the lists: with no list marked regional,
`ultimate-lite.txt` + `ultimate-dns.txt`, and `ultimate-lite.txt` + the sing-box domain set, each
block every request `ultimate.txt` blocks (0 lost).

In WebKit browsers (Search, Yab) that is about 150k compiled rules instead of about 600k.

The catch: lite only gives full protection if your DNS really uses the DNS list. A browser
with its own DNS-over-HTTPS (Chrome/Firefox "Secure DNS") bypasses your DNS server: point that
setting at your blocking DNS, or turn it off.

## YouTube ads

Only a browser extension can block YouTube ads, because they come from the same servers as the
videos. DNS and hosts lists can't do it, and no list that claims to is telling the truth.

In uBlock Origin, the YouTube fixes live in uBO's built-in *uBlock filters* and *Quick fixes*
lists. They use **trusted** scriptlets (`trusted-*`), which uBO runs **only** from its own
built-in lists, never from a list you add. So `sources.txt` marks those lists `subtract`: you
keep them enabled in uBO, where they work, and `ultimate.txt` adds everything else on top
without loading any rule twice. Nothing to configure: that's uBO's default setup.

**Proof, every build:** `tools/youtube-check.mjs` takes the YouTube rules, builds them with
uBlock Origin's own scriptlet source code the way uBO injects them, and runs them in Chromium.
The test page serves an ad-laden YouTube player response, both as the first-load
`ytInitialPlayerResponse` and as the `fetch('/youtubei/v1/player')` call every later video makes.
It also checks YouTube ad and tracking requests, and the playback requests that must stay
untouched, in uBO's network engine. CI won't publish if it fails. Current result:

| Check | `ultimate.txt` alone | + uBO built-in lists (recommended) |
|---|---|---|
| 7 YouTube ad/tracking requests blocked | ✅ | ✅ (5 of them only thanks to `ultimate.txt`) |
| Playback, thumbnails, player API not blocked | ✅ | ✅ |
| First video: ad schedule stripped | ✅ (`set-constant` rules shipped in the list) | ✅ |
| Next videos: ad schedule stripped from `/player` fetch | ❌ needs the blocker's own YouTube rules | ✅ |

An empty list fails 13 of these checks, so the test can tell the difference.

AdGuard and Brave ship their own YouTube rules, like uBO does. Keep their default filters on.

The test page reproduces how YouTube delivers ads, not youtube.com itself. YouTube changes its
player often, and the uBO team updates Quick fixes within hours. That's why those rules stay in
uBO's own fast-updating list.

Chrome with Manifest V3 runs only *uBO Lite*, which can't add custom lists. On Chrome, use Brave,
or AdGuard's MV3 extension. Firefox with uBO is the strongest option.

## Add any list

Edit `sources.txt`. One URL or local file per line. The format is detected automatically, line
by line, so mixed files work too:

| Input format | Example |
|---|---|
| ABP / uBlock Origin / AdGuard filters | `\|\|ads.com^$third-party`, `site.com##.ad`, `site.com##+js(...)` |
| hosts files (any sink IP) | `0.0.0.0 ads.com`, `127.0.0.1 a.com b.com`, `:: ads.com` |
| plain / wildcard domain lists | `ads.com`, `*.ads.com`, `+.ads.com`, `.ads.com` (Squid/Privoxy) |
| AdGuard Home / DNS adblock syntax | `\|\|ads.com^`, `@@\|\|ok.com^`, `\|\|ads.com^$important` |
| dnsmasq | `address=/ads.com/0.0.0.0`, `address=/a.com/b.com/`, `local=/ads.com/`, `server=/ok.com/#` |
| Unbound | `local-zone: "ads.com." always_nxdomain`, `local-data: "ads.com A 0.0.0.0"` |
| RPZ zone (BIND, PowerDNS, Knot) | `ads.com CNAME .`, `ok.com CNAME rpz-passthru.` |
| Surge / Shadowrocket / Clash classic | `DOMAIN-SUFFIX,ads.com`, `DOMAIN,ads.com,REJECT`, `DOMAIN-SUFFIX,ok.com,DIRECT` |
| Quantumult X | `HOST-SUFFIX,ads.com,reject` |
| Clash / mihomo YAML rule-provider | `payload:` + `- '+.ads.com'` |
| sing-box rule-set source, Little Snitch `.lsrules`, Safari content-blocker, JSON arrays | detected by structure |
| Pi-hole regex (domain-equivalent ones) | `(\.\|^)ads\.com$`, `^ads\.com$` |
| URL lists | `https://ads.com/` (whole host), `https://site.com/ad.js` (just that URL) |
| MikroTik export | `add name=ads.com type=NXDOMAIN` |
| gzip-compressed lists (`.gz`), UTF-8 with or without BOM, CRLF line endings | |

Lines that can't be expressed exactly are skipped, never guessed. That includes keyword, IP and
GeoIP rules, upstream forwarding (`server=/x/8.8.8.8`), redirects to a real IP, `PROXY` policies,
and Pi-hole regexes broader than a domain. The report shows lines read vs. rules kept per source.

```
https://example.org/some-list.txt        # add a list
regional https://example.org/fr.txt      # a language list: left out of ultimate-lite.txt
override my-rules.txt                    # your rules: they always win
subtract https://example.org/builtin.txt # a list your blocker already loads
```

Put your own rules in `my-rules.txt`: `@@||site.com^` to never block a site, `||site.com^` to
always block one, or any cosmetic rule. Domains no list may ever block outright go in
`protect.txt`. Then rebuild, or push and let CI do it.

## How conflicts are resolved

Each build runs these steps in order. The report counts every rule removed and shows examples.

1. **Normalise.** Hosts entries and bare domains become `||domain^`. Options are sorted and aliases
   folded (`3p` = `third-party`, `1p` = `~third-party`, `xhr`, `frame`, `from=`…). Case and
   trailing `*` are dropped where they don't matter. So equivalent rules from different lists
   become identical.
2. **Deduplicate** exact and equivalent rules across all lists.
3. **Reject** rules uBO would discard anyway: AdGuard/ABP-only syntax (`#%#`, `#$#`, `$$`,
   `{css}` injection, `:-abp-properties`), unknown options, `$match-case` on non-regex
   patterns, and `trusted-*` / `$replace` from non-trusted lists. Also dangerous ones: patterns
   too short to be safe, `##body`-style generic hides, and whole-host blocks of a protected
   domain or any of its parents (a broken list can't ship `||com^`).
4. **`$badfilter`** is applied at compile time, including badfilters from subtracted lists.
5. **Your overrides win.** `@@||x^` removes every block on x and its subdomains from all
   outputs. Your block rules beat list exceptions.
6. **Redundancy.** If `||x.com^` is blocked, `||ads.x.com^` and `||x.com/ad.js$script` add
   nothing and are dropped. Rules that do more (`$popup`, `$redirect`, `$important`…) are kept.
7. **Subtract** rules already in lists your blocker loads.
8. **Merge** cosmetic filters that share a selector: `a.com##.ad` + `b.com##.ad` → `a.com,b.com##.ad`.

DNS outputs use only rules that block a whole host. List exceptions are honoured.
`ultimate-dns.txt` keeps only parent domains, since `||x^` covers subdomains there. `hosts.txt`
keeps every subdomain, since hosts files have no wildcards. `!#if` blocks are kept whole, and
same-origin `!#include` is followed.

## Measured

`node tools/verify.mjs --compare` loads the source lists, then `ultimate.txt`, into
**uBlock Origin's own engine** (`@gorhill/ubo-core`) and replays ~100k requests built from the
lists. Results with the default `sources.txt` (measured with 58 of its 73 added lists; the other 15
are on hosts the test machine could not reach, and CI fetches them):

| | 58 lists separately | `ultimate.txt` |
|---|---:|---:|
| Engine load time | 2.5 s | 1.8 s on a 4-core dev box |
| Match time per request | ~3.8–4.7 µs | ~3.2–3.9 µs |
| Requests with a different verdict | | **0 of 106,353** |
| Rules uBO's parser rejects | | 76 of 598,134 (`reason=`, `strict-third-party`: newer uBO options that the npm engine predates) |

`tools/check_formats.py` reads all 18 outputs back in. Each gives exactly the domain set its
format should (291,270 exact / 271,126 parents + 10 exceptions / 271,120 for formats without
exceptions). The real dnsmasq, `unbound-checkconf`, `named-checkzone` and `squid -k parse`
accept their files. Privoxy served its block page for a listed domain in a one-off test.
`clash.yaml`, `sing-box.json`, `littlesnitch.lsrules` and the Safari files are checked for
structure and limits, not yet by the apps themselves.

From 834k input rules: 170k duplicates, 33k redundant, 30k cosmetic lines merged, 2k already
in uBO, 2.1k needing a trusted list, 164 badfiltered, 105 unusable.

## Adding a source

Analyze a list before it goes into `sources.txt`:

```bash
python3 tools/analyze_source.py https://example.com/list.txt
```

It trial-builds the current sources with and without the candidate and gives a verdict (ADD, SKIP,
REVIEW or REJECT) with the reasons: rules only it adds, rules ublist would reject, protected
domains it tries to block, and domains it would unblock. In Claude Code, the `add-source` skill
(`.claude/skills/add-source/`) runs the analysis, adds what you approve, runs every check and ships it.

## Build it yourself

```bash
python3 ublist.py                                        # Python 3.9+, no dependencies; ~14.5 s, all 19 formats
```

```bash
python3 ublist.py --formats ultimate.txt,dnsmasq.conf    # only the ones you need
```

```bash
python3 tools/check_formats.py    # every output read back in + dnsmasq/Unbound/BIND/Squid if installed
```

```bash
python3 -m unittest test_ublist
```

```bash
npm install --prefix tools && node tools/verify.mjs --compare
```

```bash
node tools/youtube-check.mjs --ublock <path to a gorhill/uBlock checkout>   # needs Playwright + Chromium
```

`--offline` rebuilds from the cache. Downloads use ETag / Last-Modified. If a list is down, its
last good copy is used. If no list loads, nothing is published.

`.github/workflows/build.yml` rebuilds daily, on every push that touches the code or
lists, and on demand.

1. **build** (~30 s): unit tests, `ublist.py`, `ultimate.srs` via sing-box, then a fingerprint of
   the rules (timestamps ignored). Scheduled runs stop here if nothing changed since the latest
   release.
2. **check-formats**, **check-ubo** and **check-youtube** run in parallel on the build's output:
   the format round trip with the real dnsmasq / Unbound / BIND / Squid / sing-box, uBO's engine
   check, and the YouTube check.
3. **release**: only if all three pass. Publishes a `lists-YYYYMMDD-HHMM` release marked latest
   and keeps the 10 newest.

Speed: list parsing and output writing run in parallel processes, and per-rule facts are computed
once. A full build of 834k input rules into 19 formats takes ~14.5 s on 4 cores, downloads excluded.

## Licence note

The compiled lists are derived from EasyList (GPLv3 / CC BY-SA 3.0), AdGuard filters (GPLv3)
and HaGeZi (GPLv3). If you publish `dist/`, those licences apply to it.
