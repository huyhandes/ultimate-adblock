# Ultimate Adblock List

One list instead of ten. `ublist.py` pulls in any lists you name, resolves every conflict
between them, throws out what your blocker can't use, and writes a single lean list for your
browser, your DNS server and your hosts file. `dist/report.md` shows what happened to
every rule, so nothing is hidden.

## Use it

Subscribe to the raw URL of a file in `dist/` (after you push this repo to GitHub, it's
`https://raw.githubusercontent.com/<you>/<repo>/main/dist/<file>`).

| Where | File | How |
|---|---|---|
| **uBlock Origin** (Firefox, Chromium MV2) | `ultimate.txt` | Dashboard → Filter lists → *Import…* → paste the URL → Apply. Keep the **uBlock filters** group on (it carries the YouTube fixes, see below). Turn off EasyList and EasyPrivacy: they are already inside. |
| **AdGuard** extension / app | `ultimate.txt` | Settings → Filters → Custom → Add custom filter. |
| **Brave** | `ultimate.txt` | `brave://settings/shields/filters` → Add custom filter list. |
| **AdGuard Home / Pi-hole / Technitium** | `ultimate-dns.txt` | Add it as a blocklist. It blocks for every device on your network. |
| Router, `/etc/hosts`, anything else | `hosts.txt` | Plain `0.0.0.0 domain` lines. |

For the lowest latency, use both: `ultimate-dns.txt` on your DNS server stops most ad and tracker
domains before a connection is even made, and `ultimate.txt` in the browser handles everything
DNS can't see (page elements, scriptlets, URL paths).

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

Edit `sources.txt`. One URL or local file per line, in any format: ABP / uBO / AdGuard filters,
hosts files, plain domain lists.

```
https://example.org/some-list.txt        # add a list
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
lists. Results with the default `sources.txt`:

| | 4 lists separately | `ultimate.txt` |
|---|---:|---:|
| Engine load time | 2.2 s | **1.5 s** |
| Match time per request | ~3 µs | ~3 µs (same) |
| Requests with a different verdict | | **0 of 100,961** |
| Rules uBO's parser rejects | | 1 of 343,661 |

From 516k input rules: 140k duplicates, 25k redundant, 4.6k cosmetic lines merged, 1.6k already
in uBO, 107 badfiltered, 53 unusable.

## Build it yourself

```bash
python3 ublist.py            # Python 3.9+, no dependencies; ~10 s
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

`.github/workflows/build.yml` rebuilds every 6 hours. It runs the tests, the uBO check and the YouTube check, and
commits `dist/` only when rules actually change. Enable Actions with write permission on your
repo.

## Licence note

The compiled lists are derived from EasyList (GPLv3 / CC BY-SA 3.0), AdGuard filters (GPLv3)
and HaGeZi (GPLv3). If you publish `dist/`, those licences apply to it.
