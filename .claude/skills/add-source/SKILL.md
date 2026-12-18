---
name: add-source
description: Analyze one or more candidate filter lists (URLs or paths, any format) and, only after the user approves, add them to sources.txt, rebuild, run every check, push and confirm the release. Use whenever the user wants to add, try, compare or evaluate a new blocklist/filter list/hosts file for this repo.
---

# Add a source list

Never edit `sources.txt` before the analysis is done and the user has said which lists to add.

## 1. Analyze

```bash
python3 tools/analyze_source.py <url-or-path> [<url-or-path> ...]
```

Prefix a candidate with `subtract ` or `override ` to test that mode (default `add`). `--offline`
builds the current sources from `.cache` (faster; run `python3 ublist.py` once first if `.cache` is
empty). It trial-builds the current `sources.txt` with and without each candidate and prints, per
candidate: header metadata, rules parsed, what would be rejected and why, rules only it
provides, browser/DNS size change, and a verdict:

| Verdict | Meaning | What to do |
|---|---|---|
| ADD | loads, mostly usable, contributes new rules | recommend it |
| SKIP | already in `sources.txt`, or adds < max(20, 1%) unique rules | say it's redundant; don't add unless the user insists |
| REVIEW | >20% unusable, blocks a protected domain, or unblocks domains the current list blocks | explain each reason (below); user decides |
| REJECT | couldn't download or parse | check the URL; if the sandbox proxy refused the host, say CI can reach it and offer a GitHub mirror |

Before recommending, also check:
- **A better URL exists**: prefer `raw.githubusercontent.com` mirrors; for AdGuard lists use the uBO build
  `https://raw.githubusercontent.com/AdguardTeam/FiltersRegistry/master/platforms/extension/ublock/filters/<id>.txt`
  (a high "ABP/AdGuard-only syntax" count means the wrong build was given).
- **uBO's own lists** (`uBlockOrigin/uAssets/master/filters/filters.txt`, `quick-fixes`, `privacy`, `badware`,
  `unbreak`, `resource-abuse`): they are `subtract` entries on purpose. Their trusted scriptlets (the
  YouTube fixes) only run from uBO's built-in lists, so they must stay enabled in uBO, not merged.
- **Unblocks**: an allow list or `$badfilter` can silently undo blocks. List the examples and ask whether
  that's intended; a false-positive fix belongs in `my-rules.txt` instead.
- **Protected domains** (`protect.txt`): those rules are always rejected; a list with many of them is risky.
- **Licence/homepage** from the header: mention it when it's missing or non-free.

Report in a short table: candidate, verdict, unique rules, rejected %, notable issues. Then ask which to add.

## 2. Add (after approval)

Append each approved list to the matching section of `sources.txt` (ads/trackers, annoyances,
regional…) with a `#` comment line naming it. Re-run the analyzer on the final set if several were
added at once, since they may duplicate each other.

## 3. Verify

```bash
python3 -m unittest -q test_ublist
python3 ublist.py
python3 tools/check_formats.py
(cd tools && npm install --no-audit --no-fund) && node tools/verify.mjs --compare
git clone -q --depth 1 --filter=blob:none --sparse https://github.com/gorhill/uBlock.git /tmp/ublock && git -C /tmp/ublock sparse-checkout set src/js/resources
node tools/youtube-check.mjs --ublock /tmp/ublock
```

All must pass: 0 verdicts differ in `verify.mjs`, uBO parser rejections under 0.1%, every format round
trip PASS, all YouTube checks pass. If a new list breaks one, fix the cause or drop the list; never
loosen a check to get it through. Update the numbers in README's "Measured" section if they moved.

## 4. Ship

Commit with the repo owner's GitHub noreply email (see `git log -1 --format=%ae`), push to `main`,
then watch the workflow run until the `release` job finishes and confirm the new release's
`report.md` shows each added source as fetched (not `FAILED`).
