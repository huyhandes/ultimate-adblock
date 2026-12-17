# Build report

Built 2026-12-17 17:55 UTC in 8.8s.

| Output | Rules |
|---|---:|
| `ultimate.txt` (uBlock Origin, AdGuard, Brave) | 343661 (+0 conditional blocks) |
| `ultimate-dns.txt` (AdGuard Home, Pi-hole, Technitium) | 265746 |
| `hosts.txt` (hosts file, routers) | 285020 |

## Sources

| Mode | Source | Status | Lines | Rules | Only this list |
|---|---|---|---:|---:|---:|
| add | https://raw.githubusercontent.com/easylist/easylist/gh-pages/easylist.txt | cached (offline) | 82738 | 82460 | 345 |
| add | https://raw.githubusercontent.com/easylist/easylist/gh-pages/easyprivacy.txt | cached (offline) | 57880 | 57100 | 37470 |
| add | https://raw.githubusercontent.com/AdguardTeam/FiltersRegistry/master/platforms/extension/ublock/filters/2.txt | cached (offline) | 156055 | 139939 | 45747 |
| add | https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.txt | cached (offline) | 236674 | 236660 | 172226 |
| override | my-rules.txt | local | 4 | 0 | 0 |
| subtract | https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/filters.txt | cached (offline) | 42873 | 23003 | - |
| subtract | https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/quick-fixes.txt | cached (offline) | 719 | 425 | - |
| subtract | https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/privacy.txt | cached (offline) | 3674 | 1818 | - |
| subtract | https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/badware.txt | cached (offline) | 6885 | 4727 | - |
| subtract | https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/unbreak.txt | cached (offline) | 6102 | 2535 | - |
| subtract | https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/resource-abuse.txt | cached (offline) | 228 | 78 | - |

"Only this list" = rules in the final browser list that no other source provides.

## What was removed and why

| Reason | Rules | Examples |
|---|---:|---|
| duplicate | 140620 | `openalternative.co##div:has(> div > h2 > a[href="/advertise"])` `.js?id=gtm-` `://sgtm.` |
| redundant (covered by a broader block) | 25513 | `\|\|golfweek.com.ssl.sc.omtrdc.net^` `\|\|net.d3.sc.omtrdc.net^` `\|\|xen10.goaserv.com^` |
| merged cosmetic lines saved | 4593 |  |
| already in a subtracted list | 1612 | `tube.shegods.com##.main-gal > .right-gallery` `@@\|\|lewdzone.com^$generichide` `imeteo.sk##.page-container__ad-container` |
| disabled by $badfilter | 107 | `@@\|\|notion.so^$generichide` `\|\|ads.pinterest.com^` `\|\|cpmstar.com^` |
| ABP/AdGuard-only syntax | 51 | `cyberchef.org###workspace-wrapper > [id][style*="height"] {height: 100% !importa` `justjared.com##.banner-spacer-top {max-height: 50px !important;}` `justjared.com##[role="banner"] {top:0 !important}` |
| unsupported option | 2 | `.com/aS/feedclick?s=$all,match-case` `\|\|nuvid.com/NB*.js$match-case` |
