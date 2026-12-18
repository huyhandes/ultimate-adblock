#!/usr/bin/env python3
"""ublist - compile any number of adblock lists into one lean, conflict-resolved list.

Reads sources.txt, fetches every list (with HTTP caching), normalises every rule
(hosts files, plain domain lists, ABP / uBlock Origin / AdGuard syntax), then:

  * removes exact and equivalent duplicates (option order, aliases, case, `^*`)
  * applies `$badfilter` at compile time
  * drops rules made redundant by a broader `||domain^` block
  * rejects rules uBO cannot use (AdGuard-only syntax, unknown options,
    `trusted-*` scriptlets that uBO ignores in third-party lists) and rules that
    are dangerously broad or would block a protected domain
  * lets your own `override` rules win over every list
  * subtracts `subtract` lists you already have enabled in your blocker,
    so nothing is loaded twice
  * merges cosmetic filters that share a selector (`a.com##.ad` + `b.com##.ad`)

Reads any format: ABP / uBO / AdGuard, hosts, plain/wildcard domains, dnsmasq, Unbound, RPZ,
Surge / Clash / Quantumult X / sing-box rule sets, Little Snitch, Safari JSON, Pi-hole regex,
URL lists, MikroTik, gzip. Writes every format in FORMATS below, plus dist/report.md.

Python 3.9+ standard library only.
"""
import argparse
import gzip
import hashlib
import json
import multiprocessing
import os
import re
import sys
import time
import urllib.parse
import urllib.request
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor

ROOT = os.path.dirname(os.path.abspath(__file__))

# --- syntax -----------------------------------------------------------------

COSMETIC_RE = re.compile(r'^([^#$"\s]*?)(#@?(?:\$\?|[?$%])?#|\$@?\$)(.+)$')
HOSTS_RE = re.compile(r'^(?:0\.0\.0\.0|127\.0\.0\.1|::1?|0)\s+(.+)$')
HOST_RE = re.compile(r'^(?=.{1,253}$)[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?(?:\.[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?)+$')
OPTS_RE = re.compile(r'^[A-Za-z0-9_~=,|.*:\-]+$')
ANCHOR_RE = re.compile(r'^\|\|([a-z0-9_.-]+)(?=[\^/]|$)')
IP_RE = re.compile(r'^\d+\.\d+\.\d+\.\d+$')
PURE_RE = re.compile(r'\|\|([a-z0-9_.-]+)\^')  # the dominant rule shape: fast paths below

# --- other input formats, all mapped onto `||host^` / `@@||host^` ---
SINK_IPS = {'', '0.0.0.0', '127.0.0.1', '::', '::1', '#'}
DNSMASQ_RE = re.compile(r'^(address|local|server)=/(.+)/([^/]*)$')
UNBOUND_ZONE_RE = re.compile(r'^local-zone:\s*"?([^"\s]+?)\.?"?\s+(\w+)\s*$', re.I)
UNBOUND_DATA_RE = re.compile(r'^local-data:\s*"([^"\s]+?)\.?\s+(?:\d+\s+)?(?:IN\s+)?(?:A|AAAA)\s+([^"\s]+)\s*"', re.I)
UNBOUND_BLOCK = {'always_nxdomain', 'always_refuse', 'always_null', 'always_deny', 'refuse', 'deny',
                 'static', 'redirect', 'inform_deny', 'nodefault'}
UNBOUND_ALLOW = {'transparent', 'typetransparent', 'always_transparent'}
RPZ_RE = re.compile(r'^(\*\.)?([a-z0-9_.-]+?)\.?\s+(?:\d+\s+)?(?:IN\s+)?CNAME\s+(\S+?)\s*(?:;.*)?$', re.I)
RULESET_RE = re.compile(r'^(DOMAIN|DOMAIN-SUFFIX|HOST|HOST-SUFFIX)\s*,\s*([^,\s]+)\s*(?:,\s*([^,\s]+))?', re.I)
RULESET_OTHER = re.compile(r'^(DOMAIN-KEYWORD|DOMAIN-REGEX|DOMAIN-WILDCARD|HOST-KEYWORD|HOST-WILDCARD|IP-CIDR6?|IP6-CIDR|'
                           r'IP-ASN|GEOIP|GEOSITE|PROCESS-NAME|PROCESS-PATH|URL-REGEX|USER-AGENT|DST-PORT|SRC-PORT|'
                           r'SRC-IP-CIDR|AND|OR|NOT|RULE-SET|MATCH|FINAL)\s*,', re.I)
PIHOLE_RE = re.compile(r'^(?:\(\\\.\|\^\)|\(\^\|\\\.\)|\^)((?:[a-z0-9_-]+\\\.)+[a-z0-9_-]+)\$$', re.I)
MIKROTIK_RE = re.compile(r'^add\b.*\bname=("?)([a-z0-9_.-]+)\1.*\b(?:type=nxdomain|address=(?:0\.0\.0\.0|127\.0\.0\.1|::1?)\b)', re.I)
URL_RE = re.compile(r'^https?://([^/:?#\s]+)(?::\d+)?([/?][^#\s]*)?(?:#\S*)?$', re.I)
SAFARI_RE = re.compile(r'^\^\[\^:\]\+://\+\(\[\^:/\]\+\\\.\)\?(.+)\[:/\]$')
CONFIG_NOISE = re.compile(r'^(server:|payload:|\$TTL\b|\$ORIGIN\b|\$INCLUDE\b|@\s|/ip dns static)', re.I)

LOCAL_HOSTS = {'localhost', 'localhost.localdomain', 'local', 'broadcasthost',
               'ip6-localhost', 'ip6-loopback', 'ip6-localnet', 'ip6-mcastprefix',
               'ip6-allnodes', 'ip6-allrouters', 'ip6-allhosts', '0.0.0.0'}
# A bare "foo.js" in an ABP list is a URL fragment, not a hostname.
FILE_EXT = {'js', 'php', 'html', 'htm', 'gif', 'png', 'jpg', 'jpeg', 'css', 'swf', 'json',
            'xml', 'aspx', 'asp', 'cgi', 'txt', 'svg', 'webp', 'mp4', 'ico', 'jsp'}  # never a real TLD

ALIASES = {'3p': 'third-party', 'xhr': 'xmlhttprequest', 'css': 'stylesheet',
           'frame': 'subdocument', 'doc': 'document', 'ghide': 'generichide',
           'ehide': 'elemhide', 'shide': 'specifichide', 'from': 'domain',
           'beacon': 'ping', 'queryprune': 'removeparam', 'strict1p': 'strict-first-party',
           'strict3p': 'strict-third-party'}

# Options uBlock Origin understands; a rule with anything else is dead weight in uBO.
UBO_OPTS = {'all', 'badfilter', 'cname', 'csp', 'stylesheet', 'denyallow', 'document',
            'domain', 'elemhide', 'empty', 'third-party', 'font', 'subdocument',
            'genericblock', 'generichide', 'header', 'image', 'important', 'inline-font',
            'inline-script', 'ipaddress', 'match-case', 'media', 'method', 'mp4', 'object',
            'object-subrequest', 'other', 'permissions', 'ping', 'popunder', 'popup',
            'redirect', 'redirect-rule', 'removeparam', 'replace', 'script', 'specifichide',
            'strict-first-party', 'strict-third-party', 'to', 'uritransform', 'urlskip',
            'websocket', 'xmlhttprequest', 'webrtc', 'reason', 'rewrite'}
TRUSTED_ONLY_OPTS = {'replace', 'urlskip', 'uritransform'}
# Options that only narrow what `||host^` already blocks: such a rule is redundant
# when a plain `||host^` (or a parent) exists.
SUBSET_OPTS = {'script', 'image', 'stylesheet', 'xmlhttprequest', 'subdocument', 'media',
               'font', 'object', 'ping', 'websocket', 'other', 'third-party', 'domain',
               'document', 'match-case', 'all'}
PURE_OPTS = {'important', 'all', 'document'}  # still "block the whole host"
UBO_SEPS = {'##', '#@#', '#?#', '#@?#'}
BAD_GENERIC = {'body', 'html', '*', ':root', 'div', 'span', 'a', 'img', 'head', 'iframe'}


def normalize_opt(o):
    name, eq, val = o.partition('=')
    neg = name.startswith('~')
    name = ALIASES.get(name.lstrip('~').lower(), name.lstrip('~').lower())
    if name in ('first-party', '1p'):
        name, neg = 'third-party', not neg
    if name in ('domain', 'denyallow', 'to') and val:
        val = '|'.join(sorted(set(val.lower().split('|'))))
    return ('~' if neg else '') + name + (eq + val if eq else '')


def split_net(rule):
    """-> (is_exception, pattern, [options] or None). Options are only split when unambiguous."""
    exc = rule.startswith('@@')
    pat = rule[2:] if exc else rule
    i = pat.rfind('$')
    if i >= 0 and OPTS_RE.match(pat[i + 1:]):
        return exc, pat[:i], pat[i + 1:].split(',')
    return exc, pat, None


def host_rule(host, allow=False):
    h = host.strip().strip('\'"').lower().rstrip('.')
    if h.startswith(('*.', '+.')):
        h = h[2:]
    h = h.lstrip('.')
    if h in LOCAL_HOSTS or not (HOST_RE.match(h) or re.match(r'^[a-z][a-z0-9-]*$', h)):
        return []
    return [('@@||%s^' if allow else '||%s^') % h]


def normalize_other(line):
    """Non-ABP formats -> rules, or None when the line is not one of them."""
    m = DNSMASQ_RE.match(line)
    if m:
        kind, doms, target = m.groups()
        if kind == 'server' and target.strip() != '#':
            return []                    # forwarding to an upstream, not a block
        if kind == 'address' and target.strip() not in SINK_IPS:
            return []                    # redirect to a real address
        return [r for d in doms.split('/') for r in host_rule(d, kind == 'server')]
    m = UNBOUND_ZONE_RE.match(line)
    if m:
        t = m.group(2).lower()
        return host_rule(m.group(1), t in UNBOUND_ALLOW) if t in UNBOUND_BLOCK | UNBOUND_ALLOW else []
    m = UNBOUND_DATA_RE.match(line)
    if m:
        return host_rule(m.group(1)) if m.group(2) in SINK_IPS else []
    m = RULESET_RE.match(line)           # Surge / Clash / Shadowrocket / Quantumult X
    if m:
        policy = (m.group(3) or 'reject').lower()
        if policy.startswith('reject'):
            return host_rule(m.group(2))
        return host_rule(m.group(2), True) if policy == 'direct' else []
    if RULESET_OTHER.match(line) or CONFIG_NOISE.match(line) or line[0] in '{}':
        return []                        # keyword/IP/GeoIP rules, config headers, Privoxy actions
    m = MIKROTIK_RE.match(line)
    if m:
        return host_rule(m.group(2))
    m = PIHOLE_RE.match(line)
    if m:
        return host_rule(m.group(1).replace('\\.', '.'))
    if line[:2] in ('*.', '+.') or line[0] == '.':  # wildcard / Clash / Squid / Privoxy domain
        h = line.lstrip('*+.').lower().rstrip('.')
        if HOST_RE.match(h) and h.rsplit('.', 1)[1] not in FILE_EXT:  # not `*.gif` or `.adserver.`
            return host_rule(h)
    m = URL_RE.match(line)
    if m:
        host, path = m.group(1), m.group(2) or ''
        if path in ('', '/'):
            return host_rule(host)
        return [] if re.search(r'[$^*|]', path) else ['||%s%s' % (host.lower(), path)]
    if '\\.' in line and line[0] not in '/|@' and not COSMETIC_RE.match(line):
        return []  # a Pi-hole style domain regex with no exact equivalent
    return None


def normalize(line):
    """One raw list line -> list of normalised rules (empty for comments/garbage)."""
    line = line.strip().lstrip('\ufeff')
    if line[:2] == '||' and line[-1:] == '^' and PURE_RE.fullmatch(line.lower()):
        return [line.lower()]
    if not line or line[0] in '!;' or (line[0] == '[' and line[-1] == ']'):
        return []
    if line[0] == '#' and not COSMETIC_RE.match(line):
        return []  # hosts-file / config comment
    if line.startswith('- '):  # YAML list item (Clash rule-provider payload)
        line = line[2:].strip().strip('\'"')
    m = HOSTS_RE.match(line)
    if m:
        out = []
        for h in m.group(1).split('#')[0].split():
            h = h.lower().rstrip('.')
            if h not in LOCAL_HOSTS and HOST_RE.match(h):
                out.append('||%s^' % h)
        return out
    other = normalize_other(line)
    if other is not None:
        return other
    low = line.lower().rstrip('.')
    if HOST_RE.match(low) and low.rsplit('.', 1)[1] not in FILE_EXT:
        return ['||%s^' % low]  # plain domain list entry
    if line.startswith('[$'):
        return [line]  # AdGuard modifier prefix, rejected later
    m = COSMETIC_RE.match(line)
    if m and not line.startswith(('|', '@@', '/')):
        doms, sep, body = m.groups()
        doms = ','.join(sorted({d.strip().lower() for d in doms.split(',') if d.strip()}))
        return [doms + sep + body]
    exc, pat, opts = split_net(line)
    if opts is not None:
        opts = sorted({normalize_opt(o) for o in opts if o})
    regex = len(pat) > 1 and pat[0] == '/' and pat[-1] == '/'
    if not regex:
        if not (opts and 'match-case' in opts):
            pat = pat.lower()
        stripped = pat.rstrip('*') or '*'  # a trailing wildcard never changes a match...
        if not (len(stripped) > 1 and stripped[0] == '/' and stripped[-1] == '/'):
            pat = stripped  # ...unless stripping it turns `/ads/*` into the regex `/ads/`
    return [('@@' if exc else '') + pat + ('$' + ','.join(opts) if opts else '')]


def anchored_host(pattern):
    """`||ads.x.com^foo` -> ('ads.x.com', pure?) or (None, False)."""
    m = ANCHOR_RE.match(pattern)
    if not m:
        return None, False
    return m.group(1).rstrip('.'), pattern == '||%s^' % m.group(1)  # `||x.com` also hits x.community


def pure_host(rule):
    """Host of a rule that blocks/allows a whole hostname (usable for DNS), else None."""
    if COSMETIC_RE.match(rule) and not rule.startswith(('|', '@@')):
        return None
    _, pat, opts = split_net(rule)
    if opts is None and '$' in pat:
        return None
    host, pure = anchored_host(pat)
    if not pure or (opts and {o.lstrip('~').split('=')[0] for o in opts} - PURE_OPTS):
        return None
    if opts and any(o.startswith('~') for o in opts):
        return None
    return host


def parents(host):
    """'a.b.c.com' -> ['a.b.c.com', 'b.c.com', 'c.com', 'com']"""
    parts = host.split('.')
    return ['.'.join(parts[i:]) for i in range(len(parts))]


def covered(host, domains, strict=False):
    """Is host (unless strict) or any parent domain of it in domains? Hot path: no lists built."""
    if not strict and host in domains:
        return True
    i = host.find('.')
    while i >= 0:
        if host[i + 1:] in domains:
            return True
        i = host.find('.', i + 1)
    return False


# --- protection / rejection ---------------------------------------------------

class Protect:
    """Domains no list may block. `x.com` protects x.com and every parent (so `||com^`
    is rejected too); `*.x.com` additionally protects all subdomains."""

    def __init__(self, entries):
        self.exact, self.wild = set(), set()
        for e in entries:
            e = e.strip().lower()
            if e.startswith('*.'):
                self.wild.add(e[2:])
                self.exact.add(e[2:])
            elif e:
                self.exact.add(e)
        self.parents = {p for e in self.exact for p in parents(e)}

    def blocks(self, host):
        return host in self.parents or covered(host, self.wild)


def reject_reason(rule, protect):
    m = PURE_RE.fullmatch(rule)
    if m:
        host = m.group(1).rstrip('.')
        return 'too broad' if len(host) < 3 else 'blocks a protected domain' if protect.blocks(host) else None
    if rule.startswith('[$'):
        return 'ABP/AdGuard-only syntax'
    if COSMETIC_RE.match(rule) and not rule.startswith(('|', '@@', '/')):
        doms, sep, body = COSMETIC_RE.match(rule).groups()
        if sep not in UBO_SEPS:
            return 'ABP/AdGuard-only syntax'
        if (re.search(r'\s\{[^{}]*\}\s*$', body) and ':style(' not in body) or \
                ':-abp-properties(' in body:
            return 'ABP/AdGuard-only syntax'
        if body.startswith('+js(trusted-'):
            return 'needs trusted list (uBO ignores it here)'
        if not doms and sep == '##' and body.strip() in BAD_GENERIC:
            return 'too broad'
        return None
    exc, pat, opts = split_net(rule)
    names = {o.lstrip('~').split('=')[0] for o in opts or []}
    if opts is None and re.search(r'[$,](?:replace|urlskip|uritransform)=', rule):
        return 'needs trusted list (uBO ignores it here)'  # value has chars split_net won't split on
    if names - UBO_OPTS and not all(n.strip('_') == '' for n in names - UBO_OPTS):
        return 'unsupported option'
    if 'match-case' in names and not (len(pat) > 1 and pat[0] == '/' and pat[-1] == '/'):
        return 'unsupported option'  # uBO accepts match-case on regex filters only
    if names & TRUSTED_ONLY_OPTS:
        return 'needs trusted list (uBO ignores it here)'
    if exc:
        return None
    if len(pat.strip('|^*')) < 3 and not names:
        return 'too broad'
    host, pure = anchored_host(pat)
    if host and pure and not (names - PURE_OPTS) and protect.blocks(host):
        return 'blocks a protected domain'
    return None


ABP_OPTS = {'script', 'image', 'stylesheet', 'object', 'xmlhttprequest', 'subdocument', 'ping', 'websocket',
            'webrtc', 'document', 'elemhide', 'generichide', 'genericblock', 'popup', 'font', 'media',
            'other', 'third-party', 'domain', 'sitekey', 'match-case', 'csp', 'rewrite', 'header'}
UBO_ONLY_CSS = re.compile(r'^\+js\(|^\^|:(?:style|remove|has-text|upward|matches-[a-z-]+|min-text-length|'
                          r'watch-attr|others|remove-attr|remove-class|xpath|contains)\(')


def abp_rule(rule):
    """The rule as Adblock Plus / AdBlock understand it (no uBO/AdGuard extensions), or None."""
    if COSMETIC_RE.match(rule) and not rule.startswith(('|', '@@', '/')):
        doms, sep, body = COSMETIC_RE.match(rule).groups()
        if sep not in UBO_SEPS or UBO_ONLY_CSS.search(body) or not (sep in ('##', '#@#') or '-abp-' in body):
            return None
        all_d = [d for d in doms.split(',') if d]
        keep = [d for d in all_d if not (d.endswith('.*') or '/' in d)]
        if any(d.startswith('~') for d in set(all_d) - set(keep)) or (all_d and not keep):
            return None  # dropping a negated (or every) domain would change what the rule hits
        return ','.join(keep) + sep + body
    exc, pat, opts = split_net(rule)
    if opts is None:
        return None if '$' in pat else rule
    names = {o.lstrip('~').split('=')[0] for o in opts}
    if names - ABP_OPTS or any(o.startswith('domain=') and '.*' in o for o in opts):
        return None
    return rule


def abp_ok(rule):
    return abp_rule(rule) is not None


# --- fetching ---------------------------------------------------------------

def decode(data):
    if data[:2] == b'\x1f\x8b':
        data = gzip.decompress(data)  # .gz lists
    return data.decode('utf-8-sig', errors='replace')


def fetch(url, cache_dir, offline=False):
    """-> (text, status). Conditional GET with ETag/Last-Modified; falls back to cache."""
    if not re.match(r'^https?://', url):
        path = url if os.path.isabs(url) else os.path.join(ROOT, url)
        with open(path, 'rb') as f:
            return decode(f.read()), 'local'
    key = hashlib.sha1(url.encode()).hexdigest()[:16]
    body_p, meta_p = os.path.join(cache_dir, key + '.txt'), os.path.join(cache_dir, key + '.json')
    meta = json.load(open(meta_p)) if os.path.exists(meta_p) else {}
    cached = os.path.exists(body_p)
    if offline:
        if cached:
            return open(body_p, encoding='utf-8').read(), 'cached (offline)'
        raise RuntimeError('offline and not cached')
    req = urllib.request.Request(url, headers={'User-Agent': 'ublist/1.0'})
    if cached and meta.get('etag'):
        req.add_header('If-None-Match', meta['etag'])
    if cached and meta.get('last_modified'):
        req.add_header('If-Modified-Since', meta['last_modified'])
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            text = decode(r.read())
            if text.lstrip()[:15].lower().startswith(('<!doctype html', '<html')):
                raise RuntimeError('got an HTML page, not a filter list')
            os.makedirs(cache_dir, exist_ok=True)
            with open(body_p, 'w', encoding='utf-8') as f:
                f.write(text)
            with open(meta_p, 'w') as f:
                json.dump({'etag': r.headers.get('ETag'), 'last_modified': r.headers.get('Last-Modified')}, f)
            return text, 'fetched'
    except Exception as e:
        if getattr(e, 'code', None) == 304:
            return open(body_p, encoding='utf-8').read(), 'not modified'
        if cached:
            print('warning: %s: %s; using cached copy' % (url, e), file=sys.stderr)
            return open(body_p, encoding='utf-8').read(), 'FAILED, used cache'
        raise


JSON_LIST_KEYS = {'denied-remote-domains', 'denied-remote-hosts', 'remote-domains', 'remote-hosts',
                  'domain', 'domain_suffix', 'domains', 'hosts', 'blocklist', 'payload'}


def json_rules(o, allow=False):
    """Little Snitch .lsrules, sing-box rule-sets, Safari content blockers, plain JSON arrays."""
    if isinstance(o, str):
        return ['@@' + r if allow and not r.startswith('@@') and pure_host(r) else r for r in normalize(o)]
    if isinstance(o, list):
        return [r for x in o for r in json_rules(x, allow)]
    if not isinstance(o, dict):
        return []
    if isinstance(o.get('trigger'), dict):  # Safari content blocker rule
        m = SAFARI_RE.match(o['trigger'].get('url-filter', ''))
        act = (o.get('action') or {}).get('type')
        if m and act in ('block', 'ignore-previous-rules') and not set(o['trigger']) - {'url-filter'}:
            return host_rule(m.group(1).replace('\\.', '.'), act != 'block')
        return []
    allow = allow or str(o.get('action', '')).lower() == 'allow'
    out = []
    for k, v in o.items():
        if k in JSON_LIST_KEYS or k.startswith('allowed-remote-'):
            out += json_rules(v, allow or k.startswith('allowed-'))
        elif k == 'rules':
            out += json_rules(v, allow)
    return out


def parse_rpz(text):
    """BIND/PowerDNS/Knot response-policy zone: `d CNAME .` blocks, `rpz-passthru.` allows."""
    out = []
    for line in text.splitlines():
        m = RPZ_RE.match(line.strip())
        if m and m.group(3).lower() in ('.', '*.', 'rpz-passthru.'):
            out += host_rule(m.group(2), m.group(3).lower() == 'rpz-passthru.')
    return out


def parse_list(text, url, cache_dir, offline, depth=0):
    """-> (rules, preprocessor_blocks, raw_line_count). Resolves same-origin `!#include`."""
    head = text.lstrip('\ufeff \t\r\n')
    if head[:1] in '{[':
        try:
            return json_rules(json.loads(head)), [], text.count('\n') + 1
        except ValueError:
            pass  # `[Adblock Plus 2.0]` and friends
    if re.search(r'\bIN\s+SOA\b|\sCNAME\s+(?:\.|rpz-passthru\.)\s*$', head[:20000], re.M):
        return parse_rpz(text), [], text.count('\n') + 1
    rules, blocks, buf, depth_if, n = [], [], [], 0, 0
    for raw in text.splitlines():
        n += 1
        s = raw.strip()
        if s.startswith('!#include ') and not depth_if and depth < 3:
            target = urllib.parse.urljoin(url, s.split(None, 1)[1]) if '://' in url \
                else os.path.join(os.path.dirname(url), s.split(None, 1)[1])
            if '://' in url and urllib.parse.urlparse(target).netloc != urllib.parse.urlparse(url).netloc:
                continue  # uBO only honours same-origin includes
            try:
                r, b, c = parse_list(fetch(target, cache_dir, offline)[0], target, cache_dir, offline, depth + 1)
                rules += r; blocks += b; n += c
            except Exception as e:
                print('warning: include %s: %s' % (target, e), file=sys.stderr)
            continue
        # `!#if` blocks are kept verbatim as units: reordering their lines would break them
        if s.startswith('!#if'):
            depth_if += 1
        if depth_if:
            if s and (not s.startswith('!') or s.startswith('!#')):
                buf.append(s)
            if s.startswith('!#endif'):
                depth_if -= 1
                if not depth_if:
                    blocks.append('\n'.join(buf)); buf = []
            continue
        rules += normalize(s)
    if depth_if:  # unterminated !#if: close it so it cannot swallow the rest of our list
        blocks.append('\n'.join(buf + ['!#endif'] * depth_if))
    return rules, blocks, n


def read_lines(path):
    if not os.path.exists(path):
        return []
    with open(path, encoding='utf-8') as f:
        return [l.split(' #')[0].strip() for l in f if l.strip() and not l.lstrip().startswith('#')]


def read_sources(path):
    """sources.txt lines: `URL-or-path`, `subtract URL`, `override path`, `regional URL`."""
    out = []
    for line in read_lines(path):
        parts = line.split()
        mode, loc = (parts[0], parts[1]) if parts[0] in ('subtract', 'override', 'add', 'regional') and len(parts) > 1 \
            else ('add', parts[0])
        out.append((mode, loc))
    return out


# --- compile ----------------------------------------------------------------

class Report:
    def __init__(self):
        self.counts, self.examples = Counter(), defaultdict(list)

    def drop(self, reason, rule):
        self.counts[reason] += 1
        if len(self.examples[reason]) < 5:
            self.examples[reason].append(rule)


def compile_lists(loaded, protect):
    """loaded: [(mode, name, rules, blocks)]. Pure function, returns everything to write."""
    rep = Report()
    origin = defaultdict(set)           # rule -> names of add/override sources
    override, baseline, baseline_blocks = set(), set(), set()
    blocks = {}
    rank = {}                           # rule -> its earliest list in sources.txt, your overrides first
    for i, (mode, name, rules, blks) in enumerate(loaded):
        if mode == 'subtract':
            baseline.update(rules)
            baseline_blocks.update(blks)
            continue
        for r in rules:
            rank[r] = min(rank.get(r, i), -1 if mode == 'override' else i)
            if r in origin:
                rep.drop('duplicate', r)
            origin[r].add(name)
            if mode == 'override':
                override.add(r)
        for b in blks:
            blocks.setdefault(b, name)

    # 1. reject what is unusable or unsafe (your own overrides are never rejected)
    rules = set()
    for r in origin:
        why = None if r in override else reject_reason(r, protect)
        if why:
            rep.drop(why, r)
        else:
            rules.add(r)

    ph = {r: pure_host(r) for r in rules}  # computed once, used by every step below

    # 2. $badfilter, from any list including subtracted ones
    def bf_target(r):
        exc, pat, opts = split_net(r)
        if opts and 'badfilter' in opts:
            rest = [o for o in opts if o != 'badfilter']
            return ('@@' if exc else '') + pat + ('$' + ','.join(rest) if rest else '')
    for r in [r for r in rules | baseline if 'badfilter' in r]:
        t = bf_target(r)
        if t and t in rules and t not in override:
            rules.discard(t)
            rep.drop('disabled by $badfilter', t)

    # 3. your overrides win: `@@||x^` unblocks x everywhere, `||x^` beats list exceptions
    allow = {h for r in override if r.startswith('@@') and (h := pure_host(r))}
    for r in list(rules) if override else []:
        if r in override:
            continue
        exc, pat, _ = split_net(r)
        host, _ = anchored_host(pat)
        if not exc and host and covered(host, allow):
            rules.discard(r); rep.drop('unblocked by your override', r)
        elif exc and r[2:] in override:
            rules.discard(r); rep.drop('exception overridden by your block rule', r)

    # 4. DNS views, built before subtraction (subtracted lists are browser-only)
    dns_block = {h for r in rules if (h := ph[r]) and not r.startswith('@@')}
    dns_allow = {h for r in rules if r.startswith('@@') and (h := ph[r])} | \
                {h for r in baseline if r.startswith('@@') and (h := pure_host(r))}
    # single labels (`||adw^`) are TLDs or typos: fine in a browser, a whole TLD in DNS
    dns_block = {h for h in dns_block if '.' in h and not IP_RE.match(h)}
    hosts_out = sorted(h for h in dns_block if not covered(h, dns_allow))
    hosts_file = [h for h in hosts_out if '.' in h]  # a bare TLD means nothing in a hosts file
    # keep only the parents (||x^ covers subdomains in AdGuard Home / Pi-hole)
    blocking = dns_block - dns_allow
    agh = {h for h in hosts_out if not covered(h, blocking, strict=True)}
    agh_exc = {a for a in dns_allow if covered(a, agh, strict=True)}
    # formats with "domain + subdomains" semantics but no exceptions: never block an
    # ancestor of an allowed domain, block its blocked descendants individually instead
    allow_anc = {p for a in dns_allow for p in parents(a)[1:]}
    cand = {h for h in hosts_out if h not in allow_anc}
    suffix = sorted(h for h in cand if not covered(h, cand, strict=True))

    # 5. redundant: something under a plain `||host^` block is already blocked
    by_host = defaultdict(list)
    for r in rules:
        if (h := ph[r]) and r.startswith('||') and '$' not in r:
            by_host[h].append(r)
    blocked_hosts = by_host.keys()
    for r in list(rules):
        if r[0] != '|' or r in override:  # only `||host…` block rules can be covered
            continue
        exc, pat, opts = split_net(r)
        host, pure = anchored_host(pat)
        if not host:
            continue
        if covered(host, blocked_hosts, strict=pure and opts is None) and \
                (opts is None or {o.lstrip('~').split('=')[0] for o in opts} <= SUBSET_OPTS):
            rules.discard(r); rep.drop('redundant (covered by a broader block)', r)
            for p in parents(host)[1 if pure and opts is None else 0:]:  # the cover inherits r's priority
                for c in by_host.get(p, ()):
                    rank[c] = min(rank[c], rank[r])

    # 6. subtract what your blocker already loads
    for r in list(rules):
        if r in baseline and r not in override:
            rules.discard(r); rep.drop('already in a subtracted list', r)
    out_blocks = sorted(b for b in blocks if b not in baseline_blocks)
    contributed = Counter(n for r in rules for n in origin[r] if len(origin[r]) == 1)

    # lite: for blockers that choke on the full list, used together with a DNS list.
    # Drops plain `||host^` blocks every DNS output blocks (ultimate-dns.txt and the no-exception formats
    # like ultimate.srs, which skip parents of allowed domains), and rules only `regional` lists carry.
    dns_exact = cand
    regional = {name for mode, name, _, _ in loaded if mode == 'regional'}
    lite = {r for r in rules if not (r.startswith('||') and '$' not in r and ph[r] in dns_exact)
            and not (regional and origin[r] <= regional)}
    lite_blocks = sorted(b for b in out_blocks if blocks[b] not in regional)

    # 7. merge cosmetic filters sharing a selector (only positive domain lists)
    def merge(rs, ranked):
        groups, grank, out = defaultdict(set), {}, []
        for r in rs:
            m = COSMETIC_RE.match(r) if not r.startswith(('|', '@@', '/')) else None
            if m and m.group(1) and '~' not in m.group(1):
                groups[(m.group(2), m.group(3))].update(m.group(1).split(','))
                grank[(m.group(2), m.group(3))] = min(grank.get((m.group(2), m.group(3)), rank[r]), rank[r])
            else:
                out.append(r)
        for (sep, body), doms in groups.items():
            out.append(','.join(sorted(doms)) + sep + body)
            if ranked:
                rank[out[-1]] = grank[(sep, body)]
        return sorted(out)
    final = merge(rules, True)
    rep.counts['merged cosmetic lines saved'] = len(rules) - len(final)

    roots, exceptions = sorted(agh), sorted(agh_exc)
    return {
        'browser': final, 'by_priority': sorted(final, key=lambda r: (rank[r], r)), 'blocks': out_blocks, 'abp': [x for x in map(abp_rule, final) if x],
        'lite': merge(lite, False), 'lite_blocks': lite_blocks,
        'roots': roots, 'exceptions': exceptions, 'suffix': suffix,
        'dns': ['||%s^' % h for h in roots] + ['@@||%s^' % h for h in exceptions],
        'hosts': hosts_file, 'report': rep, 'contributed': contributed,
    }


# --- output -----------------------------------------------------------------

def header(title, sources, n, c='!', expires='1 day'):
    lines = ['Title: %s' % title, 'Version: %s' % time.strftime('%Y%m%d%H%M', time.gmtime()),
             'Last modified: %s' % time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime()),
             'Expires: %s' % expires, 'Entries: %d' % n, 'Compiled by ublist from:']
    lines += ['  %s' % u for m, u in sources if m != 'subtract']
    return ''.join('%s %s\n' % (c, l) for l in lines)


def rpz(res, hdr):
    serial = time.strftime('%y%m%d%H%M', time.gmtime())
    head = '$TTL 300\n@ IN SOA localhost. hostmaster.localhost. %s 3600 600 86400 300\n  IN NS localhost.\n' % serial
    body = ''.join('%s CNAME .\n*.%s CNAME .\n' % (h, h) for h in res['roots'])
    return hdr + head + body + ''.join('%s CNAME rpz-passthru.\n*.%s CNAME rpz-passthru.\n' % (h, h)
                                       for h in res['exceptions'])


def safari(res, sources, size=150000):
    """Safari / iOS content blockers: domain blocks, split to stay under Safari's rule limit."""
    rx = lambda h: '^[^:]+://+([^:/]+\\.)?%s[:/]' % h.replace('.', '\\.')  # hosts are [a-z0-9_.-] only
    exc = [{'trigger': {'url-filter': rx(h)}, 'action': {'type': 'ignore-previous-rules'}} for h in res['exceptions']]
    roots, step = res['roots'], size - len(exc)
    return {'safari-%d.json' % (i // step + 1): json.dumps(
        [{'trigger': {'url-filter': rx(h)}, 'action': {'type': 'block'}} for h in roots[i:i + step]] + exc,
        separators=(',', ':')) for i in range(0, max(len(roots), 1), step)}



def ultimate_parts(res, sources, size=100000, lite=False):
    """ultimate.txt split into parts for blockers that cap a list's size (Yab rejects the whole 26 MB file).
    Ordered your rules first, then by list order in sources.txt: Yab also caps the total (~470k rules)
    and silently drops whatever comes last, so the tail must be the least valuable rules.
    lite=True splits ultimate-lite.txt the same way (it fits under the total cap, so no ordering needed)."""
    rules, blocks, name = (res['lite'], res['lite_blocks'], 'ultimate-lite') if lite else (res['by_priority'], res['blocks'], 'ultimate')
    if lite:
        sources = [x for x in sources if x[0] != 'regional']
    n = -(-max(len(rules), 1) // size)
    return {'%s-%d.txt' % (name, k + 1): '[Adblock Plus 2.0]\n'
            + header('Ultimate Adblock List%s (part %d of %d)' % (' lite' if lite else '', k + 1, n), sources,
                     len(rules[k * size:(k + 1) * size]), '!', '6 hours')
            + ''.join(x + '\n' for x in rules[k * size:(k + 1) * size] + (blocks if k == n - 1 else []))
            for k in range(n)}

# file -> (who uses it, entry count, writer(res, sources) -> text or {file: text})
FORMATS = {
    'ultimate.txt': ('uBlock Origin, AdGuard, Brave', lambda r: len(r['browser']), lambda r, s:
                     '[Adblock Plus 2.0]\n' + header('Ultimate Adblock List', s, len(r['browser']), '!', '6 hours')
                     + ''.join(x + '\n' for x in r['browser'] + r['blocks'])),
    'ultimate-lite.txt': ('Blockers that can\'t load the full list (Yab, mobile, low-RAM): use with ultimate-dns.txt on your DNS',
                          lambda r: len(r['lite']), lambda r, s:
                          '[Adblock Plus 2.0]\n' + header('Ultimate Adblock List (lite)', [x for x in s if x[0] != 'regional'],
                                                          len(r['lite']), '!', '6 hours')
                          + ''.join(x + '\n' for x in r['lite'] + r['lite_blocks'])),
    'ultimate-abp.txt': ('Adblock Plus, AdBlock, Ghostery, other ABP-syntax blockers', lambda r: len(r['abp']), lambda r, s:
                         '[Adblock Plus 2.0]\n' + header('Ultimate Adblock List (ABP)', s, len(r['abp']), '!', '6 hours')
                         + ''.join(x + '\n' for x in r['abp'])),
    'ultimate-dns.txt': ('AdGuard Home, AdGuard DNS, Pi-hole v6, Technitium, Blocky', lambda r: len(r['dns']), lambda r, s:
                         header('Ultimate Adblock List (DNS)', s, len(r['dns'])) + ''.join(x + '\n' for x in r['dns'])),
    'hosts.txt': ('hosts file on Windows/macOS/Linux/Android, routers, Pi-hole, any OS', lambda r: len(r['hosts']), lambda r, s:
                  header('Ultimate Adblock List (hosts)', s, len(r['hosts']), '#') + ''.join('0.0.0.0 %s\n' % h for h in r['hosts'])),
    'domains.txt': ('plain domain list: Pi-hole, pfBlockerNG, OPNsense, NextDNS/Control D import, Blocky',
                    lambda r: len(r['hosts']), lambda r, s:
                    header('Ultimate Adblock List (domains)', s, len(r['hosts']), '#') + ''.join(h + '\n' for h in r['hosts'])),
    'wildcard.txt': ('wildcard domains (`*.d`): Technitium, Blocky, Diversion', lambda r: len(r['suffix']), lambda r, s:
                     header('Ultimate Adblock List (wildcard)', s, len(r['suffix']), '#') + ''.join('*.%s\n' % h for h in r['suffix'])),
    'dnsmasq.conf': ('dnsmasq, OpenWrt, Asus Merlin, pfSense/OPNsense dnsmasq', lambda r: len(r['roots']), lambda r, s:
                     header('Ultimate Adblock List (dnsmasq)', s, len(r['roots']), '#') + ''.join('local=/%s/\n' % h for h in r['roots'])
                     + ''.join('server=/%s/#\n' % h for h in r['exceptions'])),
    'unbound.conf': ('Unbound, pfSense/OPNsense Unbound', lambda r: len(r['roots']), lambda r, s:
                     header('Ultimate Adblock List (Unbound)', s, len(r['roots']), '#') + 'server:\n'
                     + ''.join('local-zone: "%s." always_nxdomain\n' % h for h in r['roots'])
                     + ''.join('local-zone: "%s." transparent\n' % h for h in r['exceptions'])),
    'rpz.zone': ('BIND, PowerDNS Recursor, Knot Resolver, Unbound RPZ (response policy zone)', lambda r: len(r['roots']),
                 lambda r, s: rpz(r, header('Ultimate Adblock List (RPZ)', s, len(r['roots']), ';'))),
    'clash.yaml': ('Clash / mihomo rule-provider (behavior: domain)', lambda r: len(r['suffix']), lambda r, s:
                   header('Ultimate Adblock List (Clash)', s, len(r['suffix']), '#') + 'payload:\n'
                   + ''.join("  - '+.%s'\n" % h for h in r['suffix'])),
    'surge.list': ('Surge, Shadowrocket, Loon, Stash, Egern (RULE-SET, policy REJECT)', lambda r: len(r['suffix']), lambda r, s:
                   header('Ultimate Adblock List (Surge)', s, len(r['suffix']), '#') + ''.join('DOMAIN-SUFFIX,%s\n' % h for h in r['suffix'])),
    'quantumultx.list': ('Quantumult X filter', lambda r: len(r['suffix']), lambda r, s:
                         header('Ultimate Adblock List (Quantumult X)', s, len(r['suffix']), '#')
                         + ''.join('HOST-SUFFIX,%s,REJECT\n' % h for h in r['suffix'])),
    'sing-box.json': ('sing-box rule-set source (compile with `sing-box rule-set compile`)', lambda r: len(r['suffix']), lambda r, s:
                      json.dumps({'version': 2, 'rules': [{'domain_suffix': r['suffix']}]}, separators=(',', ':'))),
    'littlesnitch.lsrules': ('Little Snitch rule group (macOS)', lambda r: len(r['suffix']), lambda r, s:
                             json.dumps({'name': 'Ultimate Adblock List', 'description': 'Compiled by ublist, %s'
                                         % time.strftime('%Y-%m-%d', time.gmtime()), 'denied-remote-domains': r['suffix']},
                                        separators=(',', ':'))),
    'squid.acl': ('Squid `acl … dstdomain "/path/squid.acl"`', lambda r: len(r['suffix']), lambda r, s:
                  header('Ultimate Adblock List (Squid)', s, len(r['suffix']), '#') + ''.join('.%s\n' % h for h in r['suffix'])),
    'privoxy.action': ('Privoxy `actionsfile`', lambda r: len(r['suffix']), lambda r, s:
                       header('Ultimate Adblock List (Privoxy)', s, len(r['suffix']), '#')
                       + '{ +block{Ultimate Adblock List} }\n' + ''.join('.%s\n' % h for h in r['suffix'])),
    'mikrotik.rsc': ('MikroTik RouterOS 7 (`/import mikrotik.rsc`; large, needs a router with RAM to spare)',
                     lambda r: len(r['suffix']), lambda r, s:
                     header('Ultimate Adblock List (MikroTik)', s, len(r['suffix']), '#') + '/ip dns static\n'
                     + ''.join('add name=%s type=NXDOMAIN match-subdomain=yes comment=ublist\n' % h for h in r['suffix'])),
    'ultimate-N.txt': ('Yab and other blockers that cap a list\'s size (ultimate.txt split at 100k rules)',
                       lambda r: len(r['browser']), ultimate_parts),
    'ultimate-lite-N.txt': ('Yab: ultimate-lite.txt split at 100k rules', lambda r: len(r['lite']),
                            lambda r, s: ultimate_parts(r, s, lite=True)),
    'safari-N.json': ('Safari / iOS content blocker JSON (split at 150k rules)', lambda r: len(r['roots']), safari),
}


def load(mode, loc, cache, offline):
    try:
        text, status = fetch(loc, cache, offline)
        rules, blocks, n = parse_list(text, loc, cache, offline)
        return mode, loc, rules, blocks, n, status
    except Exception as e:
        print('error: %s: %s (skipped)' % (loc, e), file=sys.stderr)
        return mode, loc, [], [], 0, 'FAILED: %s' % e


_JOB = None


def write_format(name):
    res, sources, out_dir = _JOB
    out = FORMATS[name][2](res, sources)
    for fname, text in (out.items() if isinstance(out, dict) else [(name, out)]):
        write(os.path.join(out_dir, fname), text)


def write(path, text):
    tmp = path + '.tmp'
    with open(tmp, 'w', encoding='utf-8', newline='\n') as f:
        f.write(text)
    os.replace(tmp, path)  # never leave a half-written list for subscribers


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('-s', '--sources', default=os.path.join(ROOT, 'sources.txt'))
    ap.add_argument('-p', '--protect', default=os.path.join(ROOT, 'protect.txt'))
    ap.add_argument('-o', '--out', default=os.path.join(ROOT, 'dist'))
    ap.add_argument('--cache', default=os.path.join(ROOT, '.cache'))
    ap.add_argument('--offline', action='store_true', help='use cached copies only')
    ap.add_argument('-f', '--formats', default='all', help='comma-separated output files (default: all): '
                    + ', '.join(FORMATS))
    a = ap.parse_args(argv)
    t0 = time.time()
    sources = read_sources(a.sources)

    jobs = [(mode, loc, a.cache, a.offline) for mode, loc in sources]
    try:  # parsing is CPU-bound: one process per list beats GIL-bound threads
        with multiprocessing.get_context('fork').Pool(min(len(jobs), 2 * (os.cpu_count() or 1))) as pool:
            loaded = pool.starmap(load, jobs)
    except ValueError:  # no fork (Windows)
        with ThreadPoolExecutor(8) as ex:
            loaded = list(ex.map(lambda j: load(*j), jobs))
    if not any(l[2] for l in loaded if l[0] in ('add', 'regional')):
        sys.exit('error: no list could be loaded; refusing to publish an empty list')

    res = compile_lists([(m, n, r, b) for m, n, r, b, _, _ in loaded], Protect(read_lines(a.protect)))
    os.makedirs(a.out, exist_ok=True)
    wanted = list(FORMATS) if a.formats == 'all' else a.formats.split(',')
    unknown = set(wanted) - set(FORMATS)
    if unknown:
        sys.exit('error: unknown format(s) %s; choose from %s' % (', '.join(sorted(unknown)), ', '.join(FORMATS)))
    global _JOB
    _JOB = (res, sources, a.out)
    try:  # forked workers share `res` copy-on-write: no pickling of 300k-entry lists
        ctx = multiprocessing.get_context('fork')
        with ctx.Pool(min(len(wanted), os.cpu_count() or 1)) as pool:
            pool.map(write_format, wanted)
    except ValueError:  # no fork (Windows): one by one
        for name in wanted:
            write_format(name)

    rep = res['report']
    md = ['# Build report', '', 'Built %s in %.1fs.' % (time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime()), time.time() - t0), '',
          '| Output | Entries | For |', '|---|---:|---|']
    md += ['| `%s` | %d | %s |' % (n, FORMATS[n][1](res), FORMATS[n][0]) for n in wanted]
    md += ['', '`ultimate.txt` also carries %d conditional `!#if` blocks.' % len(res['blocks']), '',
          '## Sources', '', '| Mode | Source | Status | Lines | Rules | Only this list |', '|---|---|---|---:|---:|---:|']
    for mode, loc, rules, _, n, status in loaded:
        md.append('| %s | %s | %s | %d | %d | %s |' % (mode, loc, status, n, len(rules),
                                                     '-' if mode == 'subtract' else res['contributed'].get(loc, 0)))
    md += ['', '"Only this list" = rules in the final browser list that no other source provides.', '',
           '## What was removed and why', '', '| Reason | Rules | Examples |', '|---|---:|---|']
    for reason, c in rep.counts.most_common():
        ex = ' '.join('`%s`' % e.replace('|', '\\|')[:80] for e in rep.examples.get(reason, [])[:3])
        md.append('| %s | %d | %s |' % (reason, c, ex))
    write(os.path.join(a.out, 'report.md'), '\n'.join(md) + '\n')
    print('%d formats written to %s | browser %d rules | DNS %d domains | %.1fs'
          % (len(wanted), a.out, len(res['browser']), len(res['roots']), time.time() - t0))


if __name__ == '__main__':
    main()
