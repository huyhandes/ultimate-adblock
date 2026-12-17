#!/usr/bin/env python3
"""Checks every file in dist/:
  1. round trip: each output, read back in by ublist, gives exactly the domains it should
  2. structure: YAML/JSON parse, Safari limits and regexes, line shapes
  3. real software, when installed: dnsmasq, unbound-checkconf, named-checkzone, squid
Usage: python3 tools/check_formats.py [dist]   (exit 1 on any failure)"""
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
from ublist import parse_list, pure_host  # noqa: E402

D = sys.argv[1] if len(sys.argv) > 1 else 'dist'
failed = 0


def check(ok, msg):
    global failed
    print('%s  %s' % ('PASS' if ok else 'FAIL', msg))
    failed += not ok


def domains(*files):
    got = (set(), set())
    for f in files:
        for r in parse_list(open(f, encoding='utf-8').read(), f, '', True)[0]:
            if pure_host(r):
                got[r.startswith('@@')].add(pure_host(r))
    return got


# 1. round trip
exact, roots = domains(D + '/hosts.txt'), domains(D + '/ultimate-dns.txt')
suffix = domains(D + '/wildcard.txt')
want = {'domains.txt': exact, 'dnsmasq.conf': roots, 'unbound.conf': roots, 'rpz.zone': roots}
for f in ('clash.yaml', 'surge.list', 'quantumultx.list', 'sing-box.json', 'littlesnitch.lsrules',
          'squid.acl', 'privoxy.action', 'mikrotik.rsc'):
    want[f] = suffix
for f, w in want.items():
    check(domains(os.path.join(D, f)) == w, 'round trip %-22s %d domains' % (f, len(w[0])))
check(domains(*glob.glob(D + '/safari-*.json')) == roots, 'round trip safari-*.json')
covers = [a for a in roots[1] if any(a == s or a.endswith('.' + s) for s in suffix[0])]
check(not covers, 'suffix formats (no exception syntax) never block an allowed domain (%d checked)' % len(roots[1]))

# 2. structure
try:
    import yaml
    y = yaml.safe_load(open(D + '/clash.yaml'))
    check(list(y) == ['payload'] and all(p.startswith('+.') for p in y['payload']), 'clash.yaml is valid YAML')
except ImportError:
    print('SKIP  clash.yaml YAML parse (pip install pyyaml)')
sb = json.load(open(D + '/sing-box.json'))
check(sb.get('version') == 2 and list(sb['rules'][0]) == ['domain_suffix'], 'sing-box.json rule-set v2 shape')
ls = json.load(open(D + '/littlesnitch.lsrules'))
check({'name', 'denied-remote-domains'} <= set(ls), 'littlesnitch.lsrules shape')
for f in sorted(glob.glob(D + '/safari-*.json')):
    rules = json.load(open(f))
    ok = len(rules) <= 150000 and all(re.compile(r['trigger']['url-filter']) for r in rules[:5000])
    check(ok, '%s: %d rules (Safari limit 150000)' % (os.path.basename(f), len(rules)))
for f, pat in [('surge.list', r'DOMAIN-SUFFIX,[a-z0-9_.-]+'), ('quantumultx.list', r'HOST-SUFFIX,[a-z0-9_.-]+,REJECT'),
               ('squid.acl', r'\.[a-z0-9_.-]+'), ('wildcard.txt', r'\*\.[a-z0-9_.-]+'), ('domains.txt', r'[a-z0-9_.-]+'),
               ('hosts.txt', r'0\.0\.0\.0 [a-z0-9_.-]+'), ('dnsmasq.conf', r'(local|server)=/[a-z0-9_.-]+/#?')]:
    bad = [l for l in open(os.path.join(D, f)) if l.strip() and l[0] not in '#!' and not re.fullmatch(pat, l.strip())]
    check(not bad, '%s line format%s' % (f, ' (e.g. %r)' % bad[0] if bad else ''))


# 3. the real programs
def run(name, cmd, **kw):
    if not shutil.which(cmd[0]):
        print('SKIP  %s (%s not installed)' % (name, cmd[0]))
        return
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=600, **kw)
    out = (p.stdout + p.stderr).strip().splitlines()
    check(p.returncode == 0 and not any(re.search(r'\b(ERROR|FATAL)\b', l) for l in out),
          '%s accepts it%s' % (name, '' if p.returncode == 0 else ': ' + ' | '.join(out[-2:])))


absd = os.path.abspath(D)
with tempfile.TemporaryDirectory() as t:
    run('dnsmasq', ['dnsmasq', '--test', '--conf-file=' + absd + '/dnsmasq.conf'])
    open(t + '/u.conf', 'w').write('server:\n  chroot: ""\n  username: ""\n  directory: "%s"\n  use-syslog: no\n'
                                   'include: "%s/unbound.conf"\n' % (t, absd))
    run('unbound-checkconf', ['unbound-checkconf', t + '/u.conf'])
    run('named-checkzone (BIND RPZ)', ['named-checkzone', '-q', 'rpz.local', absd + '/rpz.zone'])
    open(t + '/s.conf', 'w').write('http_port 3128\nacl ads dstdomain "%s/squid.acl"\nhttp_access deny ads\n' % absd)
    run('squid -k parse', ['squid', '-k', 'parse', '-f', t + '/s.conf'])

print('\n%s' % ('%d check(s) failed' % failed if failed else 'all format checks passed'))
sys.exit(1 if failed else 0)
