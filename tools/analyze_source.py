#!/usr/bin/env python3
"""Analyze candidate lists BEFORE they go into sources.txt.

Builds the current sources.txt and the same plus each candidate, then reports per candidate:
format/metadata, rules parsed, what ublist would reject and why, how many rules only it
provides, and which domains it would UNBLOCK (allow rules that override current blocks).

Usage: python3 tools/analyze_source.py [--offline] <url-or-path> ["subtract <url>" ...]
Exit 0 when every candidate is ADD, 1 when any is SKIP, REVIEW or REJECT."""
import argparse
import multiprocessing
import os
import re
import sys
from collections import Counter

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')
sys.path.insert(0, ROOT)
from ublist import (Protect, compile_lists, load, read_lines, read_sources,  # noqa: E402
                    reject_reason)

META = re.compile(r'^\s*[!#]\s*(Title|Homepage|License|Licence|Expires|Last modified|Version|Description)\s*:\s*(.+)',
                  re.I)


def verdict(c):
    """-> (verdict, reasons). Thresholds are judgment calls, not laws; the report shows the numbers."""
    if c['dup_of']:
        return 'SKIP', ['already in sources.txt as `%s %s`' % c['dup_of']]
    if c['status'].startswith('FAILED') or not c['rules']:
        return 'REJECT', ['could not load: %s' % c['status'] if c['status'].startswith('FAILED') else 'no rules parsed']
    why, v = [], 'ADD'
    if c['mode'] not in ('add', 'regional'):
        return 'ADD', ['%s list: nothing to compare' % c['mode']]
    rej = sum(c['rejected'].values())
    if rej / c['rules'] > 0.2:
        v = 'REVIEW'; why.append('%d%% of its rules are unusable; look for a uBO build of this list' % (100 * rej / c['rules']))
    if c['protected']:
        v = 'REVIEW'; why.append('tries to block protected domains: %s' % ', '.join(c['protected'][:5]))
    if c['unblocked']:
        v = 'REVIEW'; why.append('unblocks %d domain(s) the current list blocks, e.g. %s'
                                 % (len(c['unblocked']), ', '.join(c['unblocked'][:5])))
    if c['only'] < max(20, c['rules'] // 100):
        v = 'SKIP' if v == 'ADD' else v
        why.append('adds only %d rule(s) no other list has (%.1f%% of its rules)' % (c['only'], 100 * c['only'] / c['rules']))
    return v, why or ['adds %d rules no other list has' % c['only']]


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('candidates', nargs='+', help='URL or path, optionally prefixed with add/subtract/override')
    ap.add_argument('-s', '--sources', default=os.path.join(ROOT, 'sources.txt'))
    ap.add_argument('-p', '--protect', default=os.path.join(ROOT, 'protect.txt'))
    ap.add_argument('--cache', default=os.path.join(ROOT, '.cache'))
    ap.add_argument('--offline', action='store_true', help='current sources from cache only (faster)')
    a = ap.parse_args()

    current = read_sources(a.sources)
    cands = []
    for c in a.candidates:
        p = c.split()
        cands.append((p[0], p[1]) if len(p) > 1 and p[0] in ('add', 'subtract', 'override', 'regional') else ('add', p[0]))
    norm = lambda u: u.rstrip('/').lower().replace('http://', 'https://')  # noqa: E731
    known = {norm(loc): (m, loc) for m, loc in current}

    jobs = [(m, loc, a.cache, a.offline) for m, loc in current] + [(m, loc, a.cache, False) for m, loc in cands]
    with multiprocessing.get_context('fork').Pool(min(len(jobs), 2 * (os.cpu_count() or 1))) as pool:
        loaded = pool.starmap(load, jobs)
    base, new = loaded[:len(current)], loaded[len(current):]
    protect = Protect(read_lines(a.protect))
    pack = lambda ls: [(m, n, r, b) for m, n, r, b, _, _ in ls]  # noqa: E731
    before = compile_lists(pack(base), protect)
    base_hosts = set(before['hosts'])
    base_rules = {r for m, _, rules, _, _, _ in base if m != 'subtract' for r in rules}

    failed = 0
    for (mode, loc, rules, blocks, n, status) in new:
        print('\n## %s %s' % (mode, loc))
        c = {'mode': mode, 'status': status, 'rules': len(rules), 'dup_of': known.get(norm(loc)),
             'rejected': Counter(), 'protected': [], 'unblocked': [], 'only': 0}
        if mode in ('add', 'regional') and rules and not c['dup_of'] and not status.startswith('FAILED'):
            for r in rules:
                why = reject_reason(r, protect)
                if why:
                    c['rejected'][why] += 1
                    if why == 'blocks a protected domain':
                        c['protected'].append(r)
            after = compile_lists(pack(base) + [(mode, loc, rules, blocks)], protect)
            c['only'] = after['contributed'].get(loc, 0)
            c['unblocked'] = sorted(base_hosts - set(after['hosts']))
            overlap = sum(r in base_rules for r in rules)
            print('browser rules %d -> %d | DNS domains %d -> %d | %d%% of its rules already in current sources'
                  % (len(before['browser']), len(after['browser']), len(before['hosts']), len(after['hosts']),
                     100 * overlap / len(rules)))
        text = ''
        try:
            from ublist import fetch
            text = fetch(loc, a.cache, True)[0]  # just cached by load()
        except Exception:
            pass
        meta = [m.group(1).title() + ': ' + m.group(2).strip() for m in map(META.match, text.splitlines()[:80]) if m]
        print('status: %s | %d lines -> %d rules, %d !#if blocks' % (status, n, len(rules), len(blocks)))
        if meta:
            print('header: ' + ' | '.join(meta[:6]))
        if c['rejected']:
            print('would reject: ' + ', '.join('%s %d' % kv for kv in c['rejected'].most_common()))
        v, why = verdict(c)
        failed += v != 'ADD'
        print('VERDICT: %s - %s' % (v, '; '.join(why)))
    sys.exit(1 if failed else 0)


if __name__ == '__main__':
    main()
