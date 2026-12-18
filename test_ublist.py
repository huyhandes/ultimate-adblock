import unittest

import gzip
import json
import os
import tempfile

from ublist import (FORMATS, Protect, abp_ok, compile_lists, fetch, normalize, parse_list, pure_host,
                    read_sources, reject_reason)

P = Protect(['google.com', '*.googlevideo.com'])


def build(add, override=(), subtract=(), blocks=()):
    loaded = [('add', 'a', [r for l in add for r in normalize(l)], list(blocks))]
    loaded.append(('override', 'mine', [r for l in override for r in normalize(l)], []))
    loaded.append(('subtract', 'ubo', [r for l in subtract for r in normalize(l)], []))
    return compile_lists(loaded, P)


class Normalize(unittest.TestCase):
    def test_formats(self):
        self.assertEqual(normalize('0.0.0.0 Ads.Example.com # tracker'), ['||ads.example.com^'])
        self.assertEqual(normalize('127.0.0.1 a.com b.com'), ['||a.com^', '||b.com^'])
        self.assertEqual(normalize('0.0.0.0 localhost'), [])
        self.assertEqual(normalize('ads.example.com'), ['||ads.example.com^'])
        self.assertEqual(normalize('# comment'), [])
        self.assertEqual(normalize('! comment'), [])
        self.assertEqual(normalize('[Adblock Plus 2.0]'), [])
        self.assertEqual(normalize('banner.js'), ['banner.js'])  # file, not a host

    def test_equivalent_rules_collapse(self):
        a = normalize('||X.com^$3p,script')
        self.assertEqual(a, normalize('||x.com^*$script,third-party'))
        self.assertEqual(normalize('||x.com^$1p'), ['||x.com^$~third-party'])
        self.assertEqual(normalize('||x.com^$from=b.com|a.com'), ['||x.com^$domain=a.com|b.com'])
        self.assertEqual(normalize('b.com,a.com##.ad'), ['a.com,b.com##.ad'])
        self.assertEqual(normalize('/Ads[0-9]/$script'), ['/Ads[0-9]/$script'])  # regex keeps case
        self.assertEqual(normalize('/ads/*'), ['/ads/*'])     # stripping * would make it a regex
        self.assertEqual(normalize('/ads/x*'), ['/ads/x'])

    def test_pure_host(self):
        self.assertEqual(pure_host('||a.com^'), 'a.com')
        self.assertEqual(pure_host('||a.com^$important'), 'a.com')
        self.assertIsNone(pure_host('||a.com^$third-party'))
        self.assertIsNone(pure_host('||a.com/ads'))
        self.assertIsNone(pure_host('||a.com'))  # prefix match: also hits a.community
        self.assertIsNone(pure_host('a.com##.ad'))


class Reject(unittest.TestCase):
    def test_reasons(self):
        self.assertEqual(reject_reason('example.com#%#alert(1)', P), 'ABP/AdGuard-only syntax')
        self.assertEqual(reject_reason('example.com$$script', P), 'ABP/AdGuard-only syntax')
        self.assertEqual(reject_reason('||a.com/x$doc,uritransform=/x\\/y//', P), 'needs trusted list (uBO ignores it here)')
        self.assertEqual(reject_reason('x.com##+js(trusted-set-cookie, a, b)', P),
                         'needs trusted list (uBO ignores it here)')
        self.assertEqual(reject_reason('||x.com^$cookie', P), 'unsupported option')
        self.assertEqual(reject_reason('||com^', P), 'blocks a protected domain')
        self.assertEqual(reject_reason('||google.com^', P), 'blocks a protected domain')
        self.assertEqual(reject_reason('||rr1---sn-a.googlevideo.com^', P), 'blocks a protected domain')
        self.assertIsNone(reject_reason('||adservice.google.com^', P))  # subdomain is fine
        self.assertIsNone(reject_reason('||zip^', P))                   # TLD nobody protects
        self.assertIsNone(reject_reason('*$ping,third-party', P))
        self.assertEqual(reject_reason('x.com##.nav {top:0;}', P), 'ABP/AdGuard-only syntax')
        self.assertIsNone(reject_reason('x.com##.nav:style(top:0)', P))
        self.assertEqual(reject_reason('x.com##div:-abp-properties(width: 1px)', P), 'ABP/AdGuard-only syntax')
        self.assertIsNone(reject_reason('x.com##div:has-text(Ad)', P))
        self.assertEqual(reject_reason('||x.com/A.js$match-case', P), 'unsupported option')
        self.assertIsNone(reject_reason('/x[A-Z]/$match-case', P))
        self.assertEqual(reject_reason('ad', P), 'too broad')
        self.assertEqual(reject_reason('##body', P), 'too broad')
        self.assertIsNone(reject_reason('www.youtube.com##+js(set, a, b)', P))


class Resolve(unittest.TestCase):
    def test_dedupe_and_redundancy(self):
        r = build(['||x.com^', '||ads.x.com^', '||x.com/ad.js$script', '||x.com/p$popup',
                   '0.0.0.0 x.com', '||y.com^$important', '||a.y.com^'])
        self.assertIn('||x.com^', r['browser'])
        self.assertNotIn('||ads.x.com^', r['browser'])            # covered by ||x.com^
        self.assertNotIn('||x.com/ad.js$script', r['browser'])
        self.assertIn('||x.com/p$popup', r['browser'])            # popup is not covered
        self.assertIn('||a.y.com^', r['browser'])                 # parent has options: keep
        self.assertEqual(r['report'].counts['duplicate'], 1)

    def test_badfilter(self):
        r = build(['||bad.com^', '||bad.com^$badfilter', '||ok.com^'], subtract=['||ok.com^$badfilter'])
        self.assertNotIn('||bad.com^', r['browser'])
        self.assertNotIn('||ok.com^', r['browser'])
        self.assertNotIn('bad.com', r['hosts'])

    def test_override_wins(self):
        r = build(['||cdn.x.com^', '||x.com/ads/', '@@||t.com^$script', '||keep.com^'],
                  override=['@@||x.com^', '||t.com^$script', '||google.com^'])
        self.assertNotIn('||cdn.x.com^', r['browser'])
        self.assertNotIn('||x.com/ads/', r['browser'])
        self.assertNotIn('@@||t.com^$script', r['browser'])
        self.assertIn('@@||x.com^', r['browser'])
        self.assertIn('||google.com^', r['browser'])              # you may block protected ones
        self.assertNotIn('cdn.x.com', r['hosts'])

    def test_subtract(self):
        r = build(['||a.com^', 'site.com##.ad'], subtract=['||a.com^'])
        self.assertNotIn('||a.com^', r['browser'])
        self.assertIn('site.com##.ad', r['browser'])
        self.assertIn('a.com', r['hosts'])                        # DNS outputs keep it

    def test_cosmetic_merge(self):
        r = build(['a.com##.ad', 'b.com##.ad', '~c.com##.ad', 'a.com##.other'])
        self.assertIn('a.com,b.com##.ad', r['browser'])
        self.assertIn('~c.com##.ad', r['browser'])

    def test_dns_views(self):
        r = build(['||x.com^', '||a.x.com^', '@@||ok.x.com^', '||y.com^$third-party', '||1.2.3.4^', '||adw^'])
        self.assertEqual(r['hosts'], ['a.x.com', 'x.com'])         # hosts has no wildcards: keep subs
        self.assertIn('||x.com^', r['dns'])
        self.assertNotIn('||a.x.com^', r['dns'])                   # ||x.com^ covers it
        self.assertIn('@@||ok.x.com^', r['dns'])                   # exception still needed
        self.assertNotIn('||adw^', r['dns'])                        # single label = a TLD in DNS

    def test_preprocessor_blocks_kept_whole(self):
        rules, blocks, _ = parse_list('a.com##.x\n!#if env_firefox\n! c\nb.com##.y\n!#endif\n', 'f', '', True)
        self.assertEqual(rules, ['a.com##.x'])
        self.assertEqual(blocks, ['!#if env_firefox\nb.com##.y\n!#endif'])
        _, blocks, _ = parse_list('!#if a\n!#if b\nx\n!#endif\n!#endif\ny.com\n', 'f', '', True)
        self.assertEqual(blocks, ['!#if a\n!#if b\nx\n!#endif\n!#endif'])
        _, blocks, _ = parse_list('!#if a\nx', 'f', '', True)
        self.assertTrue(blocks[0].endswith('!#endif'))


class InputFormats(unittest.TestCase):
    CASES = {
        'address=/ads.com/0.0.0.0': ['||ads.com^'], 'address=/a.com/b.com/': ['||a.com^', '||b.com^'],
        'address=/x.com/1.2.3.4': [], 'local=/t.com/': ['||t.com^'], 'server=/ok.com/#': ['@@||ok.com^'],
        'server=/x.com/8.8.8.8': [], 'local-zone: "ads.com." always_nxdomain': ['||ads.com^'],
        'local-zone: "ok.com" transparent': ['@@||ok.com^'], 'local-data: "ads.com. IN A 0.0.0.0"': ['||ads.com^'],
        'local-data: "x.com A 1.2.3.4"': [], 'DOMAIN-SUFFIX,ads.com': ['||ads.com^'],
        'DOMAIN,ads.com,REJECT': ['||ads.com^'], 'DOMAIN-SUFFIX,ok.com,DIRECT': ['@@||ok.com^'],
        'DOMAIN-SUFFIX,x.com,Proxy': [], 'HOST-SUFFIX,ads.com,reject': ['||ads.com^'], 'DOMAIN-KEYWORD,ad': [],
        "  - '+.ads.com'": ['||ads.com^'], 'payload:': [], '+.ads.com': ['||ads.com^'], '*.ads.com': ['||ads.com^'],
        '.ads.com': ['||ads.com^'], '*.gif': ['*.gif'], '.adserver.': ['.adserver.'],
        '(\\.|^)ads\\.com$': ['||ads.com^'], '^ad[0-9]\\.': [], 'https://ads.com/': ['||ads.com^'],
        'https://ads.com/x/y.js?a=1': ['||ads.com/x/y.js?a=1'], 'server:': [], '{ +block{x} }': [],
        'add name=ads.com type=NXDOMAIN match-subdomain=yes': ['||ads.com^'], 'shop.pl': ['||shop.pl^'],
        '\ufeff||bom.com^': ['||bom.com^'],
    }

    def test_lines(self):
        for line, want in self.CASES.items():
            self.assertEqual(normalize(line), want, line)

    def test_files(self):
        rpz = '$TTL 300\n@ IN SOA localhost. root.localhost. (1 2 3 4 5)\n IN NS localhost.\nads.com CNAME .\n' \
              'ok.ads.com CNAME rpz-passthru.\n'
        self.assertEqual(parse_list(rpz, 'f', '', True)[0], ['||ads.com^', '@@||ok.ads.com^'])
        ls = '{"denied-remote-domains":["ads.com"],"allowed-remote-domains":["ok.com"]}'
        self.assertEqual(parse_list(ls, 'f', '', True)[0], ['||ads.com^', '@@||ok.com^'])
        self.assertEqual(parse_list('{"version":2,"rules":[{"domain_suffix":["a.com"]}]}', 'f', '', True)[0], ['||a.com^'])
        self.assertEqual(parse_list('["a.com","b.com"]', 'f', '', True)[0], ['||a.com^', '||b.com^'])
        self.assertEqual(parse_list('[Adblock Plus 2.0]\n||a.com^', 'f', '', True)[0], ['||a.com^'])

    def test_gzip(self):
        with tempfile.NamedTemporaryFile(suffix='.gz', delete=False) as f:
            f.write(gzip.compress(b'0.0.0.0 gz.com\n'))
        try:
            self.assertEqual(parse_list(fetch(f.name, '')[0], f.name, '', True)[0], ['||gz.com^'])
        finally:
            os.unlink(f.name)


class OutputFormats(unittest.TestCase):
    def test_every_output_reads_back_to_the_same_domains(self):
        r = build(['||x.com^', '||a.x.com^', '@@||ok.x.com^', '||y.org^', '||b.y.org^', 'site.com##.ad'])
        self.assertEqual(r['roots'], ['x.com', 'y.org'])
        self.assertEqual(r['exceptions'], ['ok.x.com'])
        self.assertEqual(r['suffix'], ['a.x.com', 'y.org'])     # no exceptions: never block ok.x.com's parent
        expect = {'exact': ({'a.x.com', 'b.y.org', 'x.com', 'y.org'}, set()),
                  'roots': ({'x.com', 'y.org'}, {'ok.x.com'}), 'suffix': ({'a.x.com', 'y.org'}, set())}
        kind = {'hosts.txt': 'exact', 'domains.txt': 'exact', 'ultimate-dns.txt': 'roots', 'dnsmasq.conf': 'roots',
                'unbound.conf': 'roots', 'rpz.zone': 'roots', 'safari-N.json': 'roots'}
        for name, (_, count, writer) in FORMATS.items():
            if name.startswith('ultimate') and name != 'ultimate-dns.txt':
                continue
            out = writer(r, [('add', 'test')])
            got = (set(), set())
            for text in (out.values() if isinstance(out, dict) else [out]):
                for rule in parse_list(text, name, '', True)[0]:
                    if pure_host(rule):
                        got[rule.startswith('@@')].add(pure_host(rule))
            self.assertEqual(got, expect[kind.get(name, 'suffix')], name)
            self.assertGreater(count(r), 0, name)

    def test_ultimate_parts_join_back_to_ultimate_txt(self):
        from ublist import ultimate_parts
        r = build(['||x.com^', '||y.org^', 'site.com##.ad', 'a.com##+js(set, a, b)'])
        body = lambda t: [l for l in t.splitlines() if not l.startswith(('!', '['))]
        parts = ultimate_parts(r, [('add', 'test')], size=2)
        self.assertEqual(sorted(parts), ['ultimate-1.txt', 'ultimate-2.txt'])
        self.assertEqual(sorted(sum((body(parts[k]) for k in sorted(parts)), [])),
                         sorted(body(FORMATS['ultimate.txt'][2](r, [('add', 'test')]))))

    def test_ultimate_parts_put_priority_rules_first(self):
        # Yab drops the tail past its total cap: your rules, then earlier lists, must come first
        from ublist import ultimate_parts
        loaded = [('add', 'first', ['||z.com^', 'b.com##.ad'], []), ('add', 'later', ['||a.com^', 'a.com##.ad'], []),
                  ('override', 'mine', ['||zz.org^'], [])]
        parts = ultimate_parts(compile_lists(loaded, P), [], size=10)
        self.assertEqual([l for l in parts['ultimate-1.txt'].splitlines() if not l.startswith(('!', '['))],
                         ['||zz.org^', 'a.com,b.com##.ad', '||z.com^', '||a.com^'])
        # a broader rule from a later list that makes an earlier one redundant takes over its place
        loaded = [('add', 'first', ['||x.com^', '||ads.w.com^'], []), ('add', 'later', ['||b.com^', '||w.com^'], [])]
        self.assertEqual(compile_lists(loaded, P)['by_priority'], ['||w.com^', '||x.com^', '||b.com^'])

    def test_browser_outputs(self):
        r = build(['||x.com^', 'site.com##+js(set, a, b)', 'site.com##.ad', '||y.com^$redirect=noop.js', 'a.*##.ad'])
        text = FORMATS['ultimate.txt'][2](r, [('add', 'test')])
        self.assertIn('site.com##+js(set, a, b)', text)
        abp = FORMATS['ultimate-abp.txt'][2](r, [('add', 'test')])
        self.assertIn('\nsite.com##.ad', abp)              # merged with a.* in ultimate.txt, split back here
        for gone in ('+js(', 'redirect=', 'a.*##'):
            self.assertNotIn(gone, abp)
        self.assertTrue(abp_ok('||x.com^$third-party,domain=a.com'))
        self.assertFalse(abp_ok('x.com##div:has-text(Ad)'))

    def test_lite_drops_dns_covered_hosts_and_regional_only_rules(self):
        loaded = [('add', 'base', ['||x.com^', '||x.com/ad.js', '||y.com^$third-party', 'a.com##.ad', '@@||ok.x.com^'], []),
                  ('regional', 'ru', ['ru.com##.ad', '||ru-ads.com/*.js', 'a.com##.ad'], []),
                  ('override', 'mine', ['||zz.org/p'], [])]
        r = compile_lists(loaded, P)
        self.assertIn('||x.com^', r['lite'])      # parent of allowed ok.x.com: sing-box/Clash can't block it
        r2 = compile_lists([('add', 'base', ['||w.com^', '||ads.v.com^'], [])], P)
        self.assertEqual([x for x in r2['lite'] if x.startswith('||')], [])  # every DNS output blocks these
        self.assertIn('||x.com^', r['browser'])
        for kept in ('||y.com^$third-party', 'a.com##.ad', '@@||ok.x.com^', '||zz.org/p'):
            self.assertIn(kept, r['lite'])                      # DNS can't do these; a.com is also in base
        from ublist import ultimate_parts
        parts = ultimate_parts(r, [('add', 'base'), ('regional', 'ru')], size=2, lite=True)
        body = [l for t in parts.values() for l in t.splitlines() if not l.startswith(('!', '['))]
        self.assertEqual(sorted(body), sorted(r['lite']))
        self.assertNotIn('  ru\n', ''.join(parts.values()))  # header lists only the sources lite uses
        for gone in ('ru.com##.ad', '||ru-ads.com/*.js'):
            self.assertNotIn(gone, r['lite'])
            self.assertTrue(any(gone in b for b in r['browser']))

    def test_sources_modes(self):
        with tempfile.NamedTemporaryFile('w', suffix='.txt', delete=False) as f:
            f.write('# c\nhttps://a/list.txt\noverride mine.txt\nsubtract https://b/x.txt  # note\nregional https://c/r.txt\n')
        try:
            self.assertEqual(read_sources(f.name), [('add', 'https://a/list.txt'), ('override', 'mine.txt'),
                                                    ('subtract', 'https://b/x.txt'), ('regional', 'https://c/r.txt')])
        finally:
            os.unlink(f.name)


class AnalyzeVerdict(unittest.TestCase):
    def test_verdicts(self):
        import sys
        from collections import Counter
        sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), 'tools'))
        from analyze_source import verdict
        c = dict(mode='add', status='fetched', rules=1000, dup_of=None, rejected=Counter(), protected=[],
                 unblocked=[], only=500)
        self.assertEqual(verdict(c)[0], 'ADD')
        self.assertEqual(verdict(dict(c, only=5))[0], 'SKIP')
        self.assertEqual(verdict(dict(c, dup_of=('add', 'x')))[0], 'SKIP')
        self.assertEqual(verdict(dict(c, unblocked=['a.com']))[0], 'REVIEW')
        self.assertEqual(verdict(dict(c, rejected=Counter(x=300)))[0], 'REVIEW')
        self.assertEqual(verdict(dict(c, status='FAILED: 404', rules=0))[0], 'REJECT')


if __name__ == '__main__':
    unittest.main()
