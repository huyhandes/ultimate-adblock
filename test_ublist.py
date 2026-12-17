import unittest

from ublist import Protect, compile_lists, normalize, parse_list, pure_host, reject_reason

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
        r = build(['||x.com^', '||a.x.com^', '@@||ok.x.com^', '||y.com^$third-party', '||1.2.3.4^'])
        self.assertEqual(r['hosts'], ['a.x.com', 'x.com'])         # hosts has no wildcards: keep subs
        self.assertIn('||x.com^', r['dns'])
        self.assertNotIn('||a.x.com^', r['dns'])                   # ||x.com^ covers it
        self.assertIn('@@||ok.x.com^', r['dns'])                   # exception still needed

    def test_preprocessor_blocks_kept_whole(self):
        rules, blocks, _ = parse_list('a.com##.x\n!#if env_firefox\n! c\nb.com##.y\n!#endif\n', 'f', '', True)
        self.assertEqual(rules, ['a.com##.x'])
        self.assertEqual(blocks, ['!#if env_firefox\nb.com##.y\n!#endif'])
        _, blocks, _ = parse_list('!#if a\n!#if b\nx\n!#endif\n!#endif\ny.com\n', 'f', '', True)
        self.assertEqual(blocks, ['!#if a\n!#if b\nx\n!#endif\n!#endif'])
        _, blocks, _ = parse_list('!#if a\nx', 'f', '', True)
        self.assertTrue(blocks[0].endswith('!#endif'))


if __name__ == '__main__':
    unittest.main()
