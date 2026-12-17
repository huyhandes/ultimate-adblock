// Proves the compiled list blocks YouTube ads, using uBlock Origin's own code:
//   * network: uBO's engine must block YouTube ad/tracking requests and must NOT block playback
//   * scriptlets: the `##+js(...)` rules a list ships for www.youtube.com are assembled from uBO's
//     real scriptlet sources (as uBO injects them) and run in Chromium on a page that delivers an
//     ad-laden player response the ways YouTube does (inline global, JSON.parse, fetch().json()).
//
//   node tools/youtube-check.mjs [dist/ultimate.txt] --ublock <path to a gorhill/uBlock checkout>
// Runs twice: the list alone, and with uBO's built-in lists from the sources.txt `subtract`
// lines (the recommended uBO setup, where every check is required). Exits 1 on any failure.
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { createRequire } from 'module';
import { pathToFileURL } from 'url';

const require = createRequire(import.meta.url);
const args = process.argv.slice(2);
const listPath = args.find((a, i) => !a.startsWith('--') && args[i - 1] !== '--ublock') || 'dist/ultimate.txt';
const ublockDir = args[args.indexOf('--ublock') + 1];
if (!args.includes('--ublock') || !fs.existsSync(path.join(ublockDir || '', 'src/js/resources/scriptlets.js'))) {
    console.error('usage: node tools/youtube-check.mjs [list] --ublock <gorhill/uBlock checkout>');
    process.exit(2);
}
const base = require.resolve('@gorhill/ubo-core').replace(/index\.js$/, '');
const sfp = await import(base + 'js/static-filtering-parser.js');
const { StaticNetFilteringEngine } = await import('@gorhill/ubo-core');
const { builtinScriptlets } = await import(pathToFileURL(path.resolve(ublockDir, 'src/js/resources/scriptlets.js')).href);
let playwright;
try { playwright = require('playwright'); }  // tools/node_modules (CI)
catch { playwright = require(require.resolve('playwright', { paths: (process.env.NODE_PATH || '').split(':') })); }
const { chromium } = playwright;

// --- inputs -------------------------------------------------------------------
const cached = url => `.cache/${crypto.createHash('sha1').update(url).digest('hex').slice(0, 16)}.txt`;
function expand(url, depth = 0) {
    const text = fs.existsSync(cached(url)) ? fs.readFileSync(cached(url), 'utf8') : '';
    return text.replace(/^!#include (\S+)$/gm, (_, inc) => depth < 3 ? expand(new URL(inc, url).href, depth + 1) : '');
}
// uBO MV2 on Chromium: evaluate `!#if` the way it would
const ENV = { env_chromium: true, env_mv3: false, env_firefox: false, env_mobile: false, env_safari: false,
    ext_ubol: false, ext_devbuild: false, cap_html_filtering: false, cap_user_stylesheet: true, cap_ipaddress: false, false: false };
function preprocess(text) {
    const out = [], stack = [];
    for (const line of text.split('\n')) {
        const t = line.trim();
        const on = () => stack.every(Boolean);
        if (t.startsWith('!#if ')) {
            const expr = t.slice(5).replace(/[a-z_][a-z0-9_]*/g, tok => String(ENV[tok] ?? false));
            stack.push(on() && Function(`return (${expr})`)());
        } else if (t.startsWith('!#else')) stack.push(!stack.pop() && stack.every(Boolean));
        else if (t.startsWith('!#endif')) stack.pop();
        else if (on()) out.push(line);
    }
    return out.join('\n');
}
const ultimate = fs.readFileSync(listPath, 'utf8');
const builtins = fs.readFileSync('sources.txt', 'utf8').split('\n')
    .map(l => l.trim().split(/\s+/)).filter(([m]) => m === 'subtract').map(([, u]) => preprocess(expand(u))).join('\n');

// --- scriptlets: what uBO would inject on www.youtube.com -------------------------
const registry = new Map();
for (const s of builtinScriptlets) {
    registry.set(s.name, s);
    for (const a of s.aliases || []) registry.set(a, s);
}
const HOST = 'www.youtube.com';
const matchesHost = d => HOST === d || HOST.endsWith('.' + d) || (d.endsWith('.*') && `.${HOST}`.includes(`.${d.slice(0, -2)}.`));
function scriptletsFor(text, trusted) {
    const parser = new sfp.AstFilterParser({ maxTokenLength: 7, trustedSource: trusted });
    const on = new Map(), off = new Set();
    for (const line of text.split('\n')) {
        if (!line.includes('+js(') || !/youtube/.test(line)) continue;
        parser.parse(line);
        if (!parser.isScriptletFilter() || parser.hasError()) continue;
        const sargs = parser.getScriptletArgs();
        const entry = registry.get(sargs[0] + '.js') || registry.get(sargs[0]);
        if (!entry || (entry.requiresTrust && !trusted)) continue;  // uBO drops these too
        let hit = false, neg = false;
        for (const { hn, not } of parser.getExtFilterDomainIterator()) {
            if (matchesHost(hn)) { if (not) neg = true; else hit = true; }
        }
        const key = JSON.stringify([entry.name, ...sargs.slice(1)]);
        if (parser.isException() && hit) off.add(key);
        else if (hit && !neg) on.set(key, line);
    }
    for (const k of off) on.delete(k);
    return on;
}
function assemble(keys) {
    const code = ['(function uBO_mainWorldScriptlets() {', 'const scriptletGlobals = {};'];
    const seen = new Set();
    const addDeps = name => {
        const s = registry.get(name);
        for (const d of s.dependencies || []) addDeps(d);
        if (!seen.has(s.name)) { seen.add(s.name); code.push(s.fn.toString()); }
    };
    for (const key of keys) {
        const [name, ...a] = JSON.parse(key);
        addDeps(name);
        code.push(`try { ${registry.get(name).fn.name}(...${JSON.stringify(a)}); } catch (e) { console.log('scriptlet error', e); }`);
    }
    code.push('})();');
    return code.join('\n');
}

// --- a page that hands out an ad-laden player response like YouTube does ----------
const AD_RESPONSE = { videoDetails: { videoId: 'abc', title: 'test' }, streamingData: { formats: [{ itag: 18 }] },
    playabilityStatus: { status: 'OK' }, adPlacements: [{ adPlacementRenderer: { kind: 'AD_PLACEMENT_KIND_START' } }],
    playerAds: [{ playerLegacyDesktopWatchAdsRenderer: {} }], adSlots: [{ adSlotRenderer: {} }] };
const PAGE = `<!doctype html><html><head><script>
var ytInitialPlayerResponse = ${JSON.stringify(AD_RESPONSE)};
window.__results = {};
window.__results.inline = ytInitialPlayerResponse;
window.__done = fetch('/youtubei/v1/player?prettyPrint=false', { method: 'POST', body: '{}' })
    .then(r => r.json()).then(j => { window.__results.spa = j; });
</script></head><body></body></html>`;
// YouTube schedules ads from adPlacements/adSlots; without them playerAds is never shown
// (uBO's own rules prune exactly these two).
const hasAds = r => !!r && ['adPlacements', 'adSlots'].some(k => r[k] !== undefined && (!Array.isArray(r[k]) || r[k].length));
const playable = r => !!r && r.videoDetails?.videoId === 'abc' && r.streamingData?.formats?.length === 1;

async function runPage(browser, code) {
    const page = await browser.newPage();
    await page.route('https://www.youtube.com/**', route => route.request().url().includes('/youtubei/v1/player')
        ? route.fulfill({ contentType: 'application/json', body: JSON.stringify(AD_RESPONSE) })
        : route.fulfill({ contentType: 'text/html', body: PAGE }));
    if (code) await page.addInitScript(code);  // runs before page scripts, like uBO's injection
    await page.goto('https://www.youtube.com/watch?v=abc');
    await page.evaluate(() => window.__done);
    // read the properties in the page, exactly as YouTube's player would (set-constant uses getters)
    const res = await page.evaluate(() => Object.fromEntries(Object.entries(window.__results).map(([k, r]) => [k, {
        adPlacements: r.adPlacements, playerAds: r.playerAds, adSlots: r.adSlots,
        videoDetails: r.videoDetails, streamingData: r.streamingData }])));
    await page.close();
    return res;
}

// --- network -------------------------------------------------------------------
const MUST_BLOCK = [
    ['https://www.youtube.com/api/stats/ads?ver=2&ns=1&event=2', 'xmlhttprequest'],
    ['https://www.youtube.com/pagead/adview?ai=x', 'image'],
    ['https://www.youtube.com/pagead/paralleladview?ai=x', 'image'],
    ['https://googleads.g.doubleclick.net/pagead/id', 'xmlhttprequest'],
    ['https://www.youtube.com/get_video_info?video_id=abc&el=adunit&ps=default', 'xmlhttprequest'],
    ['https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js', 'script'],
    ['https://www.google.com/pagead/lvz?evtid=x', 'image'],
];
const MUST_ALLOW = [
    ['https://www.youtube.com/watch?v=abc', 'main_frame'],
    ['https://www.youtube.com/youtubei/v1/player?prettyPrint=false', 'xmlhttprequest'],
    ['https://www.youtube.com/s/player/abc/player_ias.vflset/en_US/base.js', 'script'],
    ['https://rr3---sn-a5mekn6s.googlevideo.com/videoplayback?expire=1&id=o-x&itag=18', 'media'],
    ['https://i.ytimg.com/vi/abc/hqdefault.jpg', 'image'],
    ['https://www.youtube.com/youtubei/v1/next?prettyPrint=false', 'xmlhttprequest'],
];

const snfe = await StaticNetFilteringEngine.create();
const browser = await chromium.launch();
let failed = 0;
const check = (ok, msg, required = true) => {
    console.log(`  ${ok ? 'PASS' : required ? 'FAIL' : 'INFO'}  ${msg}`);
    if (!ok && required) failed++;
};

const control = await runPage(browser, null);
console.log('control (no blocker):', ['inline', 'spa'].map(k => `${k}=${hasAds(control[k]) ? 'ads' : 'clean'}`).join(' '));
if (['inline', 'spa'].some(k => !hasAds(control[k]))) { console.log('test page is broken'); process.exit(1); }

for (const [label, lists, withBuiltins] of [
    ['ultimate.txt alone', [{ name: 'ultimate', raw: ultimate }], false],
    ['ultimate.txt + uBO built-in lists', [{ name: 'ultimate', raw: ultimate }, { name: 'builtins', raw: builtins }], true],
]) {
    console.log(`\n${label}`);
    await snfe.useLists(lists);
    for (const [url, type] of MUST_BLOCK)
        check(snfe.matchRequest({ originURL: 'https://www.youtube.com/watch?v=abc', url, type }) === 1, `blocks  ${url}`);
    for (const [url, type] of MUST_ALLOW)
        check(snfe.matchRequest({ originURL: 'https://www.youtube.com/watch?v=abc', url, type }) !== 1, `allows  ${url}`);

    const on = scriptletsFor(ultimate, false);
    if (withBuiltins) for (const [k, v] of scriptletsFor(builtins, true)) on.set(k, v);
    console.log(`  ${on.size} scriptlets injected on ${HOST}, e.g.`);
    for (const l of [...on.values()].slice(0, 4)) console.log('      ' + l.slice(0, 120));
    const r = await runPage(browser, assemble(on.keys()));
    // first load: inline ytInitialPlayerResponse; every later video: fetch('/youtubei/v1/player').
    // The list alone only has to handle the first; the fetch rules live in uBO's built-in lists.
    check(!hasAds(r.inline), 'first video: ad schedule removed from ytInitialPlayerResponse');
    check(!hasAds(r.spa), 'next videos: ad schedule removed from fetch /youtubei/v1/player' +
        (withBuiltins ? '' : ' (needs the blocker\'s built-in YouTube rules)'), withBuiltins);
    check(playable(r.inline) && playable(r.spa), 'video data intact');
}
await browser.close();
console.log(failed ? `\n${failed} check(s) failed` : '\nall YouTube checks passed');
process.exit(failed ? 1 : 0);
