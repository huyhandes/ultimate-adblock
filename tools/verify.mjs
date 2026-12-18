// Checks a compiled list with uBlock Origin's real parser and network engine.
//   node tools/verify.mjs [dist/ultimate.txt] [--compare]     (run from the repo root, after ublist.py)
// 1. counts filters uBO's parser rejects (should be ~0: ublist already drops them)
// 2. with --compare, loads the original lists and the compiled one into uBO's engine and
//    reports load time, match latency and how often the two disagree on the same requests.
import crypto from 'crypto';
import fs from 'fs';
import { createRequire } from 'module';
import { performance } from 'perf_hooks';

const require = createRequire(import.meta.url);
const base = require.resolve('@gorhill/ubo-core').replace(/index\.js$/, '');
const sfp = await import(base + 'js/static-filtering-parser.js');
const { StaticNetFilteringEngine } = await import('@gorhill/ubo-core');

const args = process.argv.slice(2);
const compiledPath = args.find(a => !a.startsWith('--')) || 'dist/ultimate.txt';
const compiled = fs.readFileSync(compiledPath, 'utf8');

// --compare: take the lists from sources.txt out of ublist's .cache, resolving !#include like uBO
const cached = url => `.cache/${crypto.createHash('sha1').update(url).digest('hex').slice(0, 16)}.txt`;
function expand(url, depth = 0) {
    const text = fs.existsSync(cached(url)) ? fs.readFileSync(cached(url), 'utf8') : '';
    return text.replace(/^!#include (\S+)$/gm, (_, inc) => depth < 3 ? expand(new URL(inc, url).href, depth + 1) : '');
}
const sources = [], baseline = [];
if (args.includes('--compare')) {
    for (const line of fs.readFileSync('sources.txt', 'utf8').split('\n')) {
        const [a, b] = line.trim().split(/\s+/);
        if (a.startsWith('http')) sources.push(a);
        else if (a === 'add' || a === 'regional') sources.push(b);
        else if (a === 'subtract') baseline.push(b);
    }
}

// 1. parser check
const parser = new sfp.AstFilterParser({ maxTokenLength: 7, trustedSource: false });
let filters = 0, errors = 0;
const bad = [];
for (const line of compiled.split('\n')) {
    parser.parse(line);
    if (!parser.isFilter()) continue;
    filters++;
    if (parser.hasError()) { errors++; if (bad.length < 10) bad.push(line); }
}
console.log(`uBO parser: ${filters} filters, ${errors} rejected (${(100 * errors / filters).toFixed(3)}%)`);
for (const b of bad) console.log('  rejected:', b.slice(0, 160));
if (!sources.length) process.exit(errors / filters > 0.001 ? 1 : 0);

// 2. engine comparison on a synthetic but list-derived request corpus
const read = p => ({ name: p, raw: fs.existsSync(p) ? fs.readFileSync(p, 'utf8') : expand(p) });
const rnd = (() => { let s = 42; return () => (s = (s * 1103515245 + 12345) % 2147483648) / 2147483648; })();
const urls = new Set();
for (const p of sources) {
    for (const line of expand(p).split('\n')) {
        if (rnd() > 0.15) continue;
        let m = /^(?:0\.0\.0\.0|127\.0\.0\.1)\s+([\w.-]+)/.exec(line) || /^\|\|([\w.-]+)\^$/.exec(line);
        if (m) { urls.add(`https://${m[1]}/`); urls.add(`https://sub.${m[1]}/pixel.gif`); continue; }
        m = /^\|\|([\w.-]+\/[\w./-]*)/.exec(line);
        if (m) urls.add(`https://${m[1]}`);
    }
}
for (const site of ['www.google.com/search?q=x', 'github.com/', 'en.wikipedia.org/wiki/A', 'www.youtube.com/watch?v=x',
    'i.ytimg.com/vi/x/hq.jpg', 'rr1---sn-x.googlevideo.com/videoplayback', 'www.reddit.com/', 'cdn.jsdelivr.net/npm/x.js',
    'fonts.googleapis.com/css', 'ajax.googleapis.com/ajax/libs/jquery.js', 'www.amazon.com/', 'login.microsoftonline.com/'])
    urls.add('https://' + site);
const reqs = [...urls].map(url => ({
    originURL: 'https://news.example.org/', url,
    type: /\.js(\?|$)/.test(url) ? 'script' : /\.(gif|png|jpe?g)/.test(url) ? 'image' : 'xmlhttprequest',
}));

const snfe = await StaticNetFilteringEngine.create();
async function run(label, lists) {
    let t = performance.now();
    await snfe.useLists(lists);
    const load = performance.now() - t;
    const verdicts = new Uint8Array(reqs.length);
    t = performance.now();
    for (let round = 0; round < 3; round++)
        for (let i = 0; i < reqs.length; i++) verdicts[i] = snfe.matchRequest(reqs[i]);
    const per = (performance.now() - t) / (3 * reqs.length) * 1000;
    const heap = process.memoryUsage().heapUsed / 2 ** 20;
    console.log(`${label.padEnd(34)} load ${load.toFixed(0).padStart(6)} ms | match ${per.toFixed(2)} µs/request | heap ${heap.toFixed(0)} MB`);
    return verdicts;
}
const lb = baseline.map(read);
global.gc?.();
const a = await run(`${sources.length} source lists separately`, [...sources.map(read), ...lb]);
global.gc?.();
const b = await run('ultimate.txt', [read(compiledPath), ...lb]);
let diff = 0;
const examples = [];
for (let i = 0; i < reqs.length; i++) if (a[i] !== b[i]) { diff++; if (examples.length < 15) examples.push(`${a[i]}->${b[i]} ${reqs[i].url}`); }
const blocked = b.reduce((n, v) => n + (v === 1), 0);
console.log(`${reqs.length} requests: ${blocked} blocked by ultimate.txt, ${diff} verdicts differ (${(100 * diff / reqs.length).toFixed(3)}%)`);
for (const e of examples) console.log('  ', e, '  (0=none 1=block 2=allow)');
