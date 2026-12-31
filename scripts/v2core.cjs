(function (root) {
'use strict';
const LINK_RE = /^(vmess|vless|trojan|ss|hysteria2|hy2):\/\//i;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const SS_OK = new Set(['aes-128-gcm','aes-192-gcm','aes-256-gcm','chacha20-ietf-poly1305','chacha20-poly1305','xchacha20-ietf-poly1305','2022-blake3-aes-128-gcm','2022-blake3-aes-256-gcm','2022-blake3-chacha20-poly1305']);
const R = 'https://raw.githubusercontent.com/';
// tier 3 = publisher live-tests configs, 2 = curated aggregator, 1 = auto-discovered
const DEFAULT_SOURCES = [
  ['0xRadikal/Free-v2ray-Configs/main/verified/configs.txt',3],
  ['0xRadikal/Free-v2ray-Configs/main/fast/configs.txt',3],
  ['0xRadikal/Free-v2ray-Configs/main/top100.txt',3],
  ['0xRadikal/Free-v2ray-Configs/main/all/configs.txt',2],
  ['Epodonios/v2ray-configs/main/All_Configs_Sub.txt',2],
  ['ebrasha/free-v2ray-public-list/main/V2Ray-Config-By-EbraSha.txt',2],
  ['MatinGhanbari/v2ray-configs/main/subscriptions/filtered/subs/vless.txt',2],
  ['MatinGhanbari/v2ray-configs/main/subscriptions/filtered/subs/vmess.txt',2],
  ['MatinGhanbari/v2ray-configs/main/subscriptions/filtered/subs/trojan.txt',2],
  ['morpheusadam/v2ray-config/main/subs/bundles/vless.txt',2],
  ['morpheusadam/v2ray-config/main/subs/bundles/vmess.txt',2],
  ['morpheusadam/v2ray-config/main/subs/bundles/trojan.txt',2]
].map(([p,tier]) => ({ url: R + p, tier, label: p.split('/').slice(0,2).join('/') + ' · ' + p.split('/').pop() }));

function b64decode(s) {
  s = s.trim().replace(/-/g,'+').replace(/_/g,'/').replace(/\s+/g,'');
  while (s.length % 4) s += '=';
  const bin = atob(s);
  return new TextDecoder().decode(Uint8Array.from(bin, c => c.charCodeAt(0)));
}
function decodeIfBase64(text) {
  const t = String(text).trim();
  if (!t || t.includes('://')) return t;
  try { return b64decode(t); } catch (e) { return t; }
}
function extractLinks(text) {
  const out = [];
  for (const line of String(text).split(/\r?\n/)) {
    const t = line.trim(); if (!t) continue;
    const tok = t.match(/^\S+/)[0];
    if (LINK_RE.test(tok)) out.push(tok);
  }
  return out;
}
function badHost(h) {
  h = String(h).toLowerCase().replace(/^\[|\]$/g, '');
  if (!h) return true;
  if (h.includes(':')) return !/^[0-9a-f:.]+$/.test(h) || h === '::' || h === '::1' || /^(fe80|fc|fd)/.test(h);
  if (/^\d+\.\d+\.\d+\.\d+$/.test(h)) {
    const o = h.split('.').map(Number); if (o.some(x => x > 255)) return true;
    const [a, b] = o;
    return a === 0 || a === 10 || a === 127 || a >= 224 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127);
  }
  if (/\.(local|localhost|invalid|test|example|lan|internal)$/.test(h) || h === 'localhost' || /^(example|test)\.(com|org|net)$/.test(h)) return true;
  return !/^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]{0,62}$/.test(h);
}
const dec = s => { try { return decodeURIComponent(s); } catch (e) { return s; } };
function urlLike(rest) {
  const m = rest.match(/^([^@\/?#]+)@(\[[^\]]+\]|[^:\/?#]+):(\d+)([\/?#].*)?$/);
  if (!m) return null;
  const tail = m[4] || '';
  const qs = tail.includes('?') ? tail.slice(tail.indexOf('?') + 1).split('#')[0] : '';
  return { user: dec(m[1]), host: m[2], port: Number(m[3]), q: new URLSearchParams(qs) };
}
// -> {proto, host, port, id, key, endpoint} or {err}
function parseConfig(link) {
  const m = String(link).match(/^([a-z0-9]+):\/\/(.*)$/i);
  if (!m) return { err: 'format' };
  let proto = m[1].toLowerCase(); if (proto === 'hy2') proto = 'hysteria2';
  const rest = m[2]; let host, port, id;
  try {
    if (proto === 'vmess') {
      const j = JSON.parse(b64decode(rest.split('#')[0]));
      host = String(j.add || '').trim(); port = Number(j.port); id = String(j.id || '').trim();
      if (!UUID_RE.test(id)) return { err: 'uuid' };
    } else if (proto === 'ss') {
      let body = rest.split('#')[0].split('?')[0].replace(/\/$/, ''), cred, hp;
      const at = body.lastIndexOf('@');
      if (at >= 0) { cred = body.slice(0, at); hp = body.slice(at + 1); if (!cred.includes(':')) cred = b64decode(dec(cred)); else cred = dec(cred); }
      else { const d = b64decode(dec(body)); const a2 = d.lastIndexOf('@'); cred = d.slice(0, a2); hp = d.slice(a2 + 1); }
      const hm = hp.match(/^(\[[^\]]+\]|[^:\/]+):(\d+)$/); if (!hm) return { err: 'parse' };
      host = hm[1]; port = Number(hm[2]);
      const c = cred.indexOf(':'); const method = cred.slice(0, c), pw = cred.slice(c + 1);
      if (!SS_OK.has(method.toLowerCase()) || !pw) return { err: 'cipher' };
      id = method + ':' + pw;
    } else {
      const u = urlLike(rest); if (!u) return { err: 'parse' };
      ({ host, port } = u); id = u.user;
      if (proto === 'vless') {
        if (!UUID_RE.test(id)) return { err: 'uuid' };
        if (u.q.get('security') === 'reality') {
          if (!/^[A-Za-z0-9_-]{42,44}$/.test(u.q.get('pbk') || '') || !u.q.get('sni') || !/^[0-9a-f]{0,16}$/i.test(u.q.get('sid') || '')) return { err: 'reality' };
        }
      } else if (!id) return { err: 'auth' };
    }
  } catch (e) { return { err: 'parse' }; }
  if (id === '00000000-0000-0000-0000-000000000000') return { err: 'uuid' };
  if (!Number.isInteger(port) || port < 1 || port > 65535) return { err: 'port' };
  if (badHost(host)) return { err: 'host' };
  host = host.toLowerCase();
  return { proto, host, port, id, key: [proto, host, port, id].join('|'), endpoint: host + '|' + port };
}
function shuffle(a, rnd) { a = a.slice(); for (let i = a.length - 1; i > 0; i--) { const j = Math.floor(rnd() * (i + 1)); [a[i], a[j]] = [a[j], a[i]]; } return a; }
function selectConfigs(results, o) {
  const rnd = o.rng || Math.random, cap = o.maxPerEndpoint || 8;
  const stats = { rejected: {}, dup: 0, parsed: 0, byTier: {}, byProto: {} };
  const seen = new Set(), pool = { 3: [], 2: [], 1: [] };
  for (const s of results.slice().sort((a, b) => b.tier - a.tier)) {
    for (const link of s.links) {
      const p = parseConfig(link);
      if (p.err) { stats.rejected[p.err] = (stats.rejected[p.err] || 0) + 1; continue; }
      if (!o.protocols.has(p.proto)) continue;
      if (seen.has(p.key)) { stats.dup++; continue; }
      seen.add(p.key); stats.parsed++;
      pool[s.tier].push({ link, tier: s.tier, proto: p.proto, endpoint: p.endpoint });
    }
  }
  const picked = [], skipped = [], per = {};
  for (const t of [3, 2, 1]) for (const c of shuffle(pool[t], rnd)) {
    if (picked.length >= o.n) break;
    if ((per[c.endpoint] || 0) >= cap) { skipped.push(c); continue; }
    per[c.endpoint] = (per[c.endpoint] || 0) + 1; picked.push(c);
  }
  for (const c of skipped) { if (picked.length >= o.n) break; picked.push(c); }
  for (const c of picked) { stats.byTier[c.tier] = (stats.byTier[c.tier] || 0) + 1; stats.byProto[c.proto] = (stats.byProto[c.proto] || 0) + 1; }
  return { picked, stats };
}
function mirrorsFor(url) {
  const m = url.match(/^https:\/\/raw\.githubusercontent\.com\/([^\/]+)\/([^\/]+)\/(?:refs\/heads\/)?([^\/]+)\/(.+)$/);
  return m ? [url, `https://cdn.jsdelivr.net/gh/${m[1]}/${m[2]}@${m[3]}/${m[4]}`] : [url];
}
function guard(ms, sig) {
  if (typeof AbortController === 'undefined') return { opts: {}, done() {} };
  const c = new AbortController(), t = setTimeout(() => c.abort(), ms), on = () => c.abort();
  if (sig) sig.addEventListener('abort', on);
  return { opts: { signal: c.signal, cache: 'no-store' }, done() { clearTimeout(t); if (sig) sig.removeEventListener('abort', on); } };
}
async function fetchText(url, fetchFn, ms, sig) {
  let last;
  for (const [i, u] of mirrorsFor(url).entries()) {
    if (sig && sig.aborted) throw new Error('cancelled');
    const g = guard(ms || 25000, sig);
    try {
      const r = await fetchFn(u, g.opts);
      if (!r.ok) throw new Error('HTTP ' + r.status);
      return { text: await r.text(), mirror: i > 0 };
    } catch (e) { last = e; if (sig && sig.aborted) throw new Error('cancelled'); } finally { g.done(); }
  }
  throw last;
}
async function api(path, fetchFn, sig) {
  const g = guard(15000, sig);
  try {
    const r = await fetchFn('https://api.github.com' + path, { ...g.opts, headers: { Accept: 'application/vnd.github+json' } });
    if (!r.ok) return { limited: r.status === 403 || r.status === 429 };
    return { json: await r.json() };
  } catch (e) { return {}; } finally { g.done(); }
}
const repoOf = url => { const m = url.match(/^https:\/\/raw\.githubusercontent\.com\/([^\/]+\/[^\/]+)\//); return m && m[1]; };
async function discover(fetchFn, known, now, sig) {
  const since = new Date(now - 2 * 864e5).toISOString().slice(0, 10);
  const q = encodeURIComponent(`v2ray configs pushed:>${since} stars:>10`);
  const s = await api(`/search/repositories?q=${q}&sort=updated&order=desc&per_page=12`, fetchFn, sig);
  if (!s.json) return [];
  const found = [];
  for (const r of (s.json.items || []).filter(r => !known.has(r.full_name.toLowerCase())).slice(0, 6)) {
    const t = await api(`/repos/${r.full_name}/git/trees/${r.default_branch}?recursive=1`, fetchFn, sig);
    const files = ((t.json && t.json.tree) || []).filter(f => f.type === 'blob' && /\.txt$/i.test(f.path) && f.size > 3000 && f.size < 1e7 &&
      !/(readme|license|requirement|robots|broken|archive|dead|fail|ping)/i.test(f.path) && /(sub|config|all|mix|vless|vmess|trojan|normal|merged|list)/i.test(f.path))
      .sort((a, b) => b.size - a.size).slice(0, 2);
    for (const f of files) found.push({ url: R + r.full_name + '/' + r.default_branch + '/' + f.path.split('/').map(encodeURIComponent).join('/'), tier: 1, label: r.full_name + ' · ' + f.path.split('/').pop(), discovered: true });
  }
  return found;
}
async function run(o, fetchFn, log) {
  log = log || (() => {}); const now = o.now || Date.now(), sig = o.signal;
  const chk = () => { if (sig && sig.aborted) throw new Error('cancelled'); };
  o = { ...o, n: Math.min(2000, Math.max(1, Math.floor(Number(o.n)) || 450)) };
  if (!o.protocols || !o.protocols.size) throw new Error('no-protocols');
  let sources = o.sources.map(s => ({ ...s })), report = [], note = '';
  if (o.checkFreshness !== false) {
    const repos = [...new Set(sources.map(s => repoOf(s.url)).filter(Boolean))], age = {};
    log('جستجوی منابع تازه...', 1);
    await Promise.all(repos.map(async r => {
      const x = await api('/repos/' + r, fetchFn, sig);
      if (x.limited) note = 'محدودیت GitHub؛ تازگی منابع بررسی نشد.';
      const t = x.json && Date.parse(x.json.pushed_at); if (Number.isFinite(t)) age[r] = (now - t) / 864e5;
    }));
    chk();
    sources = sources.filter(s => { const a = age[repoOf(s.url)]; s.ageDays = a; if (a > (o.maxAgeDays || 7)) { report.push({ ...s, status: 'stale', count: 0 }); return false; } return true; });
  }
  if (o.discover) {
    log('کشف منابع جدید...', 1);
    const known = new Set(o.sources.map(s => (repoOf(s.url) || '').toLowerCase()));
    try { sources.push(...await discover(fetchFn, known, now, sig)); } catch (e) {}
    chk();
  }
  const results = []; let done = 0;
  log('دریافت از ' + sources.length + ' منبع...', 2);
  await Promise.all(sources.map(async s => {
    try {
      const { text, mirror } = await fetchText(s.url, fetchFn, 25000, sig);
      if (text.length > 3e7) throw new Error('file too large');
      const links = extractLinks(decodeIfBase64(text)).slice(0, 30000);
      report.push({ ...s, status: links.length ? 'ok' : 'empty', count: links.length, mirror });
      if (links.length) results.push({ url: s.url, tier: s.tier, links });
    } catch (e) { report.push({ ...s, status: 'fail', count: 0, error: String(e && e.message || e) }); }
    finally { log('دریافت ' + (++done) + ' از ' + sources.length, 2); }
  }));
  chk();
  log('بررسی، حذف تکراری و نامعتبر...', 3);
  await new Promise(r => setTimeout(r, 0));
  const { picked, stats } = selectConfigs(results, o);
  const allFailed = report.length > 0 && report.every(x => x.status === 'fail');
  return { text: picked.map(c => c.link).join('\n'), count: picked.length, stats, report, note, allFailed };
}
const api_ = { DEFAULT_SOURCES, b64decode, decodeIfBase64, extractLinks, parseConfig, badHost, selectConfigs, mirrorsFor, fetchText, discover, run };
if (typeof module !== 'undefined' && module.exports) module.exports = api_; else root.V2Core = api_;
})(typeof self !== 'undefined' ? self : this);
