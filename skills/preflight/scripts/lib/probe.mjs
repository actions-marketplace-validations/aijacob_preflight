// Live probe of a deployed site. Passive by default (only what a browser loads).
// With --owner it also checks exposed files and backend data access, read-only.
import { defineRules, finding, RULES } from './rules/registry.mjs';
import { scanTextForSecrets } from './rules/secrets.mjs';
import { decodeJwtPayload, sha } from './util.mjs';
import { score } from './score.mjs';
import { VERSION } from './scan.mjs';

defineRules([
  { id: 'live/no-https-redirect', category: 'live', severity: 'medium', title: 'Site reachable over plain HTTP', why: 'The http:// version of the site serves content instead of redirecting to https://, so the first request (and any cookies sent with it) travel unencrypted.', fix: 'Redirect all http:// traffic to https:// with a 301/308 at your host or CDN, and add HSTS.', cwe: 'CWE-319' },
  { id: 'live/missing-hsts', category: 'live', severity: 'low', title: 'No Strict-Transport-Security header', why: 'Without HSTS, browsers will try http:// first, which allows SSL-stripping attacks on public Wi-Fi.', fix: 'Send `Strict-Transport-Security: max-age=63072000; includeSubDomains; preload`.', cwe: 'CWE-319' },
  { id: 'live/missing-csp', category: 'live', severity: 'medium', title: 'No Content-Security-Policy', why: 'Without a CSP, any injected script runs with full access to your users\' sessions.', fix: 'Start with `default-src \'self\'; script-src \'self\' \'nonce-...\'; object-src \'none\'; base-uri \'self\'; frame-ancestors \'none\'` and tighten from there.', cwe: 'CWE-1021' },
  { id: 'live/weak-csp', category: 'live', severity: 'low', title: 'Content-Security-Policy allows inline or eval scripts', why: '`unsafe-inline`/`unsafe-eval` in script-src cancel most of the XSS protection a CSP gives.', fix: 'Use nonces or hashes for inline scripts and drop unsafe-eval.', cwe: 'CWE-1021' },
  { id: 'live/clickjacking', category: 'live', severity: 'medium', title: 'Page can be framed by other sites', why: 'No X-Frame-Options or CSP frame-ancestors, so attackers can load your app in an invisible iframe and trick users into clicking (clickjacking).', fix: 'Send `Content-Security-Policy: frame-ancestors \'none\'` (or `X-Frame-Options: DENY`).', cwe: 'CWE-1021' },
  { id: 'live/missing-nosniff', category: 'live', severity: 'low', title: 'No X-Content-Type-Options: nosniff', why: 'Browsers may guess content types, turning uploaded files into executable scripts.', fix: 'Send `X-Content-Type-Options: nosniff`.', cwe: 'CWE-693' },
  { id: 'live/missing-referrer-policy', category: 'live', severity: 'low', title: 'No Referrer-Policy', why: 'Full URLs (which can include tokens or ids) leak to every third-party site you link to or load.', fix: 'Send `Referrer-Policy: strict-origin-when-cross-origin`.', cwe: 'CWE-200' },
  { id: 'live/version-disclosure', category: 'live', severity: 'low', title: 'Server software version disclosed', why: 'Headers like X-Powered-By or a versioned Server header tell attackers exactly which exploits to try.', fix: 'Remove them (`poweredByHeader: false` in next.config, `app.disable("x-powered-by")` in Express).', cwe: 'CWE-200' },
  { id: 'live/insecure-cookie', category: 'live', severity: 'medium', title: 'Session-like cookie without security flags', why: 'A cookie that looks like a session is missing HttpOnly, Secure or SameSite.', fix: 'Set `HttpOnly; Secure; SameSite=Lax` on every auth/session cookie.', cwe: 'CWE-1004' },
  { id: 'live/cors-reflects-origin', category: 'live', severity: 'high', title: 'CORS reflects any origin with credentials', why: 'The server echoed an arbitrary Origin back with Access-Control-Allow-Credentials: true, so any website can read authenticated responses.', fix: 'Allowlist exact origins.', cwe: 'CWE-942' },
  { id: 'live/secret-in-bundle', category: 'live', severity: 'critical', title: 'Secret shipped in production JavaScript', why: 'A credential is inside the JavaScript your site serves to every visitor.', fix: 'Rotate it now, move the call that needs it to a server route, and remove the public env var that carried it.', cwe: 'CWE-200' },
  { id: 'live/source-maps-exposed', category: 'live', severity: 'medium', title: 'Source maps downloadable in production', why: 'Anyone can reconstruct your original source code from the public .map files.', fix: 'Stop publishing source maps (or upload them privately to your error tracker).', cwe: 'CWE-540' },
  { id: 'live/supabase-table-readable', category: 'live', severity: 'high', title: 'Supabase table returns rows to anonymous visitors', why: 'Using only the public anon key from your frontend, this table returned data. Anyone can dump it with one curl command.', fix: 'Enable RLS on the table and scope SELECT policies to the owner, or revoke anon access if it should not be public.', cwe: 'CWE-284' },
  { id: 'live/supabase-schema-exposed', category: 'live', severity: 'low', title: 'Supabase API schema listable with the anon key', why: 'The REST root returns your full schema (tables, columns, functions) to anyone, which is a map for attackers.', fix: 'Keep non-public tables in a schema that is not exposed, and make sure every exposed table has RLS.', cwe: 'CWE-200' },
  { id: 'live/firebase-rtdb-open', category: 'live', severity: 'critical', title: 'Firebase Realtime Database is world-readable', why: 'The database returned data to an unauthenticated request.', fix: 'Fix database.rules.json so reads require auth and ownership, then deploy the rules.', cwe: 'CWE-284' },
  { id: 'live/firebase-storage-listable', category: 'live', severity: 'high', title: 'Firebase Storage bucket can be listed by anyone', why: 'An unauthenticated request listed files in your storage bucket.', fix: 'Fix storage.rules so list/read require auth and ownership.', cwe: 'CWE-284' },
  { id: 'live/firestore-readable', category: 'live', severity: 'high', title: 'Firestore collection readable without auth', why: 'An unauthenticated REST request returned documents from this collection.', fix: 'Fix firestore.rules for this collection so reads require auth and ownership.', cwe: 'CWE-284' },
  { id: 'live/exposed-file', category: 'live', severity: 'critical', title: 'Sensitive file publicly downloadable', why: 'A file that should never be served is available on your domain.', fix: 'Remove it from the deployed output / public folder, block the path at the server, and rotate anything it contained.', cwe: 'CWE-538' },
]);

const UA = `preflight-probe/${VERSION} (+https://github.com/aijacob/preflight)`;
const SENSITIVE_TABLE = /(user|profile|account|order|payment|message|customer|subscription|invoice|email|address|note|chat|transaction|secret|token|key|session|lead|contact|billing|card|patient|health|document|private|employee|member)/i;

async function get(url, { headers = {}, redirect = 'manual', maxBytes = 3_000_000, timeout = 12000, method = 'GET' } = {}) {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), timeout);
  try {
    const res = await fetch(url, { method, headers: { 'user-agent': UA, ...headers }, redirect, signal: ctrl.signal });
    let body = '';
    if (method !== 'HEAD' && res.body) {
      const reader = res.body.getReader();
      const chunks = [];
      let size = 0;
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        size += value.length;
        if (size > maxBytes) {
          chunks.push(value.subarray(0, Math.max(0, value.length - (size - maxBytes))));
          await reader.cancel().catch(() => {});
          break;
        }
        chunks.push(value);
      }
      body = Buffer.concat(chunks).toString('utf8');
    }
    return { ok: true, status: res.status, headers: res.headers, body, url: res.url || url };
  } catch (e) {
    return { ok: false, status: 0, error: e.name === 'AbortError' ? 'timeout' : e.message, headers: new Headers(), body: '' };
  } finally {
    clearTimeout(t);
  }
}

async function follow(url, opts = {}) {
  let current = url;
  const chain = [];
  for (let i = 0; i < 6; i++) {
    const r = await get(current, opts);
    chain.push({ url: current, status: r.status });
    if (r.status >= 300 && r.status < 400 && r.headers.get('location')) {
      current = new URL(r.headers.get('location'), current).toString();
      continue;
    }
    return { ...r, url: current, chain };
  }
  return { ok: false, status: 0, error: 'too many redirects', headers: new Headers(), body: '', chain };
}

function setCookies(headers) {
  if (typeof headers.getSetCookie === 'function') return headers.getSetCookie();
  const raw = headers.get('set-cookie');
  return raw ? raw.split(/,(?=\s*[A-Za-z0-9_.-]+=)/) : [];
}

async function pool(items, n, fn) {
  let i = 0;
  const out = [];
  await Promise.all(Array.from({ length: Math.min(n, items.length) }, async () => {
    while (i < items.length) {
      const idx = i++;
      out[idx] = await fn(items[idx]);
    }
  }));
  return out;
}

const EXPOSED = [
  ['/.env', (b) => /^[^\S\r\n]*[A-Z][A-Z0-9_]*\s*=/m.test(b), 'critical', '.env file'],
  ['/.env.local', (b) => /^[^\S\r\n]*[A-Z][A-Z0-9_]*\s*=/m.test(b), 'critical', '.env.local file'],
  ['/.env.production', (b) => /^[^\S\r\n]*[A-Z][A-Z0-9_]*\s*=/m.test(b), 'critical', '.env.production file'],
  ['/.git/config', (b) => /\[core\]/.test(b), 'critical', 'git repository (/.git/), which lets anyone download your full source and history'],
  ['/.git/HEAD', (b) => /^ref: refs\//.test(b), 'critical', 'git HEAD file (/.git/ is exposed)'],
  ['/.npmrc', (b) => /_authToken|registry=/.test(b), 'critical', '.npmrc'],
  ['/.htpasswd', (b) => /^\w[^:\s]*:\$|^\w[^:\s]*:\{SHA\}/m.test(b), 'critical', '.htpasswd'],
  ['/.vscode/sftp.json', (b) => /"host"|"password"/.test(b), 'critical', 'VS Code SFTP config'],
  ['/backup.sql', (b) => /CREATE TABLE|INSERT INTO/i.test(b), 'critical', 'database dump'],
  ['/dump.sql', (b) => /CREATE TABLE|INSERT INTO/i.test(b), 'critical', 'database dump'],
  ['/db.sql', (b) => /CREATE TABLE|INSERT INTO/i.test(b), 'critical', 'database dump'],
  ['/backup.zip', (b, h) => b.startsWith('PK') || /zip/.test(h.get('content-type') || ''), 'critical', 'backup archive'],
  ['/wp-config.php.bak', (b) => /DB_PASSWORD/.test(b), 'critical', 'WordPress config backup'],
  ['/docker-compose.yml', (b) => /^services:|^version:/m.test(b), 'high', 'docker-compose.yml'],
  ['/.DS_Store', (b) => b.includes('Bud1'), 'medium', '.DS_Store (lists your file names)'],
  ['/phpinfo.php', (b) => /phpinfo\(\)|PHP Version/.test(b), 'medium', 'phpinfo page'],
  ['/server-status', (b) => /Apache Server Status/.test(b), 'medium', 'Apache server-status page'],
];

export async function probe(target, { owner = false, tables = [], collections = [], _supabaseApi = null } = {}) {
  const started = Date.now();
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(target) && !/^https?:\/\//i.test(target)) throw new Error(`probe only supports http:// and https:// URLs, not ${target.split(':')[0]}://`);
  let url = /^https?:\/\//i.test(target) ? target : `https://${target}`;
  try {
    url = new URL(url).toString();
  } catch {
    throw new Error(`Not a valid URL: ${target}`);
  }
  const out = [];
  const notes = [];
  let requests = 0;
  const stack = new Set();
  const loc = (u) => ({ path: u });

  const doc = await follow(url);
  requests += doc.chain?.length || 1;
  if (!doc.ok || !doc.status) throw new Error(`Could not reach ${url}: ${doc.error || 'no response'}`);
  const finalUrl = new URL(doc.url);
  const H = doc.headers;

  // ---- HTTPS ----
  if (finalUrl.protocol === 'https:') {
    const plain = await get(`http://${finalUrl.host}${finalUrl.pathname}`);
    requests++;
    if (plain.ok && plain.status >= 200 && plain.status < 300) out.push(finding('live/no-https-redirect', { ...loc(`http://${finalUrl.host}/`), matchKey: 'http' }));
    if (!H.get('strict-transport-security')) out.push(finding('live/missing-hsts', { ...loc(finalUrl.toString()), matchKey: 'hsts' }));
  } else {
    out.push(finding('live/no-https-redirect', { ...loc(finalUrl.toString()), severity: 'high', message: 'The site was served over plain HTTP.', matchKey: 'http' }));
  }

  // ---- headers ----
  const csp = H.get('content-security-policy') || '';
  if (!csp) out.push(finding('live/missing-csp', { ...loc(finalUrl.toString()), matchKey: 'csp' }));
  else {
    const scriptSrc = (csp.match(/script-src[^;]*/) || csp.match(/default-src[^;]*/) || [''])[0];
    if (/'unsafe-inline'/.test(scriptSrc) && !/'nonce-|'sha(256|384|512)-|'strict-dynamic'/.test(scriptSrc)) out.push(finding('live/weak-csp', { ...loc(finalUrl.toString()), message: 'script-src allows \'unsafe-inline\' without nonces or hashes.', matchKey: 'csp-inline' }));
    if (/'unsafe-eval'/.test(scriptSrc)) out.push(finding('live/weak-csp', { ...loc(finalUrl.toString()), message: 'script-src allows \'unsafe-eval\'.', matchKey: 'csp-eval' }));
  }
  if (!H.get('x-frame-options') && !/frame-ancestors/.test(csp)) out.push(finding('live/clickjacking', { ...loc(finalUrl.toString()), matchKey: 'frame' }));
  if (!/nosniff/i.test(H.get('x-content-type-options') || '')) out.push(finding('live/missing-nosniff', { ...loc(finalUrl.toString()), matchKey: 'nosniff' }));
  if (!H.get('referrer-policy')) out.push(finding('live/missing-referrer-policy', { ...loc(finalUrl.toString()), matchKey: 'referrer' }));
  const powered = H.get('x-powered-by');
  const server = H.get('server') || '';
  if (powered || /\/\d/.test(server)) out.push(finding('live/version-disclosure', { ...loc(finalUrl.toString()), message: `${powered ? `X-Powered-By: ${powered}` : ''}${powered && /\/\d/.test(server) ? '; ' : ''}${/\/\d/.test(server) ? `Server: ${server}` : ''}`, matchKey: 'version' }));
  if (/next\.js/i.test(powered || '') || /\/_next\//.test(doc.body)) stack.add('Next.js');

  for (const c of setCookies(H)) {
    const name = c.split('=')[0].trim();
    if (!/sess|token|auth|jwt|sid|login|user/i.test(name)) continue;
    const missing = [!/;\s*httponly/i.test(c) && 'HttpOnly', !/;\s*secure/i.test(c) && 'Secure', !/;\s*samesite/i.test(c) && 'SameSite'].filter(Boolean);
    if (missing.length) out.push(finding('live/insecure-cookie', { ...loc(finalUrl.toString()), message: `Cookie \`${name}\` is missing ${missing.join(', ')}.`, matchKey: `cookie:${name}` }));
  }

  // ---- CORS ----
  const evil = 'https://preflight-probe.example';
  const cors = await get(finalUrl.toString(), { headers: { origin: evil } });
  requests++;
  if (cors.headers.get('access-control-allow-origin') === evil && /true/i.test(cors.headers.get('access-control-allow-credentials') || '')) {
    out.push(finding('live/cors-reflects-origin', { ...loc(finalUrl.toString()), matchKey: 'cors' }));
  }

  // ---- JavaScript bundles ----
  const html = doc.body;
  const scriptUrls = new Set();
  for (const m of html.matchAll(/<script[^>]+src=["']([^"']+)["']/gi)) scriptUrls.add(m[1]);
  for (const m of html.matchAll(/<link[^>]+href=["']([^"']+\.m?js(?:\?[^"']*)?)["'][^>]*>/gi)) scriptUrls.add(m[1]);
  const siteHost = finalUrl.hostname.split('.').slice(-2).join('.');
  const resolveSame = (u) => {
    try {
      const abs = new URL(u, finalUrl);
      return abs.hostname.endsWith(siteHost) || /\/_next\/static\/|\/assets\//.test(abs.pathname) ? abs.toString() : null;
    } catch {
      return null;
    }
  };
  let queue = [...scriptUrls].map(resolveSame).filter(Boolean);
  const manifest = queue.find((u) => /_buildManifest\.js/.test(u));
  if (manifest) {
    const r = await get(manifest);
    requests++;
    const base = manifest.replace(/\/_next\/static\/.*$/, '/_next/');
    for (const m of r.body.matchAll(/"(static\/chunks\/[^"]+\.js)"/g)) queue.push(base + m[1]);
  }
  queue = [...new Set(queue)].slice(0, 160);
  const bundleTexts = [];
  const mapUrls = new Set();
  await pool(queue, 6, async (u) => {
    const r = await get(u, { maxBytes: 6_000_000 });
    requests++;
    if (!r.ok || r.status !== 200) return;
    bundleTexts.push(r.body);
    const sm = r.body.match(/\/\/[#@]\s*sourceMappingURL=([^\s'"]+\.map)\s*$/m);
    if (sm && !sm[1].startsWith('data:')) mapUrls.add(new URL(sm[1], u).toString());
    for (const hit of scanTextForSecrets(r.body, { minSeverity: 'medium', onlyHighConfidence: true })) {
      out.push(finding('live/secret-in-bundle', {
        path: new URL(u).pathname,
        severity: hit.severity === 'critical' ? 'critical' : 'high',
        message: `${hit.name} (${hit.masked}) is in ${new URL(u).pathname}.${hit.message ? ' ' + hit.message : ''}`,
        fix: `Rotate it now: ${hit.rotate} Then move the code that uses it to the server.`,
        matchKey: sha(hit.secret),
      }));
    }
  });
  if (!queue.length) notes.push('No same-site JavaScript bundles found in the page HTML.');
  if (mapUrls.size) {
    const maps = [...mapUrls].slice(0, 5);
    const ok = (await pool(maps, 3, async (u) => {
      const r = await get(u, { maxBytes: 200_000 });
      requests++;
      return r.status === 200 && /"sources"\s*:/.test(r.body) ? u : null;
    })).filter(Boolean);
    if (ok.length) out.push(finding('live/source-maps-exposed', { path: new URL(ok[0]).pathname, message: `Source maps are public (e.g. ${new URL(ok[0]).pathname}${mapUrls.size > 1 ? `, ${mapUrls.size} referenced` : ''}).`, matchKey: 'maps' }));
  }

  // ---- Backend detection ----
  const all = html + '\n' + bundleTexts.join('\n');
  const supaRef = all.match(/https:\/\/([a-z0-9]{20})\.supabase\.co/);
  let anonKey = null;
  for (const m of all.matchAll(/eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g)) {
    const p = decodeJwtPayload(m[0]);
    if (p?.role === 'anon' && (!supaRef || !p.ref || p.ref === supaRef[1])) {
      anonKey = m[0];
      break;
    }
  }
  if (!anonKey) anonKey = (all.match(/sb_publishable_[A-Za-z0-9_-]{20,}/) || [null])[0];
  if (supaRef) stack.add('Supabase');
  const fbDb = all.match(/https:\/\/[a-z0-9-]+(?:-default-rtdb)?\.(?:firebaseio\.com|[a-z0-9-]+\.firebasedatabase\.app)/);
  const fbBucket = all.match(/storageBucket["']?\s*:\s*["']([a-z0-9.-]+\.(?:appspot\.com|firebasestorage\.app))["']/);
  const fbProject = all.match(/projectId["']?\s*:\s*["']([a-z0-9-]{4,})["']/);
  if (fbDb || fbBucket || fbProject) stack.add('Firebase');

  if (!owner) {
    notes.push('Passive mode: only what any browser downloads was checked. Re-run with --owner (on sites you own or are authorized to test) to also check exposed files, Supabase tables and Firebase access.');
  } else {
    // Exposed files, with a soft-404 baseline so SPA catch-alls are not false positives.
    const base = `${finalUrl.protocol}//${finalUrl.host}`;
    const soft = await get(`${base}/preflight-${Date.now().toString(36)}-not-found.txt`);
    requests++;
    await pool(EXPOSED, 5, async ([p, valid, sev, label]) => {
      const r = await get(base + p, { maxBytes: 300_000 });
      requests++;
      if (r.status !== 200 || !r.body) return;
      if (soft.status === 200 && r.body === soft.body) return;
      if (/text\/html/.test(r.headers.get('content-type') || '') && !/phpinfo|server-status/.test(p)) return;
      if (!valid(r.body, r.headers)) return;
      out.push(finding('live/exposed-file', { path: p, severity: sev, message: `${base}${p} serves your ${label}.`, matchKey: p }));
    });

    if (supaRef && anonKey) {
      const api = _supabaseApi || `https://${supaRef[1]}.supabase.co/rest/v1/`; // override is for tests only
      const headers = { apikey: anonKey, ...(anonKey.startsWith('eyJ') ? { authorization: `Bearer ${anonKey}` } : {}) };
      let tableList = [...tables];
      const root = await get(api, { headers, maxBytes: 4_000_000 });
      requests++;
      if (root.status === 200) {
        try {
          const spec = JSON.parse(root.body);
          const found = Object.keys(spec.paths || {}).filter((k) => k !== '/' && !k.startsWith('/rpc/')).map((k) => k.slice(1));
          if (found.length) out.push(finding('live/supabase-schema-exposed', { path: api, message: `The anon key can list ${found.length} table(s)/view(s) via the REST API root.`, matchKey: 'schema' }));
          tableList = [...new Set([...tableList, ...found])];
        } catch {
          /* not JSON */
        }
      } else if (!tableList.length) {
        notes.push('Supabase detected, but the API schema is not listable. Pass --tables profiles,orders to test specific tables.');
      }
      await pool(tableList.slice(0, 80), 5, async (t) => {
        const r = await get(`${api}${encodeURIComponent(t)}?select=*&limit=1`, { headers, maxBytes: 200_000 });
        requests++;
        if (r.status !== 200) return;
        let rows;
        try {
          rows = JSON.parse(r.body);
        } catch {
          return;
        }
        if (!Array.isArray(rows) || !rows.length) return;
        const cols = Object.keys(rows[0]);
        out.push(finding('live/supabase-table-readable', {
          path: `${api}${t}`,
          severity: SENSITIVE_TABLE.test(t) || cols.some((c) => /email|phone|address|password|token|secret|ssn|dob|birth|card|iban/i.test(c)) ? 'critical' : 'high',
          message: `Table \`${t}\` returned rows to an anonymous request. Columns exposed: ${cols.slice(0, 12).join(', ')}${cols.length > 12 ? ', ...' : ''}. (No row data was stored or printed.)`,
          matchKey: `supa:${t}`,
        }));
      });
    } else if (supaRef) notes.push('Supabase URL found but no anon/publishable key in the bundles; table checks skipped.');

    if (fbDb) {
      const r = await get(`${fbDb[0]}/.json?shallow=true`, { maxBytes: 100_000 });
      requests++;
      if (r.status === 200 && r.body.trim() !== 'null') out.push(finding('live/firebase-rtdb-open', { path: fbDb[0], message: `${fbDb[0]} returned data without authentication.`, matchKey: 'rtdb' }));
    }
    if (fbBucket) {
      const r = await get(`https://firebasestorage.googleapis.com/v0/b/${fbBucket[1]}/o?maxResults=1`, { maxBytes: 100_000 });
      requests++;
      if (r.status === 200 && /"items"\s*:\s*\[\s*\{/.test(r.body)) out.push(finding('live/firebase-storage-listable', { path: fbBucket[1], message: `Bucket ${fbBucket[1]} lists files to anonymous requests.`, matchKey: 'bucket' }));
    }
    if (fbProject && collections.length) {
      await pool(collections, 3, async (c) => {
        const r = await get(`https://firestore.googleapis.com/v1/projects/${fbProject[1]}/databases/(default)/documents/${encodeURIComponent(c)}?pageSize=1`, { maxBytes: 100_000 });
        requests++;
        if (r.status === 200 && /"documents"\s*:/.test(r.body)) out.push(finding('live/firestore-readable', { path: `firestore:${c}`, message: `Collection \`${c}\` returned documents without auth.`, matchKey: `fs:${c}` }));
      });
    }
  }

  out.sort((a, b) => ({ critical: 4, high: 3, medium: 2, low: 1, info: 0 }[b.severity] - { critical: 4, high: 3, medium: 2, low: 1, info: 0 }[a.severity]));
  return {
    tool: 'preflight',
    version: VERSION,
    scannedAt: new Date().toISOString(),
    root: finalUrl.toString(),
    projectName: finalUrl.host,
    mode: owner ? 'live probe, owner mode' : 'live probe, passive',
    stack: [...stack],
    git: { isRepo: false },
    filesScanned: requests,
    durationMs: Date.now() - started,
    score: score(out),
    findings: out,
    hiddenBelowMinSeverity: 0,
    suppressed: [],
    baselined: [],
    errors: [],
    notes,
    rulesCount: [...RULES.values()].filter((r) => r.category === 'live').length,
    unit: 'requests',
  };
}
