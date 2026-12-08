import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { probe } from '../skills/preflight/scripts/lib/probe.mjs';
import { samples } from './helpers.mjs';

function serve(routes) {
  return new Promise((resolve) => {
    const server = createServer((req, res) => {
      const url = new URL(req.url, 'http://x');
      const r = routes[url.pathname] || routes['*'];
      const out = typeof r === 'function' ? r(req, url) : r;
      res.writeHead(out.status || 200, { 'content-type': 'text/plain', ...(out.headers || {}) });
      res.end(out.body || '');
    });
    server.listen(0, '127.0.0.1', () => resolve({ server, base: `http://127.0.0.1:${server.address().port}` }));
  });
}

const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
const ANON = [b64({ alg: 'HS256' }), b64({ iss: 'supabase', ref: 'abcdefghijklmnopqrst', role: 'anon' }), 'sig_abcdefghijklmnopqrstu'].join('.');

test('probe: passive checks find headers, bundle secrets, source maps, CORS reflection', async () => {
  const s = samples();
  const { server, base } = await serve({
    '/': { headers: { 'content-type': 'text/html', 'x-powered-by': 'Next.js', 'set-cookie': 'session=abc; Path=/' }, body: '<html><script src="/_next/static/chunks/main.js"></script></html>' },
    '/_next/static/chunks/main.js': { headers: { 'content-type': 'application/javascript' }, body: `const k="${s['openai-key']}";const u="https://abcdefghijklmnopqrst.supabase.co";const a="${ANON}";\n//# sourceMappingURL=main.js.map` },
    '/_next/static/chunks/main.js.map': { body: '{"version":3,"sources":["src/app.ts"]}' },
    '*': (req) => ({ status: 404, headers: req.headers.origin ? { 'access-control-allow-origin': req.headers.origin, 'access-control-allow-credentials': 'true' } : {}, body: 'nope' }),
  });
  try {
    const r = await probe(base + '/');
    const ids = new Set(r.findings.map((f) => f.ruleId));
    for (const id of ['live/no-https-redirect', 'live/missing-csp', 'live/clickjacking', 'live/missing-nosniff', 'live/version-disclosure', 'live/insecure-cookie', 'live/secret-in-bundle', 'live/source-maps-exposed']) assert.ok(ids.has(id), `expected ${id}`);
    assert.ok(!JSON.stringify(r.findings).includes(s['openai-key']));
    assert.ok(!r.findings.some((f) => /anon/i.test(f.message) && f.ruleId === 'live/secret-in-bundle'), 'anon key is public by design');
    assert.ok(r.notes.some((n) => /Passive mode/.test(n)));
    assert.ok(r.stack.includes('Supabase'));
  } finally {
    server.close();
  }
});

test('probe --owner: exposed files with soft-404 baseline, Supabase table exposure (no data printed)', async () => {
  let supabaseHits = 0;
  const { server, base } = await serve({
    '/': { headers: { 'content-type': 'text/html', 'content-security-policy': "default-src 'self'; frame-ancestors 'none'", 'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer' }, body: `<html><script src="/app.js"></script></html>` },
    '/app.js': { body: `createClient("https://abcdefghijklmnopqrst.supabase.co","${ANON}")` },
    '/.env': { body: 'DATABASE_URL=postgres://x\nSECRET=1\n' },
    '/.git/HEAD': { headers: { 'content-type': 'text/html' }, body: '<html>spa</html>' },
    '/supa/rest/v1/': () => { supabaseHits++; return { headers: { 'content-type': 'application/json' }, body: JSON.stringify({ paths: { '/': {}, '/profiles': {}, '/products': {}, '/private_notes': {}, '/rpc/do_thing': {} } }) }; },
    '/supa/rest/v1/profiles': (req) => ({ body: req.headers.apikey === ANON ? JSON.stringify([{ id: 1, email: 'someone@example.com' }]) : '[]' }),
    '/supa/rest/v1/products': { body: JSON.stringify([{ id: 1, name: 'Mug' }]) },
    '/supa/rest/v1/private_notes': { body: '[]' },
    '*': { headers: { 'content-type': 'text/html' }, body: '<html>spa</html>' },
  });
  try {
    const r = await probe(base + '/', { owner: true, _supabaseApi: `${base}/supa/rest/v1/` });
    const files = r.findings.filter((f) => f.ruleId === 'live/exposed-file').map((f) => f.file);
    assert.deepEqual(files, ['/.env']);
    const tables = r.findings.filter((f) => f.ruleId === 'live/supabase-table-readable');
    assert.deepEqual(tables.map((f) => f.message.match(/`(\w+)`/)[1]).sort(), ['products', 'profiles']);
    assert.equal(tables.find((f) => /profiles/.test(f.message)).severity, 'critical');
    assert.ok(!JSON.stringify(r).includes('someone@example.com'), 'row data must never be stored or printed');
    assert.ok(r.findings.some((f) => f.ruleId === 'live/supabase-schema-exposed'));
    assert.ok(!r.findings.some((f) => ['live/missing-csp', 'live/clickjacking', 'live/missing-nosniff', 'live/missing-referrer-policy'].includes(f.ruleId)));
    assert.ok(supabaseHits >= 1);
  } finally {
    server.close();
  }
});

test('probe: unreachable host fails cleanly', async () => {
  await assert.rejects(() => probe('http://127.0.0.1:1/'), /Could not reach/);
});
