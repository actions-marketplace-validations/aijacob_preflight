import { test } from 'node:test';
import assert from 'node:assert/strict';
import { SECRET_PATTERNS, scanTextForSecrets } from '../skills/preflight/scripts/lib/rules/secrets.mjs';
import { project, scan, ids, byRule, samples, cleanup, r } from './helpers.mjs';
import { mask, isPlaceholder, entropy } from '../skills/preflight/scripts/lib/util.mjs';

test('every provider pattern has a positive sample that is detected', () => {
  // Random samples: run several rounds so rare random collisions surface here, not in users' repos.
  const missed = new Set();
  for (let round = 0; round < 25; round++) {
    const s = samples();
    for (const p of SECRET_PATTERNS) {
      assert.ok(s[p.id], `missing sample for ${p.id}`);
      if (!scanTextForSecrets(s[p.id]).some((h) => h.id === p.id)) missed.add(p.id);
    }
  }
  assert.deepEqual([...missed], [], `not detected: ${[...missed].join(', ')}`);
});

test('placeholders and docs examples are not reported', () => {
  const negatives = [
    'STRIPE_SECRET_KEY=sk_live_' + 'x'.repeat(40),
    'sk_live_' + 'your_stripe_secret_key_here',
    'OPENAI_API_KEY=sk-proj-' + '*'.repeat(50),
    'postgres://postgres:postgres@localhost:5432/app',
    'postgres://user:password@host:5432/db',
    'postgresql://postgres:[YOUR-PASSWORD]@db.abc.supabase.co:5432/postgres',
    'mongodb+srv://<username>:<password>@cluster0.mongodb.net',
    'DATABASE_URL=postgres://app:${DB_PASSWORD}@db.example.com/app',
    ['-----BEGIN', 'PRIVATE', 'KEY-----'].join(' '),
    `const re = /${['-----BEGIN', 'RSA', 'PRIVATE', 'KEY-----'].join(' ')}/;`,
    'ghp_' + '0'.repeat(36),
  ];
  for (const n of negatives) {
    const hits = scanTextForSecrets(n).filter((h) => h.severity !== 'low');
    assert.equal(hits.length, 0, `false positive on: ${n.slice(0, 60)} -> ${hits.map((h) => h.id).join(',')}`);
  }
});

test('supabase anon JWT is fine, service_role JWT is critical', () => {
  const b = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
  const anon = [b({ alg: 'HS256' }), b({ role: 'anon', iss: 'supabase' }), 'abcdefghijklmnopqrstuvwxyz0123'].join('.');
  const svc = [b({ alg: 'HS256' }), b({ role: 'service_role', iss: 'supabase' }), 'abcdefghijklmnopqrstuvwxyz0123'].join('.');
  assert.equal(scanTextForSecrets(anon).length, 0);
  const hits = scanTextForSecrets(svc);
  assert.equal(hits[0].id, 'supabase-service-role');
  assert.equal(hits[0].severity, 'critical');
});

test('firebase web api key is low severity, other google keys medium', () => {
  const key = 'AI' + 'za' + r(35);
  const fb = scanTextForSecrets(`const firebaseConfig = { apiKey: "${key}", authDomain: "x.firebaseapp.com" };`);
  assert.equal(fb[0].severity, 'low');
  const other = scanTextForSecrets(`const MAPS = "${key}";`);
  assert.equal(other[0].severity, 'medium');
});

test('local dev database credentials are low; remote trivial password is high', () => {
  const pw = r(12);
  assert.equal(scanTextForSecrets(`postgres://app:${pw}@localhost:5432/app`)[0].severity, 'low');
  assert.equal(scanTextForSecrets('postgres://app:admin@db.acme-internal.net:5432/app')[0].severity, 'high');
  assert.equal(scanTextForSecrets(`postgres://app:${pw}@db.acme-internal.net:5432/app`)[0].severity, 'critical');
});

test('mask never reveals the secret', () => {
  const secret = 'sk_live_' + r(80);
  const m = mask(secret);
  assert.ok(!m.includes(secret.slice(14, 40)));
  assert.ok(m.startsWith('sk_live_'));
  assert.match(m, /\(88 chars\)$/);
});

test('helpers: placeholder + entropy', () => {
  assert.ok(isPlaceholder('your-api-key-here'));
  assert.ok(isPlaceholder('${API_KEY}'));
  assert.ok(isPlaceholder('xxxxxxxxxxxx'));
  assert.ok(!isPlaceholder(r(16)));
  // A random token that happens to contain a template word between separators is still a token.
  for (const w of ['bar', 'key', 'dev', 'test']) assert.ok(!isPlaceholder(`${r(20)}_${w}-${r(20)}`), w);
  assert.ok(isPlaceholder('change_me_please'));
  assert.ok(entropy('aaaaaaaa') < 1);
  assert.ok(entropy(r(32)) > 3.5);
});

test('secrets in source are found, with masked snippets and correct lines', async () => {
  const s = samples();
  const dir = project({
    'src/lib/stripe.ts': `import Stripe from 'stripe';\n\nexport const stripe = new Stripe('${s['stripe-live-secret']}');\n`,
    'src/config.py': `API_TOKEN = "${'Zq8r2LmN0pXvTb7WcY4k'}"\nPASSWORD = "hunter2isnotsafe"\n`,
    'src/env.ts': `export const secret = process.env.JWT_SECRET || 'fallback-secret-123';\n`,
    'settings.py': `SECRET_KEY = 'django-insecure-${'abc123def456ghi789'}'\n`,
    '.gitignore': '.env*\n',
  }, { git: true });
  const res = await scan(dir);
  const got = ids(res);
  assert.ok(got.has('secrets/stripe-live-secret'));
  assert.ok(got.has('secrets/generic-secret'));
  assert.ok(got.has('secrets/hardcoded-fallback'));
  assert.ok(got.has('secrets/django-insecure-key'));
  const stripe = byRule(res, 'secrets/stripe-live-secret')[0];
  assert.equal(stripe.line, 3);
  assert.ok(!stripe.snippet.includes(s['stripe-live-secret']), 'snippet must be masked');
  assert.ok(!JSON.stringify(res.findings).includes(s['stripe-live-secret']), 'no finding may contain the raw secret');
  cleanup(dir);
});

test('secrets in gitignored env files are not reported; untracked unignored ones are', async () => {
  const s = samples();
  const ignored = project({ '.gitignore': '.env*\n', '.env.local': `STRIPE_SECRET_KEY=${s['stripe-live-secret']}\n`, 'index.js': 'console.log(1)\n' }, { git: true });
  assert.equal(byRule(await scan(ignored), 'secrets/stripe-live-secret').length, 0);
  cleanup(ignored);
  const exposed = project({ '.gitignore': 'node_modules\n', '.env.local': `STRIPE_SECRET_KEY=${s['stripe-live-secret']}\n`, 'index.js': 'console.log(1)\n' }, { git: true, exclude: ['.env.local'] });
  const res = await scan(exposed);
  assert.equal(byRule(res, 'secrets/stripe-live-secret').length, 1);
  assert.match(byRule(res, 'secrets/stripe-live-secret')[0].message, /not gitignored/);
  assert.ok(ids(res).has('exposure/env-file-unignored'));
  cleanup(exposed);
});

test('generic rule ignores UI strings, env references and public keys', async () => {
  const dir = project({
    'src/form.tsx': `export const f = { passwordLabel: "Enter your password", tokenUrl: "https://example.com/oauth/token", apiKey: process.env.API_KEY, publishableKey: "pk_live_" + "x", type: "password" };\n`,
    'src/test/fixtures.ts': `export const password = "${r(20)}";\n`,
  });
  const res = await scan(dir);
  assert.equal(byRule(res, 'secrets/generic-secret').length, 0, JSON.stringify(byRule(res, 'secrets/generic-secret')));
  cleanup(dir);
});
