// Regressions from scanning 31 real open-source projects (1.1.2). Each case keeps the code shape that
// produced a false positive, next to the true positive that must still be reported.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { project, scan, byRule, cleanup, r } from './helpers.mjs';

const NEXT = { 'package.json': JSON.stringify({ dependencies: { next: '15.5.29', react: '19.2.1' } }) };
const EXPRESS = { 'package.json': JSON.stringify({ dependencies: { express: '5.1.0' } }) };
const sev = (res, id) => byRule(res, id).map((f) => f.severity);
const b64 = (s) => Buffer.from(s).toString('base64');

async function check(files, fn, opts = {}) {
  const dir = project(files, opts);
  try {
    await fn(await scan(dir));
  } finally {
    cleanup(dir);
  }
}

test('generic secrets: identifiers, routes, UUID ids, translations and samples are not secrets', async () => {
  await check({
    ...NEXT,
    'src/email.ts': "export const T = { PASSWORD_CHANGED_NOTIFICATION: 'authemailnotificationpasswordchanged' };\n",
    'src/flags.ts': "export const MCP_SECRETS_FLAG = 'McpElicitURLMode';\nexport const SIGNING_KEY = 'inboundWebhookSigningKey';\n",
    'src/paths.ts': "export enum P { NewApiKey = 'developers/apis/new', AiChatOutputTokens = 'ai-chat/output-tokens' }\n",
    'src/passkeys.ts': "export enum A { OnePassword = 'bada5aa1-2b3c-4d5e-8f90-a1b2c3d4e5f6', IPasswords = 'bfc748bb-3429-4faa-b9f9-7cfa9f3b76d0' }\n",
    'src/css.ts': "export const t = [{ token: '--color-deployments-nav', usedBy: 'nav' }];\n",
    'src/settings.py': "TOKEN_GENERATOR_CLASS = 'django.contrib.auth.tokens.PasswordResetTokenGenerator'\n",
    'lang/de/auth.php': "<?php return ['password' => 'Passwort', 'users_password' => 'Benutzerpasswort'];\n",
    'src/hooks/samples.json': JSON.stringify({ token: r(32), client_secret: `seti_${r(24)}` }),
    'src/models.json': JSON.stringify([{ tokenizerModel: 'gpt-4-1106-preview' }]),
    'src/x.ts': "// This is not actually a secret key, it's just a string we XOR with\nconst XOR_SECRET_KEY = '58ff90c0dc372ded858cbf8fb2306066';\n",
  }, (res) => assert.deepEqual(byRule(res, 'secrets/generic-secret').map((f) => f.file), []));
  // A real-looking hardcoded secret is still found.
  await check({ ...NEXT, 'src/lib/auth.ts': `export const SESSION_SECRET = '${r(40)}';\n` }, (res) => assert.equal(byRule(res, 'secrets/generic-secret').length, 1));
});

test('public-by-design keys and well-known local values are not leaks', async () => {
  await check({
    ...NEXT,
    'src/posthog.ts': `const POSTHOG_API_KEY = 'phc_${r(43)}';\n`,
    'src/illustration.tsx': `export const keys = [{ api_key: 'sb_publishable_${r(20)}' }];\n`,
    // The local `supabase start` demo key shape, built at runtime so no key-shaped string is committed.
    'src/ex/page.tsx': `const k = process.env.SUPABASE_SECRET_KEY ?? '${[{ alg: 'HS256', typ: 'JWT' }, { iss: 'supabase-demo', role: 'service_role' }].map((o) => Buffer.from(JSON.stringify(o)).toString('base64url')).join('.')}.${r(43)}';\n`,
    'docker-compose.yml': `services:\n  auth:\n    environment:\n      # HOOK_SECRETS: "v1,whsec_${b64('This is an example of a shorter Base64 string')}"\n`,
  }, (res) => {
    assert.equal(byRule(res, 'secrets/generic-secret').length, 0);
    assert.equal(byRule(res, 'secrets/hardcoded-fallback').length, 0);
    assert.equal(byRule(res, 'secrets/webhook-signing-secret').length, 0);
  });
  // A placeholder fallback is still the real secret whenever the variable is missing.
  await check({ ...NEXT, 'src/lib/t.ts': "const s = process.env.JWT_SECRET || 'dev-secret-change-me';\n" }, (res) => assert.equal(sev(res, 'secrets/hardcoded-fallback')[0], 'high'));
});

test('connection strings: docs placeholders skipped, test fixtures low, cluster-internal defaults medium', async () => {
  await check({
    ...NEXT,
    'docs/connect.md': `psql 'postgres://postgres:${r(20)}@db.YOUR_PROJECT_REF.supabase.co/postgres'\n`,
    'src/db.test.ts': "const u = 'postgres://app:Xr9vLq2TzW8nB4cK@db.acme-internal.net:5432/app';\n",
    'k8s/deploy.yaml': 'env:\n  - name: PG_DATABASE_URL\n    value: "postgres://postgres:postgres@app-db.app.svc.cluster.local/default"\n',
  }, (res) => assert.deepEqual(byRule(res, 'secrets/database-url').map((f) => [f.file, f.severity]).sort(), [['k8s/deploy.yaml', 'medium'], ['src/db.test.ts', 'low']]));
});

test('env files: test and dev files are low, encrypted and fake values are fine, real keys stay critical', async () => {
  const key = `sk_live_${r(99)}`;
  await check({
    ...NEXT,
    '.gitignore': '.env.local\n',
    'apps/api/.env.test': `JWT_SECRET=${r(40)}\n`,
    'apps/api/.env.development': `BETTER_AUTH_SECRET=${r(40)}\n`,
    'apps/web/.env.production': 'DOTENV_PUBLIC_KEY=x\nSTRIPE_SECRET_KEY=encrypted:BHx9fakeencryptedvalue\n',
    'docker/box.env': 'STORE_ENCRYPTION_KEY=boxfakestoreencryptionkey0123456\n',
  }, (res) => {
    const env = Object.fromEntries(byRule(res, 'exposure/env-file-committed').map((f) => [f.file, f.severity]));
    assert.ok([undefined, 'low'].includes(env['apps/api/.env.test'])); // committed test config: fine
    assert.equal(env['apps/api/.env.development'], 'low');
    assert.ok(!['critical', 'high'].includes(env['apps/web/.env.production']));
    assert.ok(!['critical', 'high'].includes(env['docker/box.env']));
  }, { git: true });
  await check({ ...NEXT, '.env.production': `STRIPE_SECRET_KEY=${key}\n` }, (res) => assert.equal(sev(res, 'exposure/env-file-committed')[0], 'critical'), { git: true });
});

test('served folders: only real web roots count', async () => {
  await check({
    ...NEXT,
    'apps/www/package.json': JSON.stringify({ dependencies: { next: '15.5.29' } }),
    'apps/www/lib/backup.sql': 'select 1;\n',
    'supabase/schemas/public/users.sql': 'create table users(id int);\n',
  }, (res) => assert.equal(byRule(res, 'exposure/public-sensitive-file').length, 0));
  await check({ ...NEXT, 'public/backup.sql': 'insert into users values (1);\n' }, (res) => assert.equal(byRule(res, 'exposure/public-sensitive-file').length, 1));
});

test('SQL: internal identifiers are a review note, request data is critical (JS and Python)', async () => {
  await check({
    ...EXPRESS,
    'src/services/search.ts': 'export async function clearIndex({ index }) {\n  const { query, catalog } = input;\n  await manager.execute(`TRUNCATE TABLE "${catalog.table_name}"`);\n}\n',
    'app/utils/ltree.py': "def drop(schema_editor, t):\n    schema_editor.execute(f'DROP TRIGGER IF EXISTS \"{t}_cascade\" ON \"{t}\";')\n",
  }, (res) => assert.ok(byRule(res, 'injection/sql').every((f) => f.severity === 'low')));
  await check({ ...EXPRESS, 'app/views.py': "def search(request):\n    q = request.GET.get('q')\n    cursor.execute(f\"SELECT * FROM t WHERE name = '{q}'\")\n" }, (res) => assert.equal(sev(res, 'injection/sql')[0], 'critical'));
});

test('XSS: request data is high, unknown HTML is one low note per file, icons and copies are fine', async () => {
  await check({
    ...NEXT,
    'src/components/copy.ts': 'btn.innerHTML = copyIcon;\nel.innerHTML = other.innerHTML;\nwrap.innerHTML = html;\nbox.innerHTML = body;\n',
    'src/components/Desc.tsx': "export const D = ({ d }) => <div dangerouslySetInnerHTML={{ __html: markdownToSafeHTML(d) }} />;\n",
  }, (res) => assert.deepEqual(byRule(res, 'injection/xss').map((f) => [f.file, f.severity]), [['src/components/copy.ts', 'low']]));
  await check({ ...NEXT, 'src/components/N.tsx': "'use client';\nexport function N() { const searchParams = useSearchParams(); return <div dangerouslySetInnerHTML={{ __html: searchParams.get('n') ?? '' }} />; }\n" }, (res) => assert.equal(sev(res, 'injection/xss')[0], 'high'));
});

test('SSRF: method calls named fetch, loopback-only and origin-checked URLs are not SSRF', async () => {
  await check({
    ...EXPRESS,
    'src/routes/a.ts': "router.post('/a', async (req, res) => { const r = await dataFetcher.fetch(req.body.query); res.json(r); });\n",
    'src/routes/b.ts': "router.post('/b', async (req, res) => {\n  const target = URL.parse(req.query.url);\n  if (target?.origin !== new URL(SLACK).origin) return res.sendStatus(400);\n  await fetch(target.href);\n});\n",
  }, (res) => assert.equal(byRule(res, 'injection/ssrf').length, 0));
  await check({ ...EXPRESS, 'src/routes/c.ts': "router.post('/c', async (req, res) => { await fetch(req.body.url); res.end(); });\n" }, (res) => assert.equal(byRule(res, 'injection/ssrf').length, 1));
});

test('path traversal: allowlisted names and literal paths are fine', async () => {
  await check({
    ...NEXT,
    'app/f/[file]/route.ts': "const ALLOWED_FILES = new Set(['a.md']);\nexport async function GET(req, { params }) {\n  const { file } = await params;\n  if (!ALLOWED_FILES.has(file)) return notFound();\n  return new Response(await fs.readFile(path.join(process.cwd(), 'public', file), 'utf-8'));\n}\n",
  }, (res) => assert.equal(byRule(res, 'injection/path-traversal').length, 0));
});

test('cookies: Koa defaults, CSRF tokens, flags and analytics ids are not auth cookies', async () => {
  await check({
    'package.json': JSON.stringify({ dependencies: { koa: '3.0.0' } }),
    'server/auth.ts': "ctx.cookies.set('accessToken', token, { sameSite: 'lax', expires });\n",
    'server/csrf.ts': "ctx.cookies.set(getCookieName(ctx), bundled, { httpOnly: false, sameSite: 'lax' });\n",
    'server/flags.ts': 'const opts = { [Cookie.AccessToken]: { httpOnly: true }, [Cookie.IsAuthenticated]: { ...d, httpOnly: false } };\n',
    'src/sidebar.tsx': "'use client';\ndocument.cookie = `${SIDEBAR_COOKIE_NAME}=${open}; path=/`;\n",
    'src/posthog-client.ts': 'document.cookie = `session_id=${id}; path=/`;\n',
  }, (res) => assert.ok(!byRule(res, 'auth/insecure-cookie').some((f) => f.severity === 'high'), JSON.stringify(byRule(res, 'auth/insecure-cookie'))));
  await check({ ...EXPRESS, 'src/login.ts': "router.post('/login', (req, res) => { res.cookie('session', s); res.end(); });\n" }, (res) => assert.equal(sev(res, 'auth/insecure-cookie')[0], 'high'));
});

test('routes: re-exported handlers, proxies and token links are judged by the real handler', async () => {
  await check({
    ...NEXT,
    'src/modules/x/route.ts': "export async function POST(req) { const s = await getServerSession(); if (!s) return new Response(null, { status: 401 }); await prisma.item.create({ data: { a: 1 } }); }\n",
    'app/api/x/route.ts': "export { POST } from '../../../src/modules/x/route';\n",
    'app/api/proxy/[...path]/route.ts': "const handler = async (request) => proxyFeedbackRecordsRequest(request);\nexport const POST = handler;\n",
    'app/api/verify/route.ts': "export async function POST(req) {\n  const token = new URL(req.url).searchParams.get('token');\n  const b = await prisma.booking.findFirst({ where: { oneTimePassword: token } });\n  await prisma.booking.update({ where: { id: b.id }, data: { oneTimePassword: null } });\n}\n",
  }, (res) => {
    assert.equal(byRule(res, 'auth/unprotected-mutation').length, 0, JSON.stringify(byRule(res, 'auth/unprotected-mutation')));
    assert.equal(byRule(res, 'auth/public-endpoint').length, 0);
  });
  await check({ ...NEXT, 'app/api/y/route.ts': 'export async function POST(req) { await prisma.item.create({ data: { a: 1 } }); }\n' }, (res) => assert.equal(byRule(res, 'auth/unprotected-mutation').length, 1));
});

test('TLS: loopback-only and operator opt-in are not high; an unconditional disable is', async () => {
  await check({
    ...EXPRESS,
    'src/client.ts': 'export const agent = isLoopbackHost(url) ? new https.Agent({ rejectUnauthorized: false }) : undefined;\n',
    'src/pg-connection-config.ts': "switch (value) {\n  case 'accept_invalid_certs':\n    return { rejectUnauthorized: false };\n}\n",
    'codegen.cjs': "process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';\n",
  }, (res) => assert.ok(byRule(res, 'web/tls-verification-disabled').every((f) => f.severity !== 'high')));
  await check({ ...EXPRESS, 'src/mail.ts': 'createTransport({ host, tls: { rejectUnauthorized: false } });\n' }, (res) => assert.equal(sev(res, 'web/tls-verification-disabled')[0], 'high'));
});

test('Supabase SQL: trigger functions, revoked RPCs, insert-only and example policies are graded', async () => {
  const files = {
    ...NEXT,
    'supabase/config.toml': '[api]\n',
    'supabase/migrations/1_init.sql': [
      'create table public.feedback (id int, body text);',
      'alter table public.feedback enable row level security;',
      'create policy "Anyone can insert feedback" on public.feedback for insert with check (true);',
      'CREATE OR REPLACE FUNCTION "public"."handle_new_user"() RETURNS "trigger" LANGUAGE "plpgsql" SECURITY DEFINER AS $$ begin insert into public.profiles (id) values (new.id); return new; end; $$;',
      "create function public.wipe() returns void security definer set search_path = '' as $$ delete from public.feedback; $$ language sql;",
      'revoke execute on function public.wipe() from anon, authenticated, public;',
    ].join('\n'),
    'examples/demo/supabase/migrations/1.sql': 'create table public.articles (id int);\n',
  };
  await check(files, (res) => {
    assert.equal(byRule(res, 'database/definer-rpc-writes').length, 0);
    assert.equal(sev(res, 'database/policy-allows-anyone')[0], 'medium');
    assert.ok(byRule(res, 'database/rls-disabled').every((f) => f.severity === 'low'));
  });
});

test('misc: HIBP SHA-1, $eq queries, id_token decode, React keys, CLI output and dev compose', async () => {
  await check({
    ...EXPRESS,
    'src/hibp.ts': "export async function pwned(password) { const sha1 = createHash('sha1').update(password).digest('hex'); return fetch(`https://api.pwnedpasswords.com/range/${sha1.slice(0, 5)}`); }\n",
    'src/routes/user.js': "router.post('/login', async (req, res) => { const user = await User.findOne({ email: { $eq: req.body.email } }); res.json(user); });\n",
    'src/oauth/azure.ts': 'export function cb(params) { const profile = jwt.decode(params.id_token); return profile; } // passport strategy\n',
    'src/utils.ts': 'export function generateKey() {\n  return Math.random().toString(36).substr(2, 6);\n}\n',
    'src/commands/reset-admin-password.command.ts': 'console.log(`The admin password is now ${password}`);\n',
    'docker-compose.dev.yml': 'services:\n  db:\n    ports:\n      - 5432:5432\n    environment:\n      POSTGRES_PASSWORD: postgres\n',
  }, (res) => {
    assert.equal(byRule(res, 'auth/weak-password-hash').length, 0);
    assert.equal(byRule(res, 'injection/nosql').length, 0);
    assert.ok(byRule(res, 'auth/jwt-decode-unverified').every((f) => f.severity === 'low'));
    assert.equal(byRule(res, 'auth/insecure-random').length, 0);
    assert.equal(byRule(res, 'ready/secrets-in-logs').length, 0);
    assert.ok([...byRule(res, 'infra/compose-exposed-db'), ...byRule(res, 'infra/compose-default-password')].every((f) => f.severity === 'low'));
  });
});

test('a huge repo keeps its root lockfile when the file cap is hit', async () => {
  const { collectFiles } = await import('../skills/preflight/scripts/lib/walk.mjs');
  const files = { 'package.json': '{}', 'yarn.lock': '# yarn lockfile v1\n' };
  for (let i = 0; i < 30_010; i++) files[`packages/a${String(i).padStart(5, '0')}/i.ts`] = 'x';
  const dir = project(files);
  try {
    const res = collectFiles(dir);
    assert.equal(res.truncated, true);
    assert.ok(res.files.some((f) => f.path === 'yarn.lock'));
  } finally {
    cleanup(dir);
  }
});
