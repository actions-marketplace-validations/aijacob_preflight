import { test } from 'node:test';
import assert from 'node:assert/strict';
import { project, scan, byRule, ids, cleanup, r, B62 } from './helpers.mjs';
import { middlewareProtects, routeUrl } from '../skills/preflight/scripts/lib/rules/auth.mjs';
import { buildContext } from '../skills/preflight/scripts/lib/context.mjs';
import { collectFiles } from '../skills/preflight/scripts/lib/walk.mjs';
import { typosquatOf } from '../skills/preflight/scripts/lib/rules/deps.mjs';

const NEXT = { 'package.json': JSON.stringify({ dependencies: { next: '16.5.0', react: '19.2.3' } }), 'package-lock.json': JSON.stringify({ lockfileVersion: 3, packages: { 'node_modules/next': { version: '16.5.0' } } }) };
const route = (method, body) => `export async function ${method}(req: Request) {\n${body}\n}\n`;

function ctxFor(dir) {
  const { files, git } = collectFiles(dir);
  return buildContext(dir, files, git, {});
}

test('routeUrl strips route groups and parallel segments', () => {
  assert.equal(routeUrl('src/app/(dashboard)/api/todos/[id]/route.ts'), '/api/todos/[id]');
  assert.equal(routeUrl('pages/api/users/index.ts'), '/api/users');
  assert.equal(routeUrl('app/route.ts'), '/');
});

test('middleware matchers: path-to-regexp, negative lookahead, Clerk route matchers', () => {
  let dir = project({ ...NEXT, 'middleware.ts': `import { auth } from './auth';\nexport default auth((req) => { if (!req.auth) return Response.redirect(new URL('/login', req.url)); });\nexport const config = { matcher: ['/dashboard/:path*', '/api/private/:path*'] };\n` });
  let ctx = ctxFor(dir);
  assert.equal(middlewareProtects(ctx, '/api/private/x').protects, true);
  assert.equal(middlewareProtects(ctx, '/api/public/x').protects, false);
  cleanup(dir);
  dir = project({ ...NEXT, 'src/middleware.ts': `export async function middleware(req) { const user = await getUser(); if (!user) return NextResponse.redirect(new URL('/login', req.url)); }\nexport const config = { matcher: ['/((?!api|_next/static|_next/image|favicon.ico).*)'] };\n` });
  ctx = ctxFor(dir);
  assert.equal(middlewareProtects(ctx, '/settings').protects, true);
  assert.equal(middlewareProtects(ctx, '/api/todos').protects, false);
  cleanup(dir);
  dir = project({ ...NEXT, 'middleware.ts': `import { clerkMiddleware, createRouteMatcher } from '@clerk/nextjs/server';\nconst isPublicRoute = createRouteMatcher(['/', '/sign-in(.*)', '/api/webhooks(.*)']);\nexport default clerkMiddleware(async (auth, req) => { if (!isPublicRoute(req)) await auth.protect(); });\n` });
  ctx = ctxFor(dir);
  assert.equal(middlewareProtects(ctx, '/api/todos').protects, true);
  assert.equal(middlewareProtects(ctx, '/sign-in/x').protects, false);
  cleanup(dir);
  dir = project({ ...NEXT, 'middleware.ts': `import { clerkMiddleware } from '@clerk/nextjs/server';\nexport default clerkMiddleware();\n` });
  assert.equal(middlewareProtects(ctxFor(dir), '/api/todos').protects, false, 'bare clerkMiddleware() protects nothing');
  cleanup(dir);
});

test('unprotected mutations: flagged without auth, cleared by auth or middleware', async () => {
  const dir = project({
    ...NEXT,
    'app/api/a/route.ts': route('POST', `  const body = await req.json();\n  await prisma.post.create({ data: { title: String(body.title) } });\n  return Response.json({});`),
    'app/api/b/route.ts': route('POST', `  const session = await auth();\n  if (!session) return new Response(null, { status: 401 });\n  await prisma.post.create({ data: { title: 'x', userId: session.user.id } });\n  return Response.json({});`),
    'app/api/contact/route.ts': route('POST', `  await sendEmail(await req.json());\n  return Response.json({ ok: true });`),
    'app/api/webhooks/github/route.ts': route('POST', `  const p = await req.json();\n  await db.insert(events).values(p);\n  return new Response('ok');`),
    'app/api/auth/[...nextauth]/route.ts': `import { handlers } from '@/auth';\nexport const { GET, POST } = handlers;\n`,
    'app/actions.ts': `'use server';\nexport async function deletePost(id: string) {\n  await prisma.post.delete({ where: { id } });\n}\nexport async function safeDelete(id: string) {\n  const user = await getCurrentUser();\n  if (!user) throw new Error('no');\n  await prisma.post.delete({ where: { id, userId: user.id } });\n}\n`,
  });
  const res = await scan(dir);
  assert.deepEqual(byRule(res, 'auth/unprotected-mutation').map((f) => f.file), ['app/api/a/route.ts']);
  assert.deepEqual(byRule(res, 'auth/public-endpoint').map((f) => f.file), ['app/api/contact/route.ts']);
  assert.deepEqual(byRule(res, 'auth/server-action-unprotected').map((f) => f.message.match(/`(\w+)`/)[1]), ['deletePost']);
  assert.deepEqual(byRule(res, 'payments/webhook-unverified').map((f) => f.file), ['app/api/webhooks/github/route.ts']);
  cleanup(dir);
});

test('client-supplied identity, mass assignment, IDOR', async () => {
  const dir = project({
    ...NEXT,
    'app/api/role/route.ts': route('POST', `  const session = await auth();\n  const { role } = await req.json();\n  await prisma.user.update({ where: { id: session.user.id }, data: { role } });`),
    'app/api/mass/route.ts': route('PATCH', `  const session = await auth();\n  const body = await req.json();\n  await prisma.user.update({ where: { id: session.user.id }, data: body });`),
    'app/api/validated/route.ts': route('PATCH', `  const session = await auth();\n  const body = Schema.parse(await req.json());\n  await prisma.user.update({ where: { id: session.user.id }, data: body });`),
    'app/api/docs/[id]/route.ts': `export async function DELETE(req: Request, { params }) {\n  const session = await auth();\n  if (!session) return new Response(null, { status: 401 });\n  await prisma.doc.delete({ where: { id: params.id } });\n  return new Response(null, { status: 204 });\n}\n`,
  });
  const res = await scan(dir);
  assert.equal(byRule(res, 'auth/client-supplied-identity')[0].severity, 'high');
  assert.deepEqual(byRule(res, 'auth/mass-assignment').map((f) => f.file), ['app/api/mass/route.ts']);
  assert.deepEqual(byRule(res, 'auth/idor-suspect').map((f) => f.file), ['app/api/docs/[id]/route.ts']);
  cleanup(dir);
});

test('admin areas: unprotected, login only, role checked', async () => {
  const page = 'export default function P() { return null; }\n';
  let dir = project({ ...NEXT, 'app/admin/page.tsx': page, 'app/admin/users/page.tsx': page });
  let res = await scan(dir);
  assert.equal(byRule(res, 'auth/admin-unprotected').length, 1, 'one finding per admin area');
  cleanup(dir);
  dir = project({ ...NEXT, 'app/admin/page.tsx': page, 'app/admin/layout.tsx': `export default async function L({ children }) { const s = await auth(); if (!s) redirect('/'); return children; }\n` });
  res = await scan(dir);
  assert.ok(ids(res).has('auth/admin-no-role-check'));
  cleanup(dir);
  dir = project({ ...NEXT, 'app/(app)/admin/page.tsx': page, 'app/(app)/layout.tsx': `export default async function L({ children }) { const s = await auth(); if (s?.user?.role !== 'admin') redirect('/'); return children; }\n` });
  res = await scan(dir);
  assert.ok(!ids(res).has('auth/admin-unprotected') && !ids(res).has('auth/admin-no-role-check'));
  cleanup(dir);
});

test('tokens, cookies, passwords, randomness', async () => {
  const dir = project({
    'server/auth.js': [
      "const jwt = require('jsonwebtoken');",
      "const t = jwt.sign({ id }, 'super-secret');",
      "jwt.verify(token, key, { algorithms: ['HS256', 'none'] });",
      "res.cookie('session', v, { httpOnly: false });",
      "if (user.password === req.body.password) ok();",
      "const hash = crypto.createHash('md5').update(password).digest('hex');",
      "const resetToken = Math.random().toString(36);",
      "app.use(session({ secret: 'keyboard cat' }));",
    ].join('\n'),
    'src/store.ts': "localStorage.setItem('authToken', t);\nconst color = Math.random();\n",
  });
  const res = await scan(dir);
  for (const id of ['auth/hardcoded-signing-secret', 'auth/jwt-alg-none', 'auth/insecure-cookie', 'auth/plaintext-password', 'auth/weak-password-hash', 'auth/insecure-random', 'auth/token-in-localstorage']) {
    assert.ok(ids(res).has(id), `expected ${id}`);
  }
  assert.equal(byRule(res, 'auth/insecure-random').length, 1, 'colour randomness is fine');
  assert.equal(byRule(res, 'auth/hardcoded-signing-secret').length, 2);
  cleanup(dir);
});

test('payments: unverified stripe webhook, raw body, client price, verified ok', async () => {
  const dir = project({
    ...NEXT, 'package.json': JSON.stringify({ dependencies: { next: '16.5.0', stripe: '19.0.0' } }),
    'app/api/stripe/webhook/route.ts': `import Stripe from 'stripe';\nexport async function POST(req: Request) {\n  const event = await req.json();\n  if (event.type === 'checkout.session.completed') await grant(event);\n  return new Response('ok');\n}\n`,
    'app/api/stripe/webhook2/route.ts': `import Stripe from 'stripe';\nconst stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);\nexport async function POST(req: Request) {\n  const body = await req.json();\n  const event = stripe.webhooks.constructEvent(JSON.stringify(body), req.headers.get('stripe-signature')!, process.env.WH!);\n  return new Response('ok');\n}\n`,
    'app/api/pay/route.ts': `import Stripe from 'stripe';\nconst stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);\nexport async function POST(req: Request) {\n  const user = await getUser();\n  const { price, items } = await req.json();\n  await stripe.paymentIntents.create({ amount: price, currency: 'usd' });\n  await stripe.checkout.sessions.create({ line_items: items.map((item) => ({ price_data: { currency: 'usd', unit_amount: item.price }, quantity: 1 })) });\n}\n`,
    'app/api/pay2/route.ts': `import Stripe from 'stripe';\nconst stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);\nexport async function POST(req: Request) {\n  const user = await getUser();\n  const body = await req.json();\n  await stripe.checkout.sessions.create({ line_items: [{ price: body.priceId, quantity: 1 }] });\n}\n`,
  });
  const res = await scan(dir);
  assert.deepEqual(byRule(res, 'payments/stripe-webhook-unverified').map((f) => f.file), ['app/api/stripe/webhook/route.ts']);
  assert.ok(byRule(res, 'payments/webhook-parsed-body').length >= 1);
  const price = byRule(res, 'payments/client-controlled-price');
  assert.ok(price.length >= 2 && price.every((f) => f.file === 'app/api/pay/route.ts'), JSON.stringify(price.map((f) => [f.file, f.message])));
  cleanup(dir);
});

test('AI: browser keys, rate limiting by auth state, model from client, system prompt', async () => {
  const dir = project({
    ...NEXT,
    'components/Chat.tsx': `'use client';\nimport OpenAI from 'openai';\nconst ai = new OpenAI({ apiKey: process.env.NEXT_PUBLIC_KEY, dangerouslyAllowBrowser: true });\n`,
    'app/api/open/route.ts': `export async function POST(req: Request) {\n  const { text } = await req.json();\n  return streamText({ model: openai('gpt-4.1'), prompt: text, maxOutputTokens: 300 });\n}\n`,
    'app/api/authed/route.ts': `export async function POST(req: Request) {\n  const user = await getUser();\n  const body = await req.json();\n  return generateText({ model: body.model, system: \`Answer as \${body.persona}\`, prompt: body.q });\n}\n`,
    'app/api/limited/route.ts': `export async function POST(req: Request) {\n  const user = await getUser();\n  const { success } = await ratelimit.limit(user.id);\n  return generateText({ model: openai('x'), prompt: 'hi', maxOutputTokens: 100 });\n}\n`,
  });
  const res = await scan(dir);
  assert.ok(ids(res).has('ai/browser-api-key'));
  const rl = byRule(res, 'ai/no-rate-limit');
  assert.equal(rl.find((f) => f.file === 'app/api/open/route.ts').severity, 'high');
  assert.equal(rl.find((f) => f.file === 'app/api/authed/route.ts').severity, 'medium');
  assert.ok(!rl.some((f) => f.file === 'app/api/limited/route.ts'));
  assert.ok(ids(res).has('ai/model-from-client'));
  assert.ok(ids(res).has('ai/prompt-injection-system'));
  assert.ok(!byRule(res, 'auth/public-endpoint').some((f) => f.file === 'app/api/open/route.ts'), 'AI rule covers it; no duplicate');
  cleanup(dir);
});

test('injection: SQL, command, SSRF, path traversal, eval, XSS, redirects; safe patterns stay quiet', async () => {
  const dir = project({
    'server/db.js': [
      "const id = req.query.id;",
      "db.query(`SELECT * FROM users WHERE id = ${id}`);",
      "db.query(sql`SELECT * FROM users WHERE id = ${id}`);",
      "prisma.$queryRaw`SELECT * FROM users WHERE id = ${id}`;",
      "prisma.$queryRawUnsafe(`SELECT * FROM t WHERE x = ${id}`);",
      "cache.get(`user:${id}`);",
      "exec(`convert ${req.body.file} out.png`);",
      "execFile('convert', [file, 'out.png']);",
      "const target = req.body.url;",
      "await fetch(target);",
      "await fetch(`${process.env.API_URL}/items/${id}`);",
      "res.sendFile(path.join(__dirname, 'public', req.params.name));",
      "eval(req.body.code);",
      "new Function('return 1');",
      "User.find(req.body);",
      "res.redirect(req.query.next);",
    ].join('\n'),
    'app.py': "import os, pickle, yaml\nos.system(f\"ping {host}\")\ncursor.execute(f\"SELECT * FROM t WHERE id = {uid}\")\ndata = pickle.loads(blob)\ncfg = yaml.load(text)\nsafe = yaml.load(text, Loader=yaml.SafeLoader)\n",
    'index.php': '<?php\n$r = mysqli_query($c, "SELECT * FROM t WHERE id = " . $_GET["id"]);\necho $_GET["q"];\ninclude($_GET["page"]);\n',
    'src/View.tsx': "'use client';\nexport const V = ({ c }) => <div dangerouslySetInnerHTML={{ __html: c }} />;\nexport const J = ({ d }) => <script dangerouslySetInnerHTML={{ __html: JSON.stringify(d) }} />;\n",
  });
  const res = await scan(dir);
  const sql = byRule(res, 'injection/sql');
  assert.ok(sql.some((f) => f.file === 'server/db.js' && f.line === 2 && f.severity === 'critical'));
  assert.ok(!sql.some((f) => f.file === 'server/db.js' && [3, 4, 6].includes(f.line)), 'tagged templates and cache keys are safe');
  assert.ok(sql.some((f) => f.file === 'server/db.js' && f.line === 5));
  assert.ok(sql.some((f) => f.file === 'app.py') && sql.some((f) => f.file === 'index.php'));
  const cmd = byRule(res, 'injection/command');
  assert.ok(cmd.some((f) => f.file === 'server/db.js' && f.line === 7 && f.severity === 'critical'));
  assert.ok(!cmd.some((f) => f.line === 8));
  assert.ok(cmd.some((f) => f.file === 'app.py'));
  const ssrf = byRule(res, 'injection/ssrf');
  assert.deepEqual(ssrf.map((f) => f.line), [10]);
  assert.ok(byRule(res, 'injection/path-traversal').some((f) => f.file === 'server/db.js'));
  assert.ok(byRule(res, 'injection/path-traversal').some((f) => f.file === 'index.php' && f.severity === 'critical'));
  assert.ok(byRule(res, 'injection/code-eval').some((f) => f.line === 13 && f.severity === 'critical'));
  assert.ok(!byRule(res, 'injection/code-eval').some((f) => f.line === 14));
  assert.ok(ids(res).has('injection/nosql'));
  assert.ok(ids(res).has('injection/open-redirect'));
  assert.equal(byRule(res, 'injection/deserialization').length, 2);
  const xss = byRule(res, 'injection/xss');
  assert.ok(xss.some((f) => f.file === 'src/View.tsx' && f.line === 2) && !xss.some((f) => f.file === 'src/View.tsx' && f.line === 3));
  assert.ok(xss.some((f) => f.file === 'index.php'));
  cleanup(dir);
});

test('web hardening, infra and CI', async () => {
  const dir = project({
    ...NEXT,
    'next.config.js': "module.exports = { productionBrowserSourceMaps: true, images: { remotePatterns: [{ hostname: '**' }] }, experimental: { serverActions: { allowedOrigins: ['*'] } } };\n",
    'server.js': "const app = express();\napp.use(cors({ origin: '*', credentials: true }));\nprocess.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';\nconst pool = new Pool({ ssl: { rejectUnauthorized: false } });\napp.use((err, req, res, next) => res.status(500).json({ error: err.stack }));\nconst upload = multer({ dest: 'uploads/' });\n",
    'settings.py': 'DEBUG = True\nALLOWED_HOSTS = ["*"]\n',
    'Dockerfile': 'FROM node:22\nARG NPM_TOKEN=abcdef123456\nCOPY . .\n',
    '.env': 'X=1\n',
    'docker-compose.yml': 'services:\n  redis:\n    image: redis\n    ports:\n      - "6379:6379"\n  db:\n    image: postgres\n    ports:\n      - "127.0.0.1:5432:5432"\n',
    '.github/workflows/ci.yml': "on: pull_request_target\npermissions: write-all\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n      - uses: tj-actions/changed-files@v45\n      - uses: other/pinned@0123456789abcdef0123456789abcdef01234567\n      - run: |\n          echo \"${{ github.event.pull_request.title }}\"\n          echo ${{ secrets.TOKEN }}\n",
  });
  const res = await scan(dir);
  for (const id of ['web/public-source-maps', 'web/image-proxy-wildcard', 'web/server-actions-any-origin', 'web/cors-credentials-any-origin', 'web/tls-verification-disabled', 'web/stack-trace-leak', 'web/upload-without-limits', 'web/debug-mode', 'web/allowed-hosts-any', 'web/missing-security-headers', 'infra/dockerfile-secret', 'infra/docker-copies-env', 'infra/dockerfile-root', 'infra/compose-exposed-db', 'ci/pwn-request', 'ci/script-injection', 'ci/unpinned-action', 'ci/write-all-permissions', 'ci/secret-in-logs']) {
    assert.ok(ids(res).has(id), `expected ${id}`);
  }
  assert.equal(byRule(res, 'infra/compose-exposed-db').length, 1, 'localhost-bound port is fine');
  assert.match(byRule(res, 'ci/unpinned-action')[0].message, /1 third-party/);
  const tls = byRule(res, 'web/tls-verification-disabled');
  assert.ok(tls.some((f) => f.severity === 'medium') && tls.some((f) => f.severity === 'high'));
  cleanup(dir);
});

test('exposure: public env names, bundler env inlining, privileged client in browser', async () => {
  const dir = project({
    ...NEXT,
    '.gitignore': '.env*\n',
    '.env.local': 'NEXT_PUBLIC_SUPABASE_ANON_KEY=\nNEXT_PUBLIC_STRIPE_SECRET_KEY=\nNEXT_PUBLIC_FIREBASE_API_KEY=\n',
    'vite.config.ts': "export default defineConfig({ define: { 'process.env': process.env } });\n",
    'components/Admin.tsx': "'use client';\nimport admin from 'firebase-admin';\nconst s = createClient(url, process.env.SUPABASE_SERVICE_ROLE_KEY);\nconst k = process.env.NEXT_PUBLIC_OPENAI_API_KEY;\n",
  }, { git: true });
  const res = await scan(dir);
  const pub = byRule(res, 'exposure/public-env-secret');
  assert.deepEqual(pub.map((f) => f.message.match(/`(\w+)`/)[1]).sort(), ['NEXT_PUBLIC_OPENAI_API_KEY', 'NEXT_PUBLIC_STRIPE_SECRET_KEY']);
  assert.ok(ids(res).has('exposure/env-inlined-into-bundle'));
  assert.equal(byRule(res, 'exposure/admin-client-in-browser').length, 2);
  assert.ok(!ids(res).has('exposure/gitignore-missing-env'));
  cleanup(dir);
});

test('deps: advisories by version, typosquats, unpinned, lockfile', async () => {
  const mk = (next, lock = true, extra = {}) => project({
    'package.json': JSON.stringify({ dependencies: { next: next, ...extra } }),
    ...(lock ? { 'package-lock.json': JSON.stringify({ lockfileVersion: 3, packages: { 'node_modules/next': { version: next } } }) } : {}),
  });
  const cases = [['15.1.2', 'critical'], ['15.5.6', 'critical'], ['15.5.28', 'high'], ['15.5.29', null], ['16.0.6', 'critical'], ['16.4.4', 'high'], ['16.4.5', null], ['16.5.0', null], ['14.2.30', 'high'], ['13.5.11', 'high']];
  for (const [v, sev] of cases) {
    const dir = mk(v);
    const f = byRule(await scan(dir), 'deps/vulnerable-next');
    assert.equal(f[0]?.severity ?? null, sev, `next@${v}`);
    cleanup(dir);
  }
  const dir = mk('^16.5.0', false, { 'react-dom': '^19', lodash: 'latest', mylib: 'github:me/mylib' });
  const res = await scan(dir);
  assert.ok(ids(res).has('deps/unpinned-version') && ids(res).has('deps/git-dependency') && ids(res).has('deps/no-lockfile'));
  cleanup(dir);
});

test('typosquat heuristic: near-misses of popular names, but not known legit packages or other scopes', () => {
  assert.equal(typosquatOf('expresss'), 'express');
  assert.equal(typosquatOf('react-domm'), 'react-dom');
  assert.equal(typosquatOf('nextt-auth'), 'next-auth');
  for (const legit of ['preact', 'react-dnd', 'colors', 'color', 'mysql2', 'express', '@ai-sdk/react', '@react-rxjs/core', 'tslint', 'vitest']) assert.equal(typosquatOf(legit), null, legit);
});

test('--verify-deps: missing packages are critical, young near-miss names are flagged', async () => {
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (url) => {
    const name = decodeURIComponent(String(url).split('registry.npmjs.org/')[1] || '');
    const body = { 'expresss': { time: { created: new Date(Date.now() - 5 * 86400000).toISOString() } }, 'brand-new-lib': { time: { created: new Date(Date.now() - 2 * 86400000).toISOString() }, repository: { url: 'x' } }, 'react': { name: 'react' } }[name];
    if (!body) return new Response('{}', { status: 404 });
    return new Response(JSON.stringify(body), { status: 200, headers: { 'content-type': 'application/json' } });
  };
  try {
    const dir = project({ 'package.json': JSON.stringify({ dependencies: { react: '^19.0.0', expresss: '^1.0.0', 'brand-new-lib': '^1.0.0', 'totally-hallucinated-sdk': '^2.0.0' } }) });
    const res = await scan(dir, { verifyDeps: true });
    assert.deepEqual(byRule(res, 'deps/nonexistent-package').map((f) => f.message.match(/`([^`]+)`/)[1]), ['totally-hallucinated-sdk']);
    assert.equal(byRule(res, 'deps/possible-typosquat')[0].severity, 'high');
    assert.deepEqual(byRule(res, 'deps/very-new-package').map((f) => f.message.match(/`([^`]+)`/)[1]), ['brand-new-lib']);
    cleanup(dir);
  } finally {
    globalThis.fetch = realFetch;
  }
});

test('git hygiene: sensitive files tracked vs ignored', async () => {
  const pk = ['-----BEGIN', ' OPENSSH PRIVATE KEY-----'].join('') + '\n' + r(140, B62 + '+/') + '\n';
  const dir = project({ 'deploy/id_ed25519': pk, 'infra/terraform.tfstate': '{"version":4}', '.npmrc': '//registry.npmjs.org/:_authToken=${NPM_TOKEN}\n', 'data/app.sqlite': 'x', 'ignored/id_rsa': pk, '.gitignore': 'ignored/\n' }, { git: true });
  const res = await scan(dir);
  const files = byRule(res, 'git/sensitive-file').map((f) => f.file).sort();
  assert.deepEqual(files, ['data/app.sqlite', 'deploy/id_ed25519', 'infra/terraform.tfstate']);
  cleanup(dir);
});

test('auth checked in a helper function counts; helpers that do not guard on the user do not', async () => {
  const dir = project({
    'package.json': JSON.stringify({ name: 'x', dependencies: { next: '16.4.5', openai: '4.0.0' } }),
    'lib/server/helpers.ts': [
      'export async function getServerProfile() {',
      '  const user = (await supabase.auth.getUser()).data.user',
      '  if (!user) throw new Error("User not found")',
      '  return user',
      '}',
      'export async function refreshAccessToken(t: string) {',
      '  const res = await fetch("https://example.com/token", { headers: { authorization: t } })',
      '  if (!res.ok) throw new Error("refresh failed")',
      '  return res.json()',
      '}',
    ].join('\n'),
    'app/api/chat/route.ts': 'import OpenAI from "openai";\nimport { getServerProfile } from "@/lib/server/helpers";\nexport async function POST(req: Request) {\n  const profile = await getServerProfile();\n  const openai = new OpenAI();\n  const r = await openai.chat.completions.create({ model: "x", messages: await req.json() });\n  return Response.json(r);\n}\n',
    'app/api/items/route.ts': 'import { refreshAccessToken } from "@/lib/server/helpers";\nexport async function POST(req: Request) {\n  await refreshAccessToken("t");\n  const body = await req.json();\n  await prisma.item.create({ data: { name: body.name } });\n  return Response.json({ ok: true });\n}\n',
  });
  const res = await scan(dir);
  const ai = byRule(res, 'ai/no-rate-limit').find((f) => f.file === 'app/api/chat/route.ts');
  assert.ok(ai, 'AI route still lacks a rate limit');
  assert.doesNotMatch(ai.message, /no auth/, 'getServerProfile() is an auth check');
  assert.ok(byRule(res, 'auth/unprotected-mutation').some((f) => f.file === 'app/api/items/route.ts'), 'refreshAccessToken() is not an auth check');
  cleanup(dir);
});

test('translation files, OpenAPI examples and placeholder tokens are not secrets', async () => {
  const fakeToken = Buffer.from(JSON.stringify({ appId: 'app-1', apiKey: 'sk_foo', regions: ['x'] })).toString('base64');
  const dir = project({
    'locales/es/common.json': '{ "password": "Contraseña", "meeting_password": "Contraseña-reunión", "someone_requested_password_reset": "Alguien pidió restablecer" }\n',
    'src/dto.ts': `export class R {\n  @ApiProperty({\n    example: {\n      clientSecret: "${Buffer.from('{"alg":"HS256"}').toString('base64url') + r(24)}",\n    },\n  })\n  data!: unknown;\n}\n`,
    'src/route.ts': `export const config = { token: "${fakeToken}" };\n`,
  });
  const res = await scan(dir);
  assert.deepEqual(byRule(res, 'secrets/generic-secret').map((f) => f.file), []);
  cleanup(dir);
});
