import { test } from 'node:test';
import assert from 'node:assert/strict';
import { project, scan, byRule, cleanup } from './helpers.mjs';

const NEXT = { 'package.json': JSON.stringify({ dependencies: { next: '16.5.0', react: '19.2.3', 'react-dom': '19.2.3' } }), 'package-lock.json': JSON.stringify({ lockfileVersion: 3, packages: { 'node_modules/next': { version: '16.5.0' } } }) };
const EXPRESS = (deps = {}) => ({ 'package.json': JSON.stringify({ dependencies: { express: '5.1.0', ...deps } }) });
const has = (res, id) => byRule(res, id).length > 0;

async function check(files, id, expect, msg) {
  const dir = project(files);
  const res = await scan(dir);
  assert.equal(has(res, id), expect, `${msg || id}: ${JSON.stringify(res.findings.map((f) => `${f.ruleId} ${f.file}:${f.line}`))}`);
  cleanup(dir);
  return res;
}

// ---- 4. HTTPS
test('https: Django SSL redirect off, Rails force_ssl off, HSTS max-age=0', async () => {
  await check({ 'app/settings/production.py': 'SECURE_SSL_REDIRECT = False\n' }, 'web/https-not-enforced', true);
  await check({ 'app/settings/local.py': 'SECURE_SSL_REDIRECT = False\n' }, 'web/https-not-enforced', false, 'dev settings are fine');
  await check({ 'config/environments/production.rb': 'Rails.application.configure do\n  config.force_ssl = false\nend\n' }, 'web/https-not-enforced', true);
  await check({ ...NEXT, 'next.config.ts': `export default { async headers() { return [{ source: '/(.*)', headers: [{ key: 'Strict-Transport-Security', value: 'max-age=0' }] }]; } };\n` }, 'web/https-not-enforced', true);
});

test('security headers: self-hosted servers also need HSTS, Vercel-style apps do not', async () => {
  const res = await check({ ...EXPRESS({ helmet: '8.0.0' }), 'server.js': `const express = require('express');\nconst app = express();\napp.use(require('helmet')());\napp.get('/', (req, res) => res.send('ok'));\n` }, 'web/missing-security-headers', false, 'helmet sets HSTS');
  assert.ok(res);
  const dir = project({ ...EXPRESS(), 'server.js': `const express = require('express');\nconst app = express();\napp.get('/', (req, res) => res.send('ok'));\n` });
  const r = await scan(dir);
  assert.match(byRule(r, 'web/missing-security-headers')[0].message, /Strict-Transport-Security/);
  cleanup(dir);
  const d2 = project({ ...NEXT, 'next.config.ts': `export default { async headers() { return [{ source: '/(.*)', headers: [{ key: 'Content-Security-Policy', value: "default-src 'self'; frame-ancestors 'self'" }] }]; } };\n` });
  assert.equal(has(await scan(d2), 'web/missing-security-headers'), false, 'Next.js on a managed host: HSTS comes from the platform');
  cleanup(d2);
});

// ---- 6. validation
test('validation: body written to the DB unvalidated vs with zod', async () => {
  const bad = `import { db } from '@/db';\nimport { auth } from '@/auth';\nexport async function POST(req: Request) {\n  const session = await auth();\n  if (!session) return new Response(null, { status: 401 });\n  const { quantity, productId } = await req.json();\n  await db.cartItem.create({ data: { quantity, productId, userId: session.user.id } });\n  return Response.json({ ok: true });\n}\n`;
  await check({ ...NEXT, 'app/api/cart/route.ts': bad }, 'web/no-input-validation', true);
  const good = bad.replace("const { quantity, productId } = await req.json();", "const { quantity, productId } = z.object({ quantity: z.number().int().min(1).max(10), productId: z.string() }).parse(await req.json());");
  await check({ ...NEXT, 'app/api/cart/route.ts': good }, 'web/no-input-validation', false);
  await check({ 'requirements.txt': 'flask\n', 'app.py': `from flask import request\n@app.route('/items', methods=['POST'])\ndef add():\n    item = Item(qty=request.json['qty'])\n    db.session.add(item)\n    db.session.commit()\n` }, 'web/no-input-validation', true, 'flask');
});

// ---- 1, 5. password policy, lockout, hashing cost
test('sign-up without a minimum password length; with zod min(12) is fine', async () => {
  const bad = `import bcrypt from 'bcryptjs';\nimport { db } from '@/db';\nexport async function POST(req: Request) {\n  const { email, password } = await req.json();\n  const hash = await bcrypt.hash(password, 12);\n  await db.user.create({ data: { email, password: hash } });\n  return Response.json({ ok: true });\n}\n`;
  await check({ ...NEXT, 'app/api/register/route.ts': bad }, 'auth/weak-password-policy', true);
  await check({ ...NEXT, 'app/api/register/route.ts': bad.replace('const { email, password } = await req.json();', 'const { email, password } = z.object({ email: z.string().email(), password: z.string().min(12).max(128) }).parse(await req.json());') }, 'auth/weak-password-policy', false);
  await check({ ...NEXT, 'app/api/register/route.ts': bad.replace('bcrypt.hash(password, 12)', 'bcrypt.hash(password, 8)') }, 'auth/weak-password-hash', true, 'bcrypt cost 8');
  await check({ 'supabase/config.toml': '[auth]\nminimum_password_length = 6\n' }, 'auth/weak-password-policy', true, 'supabase 6');
});

test('login lockout and failed-login logging', async () => {
  const login = `import bcrypt from 'bcryptjs';\nexport async function authorize(credentials) {\n  const user = await db.user.findUnique({ where: { email: credentials.email } });\n  if (!user || !(await bcrypt.compare(credentials.password, user.passwordHash))) return null;\n  return user;\n}\n`;
  const res = await check({ ...NEXT, 'lib/server/auth.ts': login }, 'auth/no-login-lockout', true);
  assert.ok(has(res, 'ready/auth-failures-not-logged'));
  const locked = login.replace('if (!user ||', "if (user && user.lockedUntil > new Date()) throw new Error('locked');\n  if (!user ||").replace('return null;', "{ logger.warn('login failed', { email: credentials.email }); await recordFailedAttempt(user); return null; }");
  const r2 = await check({ ...NEXT, 'lib/server/auth.ts': locked }, 'auth/no-login-lockout', false);
  assert.equal(has(r2, 'ready/auth-failures-not-logged'), false);
  await check({ 'requirements.txt': 'django\ndjango-axes\n', 'accounts/views.py': 'def login_view(request):\n    user = authenticate(request, username=u, password=p)\n' }, 'auth/no-login-lockout', false, 'django-axes covers it');
});

test('no monitoring: flagged for server apps with auth, quiet with Sentry', async () => {
  const route = `import { auth } from '@/auth';\nexport async function POST() { const s = await auth(); if (!s) return new Response(null, { status: 401 }); return Response.json({}); }\n`;
  await check({ ...NEXT, 'app/api/x/route.ts': route }, 'ready/no-security-logging', true);
  await check({ 'package.json': JSON.stringify({ dependencies: { next: '16.5.0', '@sentry/nextjs': '10.0.0' } }), 'app/api/x/route.ts': route }, 'ready/no-security-logging', false);
});

// ---- 16. CSRF
test('CSRF: express sessions without tokens or SameSite; Laravel except *; Django middleware', async () => {
  const srv = `const express = require('express');\nconst session = require('express-session');\nconst app = express();\napp.use(session({ secret: process.env.S, resave: false, saveUninitialized: false, cookie: { secure: true, httpOnly: true } }));\napp.post('/transfer', requireUser, (req, res) => res.send('ok'));\n`;
  await check({ ...EXPRESS({ 'express-session': '1.18.0' }), 'server.js': srv }, 'auth/csrf-missing', true);
  await check({ ...EXPRESS({ 'express-session': '1.18.0' }), 'server.js': srv.replace('httpOnly: true', "httpOnly: true, sameSite: 'lax'") }, 'auth/csrf-missing', false, 'SameSite=Lax mitigates');
  await check({ 'app/Http/Middleware/VerifyCsrfToken.php': "<?php\nclass VerifyCsrfToken extends Middleware {\n  protected $except = ['*'];\n}\n" }, 'auth/csrf-exempt', true);
  await check({ 'proj/settings.py': "MIDDLEWARE = [\n  'django.contrib.sessions.middleware.SessionMiddleware',\n  'django.middleware.common.CommonMiddleware',\n]\n" }, 'auth/csrf-missing', true);
});

// ---- 17. reset links
test('reset tokens: no expiry, long-lived, reusable', async () => {
  const create = `import crypto from 'node:crypto';\nexport async function POST(req: Request) {\n  const { email } = await req.json();\n  const resetToken = crypto.randomBytes(32).toString('hex');\n  await db.user.update({ where: { email }, data: { resetToken } });\n  await sendResetEmail(email, resetToken);\n  return Response.json({ ok: true });\n}\n`;
  await check({ ...NEXT, 'app/api/forgot-password/route.ts': create }, 'auth/reset-token-no-expiry', true);
  const withExp = create.replace('data: { resetToken }', 'data: { resetToken, resetTokenExpiresAt: new Date(Date.now() + 15 * 60 * 1000) }');
  await check({ ...NEXT, 'app/api/forgot-password/route.ts': withExp }, 'auth/reset-token-no-expiry', false);
  await check({ ...NEXT, 'app/api/forgot-password/route.ts': create.replace('data: { resetToken }', 'data: { resetToken, resetTokenExpiresAt: new Date(Date.now() + 24 * 60 * 60 * 1000) }') }, 'auth/reset-token-long-lived', true);
  const consume = `export async function POST(req: Request) {\n  const { token, password } = await req.json();\n  const user = await db.user.findFirst({ where: { resetToken: token, resetTokenExpiresAt: { gt: new Date() } } });\n  if (!user) return new Response(null, { status: 400 });\n  await db.user.update({ where: { id: user.id }, data: { password: await hash(password) } });\n  return Response.json({ ok: true });\n}\n`;
  await check({ ...NEXT, 'app/api/reset-password/route.ts': consume }, 'auth/reset-token-reusable', true);
  await check({ ...NEXT, 'app/api/reset-password/route.ts': consume.replace('data: { password: await hash(password) }', 'data: { password: await hash(password), resetToken: null }') }, 'auth/reset-token-reusable', false);
  await check({ ...NEXT, 'app/api/forgot/route.ts': `export async function POST(req) { const { email } = await req.json(); await supabase.auth.resetPasswordForEmail(email); return Response.json({}); }\n` }, 'auth/reset-token-no-expiry', false, 'managed reset flows are fine');
});

// ---- 15. cookies
test('cookies: no options, sameSite none, express-session without secure, Django flags', async () => {
  await check({ ...NEXT, 'app/api/login/route.ts': `import { cookies } from 'next/headers';\nexport async function POST() { (await cookies()).set('session', token); return Response.json({}); }\n` }, 'auth/insecure-cookie', true, 'cookies().set without options');
  await check({ ...NEXT, 'app/api/login/route.ts': `import { cookies } from 'next/headers';\nexport async function POST() { (await cookies()).set('session', token, { httpOnly: true, secure: true, sameSite: 'lax', path: '/' }); return Response.json({}); }\n` }, 'auth/insecure-cookie', false);
  await check({ ...NEXT, 'app/api/login/route.ts': `import { cookies } from 'next/headers';\nexport async function POST() { (await cookies()).set('theme', 'dark'); return Response.json({}); }\n` }, 'auth/insecure-cookie', false, 'non-auth cookies are fine');
  await check({ ...EXPRESS({ 'express-session': '1.18.0' }), 'server.js': `const app = require('express')();\napp.use(session({ secret: process.env.S, resave: false, saveUninitialized: false }));\n` }, 'auth/insecure-cookie', true, 'express-session default secure:false');
  await check({ 'site/settings/prod.py': 'SESSION_COOKIE_SECURE = False\n' }, 'auth/insecure-cookie', true);
});

// ---- 18. uploads
test('uploads: type checks for multer, Next route handlers and PHP', async () => {
  await check({ ...EXPRESS({ multer: '2.0.0' }), 'routes/upload.js': `const upload = multer({ limits: { fileSize: 5 * 1024 * 1024 } });\nrouter.post('/avatar', upload.single('f'), (req, res) => res.send('ok'));\n` }, 'web/upload-no-type-check', true);
  await check({ ...EXPRESS({ multer: '2.0.0' }), 'routes/upload.js': `const upload = multer({ limits: { fileSize: 5 * 1024 * 1024 }, fileFilter: (req, file, cb) => cb(null, ['image/png', 'image/jpeg'].includes(file.mimetype)) });\n` }, 'web/upload-no-type-check', false);
  const route = `export async function POST(req: Request) {\n  const form = await req.formData();\n  const file = form.get('file') as File;\n  await writeFile(join(dir, file.name), Buffer.from(await file.arrayBuffer()));\n  return Response.json({ ok: true });\n}\n`;
  const r = await check({ ...NEXT, 'app/api/upload/route.ts': route }, 'web/upload-no-type-check', true);
  assert.ok(has(r, 'web/upload-without-limits'));
  await check({ ...NEXT, 'app/api/upload/route.ts': route.replace("const file = form.get('file') as File;", "const file = form.get('file') as File;\n  if (!['image/png', 'image/jpeg'].includes(file.type) || file.size > 5 * 1024 * 1024) return new Response(null, { status: 400 });") }, 'web/upload-no-type-check', false);
  const php = await check({ 'upload.php': `<?php\nmove_uploaded_file($_FILES['f']['tmp_name'], 'uploads/' . $_FILES['f']['name']);\n` }, 'web/upload-no-type-check', true);
  assert.equal(byRule(php, 'web/upload-no-type-check')[0].severity, 'high');
});

// ---- 20. debug
test('errorhandler middleware without an environment guard', async () => {
  await check({ ...EXPRESS({ errorhandler: '1.5.1' }), 'server.js': `const errorhandler = require('errorhandler');\nconst app = require('express')();\napp.use(errorhandler());\n` }, 'web/debug-error-handler', true);
  await check({ ...EXPRESS({ errorhandler: '1.5.1' }), 'server.js': `const errorhandler = require('errorhandler');\nconst app = require('express')();\nif (process.env.NODE_ENV === 'development') app.use(errorhandler());\n` }, 'web/debug-error-handler', false);
});

// ---- 22. unused packages
test('unused dependencies are reported; imported, peer and implicit ones are not', async () => {
  const pkg = { dependencies: { next: '16.5.0', react: '19.2.3', 'react-dom': '19.2.3', zod: '4.1.0', 'left-pad': '1.3.0', '@supabase/ssr': '0.8.0', '@supabase/supabase-js': '2.80.0' } };
  const dir = project({ 'package.json': JSON.stringify(pkg, null, 2), 'app/page.tsx': `import { z } from 'zod';\nimport { createServerClient } from '@supabase/ssr';\nexport default function Page() { return null; }\n` });
  const res = await scan(dir);
  assert.deepEqual(byRule(res, 'deps/unused-dependency').map((f) => f.message.match(/`([^`]+)`/)[1]), ['left-pad']);
  assert.equal(byRule(res, 'deps/unused-dependency')[0].line, 7);
  cleanup(dir);
});

// ---- 23. exposed files
test('sensitive files in public/ are reported once, as public', async () => {
  const dir = project({ ...NEXT, 'public/backup.sql': 'CREATE TABLE users (id int);\n', 'public/.env.production': 'X=1\n', 'public/logo.svg': '<svg/>', 'public/robots.txt': 'User-agent: *\n' }, { git: true });
  const res = await scan(dir);
  const pub = byRule(res, 'exposure/public-sensitive-file').map((f) => f.file).sort();
  assert.deepEqual(pub, ['public/.env.production', 'public/backup.sql']);
  assert.equal(byRule(res, 'git/sensitive-file').filter((f) => f.file.startsWith('public/')).length, 0, 'no duplicate repo finding');
  assert.match(byRule(res, 'exposure/public-sensitive-file').find((f) => f.file === 'public/backup.sql').message, /at \/backup\.sql/);
  cleanup(dir);
});

test('hostile input: the hardening checks stay linear on huge repetitive files', async () => {
  const route = [
    "import bcrypt from 'bcryptjs';\nexport async function POST(req){ const { password } = await req.json(); ",
    'login verifyPassword(a) '.repeat(3000),
    "res.cookie('session', " + 'a('.repeat(3000),
    'multer('.repeat(5000),
    'sameSite: "none" '.repeat(5000),
    'Date.now() + ' + '1 * '.repeat(6000),
    "formData.get('f') as File ".repeat(3000),
  ].join('\n');
  const dir = project({ 'package.json': JSON.stringify({ dependencies: { next: '16.5.0' } }), 'app/api/x/route.ts': route, 'upload.php': '<?php ' + 'move_uploaded_file('.repeat(5000) + 'password_verify('.repeat(5000), 'settings.py': 'check_password('.repeat(5000) });
  const t = Date.now();
  await scan(dir);
  assert.ok(Date.now() - t < 4000, `took ${Date.now() - t} ms`);
  cleanup(dir);
});
