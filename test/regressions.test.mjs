// Regressions from a real-world report (1.1.0): 13 false positives, one false negative, one misleading re-scan.
// Each test keeps the code shape that triggered the bug.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { writeFileSync, readFileSync, mkdirSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { execFileSync } from 'node:child_process';
import { project, scan, byRule, cleanup, cli, tmp, samples } from './helpers.mjs';

const EXPRESS = { 'package.json': JSON.stringify({ dependencies: { express: '5.1.0' } }) };
const item = (res, n) => res.checklist.find((i) => i.n === n);

test('1. a test-container URL with an interpolated host is not a remote database', async () => {
  const helper = "import { PostgreSqlContainer } from '@testcontainers/postgresql';\nexport async function startDb() {\n  const container = await new PostgreSqlContainer().start();\n  const host = container.getHost();\n  const port = container.getMappedPort(5432);\n  const url = `postgres://devuser:devuser@${host}:${port}/testdb`;\n  const admin = `postgres://devuser:devuser@${host}:${port}/postgres`;\n  return { url, admin };\n}\n";
  const dir = project({ ...EXPRESS, 'src/db/testing.ts': helper });
  const res = await scan(dir);
  const hits = byRule(res, 'secrets/database-url');
  assert.ok(hits.every((f) => f.severity === 'low'), JSON.stringify(hits.map((f) => [f.severity, f.message])));
  assert.ok(!res.findings.some((f) => f.severity === 'critical' || f.severity === 'high'));
  cleanup(dir);
  // Same shape outside a test file, real-looking password: medium at most, low confidence, never "remote host".
  const d2 = project({ ...EXPRESS, 'src/db/connect.ts': 'const url = `postgres://app:Xr9vLq2TzW8nB4cK@${host}:5432/app`;\n' });
  const f = byRule(await scan(d2), 'secrets/database-url')[0];
  assert.equal(f.severity, 'medium');
  assert.equal(f.confidence, 'low');
  assert.doesNotMatch(f.message, /remote/);
  cleanup(d2);
  // A literal remote host is still critical.
  const d3 = project({ ...EXPRESS, 'src/db/connect.ts': 'const url = "postgres://app:Xr9vLq2TzW8nB4cK@db.prod.acme-internal.net:5432/app";\n' });
  assert.equal(byRule(await scan(d3), 'secrets/database-url')[0].severity, 'critical');
  cleanup(d3);
});

test('1b. helper files named testing.ts, test-utils.ts or conftest.py count as tests', async () => {
  const { collectFiles } = await import('../skills/preflight/scripts/lib/walk.mjs');
  const dir = project({ 'src/testing.ts': 'x', 'src/test-utils.ts': 'x', 'conftest.py': 'x', 'src/testimonials.ts': 'x' });
  const files = Object.fromEntries(collectFiles(dir).files.map((f) => [f.path, f.isTest]));
  assert.deepEqual(files, { 'src/testing.ts': true, 'src/test-utils.ts': true, 'conftest.py': true, 'src/testimonials.ts': false });
  cleanup(dir);
});

test('2. a secret still in the code is reported once, with its history as evidence', async () => {
  const key = samples()['stripe-live-secret'];
  const dir = project({ ...EXPRESS, 'src/pay.ts': `export const stripe = new Stripe('${key}');\n` }, { git: true });
  const res = await scan(dir, { history: true });
  assert.equal(byRule(res, 'git/secret-in-history').length, 0);
  const cur = byRule(res, 'secrets/stripe-live-secret');
  assert.equal(cur.length, 1);
  assert.match(cur[0].message, /also in git history/);
  assert.equal(item(res, 24).status, 'fail');
  // Removed from the code but still in history: its own finding.
  writeFileSync(join(dir, 'src/pay.ts'), 'export const stripe = new Stripe(process.env.STRIPE_SECRET_KEY);\n');
  execFileSync('git', ['commit', '-qam', 'move key to env', '--no-verify'], { cwd: dir });
  const after = await scan(dir, { history: true });
  assert.equal(byRule(after, 'git/secret-in-history').length, 1);
  assert.equal(byRule(after, 'secrets/stripe-live-secret').length, 0);
  cleanup(dir);
});

test('3. a local helper named sendFile is not a file read; res.sendFile with user input still is', async () => {
  const helper = "import type { Response } from 'express';\nexport function sendFile(res: Response, name: string, mime: string, data: Buffer) {\n  res.setHeader('Content-Disposition', `attachment; filename*=UTF-8''${encodeURIComponent(name)}`);\n  res.type(mime).send(data);\n}\n";
  const route = "import { sendFile } from './send';\nrouter.get('/files/:id', async (req, res) => {\n  const file = await files.get(req.params.id);\n  return sendFile(res, req.params.id + file.name, file.mime, await file.load());\n});\n";
  const dir = project({ ...EXPRESS, 'src/routes/send.ts': helper, 'src/routes/files.ts': route });
  assert.equal(byRule(await scan(dir), 'injection/path-traversal').length, 0);
  cleanup(dir);
  const d2 = project({ ...EXPRESS, 'src/routes/files.ts': "router.get('/f', (req, res) => res.sendFile(req.query.p));\n" });
  assert.equal(byRule(await scan(d2), 'injection/path-traversal').length, 1);
  cleanup(d2);
});

test('4. data: req.body passed to file storage is not mass assignment; inside an ORM write it is', async () => {
  const raw = "router.post('/upload', express.raw({ type: '*/*', limit: '5mb' }), async (req, res) => {\n  const { name, mime } = req.query;\n  return saveFile({ name, mime, data: req.body });\n});\n";
  const dir = project({ ...EXPRESS, 'src/routes/upload.ts': raw });
  assert.equal(byRule(await scan(dir), 'auth/mass-assignment').length, 0);
  cleanup(dir);
  const d2 = project({ ...EXPRESS, 'src/routes/users.ts': "router.post('/users', requireUser, async (req, res) => {\n  await prisma.user.create({ data: req.body });\n});\n" });
  assert.equal(byRule(await scan(d2), 'auth/mass-assignment').length, 1);
  cleanup(d2);
});

test('5. a method called session() is not express-session', async () => {
  // An API client in shared code (not marked as browser code) with a session-like key in the options.
  const apiClient = "export async function resume(token: string, user: { name: string }) {\n  const res = await api.session({ token, name: user.name });\n  return res.user;\n}\n";
  const dir = project({ 'package.json': JSON.stringify({ dependencies: { express: '5.1.0', 'express-session': '1.18.0' } }), 'src/lib/resume.ts': apiClient, 'src/server.ts': "const app = express();\napp.post('/x', requireUser, (req, res) => res.json({}));\n" });
  const res = await scan(dir);
  assert.equal(byRule(res, 'auth/insecure-cookie').length, 0);
  assert.equal(byRule(res, 'auth/csrf-missing').length, 0);
  cleanup(dir);
  // The real middleware without cookie.secure is still reported.
  const d2 = project({ 'package.json': JSON.stringify({ dependencies: { express: '5.1.0', 'express-session': '1.18.0' } }), 'src/server.ts': "import session from 'express-session';\nconst app = express();\napp.use(session({ secret: process.env.S, resave: false, saveUninitialized: false }));\n" });
  assert.equal(byRule(await scan(d2), 'auth/insecure-cookie').length, 1);
  cleanup(d2);
});

test('6. an audit that cannot run is reported as not run, never as a pass', () => {
  const dir = project({ 'package.json': JSON.stringify({ name: 'x', dependencies: { zod: '4.1.0' } }), 'package-lock.json': JSON.stringify({ lockfileVersion: 3, packages: { '': { name: 'x' }, 'node_modules/zod': { version: '4.1.0' } } }), 'index.js': "require('zod');\n" });
  // OSV unreachable, and no package manager on PATH for the fallback: the audit fails the way a missing .cmd shim fails on Windows.
  const r = cli([dir, '--deps', '--format', 'json', '--fail-on', 'none'], { env: { ...process.env, PATH: '', PREFLIGHT_OSV_API: 'http://127.0.0.1:9' } });
  const j = JSON.parse(r.stdout);
  const it21 = j.checklist.find((i) => i.n === 21);
  assert.equal(it21.status, 'not-run');
  assert.match(it21.note, /could not run/);
  assert.ok(j.notes.some((n) => /audit could not run/.test(n)));
  cleanup(dir);
});

test('6b. package managers are started through a shell only on Windows', () => {
  const src = readFileSync(new URL('../skills/preflight/scripts/lib/rules/deps.mjs', import.meta.url), 'utf8');
  assert.match(src, /shell: process\.platform === 'win32'/);
});

test('7. findings suppressed since the last scan are not counted as fixed', async () => {
  const dir = project({ ...EXPRESS, 'src/a.ts': "router.get('/f', (req, res) => res.sendFile(req.query.p));\n", 'src/b.ts': "router.get('/g', (req, res) => res.redirect(req.query.next));\n" });
  const out = tmp();
  const before = join(out, 'before.json');
  cli([dir, '--json', before, '--fail-on', 'none', '--quiet']);
  const prev = JSON.parse(readFileSync(before, 'utf8')).findings;
  const traversal = prev.find((f) => f.ruleId === 'injection/path-traversal');
  // Accept the path traversal after review; actually fix the redirect.
  writeFileSync(join(dir, '.preflightrc.json'), JSON.stringify({ ignoreFindings: [traversal.fingerprint] }));
  writeFileSync(join(dir, 'src/b.ts'), "router.get('/g', (req, res) => res.redirect('/home'));\n");
  const res = await scan(dir, { compare: before });
  assert.deepEqual(res.compare.suppressed.map((f) => f.ruleId), ['injection/path-traversal']);
  assert.ok(!res.compare.fixed.some((f) => f.ruleId === 'injection/path-traversal'));
  assert.ok(res.compare.fixed.some((f) => f.ruleId === 'injection/open-redirect'));
  const text = cli([dir, '--compare', before, '--no-color', '--fail-on', 'none']).stdout;
  assert.match(text, /1 suppressed, not fixed/);
  assert.match(text, /with 1 suppressed\)/);
  cleanup(dir);
  rmSync(out, { recursive: true, force: true });
});

test('8. the root-container finding points at the final stage and names its image', async () => {
  const dockerfile = 'FROM node:22 AS build\nWORKDIR /app\nCOPY package.json ./\nRUN npm ci\nUSER node\nRUN npm run build\n\nFROM nginx:1.27-alpine\nCOPY --from=build /app/dist /usr/share/nginx/html\n';
  const dir = project({ ...EXPRESS, Dockerfile: dockerfile });
  const f = byRule(await scan(dir), 'infra/dockerfile-root')[0];
  assert.equal(f.line, 8);
  assert.match(f.message, /FROM nginx:1\.27-alpine/);
  assert.match(f.message, /earlier build stage does not carry over/);
  cleanup(dir);
  const d2 = project({ ...EXPRESS, Dockerfile: 'FROM node:22 AS build\nRUN npm ci\nFROM nginxinc/nginx-unprivileged:1.27-alpine\nCOPY --from=build /app/dist /usr/share/nginx/html\n' });
  assert.equal(byRule(await scan(d2), 'infra/dockerfile-root').length, 0, 'unprivileged images run as non-root');
  cleanup(d2);
});
