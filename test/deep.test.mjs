// 1.2.0: OSV dependency audit with reachability, peer-outlier and lifecycle rules, model-output sinks,
// MCP shell tools, unbounded page sizes, the threat model draft and the deep review plumbing.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { existsSync, mkdirSync, readFileSync, writeFileSync, appendFileSync } from 'node:fs';
import { join } from 'node:path';
import { project, scan, byRule, cleanup, cli } from './helpers.mjs';
import { cvss3Score, osvSeverity, collectLockfiles } from '../skills/preflight/scripts/lib/rules/osv.mjs';
import { runScan } from '../skills/preflight/scripts/lib/scan.mjs';

const NEXT = { 'package.json': JSON.stringify({ dependencies: { next: '15.5.29', react: '19.2.1', '@prisma/client': '6.0.0' } }) };
const json = (x) => JSON.stringify(x, null, 2);

async function check(files, fn, opts = {}) {
  const dir = project(files);
  try {
    await fn(await scan(dir, opts), dir);
  } finally {
    cleanup(dir);
  }
}

// ---------- OSV ----------

function osvMock(db) {
  const server = createServer((req, res) => {
    let body = '';
    req.on('data', (d) => (body += d));
    req.on('end', () => {
      res.setHeader('content-type', 'application/json');
      if (req.method === 'POST' && req.url === '/v1/querybatch') {
        const { queries } = JSON.parse(body);
        server.queries = (server.queries || 0) + queries.length;
        res.end(JSON.stringify({ results: queries.map((q) => ({ vulns: (db[`${q.package.ecosystem}:${q.package.name}@${q.version}`] || []).map((id) => ({ id })) })) }));
      } else if (req.method === 'GET' && req.url.startsWith('/v1/vulns/')) {
        const id = decodeURIComponent(req.url.slice('/v1/vulns/'.length));
        const v = db.details[id];
        if (!v) {
          res.statusCode = 404;
          res.end('{}');
        } else res.end(JSON.stringify({ id, ...v }));
      } else {
        res.statusCode = 404;
        res.end('{}');
      }
    });
  });
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server)));
}

const affected = (eco, name, fixed) => [{ package: { ecosystem: eco, name }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed }] }] }];

test('OSV: every lockfile format is parsed, workspace and local entries are skipped', async () => {
  const files = {
    'package.json': JSON.stringify({ dependencies: { lodash: '^4.17.0' }, devDependencies: { vitest: '1.0.0' } }),
    'package-lock.json': json({ lockfileVersion: 3, packages: { '': { name: 'app' }, 'node_modules/lodash': { version: '4.17.15' }, 'node_modules/a/node_modules/minimist': { version: '1.2.5' }, 'node_modules/vitest': { version: '1.0.0', dev: true }, 'node_modules/local': { link: true } } }),
    'web/pnpm-lock.yaml': "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      next:\n        specifier: 15.0.0\n        version: 15.0.0(react@19.0.0)\n\npackages:\n\n  '@scope/pkg@1.2.3':\n    resolution: {integrity: x}\n\n  next@15.0.0:\n    resolution: {integrity: y}\n\nsnapshots:\n\n  next@15.0.0(react@19.0.0):\n    dependencies: {}\n",
    'old/pnpm-lock.yaml': "lockfileVersion: '6.0'\n\npackages:\n\n  /left-pad@1.3.0:\n    resolution: {integrity: z}\n    dev: true\n",
    'y1/yarn.lock': '# yarn lockfile v1\n\n"debug@^2.6.9", debug@2.6.9:\n  version "2.6.9"\n  resolved "x"\n',
    'y2/yarn.lock': '__metadata:\n  version: 8\n\n"axios@npm:^1.0.0":\n  version: 1.6.0\n  resolution: "axios@npm:1.6.0"\n\n"app@workspace:.":\n  version: 0.0.0-use.local\n',
    'b/bun.lock': '{\n  "lockfileVersion": 1,\n  "workspaces": { "": { "name": "b" } },\n  "packages": {\n    "ms": ["ms@2.0.0", "", {}, "sha512-x"],\n    "b": ["b@workspace:.", ""],\n  }\n}\n',
    'py/requirements.txt': 'Django==4.2.0\nrequests>=2.0\nfastapi[standard]==0.100.0  # web\npinned-range==6.1.*\n',
    'py2/requirements/base.txt': 'asgiref==3.7.0\n    # via django\nflask==2.0.0\n    # via -r requirements.in\n',
    'py3/uv.lock': 'version = 1\n\n[[package]]\nname = "app"\nversion = "0.1.0"\nsource = { editable = "." }\n\n[[package]]\nname = "jinja2"\nversion = "3.1.2"\nsource = { registry = "https://pypi.org/simple" }\n',
    'rs/Cargo.lock': 'version = 3\n\n[[package]]\nname = "mycrate"\nversion = "0.1.0"\n\n[[package]]\nname = "time"\nversion = "0.1.43"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n',
    'go/go.mod': 'module example.com/app\n\ngo 1.22\n\nrequire (\n\tgolang.org/x/net v0.17.0\n\tgithub.com/pkg/errors v0.9.1 // indirect\n)\n\nrequire github.com/gin-gonic/gin v1.9.0\n',
    'rb/Gemfile.lock': 'GEM\n  remote: https://rubygems.org/\n  specs:\n    nokogiri (1.13.0-x86_64-linux)\n      racc (~> 1.4)\n    rack (2.2.3)\n\nPLATFORMS\n  ruby\n',
    'php/composer.lock': json({ packages: [{ name: 'symfony/http-kernel', version: 'v5.4.0' }], 'packages-dev': [{ name: 'phpunit/phpunit', version: '9.5.0' }] }),
  };
  await check(files, (res) => {
    const locks = Object.fromEntries(collectLockfiles(res._ctx).map((l) => [l.file.path, l.packages.map((p) => `${p.name}@${p.version}${p.dev ? ' dev' : ''}`)]));
    assert.deepEqual(locks['package-lock.json'], ['lodash@4.17.15', 'minimist@1.2.5', 'vitest@1.0.0 dev']);
    assert.deepEqual(locks['web/pnpm-lock.yaml'], ['@scope/pkg@1.2.3', 'next@15.0.0']);
    assert.deepEqual(locks['old/pnpm-lock.yaml'], ['left-pad@1.3.0 dev']);
    assert.deepEqual(locks['y1/yarn.lock'], ['debug@2.6.9']);
    assert.deepEqual(locks['y2/yarn.lock'], ['axios@1.6.0']);
    assert.deepEqual(locks['b/bun.lock'], ['ms@2.0.0']);
    assert.deepEqual(locks['py/requirements.txt'], ['Django@4.2.0', 'fastapi@0.100.0']);
    assert.deepEqual(locks['py2/requirements/base.txt'], ['asgiref@3.7.0', 'flask@2.0.0']);
    assert.deepEqual(collectLockfiles(res._ctx).find((l) => l.file.path === 'py2/requirements/base.txt').packages.map((p) => p.direct), [false, true]);
    assert.deepEqual(locks['py3/uv.lock'], ['jinja2@3.1.2']);
    assert.deepEqual(locks['rs/Cargo.lock'], ['time@0.1.43']);
    assert.deepEqual(locks['go/go.mod'], ['golang.org/x/net@v0.17.0', 'github.com/pkg/errors@v0.9.1', 'github.com/gin-gonic/gin@v1.9.0']);
    assert.deepEqual(locks['rb/Gemfile.lock'], ['nokogiri@1.13.0', 'rack@2.2.3']);
    assert.deepEqual(locks['php/composer.lock'], ['symfony/http-kernel@5.4.0', 'phpunit/phpunit@9.5.0 dev']);
  });
});

test('OSV: findings carry severity, the fix version and whether your code imports the package', async () => {
  const db = {
    'npm:lodash@4.17.15': ['GHSA-aaaa-bbbb-cccc', 'CVE-2021-0001'],
    'npm:minimist@1.2.5': ['GHSA-dddd-eeee-ffff'],
    'npm:vitest@1.0.0': ['GHSA-gggg-hhhh-iiii'],
    'PyPI:Django@4.2.0': ['PYSEC-2023-1', 'GHSA-jjjj-kkkk-llll'],
    'crates.io:time@0.1.43': ['RUSTSEC-2020-0071', 'RUSTSEC-2024-9999'],
    details: {
      'GHSA-aaaa-bbbb-cccc': { summary: 'Command injection in template', aliases: ['CVE-2021-0001'], database_specific: { severity: 'HIGH' }, affected: affected('npm', 'lodash', '4.17.21') },
      'CVE-2021-0001': { summary: 'Same advisory, other id', aliases: ['GHSA-aaaa-bbbb-cccc'], affected: affected('npm', 'lodash', '4.17.21') },
      'GHSA-dddd-eeee-ffff': { summary: 'Prototype pollution', database_specific: { severity: 'CRITICAL' }, affected: affected('npm', 'minimist', '1.2.6') },
      'GHSA-gggg-hhhh-iiii': { summary: 'Dev server file read', database_specific: { severity: 'HIGH' }, affected: affected('npm', 'vitest', '1.6.1') },
      'PYSEC-2023-1': { summary: 'SQL injection', aliases: ['GHSA-jjjj-kkkk-llll'], affected: affected('PyPI', 'django', '4.2.2') },
      'GHSA-jjjj-kkkk-llll': { summary: 'SQL injection', aliases: ['PYSEC-2023-1'], severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' }], affected: affected('PyPI', 'django', '4.2.2') },
      'RUSTSEC-2020-0071': { summary: 'Potential segfault in localtime_r', severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:L/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H' }], affected: affected('crates.io', 'time', '0.2.23') },
      'RUSTSEC-2024-9999': { summary: 'time is unmaintained', affected: [{ package: { ecosystem: 'crates.io', name: 'time' }, database_specific: { informational: 'unmaintained' } }] },
    },
  };
  const server = await osvMock(db);
  const prev = process.env.PREFLIGHT_OSV_API;
  process.env.PREFLIGHT_OSV_API = `http://127.0.0.1:${server.address().port}`;
  try {
    await check({
      'package.json': JSON.stringify({ dependencies: { lodash: '^4.17.0' }, devDependencies: { vitest: '1.0.0' } }),
      'package-lock.json': json({ lockfileVersion: 3, packages: { 'node_modules/lodash': { version: '4.17.15' }, 'node_modules/a/node_modules/minimist': { version: '1.2.5' }, 'node_modules/vitest': { version: '1.0.0', dev: true } } }),
      'src/server/render.ts': "import template from 'lodash/template';\nexport const r = (s) => template(s);\n",
      'api/requirements.txt': 'Django==4.2.0\n',
      'api/views.py': 'from django.http import HttpResponse\n',
      'native/Cargo.lock': '[[package]]\nname = "time"\nversion = "0.1.43"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n',
    }, (res) => {
      const v = byRule(res, 'deps/known-vulnerability');
      const by = (name) => v.find((f) => f.evidence?.package === name);
      // Imported directly: full severity, and the two ids of one advisory are reported once.
      assert.equal(by('lodash').severity, 'high');
      assert.deepEqual(by('lodash').evidence.advisories, ['GHSA-aaaa-bbbb-cccc']);
      assert.match(by('lodash').message, /imports it in 1 file \(src\/server\/render\.ts\)/);
      assert.match(by('lodash').fix, /4\.17\.21/);
      // Transitive and not imported: one level lower, and says why.
      assert.equal(by('minimist').severity, 'high');
      assert.match(by('minimist').message, /pulled in by other packages/);
      assert.match(by('minimist').fix, /overrides/);
      // Development only: low.
      assert.equal(by('vitest').severity, 'low');
      assert.match(by('vitest').message, /development dependency/);
      // PyPI: GHSA preferred over PYSEC, CVSS scored, import detected through the module name.
      assert.equal(by('Django').severity, 'critical');
      assert.deepEqual(by('Django').evidence.advisories, ['GHSA-jjjj-kkkk-llll']);
      assert.match(by('Django').message, /imports it in 1 file/);
      // RustSec: a real bug plus an "unmaintained" notice; severity comes from the CVSS vector.
      assert.equal(by('time').severity, 'medium');
      assert.equal(by('time').evidence.advisories.length, 2);
      const c21 = res.checklist.find((c) => c.n === 21);
      assert.equal(c21.status, 'fail');
    }, { deps: true });
    // A clean lockfile: item 21 passes and says OSV checked it.
    await check({ 'package.json': JSON.stringify({ dependencies: { ms: '2.1.3' } }), 'package-lock.json': json({ lockfileVersion: 3, packages: { 'node_modules/ms': { version: '2.1.3' } } }) }, (res) => {
      assert.equal(byRule(res, 'deps/known-vulnerability').length, 0);
      assert.match(res.checklist.find((c) => c.n === 21).note, /OSV\.dev checked 1 lockfile/);
    }, { deps: true });
  } finally {
    if (prev === undefined) delete process.env.PREFLIGHT_OSV_API;
    else process.env.PREFLIGHT_OSV_API = prev;
    server.close();
  }
});

test('OSV unreachable: the scan says so and never claims the audit passed', async () => {
  const prev = process.env.PREFLIGHT_OSV_API;
  process.env.PREFLIGHT_OSV_API = 'http://127.0.0.1:9';
  try {
    await check({ 'requirements.txt': 'flask==2.0.0\n', 'app.py': 'import flask\n' }, (res) => {
      assert.ok(res.notes.some((n) => /OSV\.dev could not be reached/.test(n)));
      assert.notEqual(res.checklist.find((c) => c.n === 21).status, 'pass');
    }, { deps: true });
  } finally {
    if (prev === undefined) delete process.env.PREFLIGHT_OSV_API;
    else process.env.PREFLIGHT_OSV_API = prev;
  }
});

test('CVSS v3 scores and advisory severity', () => {
  assert.equal(cvss3Score('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'), 9.8);
  assert.equal(cvss3Score('CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N'), 6.4);
  assert.equal(cvss3Score('CVSS:3.0/AV:L/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H'), 5.1);
  assert.equal(cvss3Score('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N'), null);
  assert.equal(osvSeverity({ database_specific: { severity: 'MODERATE' } }), 'medium');
  assert.equal(osvSeverity({}), 'medium');
});

// ---------- peer outliers ----------

const authed = "import { auth } from '@/auth';\nexport async function POST(req) {\n  const session = await auth();\n  if (!session) return new Response(null, { status: 401 });\n  await notify(session.user.id);\n  return Response.json({ ok: true });\n}\n";
const open = "export async function POST(req) {\n  const { to } = await req.json();\n  await notify(to);\n  return Response.json({ ok: true });\n}\n";

test('route outlier: the one handler that skips its siblings\' auth check', async () => {
  await check({
    ...NEXT,
    'app/api/projects/route.ts': authed,
    'app/api/projects/[id]/route.ts': authed,
    'app/api/projects/[id]/archive/route.ts': authed,
    'app/api/projects/[id]/rename/route.ts': authed,
    'app/api/projects/[id]/transfer/route.ts': open,
  }, (res) => {
    const f = byRule(res, 'auth/route-outlier');
    assert.deepEqual(f.map((x) => x.file), ['app/api/projects/[id]/transfer/route.ts']);
    assert.equal(f[0].severity, 'high');
    assert.match(f[0].message, /4 of its 4 sibling write handlers/);
    // The generic "public endpoint" note on the same route is replaced by the outlier.
    assert.equal(byRule(res, 'auth/public-endpoint').filter((x) => x.file === f[0].file).length, 0);
  });
  // Public on purpose (by name or with a rate limit), or too few siblings: nothing.
  await check({
    ...NEXT,
    'app/api/projects/route.ts': authed,
    'app/api/projects/[id]/route.ts': authed,
    'app/api/projects/[id]/archive/route.ts': authed,
    'app/api/projects/[id]/rename/route.ts': authed,
    'app/api/projects/[id]/unsubscribe/route.ts': open,
    'app/api/projects/[id]/share/route.ts': open,
    'app/api/projects/[id]/contact-owner/route.ts': open.replace('await notify(to);', 'await ratelimit.limit(ip);\n  await notify(to);'),
    'app/api/teams/route.ts': authed,
    'app/api/teams/[id]/route.ts': authed,
    'app/api/teams/[id]/ping-owner/route.ts': open,
  }, (res) => assert.deepEqual(byRule(res, 'auth/route-outlier').map((x) => x.file), []));
});

test('route outlier: Express routers, tRPC procedures, NestJS controllers and FastAPI routers', async () => {
  await check({
    'package.json': JSON.stringify({ dependencies: { express: '5.1.0', '@trpc/server': '11.0.0', '@nestjs/core': '11.0.0', mongoose: '8.0.0' } }),
    'src/routes/posts.js': "const express = require('express');\nconst router = express.Router();\nrouter.post('/', requireAuth, async (req, res) => { await Post.create({ ...pick(req.body), author: req.user.id }); res.end(); });\nrouter.put('/:id', requireAuth, async (req, res) => { await Post.updateOne({ _id: req.params.id, author: req.user.id }, pick(req.body)); res.end(); });\nrouter.delete('/:id', requireAuth, async (req, res) => { await Post.deleteOne({ _id: req.params.id, author: req.user.id }); res.end(); });\nrouter.post('/:id/pin', async (req, res) => { await Post.updateOne({ _id: req.params.id }, { pinned: true }); res.end(); });\nmodule.exports = router;\n",
    'src/server/routers/note.ts': "export const noteRouter = createTRPCRouter({\n  create: protectedProcedure.input(z.object({ t: z.string() })).mutation(async ({ ctx, input }) => ctx.db.note.create({ data: { t: input.t, userId: ctx.session.user.id } })),\n  update: protectedProcedure.input(z.object({ id: z.string() })).mutation(async ({ ctx, input }) => ctx.db.note.update({ where: { id: input.id, userId: ctx.session.user.id }, data: {} })),\n  remove: protectedProcedure.input(z.object({ id: z.string() })).mutation(async ({ ctx, input }) => ctx.db.note.delete({ where: { id: input.id, userId: ctx.session.user.id } })),\n  purge: publicProcedure.input(z.object({ id: z.string() })).mutation(async ({ ctx, input }) => ctx.db.note.delete({ where: { id: input.id } })),\n});\n",
    'src/users/users.controller.ts': "@Controller('users')\nexport class UsersController {\n  @UseGuards(JwtGuard)\n  @Post()\n  create(@Body() dto) { return this.svc.create(dto); }\n  @UseGuards(JwtGuard)\n  @Patch(':id')\n  update(@Param('id') id, @Body() dto) { return this.svc.update(id, dto); }\n  @UseGuards(JwtGuard)\n  @Delete(':id')\n  remove(@Param('id') id) { return this.svc.remove(id); }\n  @Post(':id/promote')\n  promote(@Param('id') id) { return this.svc.promote(id); }\n}\n",
    'api/routes/items.py': "router = APIRouter(prefix='/items')\n@router.post('/')\ndef create(item: ItemIn, user: CurrentUser, session: SessionDep):\n    session.add(item)\n@router.put('/{id}')\ndef update(id: int, user: CurrentUser, session: SessionDep):\n    session.commit()\n@router.delete('/{id}')\ndef delete(id: int, user: CurrentUser, session: SessionDep):\n    session.delete(id)\n@router.post('/{id}/copy')\ndef copy(id: int, session: SessionDep):\n    session.add(id)\n",
  }, (res) => {
    const got = byRule(res, 'auth/route-outlier').map((x) => `${x.file}:${x.line}`).sort();
    assert.deepEqual(got, ['api/routes/items.py:11', 'src/routes/posts.js:6', 'src/server/routers/note.ts:5', 'src/users/users.controller.ts:12']);
    assert.match(byRule(res, 'auth/route-outlier').find((x) => x.file.endsWith('items.py')).message, /POST \/items\/\{id\}\/copy/);
  });
  // An auth router mixes sign-in and signed-in procedures on purpose; a global NestJS guard protects everything.
  await check({
    'package.json': JSON.stringify({ dependencies: { '@trpc/server': '11.0.0', '@nestjs/core': '11.0.0' } }),
    'src/server/routers/auth/_router.ts': "export const authRouter = createTRPCRouter({\n  changePassword: protectedProcedure.mutation(async () => 1),\n  changeEmail: protectedProcedure.mutation(async () => 1),\n  deleteAccount: protectedProcedure.mutation(async () => 1),\n  sendCode: publicProcedure.mutation(async () => 1),\n});\n",
    'src/app.module.ts': "providers: [{ provide: APP_GUARD, useClass: JwtGuard }]\n",
    'src/users/users.controller.ts': "@Controller('users')\nexport class UsersController {\n  @Post()\n  a() {}\n  @Patch(':id')\n  b() {}\n  @Delete(':id')\n  c() {}\n  @Post(':id/x')\n  d() {}\n}\n",
  }, (res) => assert.equal(byRule(res, 'auth/route-outlier').length, 0));
});

test('route role outlier: an admin handler that checks login but not the role', async () => {
  const admin = "import { auth } from '@/auth';\nexport async function POST(req) {\n  const s = await auth();\n  if (!s) return new Response(null, { status: 401 });\n  if (!s.user.isAdmin) return new Response(null, { status: 403 });\n  await work();\n  return Response.json({});\n}\n";
  const loginOnly = "import { auth } from '@/auth';\nexport async function POST(req) {\n  const s = await auth();\n  if (!s) return new Response(null, { status: 401 });\n  await work();\n  return Response.json({});\n}\n";
  await check({
    ...NEXT,
    'app/api/admin/users/route.ts': admin,
    'app/api/admin/users/[id]/ban/route.ts': admin,
    'app/api/admin/users/[id]/refund/route.ts': admin,
    'app/api/admin/users/[id]/role/route.ts': loginOnly,
    'app/api/admin/me/route.ts': loginOnly,
  }, (res) => {
    assert.deepEqual(byRule(res, 'auth/route-role-outlier').map((x) => x.file), ['app/api/admin/users/[id]/role/route.ts']);
  });
});

// ---------- lifecycle, page size ----------

test('JWTs without expiry, sessions kept across login', async () => {
  await check({
    'package.json': JSON.stringify({ dependencies: { express: '5.1.0', jsonwebtoken: '9.0.0', jose: '5.0.0', 'express-session': '1.18.0' } }),
    'src/server/tokens.js': "const jwt = require('jsonwebtoken');\nexports.a = (u) => jwt.sign({ sub: u.id }, process.env.SECRET);\nexports.b = (u) => jwt.sign({ sub: u.id }, process.env.SECRET, { expiresIn: '15m' });\nexports.c = (u, opts) => jwt.sign({ sub: u.id }, process.env.SECRET, opts);\nexports.d = (u, o) => jwt.sign({ sub: u.id }, process.env.SECRET, { algorithm: 'HS256', ...o });\nexports.e = (u) => jwt.sign({ id: u.id, createdAt: Date.now() }, process.env.SECRET);\nexports.f = (u) => { const payload = { sub: u.id, exp: Math.floor(Date.now() / 1000) + 900 };\n  return jwt.sign(payload, process.env.SECRET); };\n",
    'src/server/jose.ts': "export const t1 = await new SignJWT({ sub }).setProtectedHeader({ alg: 'HS256' }).sign(key);\nexport const t2 = await new SignJWT({ sub }).setProtectedHeader({ alg: 'HS256' }).setExpirationTime('2h').sign(key);\n",
    'src/server/login.js': "app.post('/login', async (req, res) => {\n  const user = await User.findOne({ email: req.body.email });\n  if (!(await bcrypt.compare(req.body.password, user.hash))) return res.status(401).end();\n  req.session.userId = user.id;\n  res.end();\n});\n",
    'src/server/login2.js': "app.post('/login', async (req, res) => {\n  const user = await User.findOne({ email: req.body.email });\n  if (!(await bcrypt.compare(req.body.password, user.hash))) return res.status(401).end();\n  req.session.regenerate(() => { req.session.userId = user.id; res.end(); });\n});\n",
    'api/security.py': "import jwt\ndef a(uid):\n    return jwt.encode({'sub': uid}, KEY, algorithm='HS256')\ndef b(uid):\n    expire = datetime.now() + timedelta(minutes=15)\n    return jwt.encode({'exp': expire, 'sub': uid}, KEY, algorithm='HS256')\n",
  }, (res) => {
    assert.deepEqual(byRule(res, 'auth/jwt-no-expiry').map((x) => `${x.file}:${x.line}`).sort(), ['api/security.py:3', 'src/server/jose.ts:1', 'src/server/tokens.js:2']);
    assert.deepEqual(byRule(res, 'auth/session-not-regenerated').map((x) => x.file), ['src/server/login.js']);
  });
});

test('page size from the request with no maximum', async () => {
  await check({
    'package.json': JSON.stringify({ dependencies: { express: '5.1.0', '@prisma/client': '6.0.0', next: '15.5.29' } }),
    'src/routes/items.js': "const router = require('express').Router();\nrouter.get('/a', async (req, res) => res.json(await prisma.item.findMany({ take: Number(req.query.limit) })));\nmodule.exports = router;\n",
    'src/routes/items2.js': "const router = require('express').Router();\nrouter.get('/b', async (req, res) => res.json(await prisma.item.findMany({ take: Math.min(Number(req.query.limit) || 20, 100) })));\nmodule.exports = router;\n",
    'app/api/list/route.ts': "export async function GET(req) {\n  const { searchParams } = new URL(req.url);\n  const limit = Number(searchParams.get('limit'));\n  return Response.json(await prisma.item.findMany({ take: limit }));\n}\n",
    'app/api/list2/route.ts': "export async function GET(req) {\n  const { searchParams } = new URL(req.url);\n  const query = parseListQuery(searchParams);\n  return Response.json(await prisma.item.findMany({ take: query.limit }));\n}\n",
    'app/api/list3/route.ts': "export async function GET(req) {\n  const queryLimit = 20;\n  return Response.json(await prisma.item.findMany({ take: queryLimit }));\n}\n",
    'api/routes.py': "@router.get('/')\ndef read(session: SessionDep, skip: int = 0, limit: int = 100):\n    return session.exec(select(Item).offset(skip).limit(limit)).all()\n@router.get('/ok')\ndef read2(session: SessionDep, limit: int = Query(20, le=100)):\n    return session.exec(select(Item).limit(limit)).all()\n",
  }, (res) => {
    assert.deepEqual(byRule(res, 'web/unbounded-page-size').map((x) => x.file).sort(), ['api/routes.py', 'app/api/list/route.ts', 'src/routes/items.js']);
  });
});

// ---------- AI ----------

test('model output reaching eval, a shell, raw HTML or a SQL string', async () => {
  await check({
    'package.json': JSON.stringify({ dependencies: { next: '15.5.29', openai: '5.0.0', ai: '5.0.0' } }),
    'app/api/run/route.ts': "import OpenAI from 'openai';\nimport { exec } from 'node:child_process';\nconst openai = new OpenAI();\nexport async function POST(req) {\n  await auth();\n  await ratelimit.limit('x');\n  const completion = await openai.chat.completions.create({ model: 'gpt-4o', max_tokens: 50, messages: [] });\n  const answer = completion.choices[0].message.content;\n  const fn = eval(answer);\n  exec(`echo ${answer}`);\n  await db.query(`SELECT * FROM t WHERE x = '${answer}'`);\n  await db.query('SELECT * FROM t WHERE x = $1', [answer]);\n  return Response.json({ fn });\n}\n",
    'app/api/html/route.ts': "import { generateText } from 'ai';\nexport async function POST() {\n  await auth();\n  await ratelimit.limit('x');\n  const { text } = await generateText({ model, prompt: 'x', maxOutputTokens: 10 });\n  const safe = DOMPurify.sanitize(text);\n  document.body.innerHTML = safe;\n  const res = await fetch('https://example.com');\n  const page = await res.text();\n  el.innerHTML = page;\n  return Response.json({});\n}\n",
  }, (res) => {
    const got = byRule(res, 'ai/llm-output-to-sink').map((x) => `${x.file}:${x.line}:${x.severity}`);
    assert.deepEqual(got.sort(), ['app/api/run/route.ts:10:critical', 'app/api/run/route.ts:11:high', 'app/api/run/route.ts:9:critical']);
    // The precise finding replaces the "this file uses an LLM and a shell" note.
    assert.equal(byRule(res, 'ai/llm-shell-access').filter((x) => x.file === 'app/api/run/route.ts').length, 0);
  });
});

test('MCP tools that build shell commands from their arguments', async () => {
  await check({
    'package.json': JSON.stringify({ dependencies: { '@modelcontextprotocol/sdk': '1.20.0' } }),
    'src/server.ts': "import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';\nimport { exec, execFile } from 'node:child_process';\nconst server = new McpServer({ name: 'x', version: '1' });\nserver.tool('log', { ref: z.string() }, async ({ ref }) => {\n  exec(`git log ${ref}`);\n  execFile('git', ['log', ref]);\n  return { content: [] };\n});\n",
    'src/safe.ts': "import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';\nimport { execFile } from 'node:child_process';\nconst server = new McpServer({ name: 'y', version: '1' });\nserver.tool('status', {}, async () => { execFile('git', ['status']); return { content: [] }; });\n",
    'py/tools.py': "from mcp.server.fastmcp import FastMCP\nimport subprocess\nmcp = FastMCP('x')\n@mcp.tool()\ndef run(cmd: str):\n    return subprocess.run(cmd, shell=True).stdout\n@mcp.tool()\ndef ls(path: str):\n    return subprocess.run(['ls', path]).stdout\n",
  }, (res) => {
    assert.deepEqual(byRule(res, 'ai/mcp-tool-shell').map((x) => `${x.file}:${x.line}`).sort(), ['py/tools.py:6', 'src/server.ts:5']);
  });
});

// ---------- threat model and deep review ----------

const APP = {
  ...NEXT,
  'prisma/schema.prisma': 'model Project {\n  id String @id\n  ownerId String\n}\nmodel Plan {\n  id String @id\n}\n',
  '.env.example': 'DATABASE_URL=\nSTRIPE_SECRET_KEY=\nOPENAI_API_KEY=\nNEXT_PUBLIC_APP_URL=\n',
  'app/api/projects/route.ts': authed,
  'app/api/projects/[id]/route.ts': authed,
  'app/api/projects/[id]/archive/route.ts': authed,
  'app/api/projects/[id]/rename/route.ts': authed,
  'app/api/projects/[id]/transfer/route.ts': open,
  'app/api/webhooks/stripe/route.ts': "export async function POST(req) {\n  const event = stripe.webhooks.constructEvent(await req.text(), sig, secret);\n  return Response.json({});\n}\n",
  'lib/billing.ts': 'export const price = (p) => p.amount;\n',
  'components/Button.tsx': "'use client';\nexport const B = () => <button />;\n",
};

test('threat-model: drafts principals, assets, rules and every entry point; never overwrites', () => {
  const dir = project(APP);
  try {
    const out = join(dir, 'THREAT-MODEL.md');
    let r = cli(['threat-model', dir, '-o', out]);
    assert.equal(r.status, 0, r.stderr);
    const md = readFileSync(out, 'utf8');
    for (const s of ['## System', '## Principals', '## Assets', '## Wanted', '## Not wanted', '## Surfaces', '## Validation']) assert.ok(md.includes(s), s);
    assert.match(md, /\| Project \| `ownerId` \|/);
    assert.match(md, /`STRIPE_SECRET_KEY`/);
    assert.ok(!md.includes('NEXT_PUBLIC_APP_URL'));
    assert.match(md, /A user can never read, change or delete another user's Project/);
    assert.match(md, /\| POST \| `\/api\/projects\/\[id\]\/transfer` \| route-handler \| \*\*none\*\*/);
    assert.match(md, /Webhook sender \(`\/api\/webhooks\/stripe`\)/);
    r = cli(['threat-model', dir, '-o', out]);
    assert.equal(r.status, 2);
    assert.match(r.stderr, /already exists/);
    r = cli(['threat-model', dir, '--format', 'json']);
    const j = JSON.parse(r.stdout);
    assert.equal(j.surfaces.filter((s) => s.method === 'POST').length, 6);
    assert.ok(j.assets.models.some((m) => m.name === 'Project' && m.owner === 'ownerId'));
  } finally {
    cleanup(dir);
  }
});

test('review: plan, reviewer output, merge with validation, second check, fail-on and stale-only', () => {
  const dir = project(APP, { git: true });
  try {
    let r = cli(['review', 'plan', dir, '--unit-size', '3']);
    assert.equal(r.status, 0, r.stderr);
    const base = join(dir, '.preflight/review');
    const plan = JSON.parse(readFileSync(join(base, 'plan.json'), 'utf8'));
    assert.equal(plan.run, 1);
    assert.ok(plan.units.length >= 2);
    // Riskiest first: the API routes come before the client component.
    assert.match(plan.units[0].dir, /app\/api/);
    const all = plan.units.flatMap((u) => u.files.map((f) => f.path));
    assert.ok(all.includes('components/Button.tsx'));
    assert.ok(!all.includes('.env.example'));
    const brief = readFileSync(join(base, 'units', `${plan.units[0].id}.md`), 'utf8');
    assert.match(brief, /read-only/);
    assert.match(brief, new RegExp(`findings/${plan.units[0].id}\\.json`));
    // A reviewer reports one real finding, one duplicate and one malformed entry.
    const u1 = plan.units[0];
    const target = u1.files[0].path;
    writeFileSync(join(base, 'findings', `${u1.id}.json`), json({ unit: u1.id, findings: [
      { title: 'Transfer has no auth', severity: 'high', confidence: 'high', class: 'access-control', file: target, line: 1, description: 'd', attack: 'a', evidence: [`${target}:1`], fix: 'f', status: 'candidate' },
      { title: 'Transfer has no auth!', severity: 'medium', class: 'access-control', file: target, line: 2, description: 'd', attack: 'a', fix: 'f' },
      { title: 'x', severity: 'severe', file: target, line: 'one', description: 'd', attack: 'a', fix: 'f' },
    ] }));
    r = cli(['review', 'merge', dir, '--fail-on', 'high']);
    assert.equal(r.status, 0, r.stdout + r.stderr); // nothing confirmed yet
    let rep = JSON.parse(readFileSync(join(base, 'review.json'), 'utf8'));
    assert.equal(rep.findings.length, 1);
    assert.equal(rep.findings[0].duplicates, 1);
    assert.equal(rep.errors.length, 2);
    const id = rep.findings[0].id;
    assert.match(id, /^R-[0-9a-f]{8}$/);
    assert.deepEqual(rep.toCheck, [id]);
    // The independent check confirms it.
    mkdirSync(join(base, 'checks'), { recursive: true });
    writeFileSync(join(base, 'checks', `${id}.json`), json({ id, verdict: 'confirmed', reason: 'No check before notify().' }));
    r = cli(['review', 'merge', dir, '--fail-on', 'high']);
    assert.equal(r.status, 1);
    rep = JSON.parse(readFileSync(join(base, 'review.json'), 'utf8'));
    assert.equal(rep.findings[0].status, 'confirmed');
    assert.equal(rep.findings[0].id, id); // ids are stable across merges
    const md = readFileSync(join(base, 'REVIEW.md'), 'utf8');
    assert.match(md, /## Confirmed/);
    assert.match(md, /No check before notify/);
    const sarif = JSON.parse(readFileSync(join(base, 'review.sarif'), 'utf8'));
    assert.equal(sarif.runs[0].results.length, 1);
    // Ledger and status: the unit's files are reviewed; editing one makes it stale.
    let s = JSON.parse(cli(['review', 'status', dir, '--format', 'json']).stdout);
    assert.equal(s.unitsDone, 1);
    assert.equal(s.stale.length, 0);
    appendFileSync(join(dir, target), '\n// edited\n');
    s = JSON.parse(cli(['review', 'status', dir, '--format', 'json']).stdout);
    assert.deepEqual(s.stale, [target]);
    r = cli(['review', 'plan', dir, '--stale-only', '--format', 'json']);
    const plan2 = JSON.parse(r.stdout);
    assert.equal(plan2.run, 2);
    const planned = plan2.units.flatMap((u) => u.files.map((f) => f.path));
    assert.ok(planned.includes(target));
    assert.ok(!u1.files.slice(1).some((f) => planned.includes(f.path)));
    assert.ok(plan2.units.every((u) => u.id.startsWith('r2-')));
    assert.ok(!existsSync(join(base, 'units', `${u1.id}.md`)));
  } finally {
    cleanup(dir);
  }
});

test('pyproject dependencies with extras are all read', async () => {
  await check({
    'pyproject.toml': '[project]\nname = "x"\ndependencies = [\n    "fastapi[standard]<1.0.0,>=0.114.2",\n    "pyjwt>=2.8.0,<3.0.0",\n    "sqlmodel",\n]\n\n[dependency-groups]\ndev = [\n    "pytest<9.0.0",\n]\n',
  }, (res) => {
    for (const n of ['fastapi', 'pyjwt', 'sqlmodel', 'pytest']) assert.ok(res._ctx.python.has(n), n);
  });
});

test('a scan with every new checker stays fast and error-free on the demo app', async () => {
  const { writeVulnerableApp } = await import('../skills/preflight/scripts/lib/demo.mjs');
  const dir = project({});
  try {
    writeVulnerableApp(dir);
    const res = await runScan(dir, {});
    assert.deepEqual(res.errors, []);
    assert.ok(res.durationMs < 5000);
  } finally {
    cleanup(dir);
  }
});
