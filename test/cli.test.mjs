import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync, existsSync, symlinkSync } from 'node:fs';
import { join } from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { project, cli, cleanup, tmp, samples, GUARD, scan, ids } from './helpers.mjs';
import { writeVulnerableApp, writeCleanApp } from '../skills/preflight/scripts/lib/demo.mjs';

test('vulnerable demo app: broad coverage, F grade, exit 1', async () => {
  const dir = tmp();
  writeVulnerableApp(dir);
  const res = await scan(dir);
  const expected = ['secrets/stripe-live-secret', 'secrets/openai-key', 'secrets/supabase-service-role', 'secrets/private-key', 'secrets/database-url', 'secrets/hardcoded-fallback', 'exposure/public-env-secret', 'exposure/env-file-committed', 'exposure/env-file-unignored', 'exposure/gitignore-missing-env', 'exposure/client-imports-server-module', 'database/rls-disabled', 'database/policy-allows-anyone', 'database/policy-any-authenticated', 'database/definer-rpc-writes', 'database/firebase-test-mode', 'auth/unprotected-mutation', 'auth/client-supplied-identity', 'auth/mass-assignment', 'auth/admin-unprotected', 'auth/jwt-decode-unverified', 'auth/insecure-random', 'payments/stripe-webhook-unverified', 'payments/client-controlled-price', 'ai/no-rate-limit', 'ai/model-from-client', 'ai/prompt-injection-system', 'injection/sql', 'injection/path-traversal', 'injection/open-redirect', 'injection/xss', 'web/public-source-maps', 'web/image-proxy-wildcard', 'deps/vulnerable-next', 'infra/dockerfile-secret', 'infra/docker-copies-env', 'ci/script-injection', 'git/sensitive-file', 'ready/env-dump', 'ready/debug-endpoint'];
  const got = ids(res);
  const missing = expected.filter((id) => !got.has(id));
  assert.deepEqual(missing, []);
  assert.equal(res.score.grade, 'F');
  const r = cli([dir, '--quiet']);
  assert.equal(r.status, 1);
  assert.match(r.stdout, /preflight: 0\/100 F/);
  cleanup(dir);
});

test('clean app: zero findings, exit 0, 100/100', async () => {
  const dir = tmp();
  writeCleanApp(dir);
  const res = await scan(dir);
  assert.deepEqual(res.findings.map((f) => `${f.ruleId} ${f.file}:${f.line}`), []);
  assert.equal(res.score.value, 100);
  assert.equal(cli([dir, '--quiet']).status, 0);
  cleanup(dir);
});

test('json, sarif, md, html outputs are valid and never contain raw secrets', () => {
  const dir = tmp();
  const s = writeVulnerableApp(dir);
  const out = tmp();
  const r = cli([dir, '--format', 'json', '--sarif', join(out, 'r.sarif'), '--md', join(out, 'r.md'), '--html', join(out, 'r.html'), '--badge', join(out, 'b.svg'), '--fail-on', 'none']);
  assert.equal(r.status, 0, r.stderr);
  const j = JSON.parse(r.stdout);
  assert.ok(j.findings.length > 30);
  assert.ok(j.score.value <= 39);
  const sarif = JSON.parse(readFileSync(join(out, 'r.sarif'), 'utf8'));
  assert.equal(sarif.version, '2.1.0');
  const run = sarif.runs[0];
  assert.ok(run.results.every((x) => run.tool.driver.rules[x.ruleIndex].id === x.ruleId));
  assert.ok(run.results.every((x) => x.locations[0].physicalLocation.region.startLine >= 1));
  assert.ok(run.tool.driver.rules.every((x) => x.properties['security-severity']));
  const all = [r.stdout, readFileSync(join(out, 'r.sarif'), 'utf8'), readFileSync(join(out, 'r.md'), 'utf8'), readFileSync(join(out, 'r.html'), 'utf8')].join('\n');
  for (const secret of [s.stripeLive, s.openai, s.serviceRole, s.dbPassword]) assert.ok(!all.includes(secret), 'raw secret leaked into a report');
  assert.match(readFileSync(join(out, 'b.svg'), 'utf8'), /^<svg[\s\S]*preflight/);
  assert.match(readFileSync(join(out, 'r.html'), 'utf8'), /<!doctype html>/);
  cleanup(dir);
  cleanup(out);
});

test('--fail-on thresholds and usage errors', () => {
  const dir = project({ 'src/a.ts': "const db = 'x';\nconsole.log(localStorage.setItem('token', t));\n" });
  assert.equal(cli([dir, '--fail-on', 'high']).status, 0);
  assert.equal(cli([dir, '--fail-on', 'medium']).status, 1);
  assert.equal(cli([dir, '--fail-on', 'bogus']).status, 2);
  assert.equal(cli([dir, '--nope']).status, 2);
  assert.equal(cli(['/definitely/not/here']).status, 2);
  cleanup(dir);
});

test('inline suppressions (same line, next line, wrong rule) and config overrides', async () => {
  const dir = project({
    'src/a.ts': [
      "localStorage.setItem('token', t); // preflight-ignore auth/token-in-localstorage -- demo only",
      '// preflight-ignore-next-line auth',
      "localStorage.setItem('jwt', t);",
      "localStorage.setItem('session', t); // preflight-ignore injection/xss",
    ].join('\n'),
    '.preflightrc.json': JSON.stringify({ rules: { 'web/*': 'off', 'auth/insecure-random': 'low' } }),
    'src/b.ts': "const resetToken = Math.random();\n",
  });
  const res = await scan(dir);
  const ls = res.findings.filter((f) => f.ruleId === 'auth/token-in-localstorage');
  assert.deepEqual(ls.map((f) => f.line), [4]);
  assert.equal(res.suppressed.filter((f) => f.suppressedBy === 'inline').length, 2);
  assert.equal(res.findings.find((f) => f.ruleId === 'auth/insecure-random').severity, 'low');
  cleanup(dir);
});

test('config failOn is respected and --fail-on overrides it', () => {
  const dir = project({ 'src/a.ts': "localStorage.setItem('token', t);\n", '.preflightrc.json': JSON.stringify({ failOn: 'medium' }) });
  assert.equal(cli([dir, '--quiet']).status, 1);
  assert.equal(cli([dir, '--quiet', '--fail-on', 'high']).status, 0);
  writeFileSync(join(dir, '.preflightrc.json'), JSON.stringify({ failOn: 'loud' }));
  assert.equal(cli([dir, '--quiet']).status, 2);
  cleanup(dir);
});

test('baseline: accepted findings do not fail, new ones do', () => {
  const dir = project({ 'src/a.ts': "localStorage.setItem('token', t);\n" });
  assert.equal(cli([dir, '--fail-on', 'medium', '--update-baseline', '--quiet']).status, 1);
  assert.ok(existsSync(join(dir, '.preflight-baseline.json')));
  assert.equal(cli([dir, '--fail-on', 'medium', '--baseline', join(dir, '.preflight-baseline.json'), '--quiet']).status, 0);
  writeFileSync(join(dir, 'src/b.ts'), "localStorage.setItem('refresh_token', t);\n");
  assert.equal(cli([dir, '--fail-on', 'medium', '--baseline', join(dir, '.preflight-baseline.json'), '--quiet']).status, 1);
  cleanup(dir);
});

test('--fix: gitignore, untrack committed .env, create .env.example', () => {
  const dir = project({ '.env': 'API_SECRET=abc123def456ghi789\nDEBUG=1\n', 'index.js': 'process.env.API_SECRET;\n' }, { git: true });
  const r = cli([dir, '--fix', '--fail-on', 'none', '--quiet']);
  assert.equal(r.status, 0);
  assert.match(readFileSync(join(dir, '.gitignore'), 'utf8'), /^\.env$/m);
  assert.equal(readFileSync(join(dir, '.env.example'), 'utf8').includes('abc123'), false);
  assert.match(readFileSync(join(dir, '.env.example'), 'utf8'), /API_SECRET=\n/);
  const tracked = execFileSync('git', ['ls-files'], { cwd: dir, encoding: 'utf8' });
  assert.ok(!/^\.env$/m.test(tracked));
  assert.ok(existsSync(join(dir, '.env')), 'file stays on disk');
  cleanup(dir);
});

test('--staged scans the index, not the working tree', () => {
  const s = samples();
  const dir = project({ 'README.md': 'hi\n', '.gitignore': '.env*\n' }, { git: true });
  writeFileSync(join(dir, 'config.js'), `module.exports = '${s['github-token']}';\n`);
  execFileSync('git', ['add', 'config.js'], { cwd: dir });
  writeFileSync(join(dir, 'config.js'), 'module.exports = process.env.GH;\n'); // fixed in working tree but NOT staged
  const r = cli([dir, '--staged', '--format', 'json', '--fail-on', 'high']);
  assert.equal(r.status, 1);
  assert.ok(JSON.parse(r.stdout).findings.some((f) => f.ruleId === 'secrets/github-token'));
  execFileSync('git', ['add', 'config.js'], { cwd: dir });
  assert.equal(cli([dir, '--staged', '--quiet']).status, 0);
  cleanup(dir);
});

test('--history finds secrets removed from current code', () => {
  const s = samples();
  const dir = project({ 'a.js': `const k = '${s['openai-key']}';\n` }, { git: true });
  writeFileSync(join(dir, 'a.js'), 'const k = process.env.OPENAI_API_KEY;\n');
  execFileSync('git', ['commit', '-qam', 'remove key', '--no-verify'], { cwd: dir });
  const r = cli([dir, '--history', '--format', 'json', '--fail-on', 'none']);
  const j = JSON.parse(r.stdout);
  const h = j.findings.filter((f) => f.ruleId === 'git/secret-in-history');
  assert.equal(h.length, 1);
  assert.match(h[0].message, /later removed/);
  assert.ok(!r.stdout.includes(s['openai-key']));
  cleanup(dir);
});

test('--diff limits findings to changed files', () => {
  const dir = project({ 'old.ts': "localStorage.setItem('token', t);\n" }, { git: true });
  writeFileSync(join(dir, 'new.ts'), "localStorage.setItem('jwt', t);\n");
  const j = JSON.parse(cli([dir, '--diff', 'HEAD', '--format', 'json', '--fail-on', 'none']).stdout);
  assert.deepEqual([...new Set(j.findings.map((f) => f.file))], ['new.ts']);
  cleanup(dir);
});

test('rules / explain / init commands', () => {
  const r = cli(['rules', '--format', 'json']);
  const rules = JSON.parse(r.stdout);
  assert.ok(rules.length > 150);
  assert.equal(new Set(rules.map((x) => x.id)).size, rules.length);
  assert.ok(rules.every((x) => x.title && x.why && x.fix && x.severity && x.category));
  assert.match(cli(['explain', 'database/rls-disabled']).stdout, /Row Level Security/);
  assert.equal(cli(['explain', 'nope/nope']).status, 2);
  const dir = project({ 'a.txt': 'x' }, { git: true });
  assert.equal(cli(['init', dir, '--ci', '--hook']).status, 0);
  assert.ok(existsSync(join(dir, '.preflightrc.json')));
  assert.ok(existsSync(join(dir, '.github/workflows/preflight.yml')));
  assert.match(readFileSync(join(dir, '.git/hooks/pre-commit'), 'utf8'), /--staged/);
  cleanup(dir);
});

test('pre-commit hook blocks a commit with a secret', () => {
  const s = samples();
  const dir = project({ 'a.txt': 'x', '.gitignore': '.env*\n' }, { git: true });
  cli(['init', dir, '--hook']);
  writeFileSync(join(dir, 'k.js'), `const k = '${s['anthropic-key']}';\n`);
  execFileSync('git', ['add', 'k.js'], { cwd: dir });
  const r = spawnSync('git', ['commit', '-qm', 'add key'], { cwd: dir, encoding: 'utf8' });
  assert.notEqual(r.status, 0, 'commit must be blocked');
  cleanup(dir);
});

test('guard hook: blocks secrets in code, allows gitignored env files, blocks public env secrets', () => {
  const s = samples();
  const dir = project({ '.gitignore': '.env*\n', 'a.txt': 'x' }, { git: true });
  const run = (payload) => spawnSync(process.execPath, [GUARD], { input: JSON.stringify({ cwd: dir, ...payload }), encoding: 'utf8' });
  let r = run({ tool_name: 'Write', tool_input: { file_path: join(dir, 'src/stripe.ts'), content: `new Stripe('${s['stripe-live-secret']}')` } });
  assert.equal(r.status, 2);
  assert.match(r.stderr, /Stripe/);
  assert.ok(!r.stderr.includes(s['stripe-live-secret']));
  r = run({ tool_name: 'Write', tool_input: { file_path: join(dir, '.env.local'), content: `STRIPE_SECRET_KEY=${s['stripe-live-secret']}\n` } });
  assert.equal(r.status, 0, r.stderr);
  r = run({ tool_name: 'Edit', tool_input: { file_path: join(dir, '.env.local'), old_string: 'x', new_string: `NEXT_PUBLIC_OPENAI_API_KEY=${s['openai-key']}` } });
  assert.equal(r.status, 2);
  r = run({ tool_name: 'Write', tool_input: { file_path: join(dir, '.env.example'), content: `OPENAI_API_KEY=${s['openai-key']}\n` } });
  assert.equal(r.status, 2);
  r = run({ tool_name: 'Write', tool_input: { file_path: join(dir, 'src/ok.ts'), content: 'const k = process.env.OPENAI_API_KEY;' } });
  assert.equal(r.status, 0);
  r = run({ tool_name: 'Write', tool_input: { file_path: join(dir, 'src/ok.ts'), content: `const k = '${s['openai-key']}'; // preflight-ignore` } });
  assert.equal(r.status, 0);
  r = run({ tool_name: 'Bash', tool_input: { command: 'git add .env.local' } });
  assert.equal(r.status, 2);
  r = run({ tool_name: 'Bash', tool_input: { command: 'git add .env.example src/' } });
  assert.equal(r.status, 0);
  writeFileSync(join(dir, 'k.js'), `export const k = '${s['github-token']}';\n`);
  execFileSync('git', ['add', 'k.js'], { cwd: dir });
  r = run({ tool_name: 'Bash', tool_input: { command: 'git commit -m "wip"' } });
  assert.equal(r.status, 2);
  assert.equal(spawnSync(process.execPath, [GUARD], { input: 'not json', encoding: 'utf8' }).status, 0, 'never crashes');
  assert.equal(spawnSync(process.execPath, [GUARD], { input: JSON.stringify({ tool_name: 'Write', tool_input: { file_path: 'x.ts', content: `'${s['github-token']}'` } }), encoding: 'utf8', env: { ...process.env, PREFLIGHT_GUARD: 'off' } }).status, 0);
  cleanup(dir);
});

test('non-git folders still scan (with a note)', async () => {
  const s = samples();
  const dir = project({ 'src/a.ts': `const k = '${s['sendgrid-key']}';\n`, '.env': `SENDGRID_API_KEY=${s['sendgrid-key']}\n` });
  const res = await scan(dir);
  assert.ok(res.findings.some((f) => f.ruleId === 'secrets/sendgrid-key' && f.file === 'src/a.ts'));
  assert.ok(!res.findings.some((f) => f.file === '.env' && f.ruleId === 'secrets/sendgrid-key'), 'env files are the right place in a non-git folder');
  assert.ok(res.notes.some((n) => /Not a git repository/.test(n)));
  cleanup(dir);
});

test('symlinks are never followed, so files outside the project stay out of reports', async () => {
  const outside = tmp();
  writeFileSync(join(outside, 'creds.env'), `STRIPE_SECRET_KEY=${samples()['stripe-live-secret']}\n`);
  const dir = project({ 'src/a.ts': 'export const a = 1;\n' });
  symlinkSync(join(outside, 'creds.env'), join(dir, 'leak.ts'));
  symlinkSync(join(outside, 'creds.env'), join(dir, '.env'));
  execFileSync('git', ['init', '-q'], { cwd: dir });
  execFileSync('git', ['add', '-A'], { cwd: dir });
  const res = await scan(dir);
  // The links themselves are named, because they lead out of the repository. What they point to is never read.
  assert.deepEqual([...new Set(res.findings.filter((f) => f.file === 'leak.ts' || f.file === '.env').map((f) => f.ruleId))], ['workspace/link-to-agent-config']);
  assert.ok(!JSON.stringify(res.findings).includes('sk_live'));
  cleanup(dir);
  cleanup(outside);
});

test('hostile input stays fast: long words, dotted chains and huge lines', async () => {
  const big = 600_000;
  const dir = project({
    'src/word.ts': 'a'.repeat(big),
    'src/dots.ts': 'a.'.repeat(big / 2),
    'app.py': 'a'.repeat(big),
    'server.php': 'a.'.repeat(big / 2),
    'package.json': JSON.stringify({ name: 'x', dependencies: { next: '14.0.0', openai: '4.0.0' } }),
  });
  const t = Date.now();
  await scan(dir);
  assert.ok(Date.now() - t < 8000, `scan took ${Date.now() - t}ms`);
  cleanup(dir);
});

test('probe rejects non-http schemes and invalid URLs with a clear message', () => {
  const r1 = cli(['probe', 'ftp://example.com']);
  assert.equal(r1.status, 2);
  assert.match(r1.stderr, /only supports http/);
  const r2 = cli(['probe', 'http://[::1']);
  assert.equal(r2.status, 2);
  assert.match(r2.stderr, /Not a valid URL/);
});

test('output piped into a command that exits early does not crash', () => {
  const r = spawnSync('sh', ['-c', `node "${join(process.cwd(), 'skills/preflight/scripts/preflight.mjs')}" rules | head -1`], { encoding: 'utf8' });
  assert.equal(r.status, 0);
  assert.doesNotMatch(r.stderr, /EPIPE|Error/);
});

test('no checker ever throws on the demo apps', async () => {
  for (const write of [writeVulnerableApp, writeCleanApp]) {
    const dir = tmp();
    write(dir);
    const res = await scan(dir);
    assert.deepEqual(res.errors || [], [], `checker errors: ${JSON.stringify(res.errors)}`);
    cleanup(dir);
  }
});
