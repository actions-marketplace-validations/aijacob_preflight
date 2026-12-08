import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { execFileSync } from 'node:child_process';
import { ROOT, project, cli, cleanup, tmp } from './helpers.mjs';
import { RULES } from '../skills/preflight/scripts/lib/rules/registry.mjs';
import '../skills/preflight/scripts/lib/scan.mjs';
import '../skills/preflight/scripts/lib/probe.mjs';

const read = (p) => readFileSync(join(ROOT, p), 'utf8');

test('SKILL.md frontmatter is valid for Claude and Agent Skills installers', () => {
  const md = read('skills/preflight/SKILL.md');
  const fm = md.match(/^---\n([\s\S]*?)\n---\n/);
  assert.ok(fm, 'frontmatter block');
  const name = fm[1].match(/^name:\s*(.+)$/m)[1].trim();
  const desc = fm[1].match(/^description:\s*(.+)$/m)[1].trim();
  assert.equal(name, 'preflight');
  assert.match(name, /^[a-z0-9-]{1,64}$/);
  assert.ok(desc.length > 50 && desc.length <= 1024, `description length ${desc.length}`);
  assert.ok(!/[<>]/.test(desc));
  for (const ref of md.match(/references\/[\w.-]+\.md/g)) assert.ok(existsSync(join(ROOT, 'skills/preflight', ref)), ref);
  assert.ok(md.split('\n').length < 500, 'keep SKILL.md lean');
});

test('plugin, marketplace and hooks manifests are well-formed', () => {
  const plugin = JSON.parse(read('.claude-plugin/plugin.json'));
  const market = JSON.parse(read('.claude-plugin/marketplace.json'));
  const hooks = JSON.parse(read('hooks/hooks.json'));
  const pkg = JSON.parse(read('package.json'));
  assert.equal(plugin.name, 'preflight');
  assert.equal(plugin.version, pkg.version);
  assert.equal(plugin.author.name, 'Athul Iyju Jacob');
  assert.match(market.name, /^[a-z0-9][a-z0-9._-]*$/);
  assert.equal(market.owner.name, 'Athul Iyju Jacob');
  assert.equal(market.plugins[0].source, './');
  const cmd = hooks.hooks.PreToolUse[0].hooks[0].command;
  assert.match(cmd, /\$\{CLAUDE_PLUGIN_ROOT\}\/skills\/preflight\/scripts\/guard\.mjs/);
  assert.ok(existsSync(join(ROOT, 'skills/preflight/scripts/guard.mjs')));
  assert.ok(existsSync(join(ROOT, pkg.bin.preflight)));
  assert.match(read(pkg.bin.preflight), /^#!\/usr\/bin\/env node/);
});

test('every rule is complete and ids are stable-looking', () => {
  for (const r of RULES.values()) {
    assert.match(r.id, /^[a-z]+\/[a-z0-9-]+$/, r.id);
    for (const k of ['title', 'why', 'fix', 'severity', 'confidence', 'category']) assert.ok(r[k], `${r.id} missing ${k}`);
  }
});

function walk(dir, out = []) {
  for (const e of readdirSync(dir)) {
    if (['node_modules', '.git'].includes(e)) continue;
    const p = join(dir, e);
    if (statSync(p).isDirectory()) walk(p, out);
    else if (/\.(md|mjs|json|yml|yaml)$/.test(e)) out.push(p);
  }
  return out;
}

test('no em dashes anywhere in docs, messages or code', () => {
  const offenders = walk(ROOT).filter((p) => readFileSync(p, 'utf8').includes(String.fromCharCode(0x2014)));
  assert.deepEqual(offenders.map((p) => p.slice(ROOT.length + 1)), []);
});

test('generated docs are up to date', () => {
  execFileSync(process.execPath, [join(ROOT, 'scripts/gen-docs.mjs'), '--check'], { stdio: 'pipe' });
});

test('a hostile .git/config cannot run commands through preflight', () => {
  const dir = project({ 'a.txt': 'x\n' }, { git: true });
  const marker = join(tmp(), 'pwned');
  execFileSync('git', ['config', 'core.fsmonitor', `touch ${marker}; echo`], { cwd: dir });
  execFileSync('git', ['config', 'core.hooksPath', '/nonexistent'], { cwd: dir });
  cli([dir, '--quiet', '--history']);
  cli([dir, '--quiet', '--staged']);
  assert.ok(!existsSync(marker), 'fsmonitor command was executed');
  cleanup(dir);
});

test('the repository scans itself clean', () => {
  const r = cli([ROOT, '--format', 'json', '--fail-on', 'low']);
  const j = JSON.parse(r.stdout);
  assert.deepEqual(j.findings.map((f) => `${f.ruleId} ${f.file}:${f.line}`), []);
  assert.equal(r.status, 0);
});
