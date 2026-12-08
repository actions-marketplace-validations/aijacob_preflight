import { test } from 'node:test';
import assert from 'node:assert/strict';
import { writeFileSync, readFileSync, rmSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { tmp, scan, cli, cleanup } from './helpers.mjs';
import { writeVulnerableApp, writeCleanApp } from '../skills/preflight/scripts/lib/demo.mjs';
import { RULES } from '../skills/preflight/scripts/lib/rules/registry.mjs';
import { CHECKLIST } from '../skills/preflight/scripts/lib/checklist.mjs';
import '../skills/preflight/scripts/lib/probe.mjs';

const status = (res, n) => res.checklist.find((i) => i.n === n).status;

test('every rule maps explicitly to a checklist item, and there are exactly 27 items', () => {
  assert.equal(CHECKLIST.length, 27);
  assert.deepEqual(CHECKLIST.map((i) => i.n), Array.from({ length: 27 }, (_, i) => i + 1));
  const m = (p, id) => (p.endsWith('*') ? id.startsWith(p.slice(0, -1)) : p === id);
  const unmapped = [...RULES.keys()].filter((id) => !CHECKLIST.some((it) => it.rules.some((p) => m(p, id))));
  assert.deepEqual(unmapped, []);
});

test('vulnerable app: failing items, leaked keys need action, history not run', async () => {
  const dir = tmp();
  writeVulnerableApp(dir);
  const res = await scan(dir);
  for (const n of [1, 2, 3, 6, 7, 9, 10, 11, 12, 19, 20, 21, 23]) assert.equal(status(res, n), 'fail', `item ${n}`);
  assert.equal(status(res, 25), 'action');
  assert.equal(status(res, 24), 'not-run');
  assert.equal(status(res, 27), 'manual');
  const withHistory = await scan(dir, { history: true });
  assert.notEqual(status(withHistory, 24), 'not-run');
  cleanup(dir);
});

test('clean app: nothing to fix, items without matching code are n/a, managed auth passes', async () => {
  const dir = tmp();
  writeCleanApp(dir);
  const res = await scan(dir);
  assert.deepEqual(res.checklist.filter((i) => ['fail', 'warn', 'action'].includes(i.status)).map((i) => i.n), []);
  assert.equal(status(res, 18), 'n/a');
  assert.equal(status(res, 5), 'pass');
  assert.equal(status(res, 21), 'partial');
  assert.match(res.checklist.find((i) => i.n === 6).note, /zod/);
  cleanup(dir);
});

test('--compare reports fixed, still open and new findings', async () => {
  const dir = tmp();
  writeVulnerableApp(dir);
  const out = tmp();
  const before = join(out, 'before.json');
  assert.equal(cli([dir, '--json', before, '--fail-on', 'none', '--quiet']).status, 0);
  // Fix one thing (the XSS), introduce one new problem.
  const xssFile = JSON.parse(readFileSync(before, 'utf8')).findings.find((f) => f.ruleId === 'injection/xss').file;
  writeFileSync(join(dir, xssFile), 'export default function Comment({ text }: { text: string }) {\n  return <p>{text}</p>;\n}\n');
  mkdirSync(join(dir, 'src/app/api/upload'), { recursive: true });
  writeFileSync(join(dir, 'src/app/api/upload/route.ts'), "export async function POST(req: Request) {\n  const form = await req.formData();\n  const file = form.get('file') as File;\n  await writeFile('/tmp/' + file.name, Buffer.from(await file.arrayBuffer()));\n  return Response.json({ ok: true });\n}\n");
  const res = await scan(dir, { compare: before });
  assert.ok(res.compare.fixed.some((f) => f.ruleId === 'injection/xss'));
  assert.ok(res.compare.new.some((f) => f.ruleId === 'web/upload-no-type-check'));
  assert.ok(res.compare.open.length > 20);
  assert.equal(status(res, 27), 'fail');
  assert.equal(res.checklist.find((i) => i.n === 7).fixed, 1);
  const r = cli([dir, '--compare', before, '--no-color', '--fail-on', 'none']);
  assert.match(r.stdout, /Since the last scan.*[1-9]\d* fixed/);
  assert.match(r.stdout, /\(new\)/);
  assert.equal(cli([dir, '--compare', join(out, 'missing.json')]).status, 2);
  cleanup(dir);
  rmSync(out, { recursive: true, force: true });
});

test('checklist appears in json, markdown and html, and can be hidden in the terminal', () => {
  const dir = tmp();
  writeVulnerableApp(dir);
  const out = tmp();
  const r = cli([dir, '--format', 'json', '--md', join(out, 'r.md'), '--html', join(out, 'r.html'), '--fail-on', 'none']);
  const j = JSON.parse(r.stdout);
  assert.equal(j.checklist.length, 27);
  assert.ok(j.checklistSummary.fail > 5);
  assert.match(readFileSync(join(out, 'r.md'), 'utf8'), /## 27-point checklist[\s\S]*\| 25 \| Revoke leaked keys \| Act now \|/);
  assert.match(readFileSync(join(out, 'r.html'), 'utf8'), /class="checklist"[\s\S]*Expiring reset links/);
  assert.doesNotMatch(cli([dir, '--no-checklist', '--no-color', '--fail-on', 'none']).stdout, /27-point checklist/);
  assert.match(cli([dir, '--quiet', '--fail-on', 'none']).stdout, /checklist \d+\/27 pass/);
  cleanup(dir);
  rmSync(out, { recursive: true, force: true });
});
