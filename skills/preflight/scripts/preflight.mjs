#!/usr/bin/env node
// preflight: pre-launch security scanner for AI-built apps.
// Zero dependencies. Node 18+. https://github.com/aijacob/preflight
import { writeFileSync, existsSync, mkdirSync, mkdtempSync, chmodSync, readFileSync, realpathSync, statSync } from 'node:fs';
import { join, resolve, dirname } from 'node:path';
import { tmpdir } from 'node:os';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { runScan, exitCodeFor, VERSION } from './lib/scan.mjs';
import { RULES, CATEGORIES } from './lib/rules/registry.mjs';
import { pretty, json, markdown, sarif, html } from './lib/report/index.mjs';
import { badgeSvg, badgeMarkdown } from './lib/score.mjs';
import { writeBaseline } from './lib/suppress.mjs';
import { applyFixes } from './lib/fix.mjs';
import { SEVERITIES } from './lib/util.mjs';
import './lib/probe.mjs'; // registers live/* rules for `rules` and `explain`

const HELP = `
preflight ${VERSION}: pre-launch security scanner for AI-built apps

USAGE
  preflight [scan] [path] [options]     Scan a project (default: current directory)
  preflight probe <url> [--owner]       Check a deployed site (headers, bundles, exposed data)
  preflight rules [--format md|json]    List every rule
  preflight explain <rule-id>           Explain one rule and how to fix it
  preflight init [--ci] [--hook]        Add a config file, a GitHub Action and/or a git pre-commit hook
  preflight demo                        Scan a deliberately broken sample app

SCAN OPTIONS
  --fort-knox               Everything: git history, live npm audit, registry checks; fails on medium
  --history                 Scan the full git history for secrets
  --deps                    Live dependency audit (npm/pnpm/yarn audit, needs network)
  --verify-deps             Check every dependency exists on npm/PyPI and is not brand new (network)
  --staged                  Only files staged for commit (pre-commit hook mode)
  --diff <ref>              Only files changed since <ref> (e.g. origin/main)
  --fail-on <severity>      Exit 1 at or above: critical|high|medium|low|none (default: high)
  --min-severity <sev>      Hide findings below this severity (default: low)
  --format <fmt>            Primary output: pretty|json|md|sarif|html (default: pretty)
  --output <file>           Write the primary output to a file
  --json|--md|--sarif|--html <file>   Also write that format to a file (repeatable)
  --badge <file.svg>        Write a score badge
  --baseline <file>         Accept findings listed in this file (only new ones fail)
  --update-baseline         Write the current findings to the baseline file
  --config <file>           Config file (default: .preflightrc.json)
  --ignore <glob>           Skip paths (repeatable)
  --fix                     Apply safe fixes: .gitignore env patterns, untrack .env, create .env.example
  --compare <report.json>   Diff against an earlier --json report: fixed, still open, new
  --no-checklist            Hide the 27-point checklist in the terminal output
  --all                     Show every location (default: 5 per rule)
  --no-color, --quiet, --version, --help

PROBE OPTIONS
  --owner                   You own the site / are authorized: also test exposed files and
                            Supabase/Firebase data access (read-only, never prints row data)
  --tables a,b              Supabase tables to test when the schema is not listable
  --collections a,b         Firestore collections to test

EXAMPLES
  npx github:aijacob/preflight
  npx github:aijacob/preflight --fort-knox --html report.html
  npx github:aijacob/preflight probe https://myapp.com --owner
`;

function parseArgs(argv) {
  const opts = { formats: [], ignore: [], positional: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const [flag, inline] = a.includes('=') && a.startsWith('--') ? [a.slice(0, a.indexOf('=')), a.slice(a.indexOf('=') + 1)] : [a, null];
    const val = () => {
      if (inline != null) return inline;
      const next = argv[i + 1];
      if (next === undefined || next.startsWith('--')) throw usage(`${flag} needs a value`);
      i++;
      return next;
    };
    switch (flag) {
      case '-h': case '--help': opts.help = true; break;
      case '-v': case '--version': opts.version = true; break;
      case '--fort-knox': opts.fortKnox = true; break;
      case '--history': opts.history = true; break;
      case '--deps': opts.deps = true; break;
      case '--verify-deps': opts.verifyDeps = true; break;
      case '--staged': opts.staged = true; break;
      case '--diff': opts.diff = val(); break;
      case '--fail-on': opts.failOn = val(); break;
      case '--min-severity': opts.minSeverity = val(); break;
      case '--format': opts.format = val(); break;
      case '-o': case '--output': opts.output = val(); break;
      case '--json': opts.formats.push(['json', val()]); break;
      case '--md': case '--markdown': opts.formats.push(['md', val()]); break;
      case '--sarif': opts.formats.push(['sarif', val()]); break;
      case '--html': opts.formats.push(['html', val()]); break;
      case '--badge': opts.badge = val(); break;
      case '--baseline': opts.baseline = val(); break;
      case '--update-baseline': opts.updateBaseline = true; break;
      case '--config': opts.config = val(); break;
      case '--ignore': opts.ignore.push(val()); break;
      case '--fix': opts.fix = true; break;
      case '--compare': opts.compare = val(); break;
      case '--no-checklist': opts.noChecklist = true; break;
      case '--all': opts.all = true; break;
      case '--no-color': opts.noColor = true; break;
      case '-q': case '--quiet': opts.quiet = true; break;
      case '--debug': opts.debug = true; break;
      case '--max-commits': opts.maxCommits = parseInt(val(), 10); break;
      case '--owner': opts.owner = true; break;
      case '--tables': opts.tables = val().split(',').map((s) => s.trim()).filter(Boolean); break;
      case '--collections': opts.collections = val().split(',').map((s) => s.trim()).filter(Boolean); break;
      case '--ci': opts.ci = true; break;
      case '--hook': opts.hook = true; break;
      default:
        if (a.startsWith('-')) throw usage(`Unknown option ${a}`);
        opts.positional.push(a);
    }
  }
  if (opts.failOn && ![...SEVERITIES, 'none'].includes(opts.failOn)) throw usage(`--fail-on must be one of ${[...SEVERITIES, 'none'].join(', ')}`);
  if (opts.minSeverity && !SEVERITIES.includes(opts.minSeverity)) throw usage(`--min-severity must be one of ${SEVERITIES.join(', ')}`);
  if (opts.format && !['pretty', 'json', 'md', 'markdown', 'sarif', 'html'].includes(opts.format)) throw usage('--format must be pretty, json, md, sarif or html');
  return opts;
}

function usage(msg) {
  const e = new Error(msg);
  e.usage = true;
  return e;
}

const RENDER = { pretty: (r, o) => pretty(r, o), json, md: markdown, markdown, sarif, html };

/**
 * Write a report file, creating missing folders one level at a time (recursive mkdir can spin forever on
 * special filesystems such as /proc). Any failure is a clear one-line error, not a stack trace.
 */
function writeReport(path, content) {
  const abs = resolve(path);
  try {
    const missing = [];
    let dir = dirname(abs);
    while (!existsSync(dir)) {
      missing.unshift(dir);
      const up = dirname(dir);
      if (up === dir) break;
      dir = up;
    }
    for (const d of missing) mkdirSync(d);
    writeFileSync(abs, content);
  } catch (e) {
    throw new Error(`Could not write ${path}: ${e.code || e.message}`);
  }
}

function emit(result, opts) {
  const color = !opts.noColor && !process.env.NO_COLOR && process.stdout.isTTY && !opts.output;
  const fmt = opts.format || 'pretty';
  const text = RENDER[fmt](result, { color, all: opts.all, checklist: !opts.noChecklist });
  if (opts.output) {
    writeReport(opts.output, fmt === 'pretty' ? text.replace(/\x1b\[[0-9;]*m/g, '') : text);
    if (!opts.quiet) process.stderr.write(`preflight: wrote ${fmt} report to ${opts.output}\n`);
  } else if (!opts.quiet || fmt !== 'pretty') {
    process.stdout.write(text);
  }
  for (const [f, path] of opts.formats) {
    writeReport(path, RENDER[f](result, { color: false, all: true }));
    if (!opts.quiet) process.stderr.write(`preflight: wrote ${f} report to ${path}\n`);
  }
  if (opts.badge) {
    writeReport(opts.badge, badgeSvg(result.score));
    if (!opts.quiet) process.stderr.write(`preflight: wrote badge to ${opts.badge}\n  Markdown: ${badgeMarkdown(result.score)}\n`);
  }
  if (opts.quiet && fmt === 'pretty' && !opts.output) {
    const s = result.score;
    const c = result.checklistSummary;
    process.stdout.write(`preflight: ${s.value}/100 ${s.grade} (${s.counts.critical} critical, ${s.counts.high} high, ${s.counts.medium} medium, ${s.counts.low} low)${c ? ` · checklist ${c.pass}/27 pass, ${c.fail + c.action} to fix` : ''}\n`);
  }
}

async function cmdScan(opts) {
  const path = opts.positional[0] || '.';
  if (!existsSync(path)) throw usage(`Path not found: ${path}`);
  if (!statSync(path).isDirectory()) throw usage(`${path} is a file. Pass the project folder (for example \`preflight .\`).`);
  if (opts.compare && !existsSync(opts.compare)) throw usage(`--compare file not found: ${opts.compare}`);
  const result = await runScan(path, opts);
  if (opts.fix) {
    const actions = applyFixes(result);
    process.stderr.write(actions.length ? `preflight --fix:\n${actions.map((a) => `  - ${a}`).join('\n')}\n` : 'preflight --fix: nothing to fix automatically.\n');
  }
  if (opts.updateBaseline) {
    const file = opts.baseline || '.preflight-baseline.json';
    writeBaseline(resolve(path, file), result.findings, VERSION);
    process.stderr.write(`preflight: wrote ${result.findings.length} finding(s) to ${file}. They will not fail future runs.\n`);
  }
  emit(result, opts);
  const failOn = opts.failOn || result.configFailOn || (opts.fortKnox ? 'medium' : 'high');
  return exitCodeFor(result, failOn);
}

async function cmdProbe(opts) {
  const url = opts.positional[1];
  if (!url) throw usage('Usage: preflight probe <url> [--owner]');
  const { probe } = await import('./lib/probe.mjs');
  const result = await probe(url, { owner: !!opts.owner, tables: opts.tables || [], collections: opts.collections || [] });
  emit(result, opts);
  return exitCodeFor(result, opts.failOn || 'high');
}

function cmdRules(opts) {
  const list = [...RULES.values()].sort((a, b) => a.id.localeCompare(b.id));
  if (opts.format === 'json') {
    process.stdout.write(JSON.stringify(list.map((r) => Object.fromEntries(Object.entries(r).filter(([k]) => k !== 'rotate'))), null, 2) + '\n');
    return 0;
  }
  if (opts.format === 'md' || opts.format === 'markdown') {
    process.stdout.write(rulesMarkdown(list));
    return 0;
  }
  for (const cat of Object.keys(CATEGORIES)) {
    const rs = list.filter((r) => r.category === cat);
    if (!rs.length) continue;
    process.stdout.write(`\n${CATEGORIES[cat]} (${rs.length})\n`);
    for (const r of rs) process.stdout.write(`  ${r.severity.padEnd(8)} ${r.id.padEnd(44)} ${r.title}\n`);
  }
  process.stdout.write(`\n${list.length} rules. Run \`preflight explain <rule-id>\` for details.\n`);
  return 0;
}

export function rulesMarkdown(list) {
  const out = ['# preflight rules', '', `${list.length} rules across ${Object.keys(CATEGORIES).length} areas. Generated from the rule registry; do not edit by hand.`, ''];
  for (const cat of Object.keys(CATEGORIES)) {
    const rs = list.filter((r) => r.category === cat);
    if (!rs.length) continue;
    out.push(`## ${CATEGORIES[cat]}`, '');
    for (const r of rs) {
      out.push(`### ${r.id}`, '', `**${r.title}** · default severity: ${r.severity} · confidence: ${r.confidence}${r.cwe ? ` · ${r.cwe}` : ''}`, '', r.why, '', `**Fix:** ${r.fix}`, '');
    }
  }
  return out.join('\n');
}

function cmdExplain(opts) {
  const id = opts.positional[1];
  const r = RULES.get(id) || [...RULES.values()].find((x) => x.id.endsWith(`/${id}`));
  if (!r) throw usage(`Unknown rule "${id}". Run \`preflight rules\` to list them.`);
  process.stdout.write(`\n${r.id}  (${r.severity}, ${r.confidence} confidence${r.cwe ? `, ${r.cwe}` : ''})\n${r.title}\n\nWhy it matters\n  ${r.why}\n\nHow to fix\n  ${r.fix.split('\n').join('\n  ')}\n\nSuppress (with a reason)\n  // preflight-ignore ${r.id} -- <why this is safe>\n\n`);
  return 0;
}

/**
 * The Action reference for a generated workflow: this release's commit SHA with the version as a comment
 * (what preflight's own ci/unpinned-action rule asks for), or the version tag when GitHub can't be reached.
 */
function actionRef() {
  try {
    const out = execFileSync('git', ['ls-remote', 'https://github.com/aijacob/preflight.git', `refs/tags/v${VERSION}`], { encoding: 'utf8', timeout: 8000, stdio: ['ignore', 'pipe', 'ignore'] });
    const sha = (out.match(/^([0-9a-f]{40})\s/) || [])[1];
    if (sha) return `${sha} # v${VERSION}`;
  } catch {
    /* offline: fall back to the tag */
  }
  return `v${VERSION}`;
}

const WORKFLOW = `name: preflight
on:
  push:
    branches: [main]
  pull_request:
permissions:
  contents: read
  security-events: write
jobs:
  preflight:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: aijacob/preflight@__PREFLIGHT_REF__
        with:
          fail-on: high
`;

function cmdInit(opts) {
  const root = resolve(opts.positional[1] || '.');
  const done = [];
  const cfg = join(root, '.preflightrc.json');
  if (!existsSync(cfg)) {
    writeFileSync(cfg, JSON.stringify({ failOn: 'high', ignore: [], rules: {} }, null, 2) + '\n');
    done.push('Created .preflightrc.json');
  }
  if (opts.ci) {
    const wf = join(root, '.github', 'workflows', 'preflight.yml');
    if (!existsSync(wf)) {
      mkdirSync(dirname(wf), { recursive: true });
      writeFileSync(wf, WORKFLOW.replace('__PREFLIGHT_REF__', actionRef()));
      done.push('Created .github/workflows/preflight.yml');
    } else done.push('.github/workflows/preflight.yml already exists (left unchanged)');
  }
  if (opts.hook) {
    let hooksDir;
    try {
      hooksDir = execFileSync('git', ['-C', root, 'rev-parse', '--git-path', 'hooks'], { encoding: 'utf8' }).trim();
      if (!hooksDir.startsWith('/')) hooksDir = join(root, hooksDir);
    } catch {
      throw usage('Not a git repository: cannot install a pre-commit hook.');
    }
    const hook = join(hooksDir, 'pre-commit');
    const self = realpathSync(fileURLToPath(import.meta.url));
    // Pick a command that will still exist later: a project install, the GitHub package via npx, or this file.
    const cmd = self.startsWith(realpathSync(root) + '/node_modules/') ? 'npx --no-install preflight'
      : /[\\/]_npx[\\/]/.test(self) ? 'npx --yes github:aijacob/preflight'
        : `node "${self}"`;
    const block = [
      '# preflight: block commits that add secrets or high-risk issues',
      `${cmd} --staged --fail-on high --quiet`,
      'preflight_code=$?',
      `if [ "$preflight_code" -eq 1 ]; then echo "preflight blocked this commit. See details with: ${cmd.replace(/[\\"$`]/g, '\\$&')} --staged"; exit 1; fi`,
      'if [ "$preflight_code" -ne 0 ]; then echo "preflight could not run (exit $preflight_code); commit allowed."; fi',
    ].join('\n');
    if (existsSync(hook) && readFileSync(hook, 'utf8').includes('preflight')) done.push('pre-commit hook already runs preflight');
    else {
      const existing = existsSync(hook) ? readFileSync(hook, 'utf8') : '#!/bin/sh\n';
      mkdirSync(hooksDir, { recursive: true });
      writeFileSync(hook, `${existing.trimEnd()}\n${block}\n`);
      chmodSync(hook, 0o755);
      done.push(`Installed git pre-commit hook (${hook})`);
    }
  }
  process.stdout.write(done.map((d) => `preflight init: ${d}`).join('\n') + '\n');
  return 0;
}

async function cmdDemo(opts) {
  const { writeVulnerableApp } = await import('./lib/demo.mjs');
  const dir = mkdtempSync(join(tmpdir(), 'preflight-demo-'));
  writeVulnerableApp(dir);
  process.stderr.write(`preflight demo: generated a deliberately insecure app in ${dir}\n(all credentials in it are random fakes)\n`);
  opts.positional = [dir];
  await cmdScan({ ...opts, failOn: 'none' });
  return 0;
}

async function main() {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (e) {
    process.stderr.write(`preflight: ${e.message}\nRun \`preflight --help\` for usage.\n`);
    return 2;
  }
  if (opts.help) {
    process.stdout.write(HELP);
    return 0;
  }
  if (opts.version) {
    process.stdout.write(`${VERSION}\n`);
    return 0;
  }
  const cmd = opts.positional[0];
  try {
    if (cmd === 'probe') return await cmdProbe(opts);
    if (cmd === 'rules') return cmdRules(opts);
    if (cmd === 'explain') return cmdExplain(opts);
    if (cmd === 'init') return cmdInit(opts);
    if (cmd === 'demo') return await cmdDemo(opts);
    if (cmd === 'scan') opts.positional.shift();
    return await cmdScan(opts);
  } catch (e) {
    process.stderr.write(`preflight: ${e.message}\n`);
    if (opts.debug) process.stderr.write(`${e.stack}\n`);
    return 2;
  }
}

function isMain() {
  try {
    return realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}
if (isMain()) {
  // `preflight rules | head` closes the pipe early: that is not an error.
  for (const stream of [process.stdout, process.stderr]) {
    stream.on('error', (e) => {
      if (e.code === 'EPIPE') process.exit(process.exitCode || 0);
      throw e;
    });
  }
  main().then((code) => {
    process.exitCode = code;
  });
}
