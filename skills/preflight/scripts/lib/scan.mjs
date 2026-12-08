// Scan orchestration: collect files, build context, run checkers, suppress, score.
import { execFileSync } from 'node:child_process';
import { resolve } from 'node:path';
import { collectFiles, stagedFiles, changedFilesSince, GIT_SAFE } from './walk.mjs';
import { buildContext } from './context.mjs';
import { RULES } from './rules/registry.mjs';
import { checkSecrets } from './rules/secrets.mjs';
import { checkExposure } from './rules/exposure.mjs';
import { checkDatabase } from './rules/database.mjs';
import { checkAuth } from './rules/auth.mjs';
import { checkPayments } from './rules/payments.mjs';
import { checkAi } from './rules/ai.mjs';
import { checkInjection } from './rules/injection.mjs';
import { checkWeb } from './rules/web.mjs';
import { checkDeps, npmAudit, verifyRegistry, ADVISORY_SNAPSHOT } from './rules/deps.mjs';
import { checkInfra } from './rules/infra.mjs';
import { checkGit, scanHistory } from './rules/git.mjs';
import { checkReady } from './rules/ready.mjs';
import { checkHardening } from './rules/hardening.mjs';
import { loadConfig, applySuppressions, loadBaseline } from './suppress.mjs';
import { score } from './score.mjs';
import { buildChecklist, checklistSummary, compare, loadPrevious } from './checklist.mjs';
import { SEVERITY_RANK, sha } from './util.mjs';

export const VERSION = '1.1.1';

const CHECKERS = [
  ['secrets', checkSecrets],
  ['exposure', checkExposure],
  ['database', checkDatabase],
  ['auth', checkAuth],
  ['payments', checkPayments],
  ['ai', checkAi],
  ['injection', checkInjection],
  ['web', checkWeb],
  ['deps', checkDeps],
  ['infra', checkInfra],
  ['git', checkGit],
  ['ready', checkReady],
  ['hardening', checkHardening],
];

export async function runScan(rootArg, options = {}) {
  const started = Date.now();
  const root = resolve(rootArg || '.');
  const config = loadConfig(root, options.config);
  const ignore = [...config.ignore, ...(options.ignore || [])];
  const notes = [];

  if (options.fortKnox) {
    options.history = true;
    options.deps = true;
    options.verifyDeps = true;
  }

  const { files: allFiles, git, truncated } = collectFiles(root, { ignore });
  if (truncated) notes.push('Very large project: only the first 30,000 files were scanned.');

  // Narrow the target set for --staged / --diff while keeping full project context.
  let targets = null;
  if (options.staged) {
    if (!git.isRepo) throw new Error(git.ignoredByParent ? '--staged found no tracked files here: the repository is empty, or a parent repository ignores this folder.' : '--staged needs a git repository.');
    targets = new Set(stagedFiles(root));
  } else if (options.diff) {
    if (!git.isRepo) throw new Error(git.ignoredByParent ? '--diff found no tracked files here: the repository is empty, or a parent repository ignores this folder.' : '--diff needs a git repository.');
    targets = new Set(changedFilesSince(root, options.diff));
  }

  const ctx = buildContext(root, allFiles, git, options);
  if (targets) {
    ctx.files = allFiles.filter((f) => targets.has(f.path));
    if (options.staged) {
      // Scan what will actually be committed: the index, not the working tree.
      for (const f of ctx.files) {
        try {
          f._content = execFileSync('git', [...GIT_SAFE, '-C', root, 'show', '--no-textconv', `:${f.path}`], { encoding: 'utf8', maxBuffer: 8 * 1024 * 1024, stdio: ['ignore', 'pipe', 'ignore'] });
          f._view = undefined;
          if (f._content.includes('\0')) f._content = null;
        } catch {
          /* keep working-tree content */
        }
      }
    }
  }

  let findings = [];
  const errors = [];
  for (const [name, fn] of CHECKERS) {
    try {
      findings.push(...fn(ctx));
    } catch (e) {
      errors.push(`${name} checker failed: ${e.message}`);
      if (options.debug) console.error(e);
    }
  }
  if (targets) findings = findings.filter((f) => f.file && targets.has(f.file));

  // Network / slow checks (opt-in).
  if (options.history) {
    ctx._currentSecretHashes = new Set(findings.map((f) => f.secretKey).filter(Boolean));
    const h = await scanHistory(ctx, { maxCommits: options.maxCommits || 0 });
    findings.push(...h.findings);
    notes.push(...h.notes);
    ctx._historyRan = !h.failed;
    for (const f of findings) {
      const hit = f.secretKey && h.alsoInHistory?.get(f.secretKey);
      if (!hit) continue;
      f.inHistory = hit;
      f.message += ` It is also in git history (first committed in ${hit.commit}, ${hit.date}), so removing it from the code is not enough: rotate it.`;
    }
  }
  if (options.deps) {
    const a = await npmAudit(ctx);
    findings.push(...a.findings);
    notes.push(...a.notes);
    ctx._audit = { ran: a.ran, failed: a.failed };
    if (!ctx.lockfiles.length) notes.push('Dependency audit skipped: no lockfile found.');
  }
  if (options.verifyDeps) {
    const r = await verifyRegistry(ctx);
    findings.push(...r.findings);
    notes.push(...r.notes);
  }

  // A sensitive file in a served folder is reported once, as public, not also as a repository file.
  const publicPaths = new Set(findings.filter((f) => f.ruleId === 'exposure/public-sensitive-file').map((f) => f.file));
  if (publicPaths.size) findings = findings.filter((f) => !(f.ruleId === 'git/sensitive-file' && publicPaths.has(f.file)));

  // De-duplicate identical findings (same rule + location + fingerprint).
  const seen = new Set();
  findings = findings.filter((f) => {
    const k = `${f.fingerprint}:${f.line}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });

  const baselinePath = options.baseline ? resolve(options.baseline) : config.baseline ? resolve(root, config.baseline) : null;
  const baseline = options.updateBaseline ? null : loadBaseline(baselinePath);
  const { active, suppressed, baselined } = applySuppressions(ctx, findings, config, baseline);

  const minSev = options.minSeverity || 'low';
  const shown = active.filter((f) => SEVERITY_RANK[f.severity] >= SEVERITY_RANK[minSev]);
  shown.sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || a.category.localeCompare(b.category) || a.ruleId.localeCompare(b.ruleId) || String(a.file).localeCompare(String(b.file)) || (a.line || 0) - (b.line || 0));

  const snapshotAge = Math.floor((Date.now() - Date.parse(ADVISORY_SNAPSHOT)) / 86400000);
  if (!options.deps && snapshotAge > 30) notes.push(`Offline advisory data is ${snapshotAge} days old. Run with --deps for live vulnerability data.`);
  if (!git.isRepo) notes.push('Not a git repository: commit-related checks (tracked env files, history) were limited.');

  const s = score(active, { fortKnox: options.fortKnox });
  let comparison = null;
  if (options.compare) {
    const prev = loadPrevious(resolve(options.compare));
    comparison = compare(prev, active, [...suppressed, ...baselined]);
  }
  const checklist = buildChecklist(ctx, active, options, comparison);
  return {
    tool: 'preflight',
    version: VERSION,
    scannedAt: new Date().toISOString(),
    root,
    projectName: root.split(/[\\/]/).pop(),
    mode: options.fortKnox ? 'fort-knox' : options.staged ? 'staged' : options.diff ? `diff:${options.diff}` : 'full',
    stack: ctx.stack,
    git: { isRepo: git.isRepo },
    filesScanned: ctx.files.length,
    durationMs: Date.now() - started,
    score: s,
    findings: shown,
    checklist,
    checklistSummary: checklistSummary(checklist),
    compare: comparison,
    hiddenBelowMinSeverity: active.length - shown.length,
    suppressed,
    baselined,
    errors,
    notes,
    rulesCount: RULES.size,
    configPath: config._path || null,
    configFailOn: config.failOn || null,
    baselinePath,
    _ctx: ctx,
  };
}

export function exitCodeFor(result, failOn) {
  if (!failOn || failOn === 'none') return 0;
  return result.findings.some((f) => SEVERITY_RANK[f.severity] >= SEVERITY_RANK[failOn]) ? 1 : 0;
}

export { sha };
