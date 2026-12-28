// GitHub Actions, Dependabot, and the files that act when someone opens the project: agent settings and hooks, editor
// tasks, dev containers, MCP launch files, install scripts and instruction files. The reading is done in ../audit/.
import { defineRules, finding } from './registry.mjs';
import { view } from '../context.mjs';
import { WORKFLOW_CHECKS, DEPENDABOT_CHECKS, auditWorkflow, auditDependabot, isPipelineFile, isDependabotFile } from '../audit/workflow.mjs';
import { WORKSPACE_CHECKS, auditWorkspaceFile, auditLink, isWorkspaceFile } from '../audit/workspace.mjs';

// These existed before the workflow reader and keep their ids, so suppressions stay valid.
const KNOWN = { 'script-injection': 'ci/script-injection', 'untrusted-checkout': 'ci/pwn-request' };
// infra.mjs reports these once per file instead of once per line.
const ELSEWHERE = new Set(['unpinned-action', 'write-all']);
const CI = { ...WORKFLOW_CHECKS, ...DEPENDABOT_CHECKS };
const GUESS = new Set(['self-hosted-pr', 'agent-untrusted-prompt', 'agent-exfil-instruction', 'agent-hook', 'cache-in-release', 'no-permissions']);

const define = (checks, prefix, category) => defineRules(Object.entries(checks)
  .filter(([name]) => !KNOWN[name] && !ELSEWHERE.has(name))
  .map(([name, c]) => ({ id: `${prefix}/${name}`, category, severity: c.severity, confidence: GUESS.has(name) ? 'medium' : 'high', title: c.title, why: c.why, fix: c.fix, cwe: c.cwe })));
define(CI, 'ci', 'ci');
define(WORKSPACE_CHECKS, 'workspace', 'workspace');

/** The audit of a workflow, read once. Null when the file is not valid YAML and the line patterns have to do. */
export function workflowAudit(f) {
  if (f._workflow === undefined) f._workflow = auditWorkflow(f.path, view(f)?.raw || '');
  return f._workflow;
}

export function checkPipeline(ctx) {
  const out = [];
  const push = (f, r, id, checks) => out.push(finding(id, { file: f, line: r.line, severity: r.severity, message: `${r.detail} ${checks[r.check].why}` }));
  for (const f of ctx.files) {
    // Test fixtures hold bad examples on purpose. Everything else counts, also in folders that never ship.
    if (f.isTest || f.isBuilt) continue;
    const v = isPipelineFile(f.path) || isDependabotFile(f.path) || isWorkspaceFile(f.path) ? view(f) : null;
    if (!v) continue;
    if (isPipelineFile(f.path)) {
      for (const r of workflowAudit(f) || []) if (!ELSEWHERE.has(r.check)) push(f, r, KNOWN[r.check] || `ci/${r.check}`, CI);
    } else if (isDependabotFile(f.path)) {
      for (const r of auditDependabot(v.raw) || []) push(f, r, `ci/${r.check}`, CI);
    } else {
      for (const r of auditWorkspaceFile(f.path, v.raw)) push(f, r, `workspace/${r.check}`, WORKSPACE_CHECKS);
    }
  }
  for (const l of ctx.links || []) {
    const r = auditLink(l.path, l.target, l.resolved);
    if (r) out.push(finding(`workspace/${r.check}`, { path: l.path, line: 1, severity: r.severity, message: `${r.detail} ${WORKSPACE_CHECKS[r.check].why}`, snippet: '' }));
  }
  return out;
}
