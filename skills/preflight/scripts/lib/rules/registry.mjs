// Rule metadata registry and the finding factory every checker uses.
import { sha, truncate, lineWindow } from '../util.mjs';
import { view } from '../context.mjs';

export const CATEGORIES = {
  secrets: 'Secrets',
  exposure: 'Client exposure',
  database: 'Database access',
  auth: 'Auth & access control',
  payments: 'Payments & webhooks',
  ai: 'AI cost & abuse',
  injection: 'Injection',
  web: 'Web hardening',
  deps: 'Supply chain',
  ci: 'CI/CD',
  workspace: 'Agent & editor files',
  infra: 'Infrastructure',
  git: 'Repository hygiene',
  ready: 'Ship readiness',
  live: 'Live site',
};

/** id -> { id, category, severity, confidence, title, why, fix, cwe } */
export const RULES = new Map();

export function defineRules(list) {
  for (const r of list) {
    if (RULES.has(r.id)) throw new Error(`Duplicate rule id ${r.id}`);
    if (!CATEGORIES[r.category]) throw new Error(`Unknown category ${r.category} for ${r.id}`);
    RULES.set(r.id, { confidence: 'high', cwe: null, ...r });
  }
}

/**
 * Build a finding.
 * opts: { file, index, line, column, message, severity, confidence, snippet, matchKey, evidence }
 */
export function finding(ruleId, opts = {}) {
  const rule = RULES.get(ruleId);
  if (!rule) throw new Error(`Unknown rule ${ruleId}`);
  const f = opts.file || null;
  let line = opts.line ?? null;
  let column = opts.column ?? null;
  let snippet = opts.snippet ?? null;
  if (f && opts.index != null) {
    const v = view(f);
    if (v) {
      const p = v.pos(opts.index);
      line = p.line;
      column = p.column;
    }
  }
  if (f && line && snippet == null) {
    const v = view(f);
    if (v) snippet = truncate(lineWindow(v.line(line), column || 1), 160);
  }
  const path = f ? f.path : opts.path || null;
  const matchKey = opts.matchKey ?? (snippet ? snippet.replace(/\s+/g, ' ').trim() : opts.message || '');
  return {
    ruleId,
    category: rule.category,
    severity: opts.severity || rule.severity,
    confidence: opts.confidence || rule.confidence,
    title: opts.title || rule.title,
    message: opts.message || rule.why,
    fix: opts.fix || rule.fix,
    cwe: rule.cwe,
    file: path,
    line,
    column,
    snippet,
    evidence: opts.evidence || null,
    fingerprint: sha(`${ruleId}\0${path || ''}\0${matchKey}`),
  };
}

/** Iterate regex matches over a file view, skipping suppressed lines is done later. */
export function* matches(text, re) {
  const rx = re.global ? re : new RegExp(re.source, re.flags + 'g');
  rx.lastIndex = 0;
  let m;
  while ((m = rx.exec(text))) {
    yield m;
    if (m[0].length === 0) rx.lastIndex++;
  }
}
