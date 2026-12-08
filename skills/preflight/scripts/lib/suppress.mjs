// Config files, inline suppressions and baselines.
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { view } from './context.mjs';
import { SEVERITIES } from './util.mjs';

export const CONFIG_FILES = ['.preflightrc.json', '.preflightrc', 'preflight.config.json'];

export function loadConfig(root, explicit) {
  const candidates = explicit ? [explicit] : CONFIG_FILES.map((c) => join(root, c));
  for (const p of candidates) {
    if (!existsSync(p)) continue;
    try {
      const cfg = JSON.parse(readFileSync(p, 'utf8'));
      return { ...normalize(cfg), _path: p };
    } catch (e) {
      throw new Error(`Could not parse ${p}: ${e.message}`);
    }
  }
  const pkg = join(root, 'package.json');
  if (existsSync(pkg)) {
    try {
      const j = JSON.parse(readFileSync(pkg, 'utf8'));
      if (j.preflight && typeof j.preflight === 'object') return { ...normalize(j.preflight), _path: `${pkg}#preflight` };
    } catch {
      /* ignore */
    }
  }
  return normalize({});
}

function normalize(cfg) {
  const rules = {};
  for (const [k, v] of Object.entries(cfg.rules || {})) {
    if (v === 'off' || v === false || SEVERITIES.includes(v)) rules[k] = v;
    else throw new Error(`Invalid value for rule "${k}" in config: use "off" or one of ${SEVERITIES.join(', ')}.`);
  }
  return {
    ignore: Array.isArray(cfg.ignore) ? cfg.ignore : [],
    rules,
    failOn: cfg.failOn == null ? null : validFailOn(cfg.failOn),
    ignoreFindings: new Set(cfg.ignoreFindings || []),
    baseline: cfg.baseline || null,
  };
}

function validFailOn(v) {
  if ([...SEVERITIES, 'none'].includes(v)) return v;
  throw new Error(`Invalid failOn "${v}" in config: use one of ${[...SEVERITIES, 'none'].join(', ')}.`);
}

function ruleSetting(rules, ruleId) {
  if (ruleId in rules) return rules[ruleId];
  const cat = ruleId.split('/')[0];
  if (`${cat}/*` in rules) return rules[`${cat}/*`];
  if (cat in rules) return rules[cat];
  return undefined;
}

const INLINE = /preflight-ignore(-next-line)?(?:[:\s]+([\w/*.,-]+(?:\s*,\s*[\w/*.-]+)*))?/;

function inlineMatch(text, ruleId) {
  const m = text.match(INLINE);
  if (!m) return null;
  const ids = (m[2] || '').split(',').map((s) => s.trim()).filter(Boolean).filter((s) => s.includes('/') || /^[a-z]+$/.test(s));
  if (!ids.length) return { nextLine: !!m[1] };
  const cat = ruleId.split('/')[0];
  const ok = ids.some((id) => id === ruleId || id === `${cat}/*` || id === cat || id === '*');
  return ok ? { nextLine: !!m[1] } : null;
}

// Line numbers that carry a preflight-ignore comment, found once per file (not once per finding).
function ignoreLines(v) {
  if (v._ignoreLines) return v._ignoreLines;
  const set = new Set();
  let i = v.raw.indexOf('preflight-ignore');
  while (i !== -1) {
    set.add(v.pos(i).line);
    i = v.raw.indexOf('preflight-ignore', i + 16);
  }
  v._ignoreLines = set;
  return set;
}

/**
 * Apply config overrides, inline suppressions and the baseline.
 * Returns { active, suppressed, baselined }.
 */
export function applySuppressions(ctx, findings, config, baseline) {
  const active = [];
  const suppressed = [];
  const baselined = [];
  for (const f of findings) {
    const setting = ruleSetting(config.rules, f.ruleId);
    if (setting === 'off' || setting === false) {
      suppressed.push({ ...f, suppressedBy: 'config' });
      continue;
    }
    if (setting) f.severity = setting;
    if (config.ignoreFindings.has(f.fingerprint)) {
      suppressed.push({ ...f, suppressedBy: 'config' });
      continue;
    }
    if (f.file && f.line) {
      const file = ctx.fileMap.get(f.file);
      const v = file && view(file);
      const marked = v && ignoreLines(v);
      if (marked && marked.size) {
        const same = marked.has(f.line) ? inlineMatch(v.line(f.line), f.ruleId) : null;
        const prev = marked.has(f.line - 1) ? inlineMatch(v.line(f.line - 1), f.ruleId) : null;
        if ((same && !same.nextLine) || (prev && prev.nextLine)) {
          suppressed.push({ ...f, suppressedBy: 'inline' });
          continue;
        }
      }
    }
    if (baseline && baseline.has(f.fingerprint)) {
      baselined.push(f);
      continue;
    }
    active.push(f);
  }
  return { active, suppressed, baselined };
}

export function loadBaseline(path) {
  if (!path || !existsSync(path)) return null;
  try {
    const j = JSON.parse(readFileSync(path, 'utf8'));
    return new Set((j.findings || []).map((x) => x.fingerprint));
  } catch (e) {
    throw new Error(`Could not read baseline ${path}: ${e.message}`);
  }
}

export function writeBaseline(path, findings, version) {
  const data = {
    tool: 'preflight',
    version,
    createdAt: new Date().toISOString(),
    note: 'Findings listed here are accepted for now and do not fail the build. Remove entries as you fix them.',
    findings: findings.map((f) => ({ fingerprint: f.fingerprint, ruleId: f.ruleId, file: f.file, severity: f.severity })),
  };
  writeFileSync(path, JSON.stringify(data, null, 2) + '\n');
}
