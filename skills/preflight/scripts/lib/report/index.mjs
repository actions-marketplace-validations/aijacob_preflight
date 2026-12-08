// Reporters: pretty terminal, JSON, Markdown, SARIF 2.1.0, HTML.
import { RULES, CATEGORIES } from '../rules/registry.mjs';
import { gradeColor } from '../score.mjs';

const ORDER = ['critical', 'high', 'medium', 'low', 'info'];

export function publicFinding(f) {
  return {
    ruleId: f.ruleId,
    category: f.category,
    severity: f.severity,
    confidence: f.confidence,
    title: f.title,
    message: f.message,
    fix: f.fix,
    cwe: f.cwe,
    file: f.file,
    line: f.line,
    column: f.column,
    snippet: f.snippet,
    fingerprint: f.fingerprint,
  };
}

function groupByRule(findings) {
  const groups = new Map();
  for (const f of findings) {
    if (!groups.has(f.ruleId)) groups.set(f.ruleId, []);
    groups.get(f.ruleId).push(f);
  }
  return [...groups.values()];
}

function loc(f) {
  if (!f.file || f.file === '(project)') return 'project-wide';
  return f.line ? `${f.file}:${f.line}` : f.file;
}

// ---------------------------------------------------------------- pretty
export function pretty(result, { color = true, all = false, checklist = true } = {}) {
  const c = (code, s) => (color ? `\x1b[${code}m${s}\x1b[0m` : s);
  const bold = (s) => c('1', s);
  const dim = (s) => c('2', s);
  const sevTag = {
    critical: (s) => c('1;97;41', ` ${s} `),
    high: (s) => c('1;31', s),
    medium: (s) => c('1;33', s),
    low: (s) => c('1;36', s),
    info: (s) => c('2', s),
  };
  const lines = [];
  const s = result.score;
  lines.push('');
  lines.push(` ${bold('preflight')} ${dim(result.version)}  ${dim('·')}  ${result.projectName}${result.mode !== 'full' ? dim(`  (${result.mode})`) : ''}`);
  const stack = result.stack.length ? result.stack.join(' · ') : 'stack not detected';
  lines.push(` ${dim(`${stack}  ·  ${result.filesScanned} ${result.unit || 'files'}  ·  ${(result.durationMs / 1000).toFixed(1)}s  ·  ${result.rulesCount} rules`)}`);
  lines.push('');

  if (!result.findings.length) {
    lines.push(` ${c('1;32', 'No issues found.')} ${dim('preflight checks for patterns; see the Fort Knox review checklist for what still needs human eyes.')}`);
  }

  for (const group of groupByRule(result.findings)) {
    const first = group[0];
    const sev = group.reduce((a, f) => (ORDER.indexOf(f.severity) < ORDER.indexOf(a) ? f.severity : a), 'info');
    lines.push(` ${sevTag[sev](sev.toUpperCase())}  ${bold(first.title)}  ${dim(first.ruleId)}`);
    const shown = all ? group : group.slice(0, 5);
    for (const f of shown) {
      lines.push(`   ${c('4', loc(f))}${f.severity !== sev ? dim(` (${f.severity})`) : ''}${f.confidence !== 'high' ? dim(` · ${f.confidence} confidence`) : ''}`);
      lines.push(`   ${f.message}`);
      if (f.snippet && f.snippet !== f.file) lines.push(`   ${dim('│ ' + f.snippet)}`);
    }
    if (group.length > shown.length) lines.push(`   ${dim(`+ ${group.length - shown.length} more (use --all)`)}`);
    lines.push(`   ${c('32', '→')} ${first.fix.split('\n').join('\n     ')}`);
    lines.push('');
  }

  const bar = dim('─'.repeat(64));
  if (result.compare) lines.push(...prettyCompare(result.compare, result.score, c, dim));
  if (checklist && result.checklist) lines.push(...prettyChecklist(result.checklist, result.checklistSummary, c, dim));
  lines.push(` ${bar}`);
  const gradeStr = c(`1;38;2;${hexRgb(s.fortKnoxCertified ? '#1f6feb' : gradeColor(s.grade))}`, `${s.value}/100  ${s.fortKnoxCertified ? 'FORT KNOX' : s.grade}`);
  const counts = ORDER.slice(0, 4).map((k) => (s.counts[k] ? sevTag[k](`${s.counts[k]} ${k}`) : dim(`0 ${k}`))).join('  ');
  lines.push(` ${bold('Ship score')}  ${gradeStr}    ${counts}`);
  lines.push(` ${s.verdict}`);
  const cats = {};
  for (const f of result.findings) cats[f.category] = (cats[f.category] || 0) + 1;
  const catLine = Object.entries(cats).sort((a, b) => b[1] - a[1]).map(([k, n]) => `${CATEGORIES[k]} ${n}`).join(' · ');
  if (catLine) lines.push(` ${dim('By area: ' + catLine)}`);
  const extra = [];
  if (result.suppressed.length) extra.push(`${result.suppressed.length} suppressed`);
  if (result.baselined.length) extra.push(`${result.baselined.length} in baseline`);
  if (result.hiddenBelowMinSeverity) extra.push(`${result.hiddenBelowMinSeverity} below --min-severity`);
  if (extra.length) lines.push(` ${dim(extra.join(' · '))}`);
  for (const n of result.notes) lines.push(` ${dim('note: ' + n)}`);
  for (const e of result.errors) lines.push(` ${c('33', 'warning: ' + e)}`);
  lines.push('');
  return lines.join('\n');
}

const MARKS = { pass: ['32', '✓'], partial: ['32', '✓'], fail: ['1;31', '✗'], warn: ['33', '!'], action: ['1;31', '⚑'], 'not-run': ['2', '○'], manual: ['36', '?'], 'n/a': ['2', '–'] };
export const STATUS_LABEL = { pass: 'Pass', partial: 'Pass (offline)', fail: 'Fix', warn: 'Minor', action: 'Act now', 'not-run': 'Not run', manual: 'Manual check', 'n/a': 'N/A' };

function prettyChecklist(items, sum, c, dim) {
  const out = [];
  const bold = (s) => c('1', s);
  out.push(` ${bold('27-point checklist')}  ${dim(`${sum.pass} pass · ${sum.fail + sum.action} to fix · ${sum.warn} minor · ${sum.manual + sum.notRun} to check · ${sum.na} n/a`)}`);
  for (const it of items) {
    const [code, mark] = MARKS[it.status];
    let detail;
    if (it.count && it.n !== 25) detail = `${it.count} finding${it.count > 1 ? 's' : ''}: ${it.rules.slice(0, 3).join(', ')}${it.rules.length > 3 ? ` +${it.rules.length - 3}` : ''}`;
    else detail = it.note || '';
    if (it.n === 25 && it.count) detail = it.note;
    const fixed = it.fixed ? c('32', ` · ${it.fixed} fixed`) : '';
    const text = it.status === 'fail' || it.status === 'action' ? detail : dim(detail);
    out.push(`  ${c(code, mark)} ${String(it.n).padStart(2)}  ${it.title.padEnd(25)} ${text}${fixed}`);
  }
  out.push('');
  return out;
}

function prettyCompare(cmp, score, c, dim) {
  const out = [];
  const sup = cmp.suppressed?.length || 0;
  const delta = cmp.previousScore == null ? '' : ` (score ${cmp.previousScore} → ${score.value}${sup ? `, with ${sup} suppressed` : ''})`;
  out.push(` ${c('1', 'Since the last scan')}${dim(delta)}  ${c('32', `${cmp.fixed.length} fixed`)} · ${sup ? c('33', `${sup} suppressed, not fixed`) + ' · ' : ''}${cmp.open.length} still open · ${cmp.new.length ? c('1;31', `${cmp.new.length} new`) : '0 new'}`);
  for (const f of cmp.fixed.slice(0, 12)) out.push(`  ${c('32', '✓')} ${f.title}  ${dim(loc(f))}`);
  if (sup) out.push(`  ${c('33', '~')} ${sup} finding${sup > 1 ? 's' : ''} suppressed or baselined since the last scan ${dim('(accepted, not fixed: see the suppressed list in the JSON report)')}`);
  if (cmp.fixed.length > 12) out.push(`  ${dim(`+ ${cmp.fixed.length - 12} more fixed`)}`);
  for (const f of cmp.new.slice(0, 12)) out.push(`  ${c('1;31', '+')} ${f.title}  ${dim(loc(f))}  ${dim('(new)')}`);
  out.push('');
  return out;
}

function hexRgb(hex) {
  const n = parseInt(hex.slice(1), 16);
  return `${(n >> 16) & 255};${(n >> 8) & 255};${n & 255}`;
}

// ---------------------------------------------------------------- json
export function json(result) {
  return JSON.stringify({
    tool: result.tool,
    version: result.version,
    scannedAt: result.scannedAt,
    project: result.projectName,
    mode: result.mode,
    stack: result.stack,
    filesScanned: result.filesScanned,
    durationMs: result.durationMs,
    score: result.score,
    findings: result.findings.map(publicFinding),
    checklist: result.checklist || undefined,
    checklistSummary: result.checklistSummary || undefined,
    compare: result.compare ? { previousScore: result.compare.previousScore, previousScannedAt: result.compare.previousScannedAt, fixed: result.compare.fixed, suppressed: result.compare.suppressed, open: result.compare.open.map(publicFinding), new: result.compare.new.map(publicFinding) } : undefined,
    suppressed: result.suppressed.map((f) => ({ ...publicFinding(f), suppressedBy: f.suppressedBy })),
    baselined: result.baselined.map(publicFinding),
    notes: result.notes,
    errors: result.errors,
  }, null, 2) + '\n';
}

// ---------------------------------------------------------------- markdown
const mdEsc = (s) => String(s ?? '').replace(/\|/g, '\\|');
export function markdown(result) {
  const s = result.score;
  const out = [];
  out.push(`# Preflight report: ${result.projectName}`);
  out.push('');
  out.push(`**Ship score: ${s.value}/100 (${s.fortKnoxCertified ? 'Fort Knox' : s.grade})** · ${ORDER.slice(0, 4).map((k) => `${s.counts[k]} ${k}`).join(' · ')}`);
  out.push('');
  out.push(`> ${s.verdict}`);
  out.push('');
  out.push(`Stack: ${result.stack.join(', ') || 'not detected'} · ${result.filesScanned} ${result.unit || 'files'} · mode: ${result.mode} · preflight ${result.version} · ${result.scannedAt.slice(0, 10)}`);
  out.push('');
  if (result.compare) {
    const c = result.compare;
    out.push('## Since the last scan', '');
    out.push(`${c.previousScore == null ? '' : `Score ${c.previousScore} → ${s.value}${c.suppressed.length ? ` (with ${c.suppressed.length} suppressed)` : ''}. `}**${c.fixed.length} fixed** · ${c.suppressed.length} suppressed, not fixed · ${c.open.length} still open · ${c.new.length} new`, '');
    for (const f of c.fixed) out.push(`- Fixed: ${mdEsc(f.title)} (\`${f.ruleId}\`, \`${mdEsc(loc(f))}\`)`);
    for (const f of c.suppressed) out.push(`- Suppressed (not fixed): ${mdEsc(f.title)} (\`${f.ruleId}\`, \`${mdEsc(loc(f))}\`)`);
    for (const f of c.new) out.push(`- New: ${mdEsc(f.title)} (\`${f.ruleId}\`, \`${mdEsc(loc(f))}\`)`);
    out.push('');
  }
  if (result.checklist) {
    const sum = result.checklistSummary;
    out.push('## 27-point checklist', '');
    out.push(`${sum.pass} pass · ${sum.fail + sum.action} to fix · ${sum.warn} minor · ${sum.manual + sum.notRun} to check · ${sum.na} not applicable`, '');
    out.push('| # | Check | Status | Details |', '|---|---|---|---|');
    for (const it of result.checklist) {
      const detail = it.count && it.n !== 25 ? `${it.count} finding(s): ${it.rules.map((r) => `\`${r}\``).join(', ')}` : mdEsc(it.note);
      out.push(`| ${it.n} | ${it.title} | ${STATUS_LABEL[it.status]} | ${detail}${it.fixed ? ` (${it.fixed} fixed)` : ''} |`);
    }
    out.push('');
    out.push('## Findings', '');
  }
  if (!result.findings.length) out.push('No issues found.');
  else {
    out.push('| Severity | Finding | Where |');
    out.push('|---|---|---|');
    for (const group of groupByRule(result.findings)) {
      out.push(`| ${group[0].severity} | ${mdEsc(group[0].title)} (\`${group[0].ruleId}\`) | ${group.length > 1 ? `${group.length} places` : `\`${mdEsc(loc(group[0]))}\``} |`);
    }
    out.push('');
    for (const sev of ORDER) {
      const groups = groupByRule(result.findings.filter((f) => f.severity === sev));
      if (!groups.length) continue;
      out.push(`## ${sev[0].toUpperCase() + sev.slice(1)}`);
      out.push('');
      for (const group of groups) {
        out.push(`### ${group[0].title}`);
        out.push(`\`${group[0].ruleId}\`${group[0].cwe ? ` · ${group[0].cwe}` : ''}`);
        out.push('');
        for (const f of group) {
          out.push(`- \`${loc(f)}\`: ${f.message}${f.confidence !== 'high' ? ` _(${f.confidence} confidence)_` : ''}`);
        }
        out.push('');
        out.push(`**Fix:** ${group[0].fix}`);
        out.push('');
      }
    }
  }
  if (result.suppressed.length || result.baselined.length) {
    out.push(`_${result.suppressed.length} suppressed, ${result.baselined.length} accepted in baseline._`);
    out.push('');
  }
  for (const n of result.notes) out.push(`- Note: ${n}`);
  out.push('');
  out.push('<sub>Generated by [preflight](https://github.com/aijacob/preflight). Static analysis finds patterns, not every bug: pair it with the Fort Knox review checklist before launch.</sub>');
  return out.join('\n') + '\n';
}

// ---------------------------------------------------------------- SARIF
const SARIF_LEVEL = { critical: 'error', high: 'error', medium: 'warning', low: 'note', info: 'note' };
const SECURITY_SEVERITY = { critical: '9.5', high: '8.0', medium: '5.5', low: '3.0', info: '0.0' };
export function sarif(result) {
  const used = [...new Set(result.findings.map((f) => f.ruleId))];
  const rules = used.map((id) => {
    const r = RULES.get(id);
    return {
      id,
      name: id.replace(/[^A-Za-z0-9]+/g, '_'),
      shortDescription: { text: r.title },
      fullDescription: { text: r.why },
      help: { text: r.fix, markdown: `**Why:** ${r.why}\n\n**Fix:** ${r.fix}` },
      helpUri: `https://github.com/aijacob/preflight/blob/main/docs/rules.md#${id.replace(/[^a-z0-9_ -]/g, '')}`,
      defaultConfiguration: { level: SARIF_LEVEL[r.severity] },
      properties: { tags: ['security', r.category, ...(r.cwe ? [r.cwe] : [])], 'security-severity': SECURITY_SEVERITY[r.severity], precision: r.confidence === 'high' ? 'high' : r.confidence === 'medium' ? 'medium' : 'low' },
    };
  });
  const results = result.findings.map((f) => {
    const res = {
      ruleId: f.ruleId,
      ruleIndex: used.indexOf(f.ruleId),
      level: SARIF_LEVEL[f.severity],
      message: { text: `${f.message} Fix: ${f.fix}` },
      partialFingerprints: { 'preflight/v1': f.fingerprint },
      properties: { severity: f.severity, confidence: f.confidence, 'security-severity': SECURITY_SEVERITY[f.severity] },
    };
    const uri = f.file && f.file !== '(project)' ? f.file : 'package.json';
    res.locations = [{ physicalLocation: { artifactLocation: { uri, uriBaseId: '%SRCROOT%' }, region: { startLine: Math.max(1, f.line || 1), ...(f.column ? { startColumn: f.column } : {}) } } }];
    return res;
  });
  return JSON.stringify({
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: { driver: { name: 'preflight', version: result.version, semanticVersion: result.version, informationUri: 'https://github.com/aijacob/preflight', rules } },
      results,
      columnKind: 'unicodeCodePoints',
    }],
  }, null, 2) + '\n';
}

// ---------------------------------------------------------------- HTML
const h = (s) => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
const code = (s) => h(s).replace(/`([^`]+)`/g, '<code>$1</code>');
const SEV_LABEL = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Info' };

// The preflight mark: runway lights and a takeoff.
const MARK = '<svg class="mark" viewBox="200 690 1490 740" aria-hidden="true"><g fill="currentColor"><circle cx="300" cy="1330" r="80" opacity=".55"/><circle cx="530" cy="1330" r="80" opacity=".55"/><circle cx="760" cy="1330" r="80"/></g><g stroke="currentColor" stroke-width="170" stroke-linecap="round"><line x1="990" y1="1330" x2="1212.6" y2="973.8"/><line x1="1250" y1="1330" x2="1589.1" y2="787.3"/></g></svg>';

function htmlChecklist(items, sum) {
  const rows = items.map((it) => {
    const detail = it.count && it.n !== 25 ? `${it.count} finding${it.count > 1 ? 's' : ''}: ${it.rules.map((r) => `<code>${h(r)}</code>`).join(' ')}` : h(it.note);
    return `<tr class="st-${it.status.replace('/', '')}"><td class="cn">${it.n}</td><td><span class="ct">${h(it.title)}</span><span class="cg">${h(it.goal)}</span></td><td class="cs"><span class="pill">${STATUS_LABEL[it.status]}</span></td><td class="cd">${detail}${it.fixed ? ` <span class="fx">${it.fixed} fixed</span>` : ''}</td></tr>`;
  }).join('');
  return `<section class="checklist"><h2>27-point checklist<span class="count">${sum.pass} pass · ${sum.fail + sum.action} to fix · ${sum.warn} minor · ${sum.manual + sum.notRun} to check · ${sum.na} n/a</span></h2><table><tbody>${rows}</tbody></table></section>`;
}

function htmlCompare(cmp, s) {
  const li = (f, kind) => `<li class="${kind}"><span>${{ fixed: 'Fixed', suppressed: 'Accepted', new: 'New' }[kind]}</span>${h(f.title)} <code>${h(loc(f))}</code></li>`;
  return `<section class="compare"><h2>Since the last scan<span class="count">${cmp.previousScore == null ? '' : `score ${cmp.previousScore} → ${s.value}${cmp.suppressed.length ? ` with ${cmp.suppressed.length} suppressed` : ''} · `}${cmp.fixed.length} fixed · ${cmp.suppressed.length} suppressed · ${cmp.open.length} still open · ${cmp.new.length} new</span></h2><ul>${cmp.fixed.map((f) => li(f, 'fixed')).join('')}${cmp.suppressed.map((f) => li(f, 'suppressed')).join('')}${cmp.new.map((f) => li(f, 'new')).join('')}</ul></section>`;
}

export function html(result) {
  const s = result.score;
  const total = ORDER.slice(0, 4).reduce((a, k) => a + s.counts[k], 0);
  const bar = total
    ? ORDER.slice(0, 4).filter((k) => s.counts[k]).map((k) => `<span class="seg ${k}" style="flex-grow:${s.counts[k]}" title="${s.counts[k]} ${k}"></span>`).join('')
    : '<span class="seg clear" style="flex-grow:1"></span>';
  const tally = ORDER.slice(0, 4).map((k) => `<li><span class="dot ${k}"></span><span class="n">${s.counts[k]}</span> ${SEV_LABEL[k].toLowerCase()}</li>`).join('');

  let n = 0;
  const sections = ORDER.map((sev) => {
    const groups = groupByRule(result.findings.filter((f) => f.severity === sev));
    if (!groups.length) return '';
    const items = groups.map((g) => {
      n++;
      const f0 = g[0];
      const open = sev === 'critical' || sev === 'high' ? ' open' : '';
      return `<details class="item"${open}><summary><span class="num">${String(n).padStart(2, '0')}</span><span class="t">${h(f0.title)}</span><span class="where">${g.length > 1 ? `${g.length} places` : h(loc(f0))}</span><svg class="chev" viewBox="0 0 16 16" aria-hidden="true"><path d="M6 4l4 4-4 4" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/></svg></summary>
<div class="body"><p class="rule"><code>${h(f0.ruleId)}</code>${f0.cwe ? ` · ${h(f0.cwe)}` : ''}</p>
${g.map((f) => `<div class="hit"><p class="loc">${h(loc(f))}${f.confidence !== 'high' ? `<span class="conf">${f.confidence} confidence</span>` : ''}</p><p>${code(f.message)}</p>${f.snippet && f.snippet !== f.file ? `<pre>${h(f.snippet)}</pre>` : ''}</div>`).join('\n')}
<div class="fix"><h4>Fix</h4><p>${code(f0.fix).replace(/\n/g, '<br>')}</p></div></div></details>`;
    }).join('\n');
    const count = groups.reduce((a, g) => a + g.length, 0);
    return `<section><h2><span class="dot ${sev}"></span>${SEV_LABEL[sev]}<span class="count">${count}</span></h2>${items}</section>`;
  }).filter(Boolean).join('\n');

  const footer = [
    `${result.suppressed.length} suppressed, ${result.baselined.length} accepted in baseline`,
    ...result.notes,
    'Secrets are masked throughout this report.',
  ].map((x) => `<li>${h(x)}</li>`).join('');

  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Preflight report: ${h(result.projectName)}</title>
<style>
:root{--bg:#f6f5f1;--surface:#fdfcf9;--ink:#1d1e1c;--ink-2:#54554f;--ink-3:#6c6d66;--line:#e2e0d8;--code:#efede6;--mark:#2f9e6a;
--critical:#c0392b;--high:#d1661a;--medium:#b58a00;--low:#5b7f99;--clear:#2f9e6a;
--sans:-apple-system,BlinkMacSystemFont,"Segoe UI",system-ui,Roboto,"Helvetica Neue",Arial,sans-serif;--mono:ui-monospace,"SF Mono",SFMono-Regular,Menlo,Consolas,monospace;--ease:cubic-bezier(.22,1,.36,1)}
@media (prefers-color-scheme:dark){:root{--bg:#121615;--surface:#171b1a;--ink:#e7e8e3;--ink-2:#a9aba4;--ink-3:#8b8e87;--line:#262b29;--code:#1c2120;--mark:#52d68e;--critical:#ef6b5b;--high:#f0924a;--medium:#e0b43c;--low:#86a9c2}}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 var(--sans)}
main{max-width:860px;margin:0 auto;padding:48px 24px 64px}
code,pre,.loc,.rule,.where,.num{font-family:var(--mono)}
code{font-size:.88em;background:var(--code);padding:1px 4px;border-radius:4px}
.brand{display:flex;align-items:center;gap:8px;color:var(--ink-2);font-size:14px;margin-bottom:40px}
.mark{width:28px;height:14px;color:var(--mark)}
h1{font-size:24px;line-height:1.25;font-weight:600;margin:0 0 4px;text-wrap:balance}
.meta{color:var(--ink-3);font-size:13px;margin:0}
.score{display:grid;grid-template-columns:auto 1fr;gap:8px 32px;align-items:end;margin:32px 0 48px;padding:24px 0;border-top:1px solid var(--line);border-bottom:1px solid var(--line)}
.figure{font-size:64px;line-height:1;font-weight:500;font-variant-numeric:tabular-nums;letter-spacing:-.02em}
.figure small{font-size:20px;color:var(--ink-3);font-weight:400;letter-spacing:0;margin-left:4px}
.grade{font-size:14px;color:var(--ink-2);margin-top:8px}
.verdict{font-size:16px;font-weight:500;margin:0 0 12px;text-wrap:pretty}
.runway{display:flex;gap:2px;height:8px;border-radius:4px;overflow:hidden;margin-bottom:12px}
.seg{display:block;min-width:4px}
.seg.critical{background:var(--critical)}.seg.high{background:var(--high)}.seg.medium{background:var(--medium)}.seg.low{background:var(--low)}.seg.clear{background:var(--clear)}
.tally{display:flex;flex-wrap:wrap;gap:4px 20px;list-style:none;margin:0;padding:0;font-size:13px;color:var(--ink-2)}
.tally .n{color:var(--ink);font-weight:500;font-variant-numeric:tabular-nums}
.dot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:8px;vertical-align:1px}
.dot.critical{background:var(--critical)}.dot.high{background:var(--high)}.dot.medium{background:var(--medium)}.dot.low{background:var(--low)}
section{margin-bottom:40px}
h2{display:flex;align-items:center;font-size:15px;font-weight:600;margin:0 0 8px;padding-bottom:8px;border-bottom:1px solid var(--line)}
h2 .count{margin-left:8px;color:var(--ink-3);font-weight:400;font-variant-numeric:tabular-nums}
.item{border-bottom:1px solid var(--line)}
summary{display:grid;grid-template-columns:28px 1fr auto 16px;gap:12px;align-items:baseline;padding:12px 0;cursor:pointer;list-style:none}
summary::-webkit-details-marker{display:none}
summary:hover .t{text-decoration:underline;text-decoration-color:var(--line);text-underline-offset:3px}
summary:focus-visible{outline:2px solid var(--mark);outline-offset:2px;border-radius:4px}
.num{font-size:12px;color:var(--ink-3)}
.t{font-weight:500}
.where{font-size:12px;color:var(--ink-3);text-align:right;max-width:280px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.chev{width:16px;height:16px;color:var(--ink-3);align-self:center;transition:transform 160ms var(--ease)}
details[open] .chev{transform:rotate(90deg)}
.body{padding:0 0 20px 40px}
.body p{margin:0 0 8px;max-width:68ch;text-wrap:pretty}
.rule{font-size:12px;color:var(--ink-3)}
.rule code{background:none;padding:0;font-size:inherit}
.hit{padding:12px 0;border-top:1px dashed var(--line)}
.hit:first-of-type{border-top:0;padding-top:4px}
.loc{font-size:13px;color:var(--ink-2);word-break:break-all}
.conf{font-family:var(--sans);color:var(--ink-3);font-size:12px;margin-left:8px}
pre{background:var(--code);border-radius:6px;padding:8px 12px;margin:8px 0 0;font-size:12.5px;line-height:1.5;overflow-x:auto;white-space:pre-wrap;word-break:break-word}
.fix{margin-top:12px;padding-top:12px;border-top:1px solid var(--line)}
.fix h4{font-size:13px;font-weight:600;margin:0 0 4px}
.fix p{color:var(--ink-2)}
.empty{color:var(--ink-2)}
.checklist table{width:100%;border-collapse:collapse;font-size:14px}
.checklist td{padding:10px 8px 10px 0;border-bottom:1px solid var(--line);vertical-align:top}
.checklist .cn{width:28px;font-family:var(--mono);font-size:12px;color:var(--ink-3);padding-top:12px}
.checklist .ct{display:block;font-weight:500}
.checklist .cg{display:block;font-size:12.5px;color:var(--ink-3);max-width:44ch;text-wrap:pretty}
.checklist .cs{width:120px}
.checklist .cd{font-size:13px;color:var(--ink-2)}
.checklist .cd code{font-size:11.5px}
.pill{display:inline-block;font-size:12px;font-weight:500;padding:2px 8px;border-radius:10px;background:var(--code);color:var(--ink-2);white-space:nowrap}
.st-pass .pill,.st-partial .pill{background:color-mix(in srgb,var(--clear) 14%,transparent);color:var(--clear)}
.st-fail .pill,.st-action .pill{background:color-mix(in srgb,var(--critical) 14%,transparent);color:var(--critical)}
.st-warn .pill{background:color-mix(in srgb,var(--medium) 16%,transparent);color:var(--medium)}
.fx{color:var(--clear);font-size:12px;margin-left:6px}
.compare ul{list-style:none;margin:0;padding:0}
.compare li{padding:8px 0;border-bottom:1px solid var(--line);font-size:14px}
.compare li span{display:inline-block;width:56px;font-size:12px;font-weight:600}
.compare li.fixed span{color:var(--clear)}.compare li.suppressed span{color:var(--medium)}.compare li.new span{color:var(--critical)}
.compare li span{width:72px}
@media (max-width:640px){.checklist .cg{display:none}.checklist .cs{width:auto}}
footer{margin-top:48px;padding-top:16px;border-top:1px solid var(--line);font-size:13px;color:var(--ink-3)}
footer ul{list-style:none;margin:0 0 12px;padding:0}
footer li{margin-bottom:4px}
footer a{color:var(--ink-2)}
@media (max-width:640px){main{padding:32px 16px 48px}.score{grid-template-columns:1fr;gap:16px}.figure{font-size:48px}summary{grid-template-columns:24px 1fr 16px}.where{display:none}.body{padding-left:0}}
@media (prefers-reduced-motion:reduce){.chev{transition:none}}
@media print{body{background:#fff;color:#000}main{max-width:none;padding:0}.body{display:block!important}details:not([open]) .body{display:block}.chev{display:none}.item{break-inside:avoid}}
</style></head><body><main>
<div class="brand">${MARK}<span>preflight ${h(result.version)}</span></div>
<h1>Security report for ${h(result.projectName)}</h1>
<p class="meta">${h(result.stack.join(', ') || 'Stack not detected')} · ${result.filesScanned} ${result.unit || 'files'} · ${h(result.mode)} scan · ${h(result.scannedAt.slice(0, 16).replace('T', ' '))} UTC</p>
<div class="score"><div><div class="figure">${s.value}<small>/100</small></div><div class="grade">${s.fortKnoxCertified ? 'Fort Knox certified' : `Grade ${s.grade}`}</div></div>
<div><p class="verdict">${h(s.verdict)}</p><div class="runway" role="img" aria-label="${ORDER.slice(0, 4).map((k) => `${s.counts[k]} ${k}`).join(', ')}">${bar}</div><ul class="tally">${tally}</ul></div></div>
${result.compare ? htmlCompare(result.compare, s) : ''}${result.checklist ? htmlChecklist(result.checklist, result.checklistSummary) : ''}
${sections || '<p class="empty">No issues found. Static checks only see patterns: the Fort Knox review checklist covers what needs human eyes.</p>'}
<footer><ul>${footer}</ul>Generated by <a href="https://github.com/aijacob/preflight">preflight</a>.</footer>
</main></body></html>
`;
}
