// Ship score: 0-100 with a letter grade. Deterministic and explainable.
export const WEIGHT = { critical: 30, high: 12, medium: 5, low: 1.5, info: 0 };
const CONFIDENCE = { high: 1, medium: 0.8, low: 0.5 };
const RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

export function score(findings, { fortKnox = false } = {}) {
  const groups = new Map();
  for (const f of findings) {
    const g = groups.get(f.ruleId) || { count: 0, severity: 'info', confidence: 'low' };
    g.count++;
    if (RANK[f.severity] > RANK[g.severity]) g.severity = f.severity;
    if (CONFIDENCE[f.confidence] > CONFIDENCE[g.confidence]) g.confidence = f.confidence;
    groups.set(f.ruleId, g);
  }
  let deduction = 0;
  for (const g of groups.values()) {
    deduction += WEIGHT[g.severity] * CONFIDENCE[g.confidence] * (1 + 0.25 * Math.min(g.count - 1, 4));
  }
  let value = 100 - deduction;
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) counts[f.severity]++;
  if (counts.critical) value = Math.min(value, 39);
  else if (counts.high) value = Math.min(value, 79);
  value = Math.max(0, Math.min(100, Math.round(value)));
  const grade = value >= 90 ? 'A' : value >= 80 ? 'B' : value >= 65 ? 'C' : value >= 40 ? 'D' : 'F';
  const fortKnoxCertified = fortKnox && counts.critical + counts.high + counts.medium === 0 && value >= 95;
  const verdict = counts.critical
    ? 'Do not ship. Fix the critical findings first: they are exploitable today.'
    : counts.high
      ? 'Not ready. High-risk issues remain.'
      : value >= 90
        ? fortKnoxCertified ? 'Fort Knox. Nothing left to fix that preflight can see.' : 'Cleared for takeoff.'
        : value >= 65
          ? 'Shippable with known risks. Clean these up soon.'
          : 'Lots of medium-risk issues. Fix them before you grow.';
  return { value, grade, counts, verdict, fortKnoxCertified };
}

export function gradeColor(grade) {
  return { A: '#2ea44f', B: '#7cb342', C: '#dfb317', D: '#fe7d37', F: '#e05d44' }[grade] || '#9f9f9f';
}

/** Flat shields-style SVG badge, generated offline. */
export function badgeSvg(s) {
  const label = 'preflight';
  const message = s.fortKnoxCertified ? 'fort knox' : `${s.value}/100 ${s.grade}`;
  const color = s.fortKnoxCertified ? '#1f6feb' : gradeColor(s.grade);
  const w = (t) => Math.round(t.length * 6.6 + 12);
  const lw = w(label);
  const mw = w(message);
  const total = lw + mw;
  const esc = (t) => t.replace(/&/g, '&amp;').replace(/</g, '&lt;');
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${total}" height="20" role="img" aria-label="${label}: ${esc(message)}"><title>${label}: ${esc(message)}</title><linearGradient id="s" x2="0" y2="100%"><stop offset="0" stop-color="#bbb" stop-opacity=".1"/><stop offset="1" stop-opacity=".1"/></linearGradient><clipPath id="r"><rect width="${total}" height="20" rx="3" fill="#fff"/></clipPath><g clip-path="url(#r)"><rect width="${lw}" height="20" fill="#555"/><rect x="${lw}" width="${mw}" height="20" fill="${color}"/><rect width="${total}" height="20" fill="url(#s)"/></g><g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11"><text x="${lw / 2}" y="15" fill="#010101" fill-opacity=".3">${label}</text><text x="${lw / 2}" y="14">${label}</text><text x="${lw + mw / 2}" y="15" fill="#010101" fill-opacity=".3">${esc(message)}</text><text x="${lw + mw / 2}" y="14">${esc(message)}</text></g></svg>\n`;
}

export function badgeMarkdown(s) {
  const message = s.fortKnoxCertified ? 'fort knox' : `${s.value}/100 ${s.grade}`;
  const color = (s.fortKnoxCertified ? '#1f6feb' : gradeColor(s.grade)).slice(1);
  const enc = encodeURIComponent(message).replace(/-/g, '--');
  return `[![preflight](https://img.shields.io/badge/preflight-${enc}-${color})](https://github.com/aijacob/preflight)`;
}
