// Dependency vulnerabilities from OSV.dev for every ecosystem preflight can read a lockfile for
// (npm, pnpm, yarn, bun, PyPI, crates.io, Go, RubyGems, Packagist), with a reachability note:
// does the project's own code import the vulnerable package, or is it only pulled in by other packages?
import { posix } from 'node:path';
import { finding, matches } from './registry.mjs';
import { view } from '../context.mjs';
import { readContent } from '../walk.mjs';
import { cmpVersion, parseVersion, SEVERITY_RANK } from '../util.mjs';

const OSV_API = () => (process.env.PREFLIGHT_OSV_API || 'https://api.osv.dev').replace(/\/+$/, '');
const BATCH = 1000;
const MAX_DETAILS = 800;
const SEMVERISH = /^v?\d+(?:\.\d+){0,3}(?:[-+.~][0-9A-Za-z.+~-]*)?$/;

// ---------- lockfile parsers ----------
// Each returns [{ name, version, ecosystem, dev }]. Unknown or local (workspace, path, git) entries are skipped.

function npmPackageLock(txt) {
  const out = [];
  let j;
  try {
    j = JSON.parse(txt);
  } catch {
    return out;
  }
  if (j.packages) {
    for (const [key, v] of Object.entries(j.packages)) {
      if (!key || !v || v.link || !v.version) continue;
      const i = key.lastIndexOf('node_modules/');
      if (i === -1) continue;
      const name = v.name || key.slice(i + 'node_modules/'.length);
      out.push({ name, version: v.version, ecosystem: 'npm', dev: !!(v.dev || v.devOptional) });
    }
  } else {
    const walk = (deps) => {
      for (const [name, v] of Object.entries(deps || {})) {
        if (v?.version) out.push({ name, version: v.version, ecosystem: 'npm', dev: !!v.dev });
        if (v?.dependencies) walk(v.dependencies);
      }
    };
    walk(j.dependencies);
  }
  return out;
}

function pnpmLock(txt) {
  const out = [];
  // Only the `packages:` (and v9 `snapshots:`) sections, at two-space indent:
  //   v9: `  '@scope/name@1.2.3':`, `  name@1.2.3(peer@1.0.0):`   v6: `  /name@1.2.3:`   v5: `  /name/1.2.3:`
  let section = '';
  let cur = null;
  for (const line of txt.split('\n')) {
    const top = line.match(/^([A-Za-z]\w*):\s*$/);
    if (top) {
      section = top[1];
      cur = null;
      continue;
    }
    if (section !== 'packages' && section !== 'snapshots') continue;
    const m = line.match(/^ {2}['"]?\/?((?:@[^/\s'"@]+\/)?[^@/\s'"()]+)[@/](\d+\.\d+\.\d+[^\s:'"()]*)/);
    if (m) {
      cur = { name: m[1], version: m[2], ecosystem: 'npm', dev: false };
      out.push(cur);
      continue;
    }
    if (cur && /^ {4}dev:\s*true\s*$/.test(line)) cur.dev = true;
  }
  return out;
}

function yarnLock(txt) {
  const out = [];
  // v1:    "name@^1", name@^1.2:\n  version "1.2.3"
  // berry: "name@npm:^1.0.0":\n  version: 1.2.3   (workspaces resolve to 0.0.0-use.local)
  for (const m of txt.matchAll(/^("?)((?:@[^@\s"]+\/)?[^@\s",]+)@([^\n]*):\n {2}version:? "?([^"\n]+)"?/gm)) {
    const name = m[2];
    const version = m[4].trim();
    const spec = m[3];
    if (/use\.local|^0\.0\.0-use/.test(version) || /(?:^|[\s,"])\S*@?(?:workspace|link|portal|file|exec):/.test(spec) || /^(?:workspace|link|portal|file|exec):/.test(spec)) continue;
    out.push({ name, version, ecosystem: 'npm', dev: false });
  }
  return out;
}

function bunLock(txt) {
  const out = [];
  const start = txt.indexOf('"packages"');
  if (start === -1) return out;
  for (const m of txt.slice(start).matchAll(/^[^\S\r\n]+"[^"]+":\s*\[\s*"((?:@[^@"/]+\/)?[^@"]+)@([^"]+)"/gm)) {
    if (!SEMVERISH.test(m[2])) continue; // workspace:, github:, file:
    out.push({ name: m[1], version: m[2], ecosystem: 'npm', dev: false });
  }
  return out;
}

function requirementsTxt(txt, path) {
  const out = [];
  const dev = /(?:^|[-_.])(?:dev|test|tests|testing|lint|docs|ci)(?:[-_.]|$)/i.test(posix.basename(path).replace(/^requirements/, ''));
  const lines = txt.split('\n');
  lines.forEach((raw, i) => {
    const line = raw.replace(/\s+#.*$/, '').trim();
    const m = line.match(/^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*===?\s*([0-9][^\s;,\\]*)/);
    if (!m || m[2].includes('*')) return; // `==6.1.*` is a range, not a pin
    // pip-compile output marks what pulled each pin in: `# via django` is transitive, `# via -r requirements.in` is direct.
    let via = '';
    for (let k = i + 1; k < lines.length && /^\s+(?:#|--hash)/.test(lines[k]); k++) via += lines[k];
    const direct = !/#\s*via\b/.test(via) || /#\s*via\s*(?:\n\s*#\s*)?-r\b|#\s+-r\s/.test(via);
    out.push({ name: m[1], version: m[2], ecosystem: 'PyPI', dev, direct });
  });
  return out;
}

/** [[package]] blocks with name/version (poetry.lock, uv.lock, Cargo.lock). */
function tomlPackages(txt, ecosystem) {
  const out = [];
  for (const block of txt.split(/^\[\[package\]\]\s*$/m).slice(1)) {
    const body = block.split(/^\[(?!\[package\])/m)[0];
    const name = (body.match(/^name\s*=\s*"([^"]+)"/m) || [])[1];
    const version = (body.match(/^version\s*=\s*"([^"]+)"/m) || [])[1];
    if (!name || !version) continue;
    const source = (body.match(/^source\s*=\s*(.+)$/m) || [])[1] || '';
    if (ecosystem === 'crates.io' && !/registry\+/.test(source)) continue; // workspace crates have no source
    if (ecosystem === 'PyPI' && /\b(?:editable|virtual|directory|path|git)\s*=/.test(source)) continue; // the project itself
    const dev = ecosystem === 'PyPI' && /^category\s*=\s*"dev"/m.test(body);
    out.push({ name, version, ecosystem, dev });
  }
  return out;
}

function pipfileLock(txt) {
  const out = [];
  let j;
  try {
    j = JSON.parse(txt);
  } catch {
    return out;
  }
  for (const [section, dev] of [['default', false], ['develop', true]]) {
    for (const [name, v] of Object.entries(j[section] || {})) {
      const version = String(v?.version || '').replace(/^==/, '');
      if (version) out.push({ name, version, ecosystem: 'PyPI', dev });
    }
  }
  return out;
}

function goMod(txt) {
  const out = [];
  const add = (mod, ver) => {
    if (ver && /^v\d/.test(ver)) out.push({ name: mod, version: ver.replace(/\+incompatible$/, ''), ecosystem: 'Go', dev: false });
  };
  for (const blk of txt.matchAll(/^require\s*\(([\s\S]*?)^\)/gm)) {
    for (const line of blk[1].split('\n')) {
      const m = line.trim().match(/^(\S+)\s+(v\S+)/);
      if (m) add(m[1], m[2]);
    }
  }
  for (const m of txt.matchAll(/^require\s+(\S+)\s+(v\S+)/gm)) add(m[1], m[2]);
  return out;
}

function gemfileLock(txt) {
  const out = [];
  const gem = txt.match(/^GEM\n[\s\S]*?^ {2}specs:\n([\s\S]*?)(?=^\S|$(?![\s\S]))/m);
  if (!gem) return out;
  for (const m of gem[1].matchAll(/^ {4}([A-Za-z0-9_.-]+) \(([^)]+)\)$/gm)) {
    const version = m[2].replace(/-(?:x86|x64|arm|aarch|universal|java|mingw|mswin|darwin|linux)[\w.-]*$/, '');
    out.push({ name: m[1], version, ecosystem: 'RubyGems', dev: false });
  }
  return out;
}

function composerLock(txt) {
  const out = [];
  let j;
  try {
    j = JSON.parse(txt);
  } catch {
    return out;
  }
  for (const [section, dev] of [['packages', false], ['packages-dev', true]]) {
    for (const p of j[section] || []) {
      const version = String(p.version || '').replace(/^v/, '');
      if (p.name && /^\d/.test(version)) out.push({ name: p.name, version, ecosystem: 'Packagist', dev });
    }
  }
  return out;
}

const PARSERS = [
  [(b) => b === 'package-lock.json' || b === 'npm-shrinkwrap.json', npmPackageLock, 'npm'],
  [(b) => b === 'pnpm-lock.yaml', pnpmLock, 'npm'],
  [(b) => b === 'yarn.lock', yarnLock, 'npm'],
  [(b) => b === 'bun.lock', bunLock, 'npm'],
  [(b, p) => /^requirements.*\.txt$|[-_.]requirements\.txt$/.test(b) || /(^|\/)requirements\/[^/]+\.txt$/.test(p), requirementsTxt, 'PyPI'],
  [(b) => b === 'poetry.lock' || b === 'uv.lock' || b === 'pdm.lock', (t) => tomlPackages(t, 'PyPI'), 'PyPI'],
  [(b) => b === 'Pipfile.lock', pipfileLock, 'PyPI'],
  [(b) => b === 'Cargo.lock', (t) => tomlPackages(t, 'crates.io'), 'crates.io'],
  [(b) => b === 'go.mod', goMod, 'Go'],
  [(b) => b === 'Gemfile.lock', gemfileLock, 'RubyGems'],
  [(b) => b === 'composer.lock', composerLock, 'Packagist'],
];


/** Every lockfile preflight can read, with its resolved packages. Lockfiles of tests, examples and fixtures are skipped. */
export function collectLockfiles(ctx) {
  const out = [];
  for (const f of ctx.files) {
    if (f.isNonProd || /(^|\/)(node_modules|vendor|\.venv|venv|site-packages)\//.test(f.path)) continue;
    const parser = PARSERS.find(([test]) => test(f.base, f.path));
    if (!parser) continue;
    const txt = readContent(f);
    if (!txt) continue;
    const seen = new Set();
    const packages = [];
    for (const p of parser[1](txt, f.path)) {
      const k = `${p.name}@${p.version}`;
      if (seen.has(k)) {
        if (!p.dev) packages.find((x) => `${x.name}@${x.version}` === k).dev = false;
        continue;
      }
      seen.add(k);
      packages.push(p);
    }
    out.push({ file: f, ecosystem: parser[2], packages });
  }
  return out;
}

// ---------- reachability ----------

const PY_IMPORT_NAMES = {
  pyyaml: ['yaml'], beautifulsoup4: ['bs4'], pillow: ['PIL'], 'python-jose': ['jose'], pyjwt: ['jwt'], 'python-dotenv': ['dotenv'],
  'scikit-learn': ['sklearn'], 'opencv-python': ['cv2'], 'opencv-python-headless': ['cv2'], 'python-multipart': ['multipart', 'python_multipart'],
  'psycopg2-binary': ['psycopg2'], 'psycopg-binary': ['psycopg'], protobuf: ['google.protobuf'], djangorestframework: ['rest_framework'],
  'django-cors-headers': ['corsheaders'], pycryptodome: ['Crypto'], pycryptodomex: ['Cryptodome'], pyopenssl: ['OpenSSL'],
  'python-dateutil': ['dateutil'], 'typing-extensions': ['typing_extensions'], attrs: ['attr', 'attrs'], setuptools: ['setuptools', 'pkg_resources'],
  'python-socketio': ['socketio'], 'python-engineio': ['engineio'], 'msgpack-python': ['msgpack'], 'email-validator': ['email_validator'],
};

function importIndex(ctx) {
  if (ctx._importIndex) return ctx._importIndex;
  const js = new Map();
  const py = new Map();
  const add = (map, name, path) => {
    if (!map.has(name)) map.set(name, []);
    const list = map.get(name);
    if (list[list.length - 1] !== path) list.push(path);
  };
  for (const f of ctx.files) {
    if (f.isBuilt || f.isNonProd) continue;
    if (f.lang === 'js') {
      const code = view(f)?.code;
      if (!code) continue;
      for (const m of matches(code, /\bfrom\s*['"]([^'"\n]+)['"]|\bimport\s*\(\s*['"]([^'"\n]+)['"]\s*\)|\brequire\s*\(\s*['"]([^'"\n]+)['"]\s*\)|^[^\S\r\n]*import\s+['"]([^'"\n]+)['"]/gm)) {
        const spec = m[1] || m[2] || m[3] || m[4];
        if (!spec || /^[./~#]|^node:|^(?:https?|data|virtual):/.test(spec)) continue;
        const parts = spec.split('/');
        const name = spec.startsWith('@') ? parts.slice(0, 2).join('/') : parts[0];
        if (name) add(js, name, f.path);
      }
    } else if (f.lang === 'py') {
      const code = view(f)?.code;
      if (!code) continue;
      for (const m of matches(code, /^[^\S\r\n]*(?:from\s+([A-Za-z_][\w.]*)\s+import\b|import\s+([A-Za-z_][\w.]*(?:\s*,\s*[A-Za-z_][\w.]*)*))/gm)) {
        const mods = m[1] ? [m[1]] : m[2].split(',').map((s) => s.trim().split(/\s+as\s+/)[0]);
        for (const mod of mods) {
          add(py, mod, f.path);
          const top = mod.split('.')[0];
          if (top !== mod) add(py, top, f.path);
        }
      }
    }
  }
  ctx._importIndex = { js, py };
  return ctx._importIndex;
}

/** Files of the project's own code that import this package (empty when none or unknown). */
function importedBy(ctx, pkg) {
  const idx = importIndex(ctx);
  if (pkg.ecosystem === 'npm') return { known: true, files: idx.js.get(pkg.name) || [] };
  if (pkg.ecosystem === 'PyPI') {
    const norm = pkg.name.toLowerCase().replace(/[-.]+/g, '-');
    const names = PY_IMPORT_NAMES[norm] || [norm.replace(/-/g, '_'), norm.replace(/^python-/, '').replace(/-/g, '_')];
    const files = new Set();
    for (const n of names) for (const [mod, list] of idx.py) if (mod.toLowerCase() === n.toLowerCase()) list.forEach((x) => files.add(x));
    return { known: true, files: [...files] };
  }
  return { known: false, files: [] };
}

function isDirect(ctx, pkg) {
  if (pkg.ecosystem === 'npm') return ctx.deps.has(pkg.name) ? { direct: true, dev: !!ctx.deps.get(pkg.name).dev } : { direct: false, dev: false };
  if (pkg.ecosystem === 'PyPI') return { direct: pkg.direct ?? ctx.python.has(pkg.name.toLowerCase().replace(/[_.]+/g, '-')), dev: false };
  return { direct: null, dev: false };
}

// ---------- severity ----------

const CVSS3 = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
  AC: { L: 0.77, H: 0.44 },
  UI: { N: 0.85, R: 0.62 },
  CIA: { H: 0.56, L: 0.22, N: 0 },
};

/** CVSS v3.x base score from a vector string, or null. */
export function cvss3Score(vector) {
  const v = Object.fromEntries(String(vector).split('/').slice(1).map((p) => p.split(':')));
  if (!/^CVSS:3/.test(vector) || !v.AV || !v.AC || !v.PR || !v.UI || !v.S || !v.C || !v.I || !v.A) return null;
  const changed = v.S === 'C';
  const PR = { N: 0.85, L: changed ? 0.68 : 0.62, H: changed ? 0.5 : 0.27 }[v.PR];
  const [C, I, A] = [CVSS3.CIA[v.C], CVSS3.CIA[v.I], CVSS3.CIA[v.A]];
  if ([CVSS3.AV[v.AV], CVSS3.AC[v.AC], PR, CVSS3.UI[v.UI], C, I, A].some((x) => x === undefined)) return null;
  const iss = 1 - (1 - C) * (1 - I) * (1 - A);
  const impact = changed ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15) : 6.42 * iss;
  const expl = 8.22 * CVSS3.AV[v.AV] * CVSS3.AC[v.AC] * PR * CVSS3.UI[v.UI];
  if (impact <= 0) return 0;
  const roundUp = (x) => {
    const i = Math.round(x * 100000);
    return i % 10000 === 0 ? i / 100000 : (Math.floor(i / 10000) + 1) / 10;
  };
  return roundUp(Math.min(changed ? 1.08 * (impact + expl) : impact + expl, 10));
}

function scoreSeverity(score) {
  if (score == null) return null;
  if (score >= 9) return 'critical';
  if (score >= 7) return 'high';
  if (score >= 4) return 'medium';
  if (score > 0) return 'low';
  return 'info';
}

/** Severity of one OSV advisory: the GitHub-reviewed rating, else the CVSS v3 score, else medium. */
export function osvSeverity(vuln) {
  const ds = String(vuln?.database_specific?.severity || '').toUpperCase();
  const map = { CRITICAL: 'critical', HIGH: 'high', MODERATE: 'medium', MEDIUM: 'medium', LOW: 'low' };
  if (map[ds]) return map[ds];
  for (const s of vuln?.severity || []) {
    const sev = scoreSeverity(cvss3Score(s.score));
    if (sev) return sev;
  }
  for (const a of vuln?.affected || []) {
    const es = String(a?.ecosystem_specific?.severity || a?.database_specific?.severity || '').toUpperCase();
    if (map[es]) return map[es];
    // RustSec notices: "unmaintained" and "notice" are advice, "unsound" may be a memory-safety bug.
    const info = a?.database_specific?.informational;
    if (info) return info === 'unsound' ? 'medium' : 'low';
  }
  return 'medium';
}

/** Lowest released fix above the installed version, for this package. */
function fixedVersion(vuln, pkg) {
  const fixes = [];
  for (const a of vuln?.affected || []) {
    if (!a?.package || a.package.ecosystem !== pkg.ecosystem) continue;
    if (String(a.package.name).toLowerCase() !== pkg.name.toLowerCase()) continue;
    for (const r of a.ranges || []) for (const e of r.events || []) if (e.fixed) fixes.push(e.fixed);
  }
  const above = fixes.filter((x) => !parseVersion(x) || !parseVersion(pkg.version) || cmpVersion(x, pkg.version) > 0);
  above.sort((a, b) => (parseVersion(a) && parseVersion(b) ? cmpVersion(a, b) : 0));
  return above[0] || null;
}

const downgrade = (sev) => ({ critical: 'high', high: 'medium', medium: 'low', low: 'low', info: 'info' })[sev];

// ---------- network ----------

async function postJson(url, body, timeout = 30000) {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), timeout);
  try {
    const res = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json', 'user-agent': 'preflight-security-scanner' }, body: JSON.stringify(body), signal: ctrl.signal });
    if (!res.ok) return { status: res.status };
    return { status: 200, json: await res.json() };
  } catch (e) {
    return { status: 0, error: e.message };
  } finally {
    clearTimeout(t);
  }
}

async function getJson(url, timeout = 15000) {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), timeout);
  try {
    const res = await fetch(url, { headers: { 'user-agent': 'preflight-security-scanner' }, signal: ctrl.signal });
    if (!res.ok) return { status: res.status };
    return { status: 200, json: await res.json() };
  } catch (e) {
    return { status: 0, error: e.message };
  } finally {
    clearTimeout(t);
  }
}

const UPGRADE_HINT = {
  npm: (n, v) => `\`npm install ${n}@${v}\` (or the pnpm/yarn/bun equivalent)`,
  PyPI: (n, v) => `\`${n}>=${v}\` in your requirements, then re-lock`,
  'crates.io': (n, v) => `\`cargo update -p ${n} --precise ${v}\``,
  Go: (n, v) => `\`go get ${n}@${v.startsWith('v') ? v : `v${v}`}\``,
  RubyGems: (n, v) => `\`bundle update ${n}\` (to ${v} or later)`,
  Packagist: (n, v) => `\`composer require ${n}:^${v}\``,
};
const OVERRIDE_HINT = { npm: ' If no parent release has the fix yet, force it with `overrides` (npm, bun), `pnpm.overrides` (pnpm) or `resolutions` (yarn).' };

const UNPINNED_NOTE = 'Some Python requirements are not pinned to an exact version (==), so OSV could not check them. Pin them or commit a lockfile (uv.lock, poetry.lock).';
function unpinnedPython(ctx) {
  if (ctx.files.some((f) => /^(?:uv|poetry|pdm|Pipfile)\.lock$/.test(f.base) && !f.isNonProd)) return false;
  return ctx.files
    .filter((f) => !f.isNonProd && (/^requirements.*\.txt$|[-_.]requirements\.txt$/.test(f.base) || /(^|\/)requirements\/[^/]+\.txt$/.test(f.path)))
    .some((f) => /^[A-Za-z0-9][A-Za-z0-9._-]*(?:\[[^\]]*\])?\s*(?:[<>~!]=?[^=]|$)/m.test(readContent(f) || ''));
}

/**
 * Query OSV for every locked package and turn the advisories into deps/known-vulnerability findings.
 * Returns { findings, notes, ran, failed, unavailable } where `unavailable` means OSV could not be reached at all.
 */
export async function osvAudit(ctx) {
  const findings = [];
  const notes = [];
  const locks = collectLockfiles(ctx).filter((l) => l.packages.length);
  if (!locks.length) return { findings, notes: unpinnedPython(ctx) ? [UNPINNED_NOTE] : notes, ran: 0, failed: 0, unavailable: false };
  const api = OSV_API();
  const unique = new Map();
  for (const l of locks) for (const p of l.packages) unique.set(`${p.ecosystem}\0${p.name}\0${p.version}`, p);
  const keys = [...unique.keys()];
  const hits = new Map(); // key -> [ids]
  let failedBatches = 0;
  for (let i = 0; i < keys.length; i += BATCH) {
    const chunk = keys.slice(i, i + BATCH);
    const r = await postJson(`${api}/v1/querybatch`, { queries: chunk.map((k) => ({ package: { name: unique.get(k).name, ecosystem: unique.get(k).ecosystem }, version: unique.get(k).version })) });
    if (r.status !== 200 || !Array.isArray(r.json?.results)) {
      failedBatches++;
      if (i === 0) return { findings, notes: [`OSV.dev could not be reached (${r.error || `HTTP ${r.status}`}).`], ran: 0, failed: locks.length, unavailable: true };
      continue;
    }
    r.json.results.forEach((res, j) => {
      const ids = (res?.vulns || []).map((v) => v.id).filter(Boolean);
      if (ids.length) hits.set(chunk[j], ids);
    });
  }
  if (failedBatches) notes.push(`OSV.dev did not answer for ${failedBatches} batch(es) of packages, so some packages were not checked.`);

  // Advisory details (summary, severity, fixed versions), fetched once per id.
  const allIds = [...new Set([...hits.values()].flat())];
  if (allIds.length > MAX_DETAILS) notes.push(`${allIds.length} advisories matched; details were fetched for the first ${MAX_DETAILS}. Run \`npm audit\` (or your package manager's audit) for the rest.`);
  const details = new Map();
  let next = 0;
  let detailFailed = 0;
  const worker = async () => {
    while (next < Math.min(allIds.length, MAX_DETAILS)) {
      const id = allIds[next++];
      const r = await getJson(`${api}/v1/vulns/${encodeURIComponent(id)}`);
      if (r.status === 200 && r.json) details.set(id, r.json);
      else detailFailed++;
    }
  };
  await Promise.all(Array.from({ length: Math.min(8, allIds.length) }, worker));
  if (detailFailed) notes.push(`Details for ${detailFailed} advisory id(s) could not be fetched; they are reported with medium severity.`);

  for (const l of locks) {
    for (const pkg of l.packages) {
      const ids = hits.get(`${pkg.ecosystem}\0${pkg.name}\0${pkg.version}`);
      if (!ids) continue;
      // One advisory often has several ids (GHSA, CVE, PYSEC, GO-...): keep one per alias group, preferring GHSA.
      const ordered = [...ids].sort((a, b) => Number(!a.startsWith('GHSA-')) - Number(!b.startsWith('GHSA-')));
      const kept = [];
      const covered = new Set();
      for (const id of ordered) {
        const d = details.get(id);
        if (d?.withdrawn) continue;
        if (covered.has(id)) continue;
        kept.push({ id, d });
        covered.add(id);
        for (const a of d?.aliases || []) covered.add(a);
        for (const a of d?.related || []) if (/^(?:GHSA|PYSEC|GO|RUSTSEC)-/.test(a) && ids.includes(a)) covered.add(a);
      }
      if (!kept.length) continue;
      let sev = 'info';
      for (const k of kept) {
        const s = k.d ? osvSeverity(k.d) : 'medium';
        if (SEVERITY_RANK[s] > SEVERITY_RANK[sev]) sev = s;
      }
      const fixes = kept.map((k) => (k.d ? fixedVersion(k.d, pkg) : null)).filter(Boolean);
      fixes.sort((a, b) => (parseVersion(a) && parseVersion(b) ? cmpVersion(b, a) : 0));
      const fix = fixes[0] || null; // the highest fix covers every advisory listed
      const short = (t) => {
        const x = String(t || 'Known vulnerability').replace(/\s+/g, ' ').trim();
        return x.length <= 110 ? x : `${x.slice(0, 110).replace(/\s+\S*$/, '')}...`;
      };
      const titles = kept.slice(0, 3).map((k) => `${short(k.d?.summary || k.d?.details)} (${k.id})`);
      const more = kept.length > 3 ? ` (+${kept.length - 3} more)` : '';

      // Reachability.
      const imp = importedBy(ctx, pkg);
      const dir = isDirect(ctx, pkg);
      const dev = pkg.dev || dir.dev;
      let reach = '';
      let finalSev = sev;
      let confidence = 'high';
      if (imp.files.length) {
        reach = ` Your code imports it in ${imp.files.length} file${imp.files.length > 1 ? 's' : ''} (${imp.files.slice(0, 2).join(', ')}${imp.files.length > 2 ? ', ...' : ''}).`;
      } else if (imp.known && dir.direct === false) {
        reach = ' Your code does not import it: it is pulled in by other packages, so it is reachable only through them.';
        finalSev = downgrade(sev);
        confidence = 'medium';
      } else if (imp.known && dir.direct) {
        reach = ' It is a direct dependency, but no source file imports it (it may be used by a CLI, config or build step, or not at all).';
      }
      if (dev) {
        reach += ' It is a development dependency: it runs on developer machines and in CI, not in the shipped app.';
        finalSev = imp.files.length ? downgrade(finalSev) : 'low';
        confidence = 'medium';
      }
      const fixText = fix
        ? (dir.direct === false
          ? `Upgrade the package that depends on \`${pkg.name}\` so it resolves to ${fix} or later, then re-lock.${OVERRIDE_HINT[pkg.ecosystem] || ''}`
          : `Upgrade to ${fix} or later: ${(UPGRADE_HINT[pkg.ecosystem] || ((n, v) => `${n} ${v}`))(pkg.name, fix)}.`)
        : 'No fixed release is listed yet: check the advisory for a workaround, or replace the package.';
      const refs = kept.slice(0, 2).map((k) => `https://osv.dev/vulnerability/${k.id}`).join(' ');
      findings.push(finding('deps/known-vulnerability', {
        path: l.file.path,
        severity: finalSev,
        confidence,
        message: `${pkg.name}@${pkg.version} (${pkg.ecosystem}): ${titles.join('; ')}${more}.${reach}`,
        fix: `${fixText} ${refs}`,
        matchKey: `osv:${pkg.ecosystem}:${pkg.name}:${pkg.version}`,
        evidence: { ecosystem: pkg.ecosystem, package: pkg.name, version: pkg.version, advisories: kept.map((k) => k.id), fixedIn: fix, importedBy: imp.files.slice(0, 10), direct: dir.direct, dev, osvSeverity: sev },
      }));
    }
  }
  await markExploited(findings, details, notes);
  if (unpinnedPython(ctx)) notes.push(UNPINNED_NOTE);
  return { findings, notes, ran: locks.length, failed: 0, unavailable: false };
}

// ---------- used in real attacks ----------
const KEV_URL = () => process.env.PREFLIGHT_KEV_URL || 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';

/** Raise the flaws on CISA's list of vulnerabilities that attackers use, and put the reason first in the message. */
export async function markExploited(findings, details, notes) {
  const cves = (id) => [id, ...(details.get(id)?.aliases || [])].filter((x) => /^CVE-\d{4}-\d{4,}$/.test(x));
  if (!findings.some((f) => f.evidence?.advisories?.some((id) => cves(id).length))) return;
  const r = await getJson(KEV_URL());
  if (r.status !== 200 || !Array.isArray(r.json?.vulnerabilities)) {
    notes.push("CISA's list of exploited vulnerabilities could not be read, so findings are ranked by severity only.");
    return;
  }
  const kev = new Map(r.json.vulnerabilities.map((v) => [v.cveID, v]));
  for (const f of findings) {
    const cve = (f.evidence?.advisories || []).flatMap(cves).find((c) => kev.has(c));
    if (!cve) continue;
    const v = kev.get(cve);
    f.evidence.exploited = cve;
    f.title = 'Dependency with a vulnerability used in real attacks';
    f.message = `Attackers are known to use ${cve} (on CISA's list since ${String(v.dateAdded || '').slice(0, 10)}${/^known$/i.test(v.knownRansomwareCampaignUse || '') ? ', also in ransomware attacks' : ''}). Fix this one first. ${f.message}`;
    // Severity was lowered when the code never imports the package. A flaw in active use deserves the full weight, except in dev tools.
    if (!f.evidence.dev) f.severity = 'critical';
  }
}
