// Shared helpers. Zero dependencies, Node 18+.
import { createHash } from 'node:crypto';

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
export const SEVERITY_RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

export function sevAtLeast(sev, min) {
  return SEVERITY_RANK[sev] >= SEVERITY_RANK[min];
}

export function sha(text, len = 16) {
  return createHash('sha256').update(String(text)).digest('hex').slice(0, len);
}

/** Shannon entropy in bits per character. */
export function entropy(str) {
  if (!str) return 0;
  const freq = new Map();
  for (const ch of str) freq.set(ch, (freq.get(ch) || 0) + 1);
  let e = 0;
  const n = str.length;
  for (const c of freq.values()) {
    const p = c / n;
    e -= p * Math.log2(p);
  }
  return e;
}

// Long markers are matched anywhere; short ones only as whole words so random
// key material ("...hErE...") is never mistaken for a placeholder.
const PLACEHOLDER_LONG = ['example', 'sample', 'dummy', 'placeholder', 'redacted', 'insert', 'replace', 'changeme', 'change_me', 'change-me', 'changethis', 'change_this', 'change-this', 'mypassword', 'notreal', 'not_real', 'not-a-real', 'abcdefghij', '0123456789abcdef', '1234567890', '********'];
const PLACEHOLDER_SHORT = /(?:^|[^a-z0-9])(?:your|my|fake|todo|here|mock|fixme|lorem|test|dev|demo|foo|bar|xxx+|abc|key|secret|token|password)(?:[^a-z0-9]|$)/i;

// Words that template values are built from ("Your_Secret_Key_Here", "replace-with-your-own-token").
const PH_WORDS = /your|my|key|secret|token|api|here|replace|with|own|the|test|dev|insert|value|dummy|from|dashboard|for|only|local|development|production|prod|put|before|running|goes|please|super|change|this|use|used|sample|example|placeholder|password|access|client|default|fake|mock|not|real|demo|foo|bar|xyz|abc|todo|app|project|account|stripe|github|openai|supabase|google|aws/gi;

function looksRandom(v) {
  const alnum = v.replace(/[^A-Za-z0-9]/g, '');
  if (alnum.length < 24) return false;
  // Judge the part that is not template words: "<random>_key-<random>" is a token, "your_key_here" is not.
  const core = alnum.replace(PH_WORDS, '');
  if (core.length < 20 || core.length / alnum.length < 0.7) return false;
  const classes = [/[a-z]/, /[A-Z]/, /\d/].filter((re) => re.test(core)).length;
  // Hex has 16 symbols, so even a random hex token tops out near 4 bits per character.
  const minEntropy = /^[0-9a-f]+$/i.test(core) ? 3.2 : 3.9;
  return classes >= 2 && entropy(core) >= minEntropy;
}

/** True when a candidate secret is obviously a placeholder, template or reference. */
export function isPlaceholder(value) {
  if (!value) return true;
  const v = String(value).trim();
  if (v.length < 4) return true;
  const low = v.toLowerCase();
  if (/^\$\{|^\$\(|^\{\{|^<.*>$|^%[a-z_]+%$|^\[.*\]$/i.test(v)) return true;
  if (/process\.env|import\.meta\.env|os\.environ|getenv|env\(|secrets\./i.test(v)) return true;
  if (PLACEHOLDER_LONG.some((w) => low.includes(w))) return true;
  // A short word ("key", "dev", "bar") between separators marks a template, unless the value is
  // clearly a random token that happens to contain one (real tokens use _ and - too).
  if (PLACEHOLDER_SHORT.test(v) && !looksRandom(v)) return true;
  if (/x{6,}/i.test(v)) return true;
  // Runs of one character ("00000000") or mostly masked values.
  if (/(.)\1{7,}/.test(v)) return true;
  const stars = (v.match(/[*•]/g) || []).length;
  if (stars / v.length > 0.3) return true;
  if (/d[o0]n[o0]?t[-_ ]?use|do[-_ ]?not[-_ ]?use|not[-_ ]?for[-_ ]?production|insecure[-_ ]?default/i.test(v)) return true;
  // Base64 of a sentence ("This is an example of ...") wrapped as a secret.
  const b64 = v.replace(/^[A-Za-z]{2,10}_/, '');
  if (/^[A-Za-z0-9+/]{16,}={0,2}$/.test(b64)) {
    try {
      const text = Buffer.from(b64, 'base64').toString('latin1');
      const printable = (text.match(/[\x20-\x7e]/g) || []).length / Math.max(1, text.length);
      if (printable > 0.95 && /\b(this is|example|sample|placeholder|dummy|fake|test|not a real|changeme|secret|loopback|webhook|signing)\b/i.test(text)) return true;
      // Random key bytes are never mostly letters and spaces; readable decoded text means a hand-written fake.
      const letters = (text.match(/[A-Za-z ]/g) || []).length / Math.max(1, text.length);
      if (printable > 0.98 && letters > 0.8 && text.length >= 12) return true;
    } catch {
      /* not base64 */
    }
  }
  return false;
}

/** Values that are public or well known by design: publishable keys and the local Supabase demo keys. */
export function isPublicByDesign(value) {
  const v = String(value || '').trim();
  if (/^(?:sb_publishable_|pk_(?:live|test)_|phc_|NEXT_PUBLIC_)/.test(v)) return true; // phc_: PostHog project keys are public
  if (/^eyJ[\w-]+\.eyJ[\w-]+\.[\w-]+$/.test(v)) {
    const payload = decodeJwtPayload(v);
    if (payload && payload.iss === 'supabase-demo') return true;
    if (payload && payload.role === 'anon') return true;
  }
  return false;
}

/** Mask a secret for display: keeps a recognisable prefix and the last 2 characters. */
export function mask(secret, keepPrefix = 4) {
  const s = String(secret);
  if (s.length <= 8) return '*'.repeat(s.length);
  // Keep provider prefixes like "sk_live_" readable.
  const prefixMatch = s.match(/^([A-Za-z]{1,8}[_-](?:[A-Za-z0-9]{1,8}[_-])?)/);
  let prefix = prefixMatch ? prefixMatch[1] : '';
  if (prefix.length > 12) prefix = prefix.slice(0, 12);
  const head = s.slice(0, Math.min(s.length - 6, prefix.length + keepPrefix));
  return `${head}…${s.slice(-2)} (${s.length} chars)`;
}

/** Precompute line start offsets so index -> line/column is O(log n). */
export function lineIndex(content) {
  const starts = [0];
  for (let i = 0; i < content.length; i++) if (content.charCodeAt(i) === 10) starts.push(i + 1);
  return starts;
}

export function posAt(starts, index) {
  let lo = 0;
  let hi = starts.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (starts[mid] <= index) lo = mid;
    else hi = mid - 1;
  }
  return { line: lo + 1, column: index - starts[lo] + 1 };
}

/**
 * Blank out JS/TS comments while keeping every character offset and newline,
 * so regexes on the result report correct line numbers. String- and
 * template-aware; regex literals are treated as code (good enough for rules).
 */
export function stripJsComments(src) {
  const out = src.split('');
  let i = 0;
  const n = src.length;
  const tplDepth = []; // stack of brace depths for nested template expressions
  let braceDepth = 0;
  while (i < n) {
    const c = src[i];
    const next = src[i + 1];
    if (c === '/' && next === '/') {
      while (i < n && src[i] !== '\n') out[i++] = ' ';
      continue;
    }
    if (c === '/' && next === '*') {
      out[i] = ' ';
      out[i + 1] = ' ';
      i += 2;
      while (i < n && !(src[i] === '*' && src[i + 1] === '/')) {
        if (src[i] !== '\n') out[i] = ' ';
        i++;
      }
      if (i < n) {
        out[i] = ' ';
        out[i + 1] = ' ';
        i += 2;
      }
      continue;
    }
    if (c === '"' || c === "'") {
      i++;
      while (i < n && src[i] !== c && src[i] !== '\n') i += src[i] === '\\' ? 2 : 1;
      i++;
      continue;
    }
    if (c === '`') {
      i++;
      while (i < n && src[i] !== '`') {
        if (src[i] === '\\') {
          i += 2;
          continue;
        }
        if (src[i] === '$' && src[i + 1] === '{') {
          tplDepth.push(braceDepth);
          braceDepth++;
          i += 2;
          break;
        }
        i++;
      }
      if (src[i] === '`') i++;
      continue;
    }
    if (c === '{') braceDepth++;
    if (c === '}') {
      braceDepth--;
      if (tplDepth.length && tplDepth[tplDepth.length - 1] === braceDepth) {
        tplDepth.pop();
        // Resume inside the template literal.
        i++;
        while (i < n && src[i] !== '`') {
          if (src[i] === '\\') {
            i += 2;
            continue;
          }
          if (src[i] === '$' && src[i + 1] === '{') {
            tplDepth.push(braceDepth);
            braceDepth++;
            i += 2;
            break;
          }
          i++;
        }
        if (src[i] === '`') i++;
        continue;
      }
    }
    i++;
  }
  return out.join('');
}

/** Blank out `#` comments (Python, shell, YAML, TOML, env) outside quotes. */
export function stripHashComments(src) {
  return src
    .split('\n')
    .map((line) => {
      let q = null;
      for (let i = 0; i < line.length; i++) {
        const c = line[i];
        if (q) {
          if (c === '\\') i++;
          else if (c === q) q = null;
        } else if (c === '"' || c === "'") q = c;
        else if (c === '#') return line.slice(0, i) + ' '.repeat(line.length - i);
      }
      return line;
    })
    .join('\n');
}

/** Blank out SQL comments (-- and block). */
export function stripSqlComments(src) {
  const out = src.split('');
  let i = 0;
  const n = src.length;
  while (i < n) {
    if (src[i] === "'") {
      i++;
      while (i < n && !(src[i] === "'" && src[i + 1] !== "'")) i += src[i] === "'" ? 2 : 1;
      i++;
      continue;
    }
    if (src[i] === '-' && src[i + 1] === '-') {
      while (i < n && src[i] !== '\n') out[i++] = ' ';
      continue;
    }
    if (src[i] === '/' && src[i + 1] === '*') {
      while (i < n && !(src[i] === '*' && src[i + 1] === '/')) {
        if (src[i] !== '\n') out[i] = ' ';
        i++;
      }
      if (i < n) {
        out[i] = ' ';
        out[i + 1] = ' ';
        i += 2;
      }
      continue;
    }
    i++;
  }
  return out.join('');
}

// ---------- semver (subset: x.y.z with optional prerelease) ----------
export function parseVersion(v) {
  if (!v) return null;
  const m = String(v).trim().match(/(\d+)\.(\d+)(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?/);
  if (!m) return null;
  return { major: +m[1], minor: +m[2], patch: +(m[3] || 0), pre: m[4] || null, raw: m[0] };
}

export function cmpVersion(a, b) {
  const pa = typeof a === 'string' ? parseVersion(a) : a;
  const pb = typeof b === 'string' ? parseVersion(b) : b;
  if (!pa || !pb) return 0;
  for (const k of ['major', 'minor', 'patch']) if (pa[k] !== pb[k]) return pa[k] < pb[k] ? -1 : 1;
  if (pa.pre && !pb.pre) return -1;
  if (!pa.pre && pb.pre) return 1;
  if (pa.pre && pb.pre) return pa.pre < pb.pre ? -1 : pa.pre > pb.pre ? 1 : 0;
  return 0;
}

/**
 * Does `version` satisfy an npm range? Covers what package.json files use in practice:
 * exact, ^, ~, x-ranges, comparators (>=, <, ...), space-separated AND and `||`.
 */
export function satisfies(version, range) {
  const v = parseVersion(version);
  if (!v || range == null) return false;
  const r = String(range).trim();
  if (r === '' || r === '*' || r === 'latest' || r === 'x') return true;
  if (/^(workspace:|file:|link:|git|github:|https?:|npm:)/.test(r)) return false;
  return r.split('||').some((alt) => alt.trim().split(/\s+/).filter(Boolean).every((c) => comparatorOk(v, c)));
}

function comparatorOk(v, c) {
  const m = c.match(/^(\^|~|>=|<=|>|<|=)?v?(\d+|x|\*)(?:\.(\d+|x|\*))?(?:\.(\d+|x|\*))?(?:-([0-9A-Za-z.-]+))?$/);
  if (!m) return false;
  const op = m[1] || '';
  const wild = (x) => x === undefined || x === 'x' || x === '*';
  const [maj, min, pat] = [m[2], m[3], m[4]];
  const base = { major: wild(maj) ? 0 : +maj, minor: wild(min) ? 0 : +min, patch: wild(pat) ? 0 : +pat, pre: m[5] || null };
  const cmp = cmpVersion(v, base);
  if (op === '>=') return cmp >= 0;
  if (op === '>') return cmp > 0;
  if (op === '<=') return cmp <= 0;
  if (op === '<') return cmp < 0;
  if (op === '^') {
    if (cmp < 0) return false;
    if (base.major > 0 || wild(min)) return v.major === base.major;
    if (base.minor > 0 || wild(pat)) return v.major === 0 && v.minor === base.minor;
    return v.major === 0 && v.minor === 0 && v.patch === base.patch;
  }
  if (op === '~') {
    if (cmp < 0) return false;
    return wild(min) ? v.major === base.major : v.major === base.major && v.minor === base.minor;
  }
  // exact or x-range
  if (wild(maj)) return true;
  if (v.major !== base.major) return false;
  if (wild(min)) return true;
  if (v.minor !== base.minor) return false;
  if (wild(pat)) return true;
  return cmp === 0;
}

/** Lowest version a package.json range can resolve to ("^15.1.0" -> "15.1.0"). */
export function rangeFloor(range) {
  if (!range || /^(workspace:|file:|link:|git|github:|https?:)/.test(range)) return null;
  if (range === '*' || range === 'latest' || range === '') return null;
  return parseVersion(range.replace(/^[\^~>=<v\s]+/, ''))?.raw || null;
}

// ---------- glob (minimal: **, *, ?, {a,b}) ----------
const globCache = new Map();
export function globToRegExp(glob) {
  if (globCache.has(glob)) return globCache.get(glob);
  let g = glob.replace(/\\/g, '/');
  if (g.startsWith('./')) g = g.slice(2);
  let re = '';
  for (let i = 0; i < g.length; i++) {
    const c = g[i];
    if (c === '*') {
      if (g[i + 1] === '*') {
        const slash = g[i + 2] === '/';
        re += slash ? '(?:.*/)?' : '.*';
        i += slash ? 2 : 1;
      } else re += '[^/]*';
    } else if (c === '?') re += '[^/]';
    else if (c === '{') {
      const end = g.indexOf('}', i);
      if (end === -1) re += '\\{';
      else {
        re += '(?:' + g.slice(i + 1, end).split(',').map(escapeRe).join('|') + ')';
        i = end;
      }
    } else re += escapeRe(c);
  }
  // A bare directory name or pattern without slash matches at any depth.
  const anchored = g.includes('/') ? `^${re}(?:/.*)?$` : `(?:^|/)${re}(?:/.*)?$`;
  const rx = new RegExp(anchored);
  globCache.set(glob, rx);
  return rx;
}

export function matchesAny(path, globs) {
  return (globs || []).some((g) => globToRegExp(g).test(path));
}

export function escapeRe(s) {
  return s.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&');
}

export function levenshtein(a, b, max = 3) {
  if (Math.abs(a.length - b.length) > max) return max + 1;
  const prev = new Array(b.length + 1);
  for (let j = 0; j <= b.length; j++) prev[j] = j;
  for (let i = 1; i <= a.length; i++) {
    let diag = prev[0];
    prev[0] = i;
    let rowMin = prev[0];
    for (let j = 1; j <= b.length; j++) {
      const tmp = prev[j];
      prev[j] = Math.min(prev[j] + 1, prev[j - 1] + 1, diag + (a[i - 1] === b[j - 1] ? 0 : 1));
      diag = tmp;
      if (prev[j] < rowMin) rowMin = prev[j];
    }
    if (rowMin > max) return max + 1;
  }
  return prev[b.length];
}

/** Decode a JWT payload without verifying it (used only to read the "role" claim). */
export function decodeJwtPayload(token) {
  const parts = String(token).split('.');
  if (parts.length !== 3) return null;
  try {
    const json = Buffer.from(parts[1].replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8');
    const obj = JSON.parse(json);
    return obj && typeof obj === 'object' ? obj : null;
  } catch {
    return null;
  }
}

export function plural(n, word, pluralWord) {
  return `${n} ${n === 1 ? word : pluralWord || word + 's'}`;
}

/**
 * The part of a (possibly huge, minified) line around a 1-based column, so a snippet shows the
 * match instead of the start of the line, and building it never touches the whole line.
 */
export function lineWindow(line, column = 1, minEnd = 0) {
  if (line.length <= 300) return line;
  const start = Math.max(0, column - 1 - 80);
  const end = Math.min(line.length, Math.max(start + 300, minEnd + 20));
  return `${start > 0 ? '… ' : ''}${line.slice(start, end)}${end < line.length ? ' …' : ''}`;
}

export function truncate(s, n = 140) {
  const t = String(s).replace(/\s+/g, ' ').trim();
  return t.length > n ? t.slice(0, n - 1) + '…' : t;
}
