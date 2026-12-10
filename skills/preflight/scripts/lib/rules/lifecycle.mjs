// Session and token lifecycle (tokens that never expire, sessions kept across login) and unbounded page sizes.
import { defineRules, finding, matches } from './registry.mjs';
import { view } from '../context.mjs';
import { escapeRe } from '../util.mjs';

defineRules([
  { id: 'auth/jwt-no-expiry', category: 'auth', severity: 'medium', confidence: 'medium', title: 'JWT signed without an expiry', why: 'A token with no `exp` claim is valid forever. If one leaks (a log, a browser extension, a shared screenshot), it keeps working until you rotate the signing secret, which logs out every user.', fix: 'Set an expiry when signing: `jwt.sign(payload, secret, { expiresIn: "15m" })`, jose `.setExpirationTime("15m")`, PyJWT `{"exp": now + timedelta(minutes=15)}`. Use a refresh token (stored server-side, revocable) for long sessions.', cwe: 'CWE-613' },
  { id: 'auth/session-not-regenerated', category: 'auth', severity: 'medium', confidence: 'medium', title: 'Session id kept when the user logs in', why: 'The handler marks the existing session as logged in instead of starting a new one. An attacker who planted a session id in the victim\'s browser (session fixation) is then logged in as the victim.', fix: 'Regenerate the session on login before storing the user: `req.session.regenerate(() => { req.session.userId = user.id; ... })` (express-session), `session_regenerate_id(true)` (PHP), or log in through Passport `req.login()` (0.6+ regenerates for you).', cwe: 'CWE-384' },
  { id: 'web/unbounded-page-size', category: 'web', severity: 'medium', confidence: 'medium', title: 'Page size taken from the request with no maximum', why: 'The number of rows to return comes straight from the request. One request with `limit=1000000` loads the whole table: slow queries for everyone, a large bill, and an easy way to scrape all data in one call.', fix: 'Clamp it on the server: `const limit = Math.min(Number(q.limit) || 20, 100)`, zod `z.coerce.number().int().min(1).max(100)`, FastAPI `limit: int = Query(20, le=100)`.', cwe: 'CWE-770' },
]);

/** The call's argument text starting at the opening parenthesis index (balanced, strings skipped, capped). */
function callArgs(code, open) {
  let depth = 0;
  let q = null;
  for (let i = open; i < code.length && i - open < 1500; i++) {
    const c = code[i];
    if (q) {
      if (c === '\\') i++;
      else if (c === q) q = null;
      continue;
    }
    if (c === '"' || c === "'" || c === '`') q = c;
    else if (c === '(') depth++;
    else if (c === ')' && --depth === 0) return code.slice(open + 1, i);
  }
  return code.slice(open + 1, open + 1500);
}

const EXPIRY = /\bexpiresIn\b|\bexpires_in\b|\bexp\s*[:=]|['"]exp['"]\s*:|\bmaxAge\b|\bexpiresAt\b|setExpirationTime/;
// A timestamp claim the app checks itself (`createdAt`, `iat`) or options passed in by the caller: expiry may live elsewhere.
const CUSTOM_AGE = /\b(?:createdAt|created_at|issuedAt|issued_at|iat|timestamp|expires|validUntil|valid_until|ttl|notAfter)\b/;

/** Top-level arguments of a call's argument text. */
function splitArgs(text) {
  const out = [];
  let depth = 0;
  let q = null;
  let cur = '';
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    cur += c;
    if (q) {
      if (c === '\\') cur += text[++i] || '';
      else if (c === q) q = null;
      continue;
    }
    if (c === '"' || c === "'" || c === '`') q = c;
    else if ('([{'.includes(c)) depth++;
    else if (')]}'.includes(c)) depth--;
    else if (c === ',' && depth === 0) {
      out.push(cur.slice(0, -1).trim());
      cur = '';
    }
  }
  if (cur.trim()) out.push(cur.trim());
  return out;
}

/** Does this sign() call leave the token without any expiry we can see? */
function signedWithoutExpiry(args, lang = 'js') {
  if (EXPIRY.test(args)) return false;
  const parts = splitArgs(args);
  if (parts.some((p) => /\.\.\./.test(p))) return false; // options spread in from the caller
  if (lang === 'js' && parts.length >= 3 && !/^\{/.test(parts[2])) return false; // options object built elsewhere
  if (CUSTOM_AGE.test(parts[0] || '')) return false;
  return true;
}

export function checkLifecycle(ctx) {
  const out = [];
  let nestJwtFlagged = false;
  for (const f of ctx.files) {
    if (f.isBuilt || f.isNonProd || f.isClient) continue;
    const v = view(f);
    if (!v) continue;
    const code = v.structural || v.code;

    if (f.lang === 'js') {
      // jsonwebtoken
      if (/jsonwebtoken/.test(code) || /\bjwt\.sign\s*\(/.test(code)) {
        for (const m of matches(code, /\b(?:jwt|jsonwebtoken|JWT)\.sign\s*\(/g)) {
          const args = callArgs(code, m.index + m[0].length - 1);
          if (!signedWithoutExpiry(args)) continue;
          // The payload is a variable: look for an `exp` set on it just above.
          const before = code.slice(Math.max(0, m.index - 1200), m.index);
          if (EXPIRY.test(before.split(/\n(?:export\s|async\s+function|function\s)/).pop())) continue;
          out.push(finding('auth/jwt-no-expiry', { file: f, index: m.index }));
        }
      }
      // jose
      for (const m of matches(code, /new\s+SignJWT\s*\(/g)) {
        const chain = code.slice(m.index, m.index + 900).split(/\.sign\s*\(/)[0];
        if (/setExpirationTime|\bexp\s*:/.test(chain)) continue;
        out.push(finding('auth/jwt-no-expiry', { file: f, index: m.index, message: 'A jose `SignJWT` token is signed without `.setExpirationTime(...)`, so it never expires.' }));
      }
      // NestJS JwtModule without a default expiry (each sign() call would have to pass one).
      if (!nestJwtFlagged) {
        for (const m of matches(code, /JwtModule\.register(?:Async)?\s*\(/g)) {
          const args = callArgs(code, m.index + m[0].length - 1);
          if (EXPIRY.test(args) || /useClass|useExisting|ConfigService|config\.get|configService/.test(args)) continue;
          ctx._nestSignExpiry ??= ctx.files.some((x) => x.lang === 'js' && /[jJ]wtService\.sign(?:Async)?\s*\([^)]{0,400}(?:expiresIn|\bexp\b|\biat\b)/.test(view(x)?.code || ''));
          if (ctx._nestSignExpiry) continue;
          nestJwtFlagged = true;
          out.push(finding('auth/jwt-no-expiry', { file: f, index: m.index, message: '`JwtModule` is registered without `signOptions.expiresIn`, and no `jwtService.sign()` call sets one, so issued tokens never expire.' }));
        }
      }
      // express-session: the session is marked logged in without regenerate().
      if (/req\.session\b/.test(code) && !/\.regenerate\s*\(/.test(code)) {
        for (const m of matches(code, /\breq\.session\.(?:userId|user_id|user|uid|accountId|account|authenticated|isAuthenticated|loggedIn|isLoggedIn|isAdmin)\s*=(?!=)\s*(?!null\b|undefined\b|false\b)/g)) {
          const before = code.slice(Math.max(0, m.index - 1500), m.index);
          // A login: credentials were just checked.
          if (!/password|bcrypt|argon2|compare\s*\(|verify\w*\s*\(|login|signin|sign_in|authenticate/i.test(before)) continue;
          out.push(finding('auth/session-not-regenerated', { file: f, index: m.index }));
          break;
        }
      }
      unboundedJs(f, v, code, out);
    } else if (f.lang === 'py') {
      for (const m of matches(code, /\bjwt\.encode\s*\(/g)) {
        const args = callArgs(code, m.index + m[0].length - 1);
        const before = code.slice(Math.max(0, m.index - 1200), m.index).split(/\ndef\s/).pop();
        if (!signedWithoutExpiry(args, 'py') || EXPIRY.test(before) || /["']exp["']/.test(before) || /\*\*\w+/.test(args)) continue;
        out.push(finding('auth/jwt-no-expiry', { file: f, index: m.index }));
      }
      unboundedPy(f, v, code, out);
    } else if (f.lang === 'php') {
      if (/\$_SESSION\s*\[\s*['"](?:user_?id|user|uid|logged_?in|auth\w*|is_?admin|account\w*)['"]\s*\]\s*=(?!=)/i.test(code) && !/session_regenerate_id\s*\(/.test(code) && /password_verify|login|authenticate/i.test(code)) {
        const m = code.match(/\$_SESSION\s*\[\s*['"](?:user_?id|user|uid|logged_?in|auth\w*|is_?admin|account\w*)['"]\s*\]\s*=(?!=)/i);
        out.push(finding('auth/session-not-regenerated', { file: f, index: m.index, message: 'The login stores the user in `$_SESSION` without `session_regenerate_id(true)` first.' }));
      }
    }
  }
  return out;
}

const LIMIT_NAME = '(?:limit|take|pageSize|page_size|perPage|per_page|size|count|first|last|max|maxResults|max_results|top)';

function unboundedJs(f, v, code, out) {
  if (!(f.isRoute || f.isAction || f.isExpressLike || f.isServer)) return;
  // Bounded by a schema or a clamp anywhere in the handler file.
  if (new RegExp(String.raw`${LIMIT_NAME}\s*:\s*z[\s\S]{0,160}?\.max\(|${LIMIT_NAME}\s*:\s*(?:yup|Joi|v|t)\.[\s\S]{0,160}?\.max\(|@Max\(\s*\d`, 'i').test(code)) return;
  const reqValue = String.raw`(?:(?:req|request|ctx|ctx\.request)\.query\??\.|\bquery\??\.|searchParams\.get\(\s*['"]|c\.req\.query\(\s*['"])\s*${LIMIT_NAME}\b`;
  // The value must reach a database call, not a command object or a function that validates it later.
  const DB_CALL = /\.(?:findMany|findAll|find|findAndCountAll|findAndCount|aggregate|paginate|getMany|getManyAndCount)\s*\(|\b(?:prisma|db|knex|sql|supabase)\b[\s\S]{0,200}$|\.from\(\s*['"`]\w+['"`]\s*\)|\.select\s*\(/;
  const nearDb = (i) => DB_CALL.test(code.slice(Math.max(0, i - 350), i));
  // A bare `query` counts only when this file binds it to the raw request (not to a parsed or validated object).
  const rawQuery = /(?:const|let|var)\s+query\s*=\s*(?:req|request|ctx|ctx\.request|c\.req)\.query\b|\{\s*[^}]*\bquery\b[^}]*\}\s*=\s*(?:req|request|ctx|ctx\.request)\b|\(\s*\{\s*[^}]*\bquery\b[^}]*\}\s*(?::[^)]*)?\)\s*=>/.test(code)
    && !/(?:const|let)\s+query\s*=\s*(?:await\s+)?[\w.]*(?:parse|safeParse|validate|parseAsync)\w*\s*\(/.test(code);
  const fromRequest = (text) => !/(?<![.\w])query\??\./.test(text.replace(/(?:req|request|ctx|ctx\.request)\.query/g, '')) || rawQuery;
  const sinkForm = (t) => /^\.(?:limit|take)\b/.test(t) || /^LIMIT\s/.test(t);
  const rx = new RegExp(String.raw`\b(?:take|limit|first|last|pageSize|perPage)\s*:\s*(?:Number|parseInt|parseFloat|\+)?\s*\(?\s*${reqValue}|\.(?:limit|take)\s*\(\s*(?:Number|parseInt|\+)?\s*\(?\s*${reqValue}|\bLIMIT\s+\$\{\s*(?:Number|parseInt)?\(?\s*${reqValue}`, 'gi');
  for (const m of matches(code, rx)) {
    const near = code.slice(Math.max(0, m.index - 400), m.index + m[0].length + 120);
    if (/Math\.min|clamp|>\s*(?:MAX|max)\w*|MAX_\w*(?:LIMIT|PAGE|SIZE)|min\(\s*\w+\s*,\s*\d+|\.max\(/.test(near)) continue;
    if (!fromRequest(m[0])) continue;
    if (!sinkForm(m[0]) && !nearDb(m.index)) continue;
    out.push(finding('web/unbounded-page-size', { file: f, index: m.index }));
    return;
  }
  // `const limit = Number(searchParams.get('limit'))` used as `take: limit`, never clamped.
  for (const m of matches(code, new RegExp(String.raw`(?:const|let)\s+(${LIMIT_NAME})\s*=\s*(?:Number|parseInt|parseFloat|\+)?\s*\(?\s*${reqValue}[^;\n]*`, 'gi'))) {
    if (/Math\.min|clamp|\|\|\s*\d+\s*,\s*\d+\)/.test(m[0])) continue;
    const name = m[1];
    const n = escapeRe(name);
    const after = code.slice(m.index + m[0].length, m.index + 2500);
    if (new RegExp(String.raw`Math\.min\([^)]*\b${n}\b|\b${n}\s*>\s*\w|\b${n}\s*=\s*Math\.min|if\s*\([^)]*\b${n}\b[^)]*>`).test(after)) continue;
    const use = after.match(new RegExp(String.raw`\b(?:take|limit|first|pageSize|perPage)\s*:\s*${n}\b|\.(?:limit|take)\s*\(\s*${n}\s*\)|LIMIT\s+\$\{\s*${n}\s*\}`));
    if (!use) continue;
    const useAt = m.index + m[0].length + use.index;
    if (!fromRequest(m[0])) continue;
    if (!sinkForm(use[0]) && !nearDb(useAt)) continue;
    out.push(finding('web/unbounded-page-size', { file: f, index: m.index }));
    return;
  }
}

function unboundedPy(f, v, code, out) {
  // FastAPI: `limit: int = 100` (or `Query(100)`) with no `le=` reaching `.limit(limit)` / `[:limit]` / `.offset(...).limit(limit)`.
  for (const m of matches(code, new RegExp(String.raw`\bdef\s+\w+\s*\([^)]{0,600}?\b(${LIMIT_NAME})\s*:\s*int\s*=\s*(?:Query\s*\(([^)]*)\)|\d+)`, 'gi'))) {
    if (m[2] !== undefined && /\ble\s*=|\blt\s*=/.test(m[2])) continue;
    const name = m[1];
    const n = escapeRe(name);
    const body = code.slice(m.index, m.index + 3000).split(/\n(?:@|def\s|class\s)/)[0];
    if (!new RegExp(String.raw`\.limit\(\s*${n}\s*\)|\[\s*[\w]*\s*:\s*${n}\s*\]|LIMIT\s*%s|limit=${n}\b`).test(body)) continue;
    if (new RegExp(String.raw`min\(\s*${n}|${n}\s*=\s*min\(|if\s+${n}\s*>`).test(body)) continue;
    out.push(finding('web/unbounded-page-size', { file: f, index: m.index + m[0].indexOf(name) }));
  }
}
