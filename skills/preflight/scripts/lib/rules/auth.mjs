// Authentication and authorization: unprotected endpoints, IDOR, admin areas,
// client-supplied identity, JWT/session/cookie/password handling.
import { posix } from 'node:path';
import { defineRules, finding, matches } from './registry.mjs';
import { view } from '../context.mjs';
import { parseEnv, resolveImport, envFileKind } from './exposure.mjs';
import { isEnvTemplate } from '../walk.mjs';
import { isPlaceholder, escapeRe } from '../util.mjs';

export const AUTH_SIGNAL = /\b(?:auth|getAuth|currentUser|getServerSession|getSession|getUser|getClaims|getToken|requireAuth\w*|requireUser\w*|requireAdmin\w*|requireSession\w*|requireRole\w*|ensureAuth\w*|ensureUser\w*|withAuth\w*|isAuthenticated|verifyToken\w*|verifyAuth\w*|verifyIdToken|verifySession\w*|verifyJwt\w*|validateRequest|validateSession\w*|validateToken\w*|jwtVerify|getKindeServerSession|withApiAuthRequired|getAccessToken|getCurrentUser\w*|getLoggedInUser\w*|checkAuth\w*|assertAuth\w*|assertUser\w*|authenticate\w*|authorize\w*|getViewer|getSessionUser\w*|hasRole|checkPermission\w*|checkRole\w*|requirePermission\w*)\s*\(|jwt\.verify\s*\(|\.auth\.(?:getUser|getClaims|getSession|api\.getSession)\s*\(|\bauth\.protect\s*\(|\.protect\s*\(\s*\)|session\??\.user|\breq\.user\b|\brequest\.user\b|locals\.(?:user|session)|ctx\.(?:user|session)|headers\(\)\.get\(\s*['"]authorization|\.headers\.get\(\s*['"]authorization|req\.headers\.authorization|req\.headers\[['"]authorization|['"]x-api-key['"]|CRON_SECRET|timingSafeEqual|protectedProcedure|authedProcedure|authActionClient|authenticatedAction|privateProcedure|\bverify\w*(?:Token|Session|Auth|Signature|Jwt|Key|Hmac|Request|Caller)\w*\s*\(|\bvalidate\w*(?:Token|Session|Auth|ApiKey)\w*\s*\(|\.get\(\s*['"]authorization['"]\s*\)|verifySignatureAppRouter|verifySignatureEdge|new\s+Receiver\s*\(|@upstash\/workflow|@upstash\/qstash\/nextjs|serveMany|unkey\.keys\.verify|verifyKey\s*\(/i;
export const RATE_LIMIT_SIGNAL = /rate.?limit|loginAttempts|login_attempts|failedAttempts|failed_attempts|failedLogin\w*|lock(?:ed)?_?[Uu]ntil|lockout|maxAttempts|MAX_LOGIN_ATTEMPTS|ratelimit|limiter|throttl|slowDown|arcjet|@unkey|unkey\.|checkLimit|consumeLimit|quota|usage(?:Limit|Exceeded|Check)|\w*Usage\w*Exceeded|checkUsage|creditsRemaining|deductCredits|\bcredits?\b.{0,800}(?:<|<=|>=|>)|tokensRemaining|botid|turnstile|recaptcha|hcaptcha/i;
export const DB_WRITE = /\b(?:prisma|db|tx|client|ctx\.db)\.\w+\.(?:create|createMany|update|updateMany|upsert|delete|deleteMany)\s*\(|\.from\(\s*['"`][\w-]+['"`]\s*\)\s*\.(?:insert|update|upsert|delete)\s*\(|\.(?:insert|upsert)\s*\(\s*[[{\w]|\.update\s*\(\s*\{|\.delete\s*\(\s*\)|\b(?:db|tx)\s*\.\s*(?:insert|update|delete)\s*\(|\.(?:save|destroy|findByIdAndUpdate|findByIdAndDelete|findOneAndUpdate|findOneAndDelete|deleteOne|deleteMany|updateOne|updateMany|insertOne|insertMany|replaceOne|bulkWrite)\s*\(|\b(?:setDoc|updateDoc|deleteDoc|addDoc)\s*\(|\.collection\([^)]{0,800}\)\s*\.(?:add|doc\([^)]{0,800}\)\s*\.(?:set|update|delete))\s*\(|sql`\s*(?:INSERT|UPDATE|DELETE)\b|\.(?:query|execute|run)\(\s*[`'"]\s*(?:INSERT|UPDATE|DELETE)\b/i;
const OWNERSHIP = /\b(?:projectId\s*:\s*(?:workspace|project|ctx|session)|(?:workspace|project|team|org|organization|tenant|account)\??\.id\b|userId|user_id|ownerId|owner_id|authorId|author_id|createdBy|created_by|creatorId|tenantId|tenant_id|orgId|org_id|organizationId|organization_id|teamId|team_id|workspaceId|workspace_id|accountId|account_id|memberId|uid)\b|session\??\.user\??\.id|user\??\.id\b|auth\.uid|currentUser\??\.id/;

defineRules([
  { id: 'auth/unprotected-mutation', category: 'auth', severity: 'high', confidence: 'medium', title: 'Endpoint changes data without checking who is calling', why: 'This handler writes to the database but has no authentication check, and no middleware protects its path. Anyone who finds the URL (it is in your client bundle) can call it directly with curl.', fix: 'Get the user at the top of the handler (`const user = await getUser()` / `auth()` / `supabase.auth.getUser()`), return 401 when missing, and scope every query to that user.', cwe: 'CWE-306' },
  { id: 'auth/public-endpoint', category: 'auth', severity: 'medium', confidence: 'low', title: 'Public endpoint with no auth or rate limit', why: 'This POST/PUT/PATCH/DELETE handler is reachable by anyone and has neither an auth check nor rate limiting. If it sends email, calls a paid API or writes data, it can be abused at scale.', fix: 'If it is meant to be public (contact form, waitlist), add rate limiting (e.g. @upstash/ratelimit by IP), input validation (zod) and a bot check (Turnstile). Otherwise require auth.', cwe: 'CWE-306' },
  { id: 'auth/server-action-unprotected', category: 'auth', severity: 'high', confidence: 'medium', title: 'Server Action writes data without an auth check', why: 'Every exported Server Action is a public HTTP endpoint. Hiding the button in the UI does not stop anyone from calling the action directly.', fix: 'Check the user inside the action itself (not only in the page/layout): `const user = await getUser(); if (!user) throw new Error("Unauthorized")`, then scope writes to user.id.', cwe: 'CWE-306' },
  { id: 'auth/client-supplied-identity', category: 'auth', severity: 'high', confidence: 'medium', title: 'User identity or role taken from the request body', why: 'The handler trusts a user id, owner id or role that the client sends. Anyone can change that value and act as another user, or make themselves an admin.', fix: 'Derive identity from the verified session on the server (`session.user.id`), never from the request. Ignore role/isAdmin fields from clients entirely.', cwe: 'CWE-639' },
  { id: 'auth/mass-assignment', category: 'auth', severity: 'high', confidence: 'medium', title: 'Request body written straight to the database', why: 'Passing the whole request body to create/update lets a caller set fields you never meant to expose, such as role, isAdmin, credits, ownerId or price.', fix: 'Validate with a schema that whitelists fields (zod `z.object({...})` strips unknown keys) and build the data object explicitly.', cwe: 'CWE-915' },
  { id: 'auth/idor-suspect', category: 'auth', severity: 'medium', confidence: 'low', title: 'Record fetched by id without an ownership check', why: 'The handler loads or changes a record by an id from the URL or body, but never compares it to the current user. Changing the id in the request may expose other users\' data (IDOR).', fix: 'Add the owner to the query: `where: { id, userId: session.user.id }` / `.eq("id", id).eq("user_id", user.id)`, or rely on RLS with the user-scoped Supabase client.', cwe: 'CWE-639' },
  { id: 'auth/admin-unprotected', category: 'auth', severity: 'high', confidence: 'medium', title: 'Admin area without server-side protection', why: 'Admin pages are rendered without any server-side auth check in the page, its layouts or middleware.', fix: 'Check the session AND an admin role in the admin layout (server component) or middleware, and again in every admin API route/server action.', cwe: 'CWE-285' },
  { id: 'auth/admin-no-role-check', category: 'auth', severity: 'medium', confidence: 'low', title: 'Admin area checks login but not role', why: 'The admin area requires a signed-in user, but nothing visible checks that the user is an admin. Any user who signs up can open it.', fix: 'Check a role that users cannot set themselves (Supabase app_metadata, Clerk publicMetadata, a roles table) in the admin layout/middleware and in admin APIs.', cwe: 'CWE-285' },
  { id: 'auth/client-only-guard', category: 'auth', severity: 'medium', confidence: 'low', title: 'Protected page guarded only in the browser', why: 'The page redirects unauthenticated users with client-side code. The guard is cosmetic: the data APIs it calls must enforce auth on their own.', fix: 'Protect the route on the server (middleware, server layout) and make sure every API it calls checks the session.', cwe: 'CWE-602' },
  { id: 'auth/jwt-decode-unverified', category: 'auth', severity: 'high', confidence: 'medium', title: 'JWT decoded without verifying the signature', why: '`decode` only base64-decodes the token. Anyone can forge a token with any user id or role and it will be accepted.', fix: 'Use `jwt.verify(token, secret, { algorithms: ["HS256"] })` or jose `jwtVerify()` with your key.', cwe: 'CWE-347' },
  { id: 'auth/jwt-alg-none', category: 'auth', severity: 'critical', title: 'JWT "none" algorithm accepted', why: 'Allowing `none` means unsigned tokens are accepted: full authentication bypass.', fix: 'Pin the expected algorithm: `{ algorithms: ["HS256"] }` (or RS256/ES256).', cwe: 'CWE-347' },
  { id: 'auth/hardcoded-signing-secret', category: 'auth', severity: 'high', title: 'Token/session signing secret hardcoded', why: 'The secret that signs JWTs or session cookies is a literal in the code, so anyone with the source can mint valid sessions for any user.', fix: 'Load it from an env var with at least 32 random bytes (`openssl rand -base64 32`) and fail at startup if it is missing.', cwe: 'CWE-798' },
  { id: 'auth/weak-secret-env', category: 'auth', severity: 'high', title: 'Weak auth secret', why: 'The secret used to sign sessions/JWTs is short or a well-known value, so it can be brute-forced or guessed.', fix: 'Generate a new one with `openssl rand -base64 32` and set it in your hosting provider env settings. Rotating it logs everyone out once.', cwe: 'CWE-521' },
  { id: 'auth/insecure-cookie', category: 'auth', severity: 'high', title: 'Session cookie readable or sent insecurely', why: 'An auth/session cookie is set without HttpOnly (readable by any injected script) or without Secure (sent over plain HTTP).', fix: 'Set auth cookies with `{ httpOnly: true, secure: true, sameSite: "lax", path: "/" }`.', cwe: 'CWE-1004' },
  { id: 'auth/token-in-localstorage', category: 'auth', severity: 'medium', title: 'Auth token stored in localStorage', why: 'Any XSS bug (or a compromised npm package) can read localStorage and steal the token, with no way to mark it HttpOnly.', fix: 'Keep session tokens in HttpOnly cookies set by the server.', cwe: 'CWE-922' },
  { id: 'auth/plaintext-password', category: 'auth', severity: 'high', confidence: 'medium', title: 'Password stored or compared in plain text', why: 'Passwords are saved or compared without hashing. One database leak exposes every user\'s password (and their other accounts, since people reuse them).', fix: 'Hash with bcrypt/argon2 (`await bcrypt.hash(pw, 12)`, `bcrypt.compare`) or, better, use a managed auth provider.', cwe: 'CWE-256' },
  { id: 'auth/weak-password-hash', category: 'auth', severity: 'high', title: 'Password hashed with a fast hash', why: 'MD5/SHA-1/SHA-256 are designed to be fast, so leaked hashes are cracked in minutes on a GPU.', fix: 'Use argon2id (the current OWASP recommendation), or bcrypt with cost 12+ / scrypt. These are one-way, salted and slow on purpose. Re-hash on next login to migrate existing users.', cwe: 'CWE-916' },
  { id: 'auth/insecure-random', category: 'auth', severity: 'medium', title: 'Math.random() used for a security token', why: 'Math.random() is predictable. Tokens, OTPs, invite codes and reset links built from it can be guessed.', fix: 'Use `crypto.randomUUID()` or `crypto.getRandomValues()` / `crypto.randomBytes(32).toString("hex")`.', cwe: 'CWE-338' },
  { id: 'auth/supabase-getsession-server', category: 'auth', severity: 'medium', title: 'supabase.auth.getSession() trusted on the server', why: 'On the server getSession() reads the session from the cookie without revalidating it, so a tampered cookie can pass. Supabase documents that server code must use getUser() (or getClaims()).', fix: 'Replace server-side `getSession()` with `const { data: { user } } = await supabase.auth.getUser()` (or `getClaims()`).', cwe: 'CWE-287' },
  { id: 'auth/dangerous-account-linking', category: 'auth', severity: 'medium', title: 'Dangerous email account linking enabled', why: '`allowDangerousEmailAccountLinking` links OAuth accounts by email. If any provider does not verify emails, an attacker can take over accounts.', fix: 'Only enable it for providers that guarantee verified emails, or link accounts after the user signs in.', cwe: 'CWE-287' },
  { id: 'auth/no-rate-limit-auth', category: 'auth', severity: 'medium', confidence: 'medium', title: 'Login/signup/reset endpoint without rate limiting', why: 'Without rate limiting or lockout, attackers can brute-force passwords, enumerate users or spam reset emails.', fix: 'Rate limit by IP and by account (e.g. @upstash/ratelimit) and return HTTP 429 when exceeded. Lock the account for 15 minutes after 5 failed logins, and add a bot check on signup.', cwe: 'CWE-307' },
  { id: 'auth/python-route-unprotected', category: 'auth', severity: 'medium', confidence: 'low', title: 'Python endpoint writes data without an auth dependency', why: 'This FastAPI/Flask/Django view handles a write but no auth dependency or decorator is visible.', fix: 'Add `Depends(get_current_user)` / `@login_required` / `permission_classes = [IsAuthenticated]` and scope writes to the user.', cwe: 'CWE-306' },
  { id: 'auth/csrf-exempt', category: 'auth', severity: 'medium', title: 'CSRF protection disabled on a view', why: '`@csrf_exempt` lets other websites submit this form on behalf of a logged-in user.', fix: 'Remove it, or authenticate the endpoint with a token header instead of cookies.', cwe: 'CWE-352' },
]);

/** URL path for a route file ("src/app/api/x/[id]/route.ts" -> "/api/x/[id]"). */
export function routeUrl(path) {
  let m = path.match(/(?:^|\/)app\/(.{0,800}?)\/?route\.[cm]?[jt]sx?$/);
  if (m) return '/' + m[1].split('/').filter((s) => s && !/^\(.{0,800}\)$/.test(s) && !s.startsWith('@')).join('/');
  m = path.match(/(?:^|\/)pages\/(api\/.{0,800}?)(?:\/index)?\.[cm]?[jt]sx?$/);
  if (m) return '/' + m[1];
  m = path.match(/(?:^|\/)app\/(.{0,800}?)\/?(?:page|layout)\.[jt]sx?$/);
  if (m) return '/' + m[1].split('/').filter((s) => s && !/^\(.{0,800}\)$/.test(s) && !s.startsWith('@')).join('/');
  return '/' + path.replace(/\.[^.]+$/, '');
}

function matcherToRegex(pattern) {
  try {
    if (/\(\?!|^\/\(/.test(pattern)) return new RegExp(`^${pattern}$`);
    let re = '';
    for (const t of pattern.split(/(:\w+[*+?]?|\(\.\*\))/)) {
      if (!t) continue;
      if (t === '(.*)') re += '.*';
      else if (t.startsWith(':')) {
        const mod = t.slice(-1);
        re += mod === '*' ? '.{0,800}' : mod === '+' ? '.{1,800}' : mod === '?' ? '[^/]{0,800}' : '[^/]{1,800}';
      } else re += t.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    }
    return new RegExp(`^${re}(?:/.{0,800})?$`);
  } catch {
    return /.*/;
  }
}

/** Does Next.js middleware/proxy protect this URL? */
export function middlewareProtects(ctx, url) {
  const testUrl = url.replace(/\[\[?\.\.\.[^\]]{1,800}\]?\]/g, 'x/y').replace(/\[[^\]]{1,800}\]/g, 'x');
  for (const mw of ctx.middleware || []) {
    const v = view(mw);
    if (!v) continue;
    const code = v.code;
    const authLike = AUTH_SIGNAL.test(code) || /export\s*\{\s*auth\s+as\s+(?:middleware|proxy|default)/.test(code) || /withAuth|authMiddleware|NextAuth\(/.test(code);
    if (!authLike) continue;
    // Clerk: clerkMiddleware() protects nothing unless protect() is called.
    if (/clerkMiddleware/.test(code) && !/protect\s*\(/.test(code)) continue;
    const blocks = /redirect|status\s*:\s*40[13]|rewrite|protect\s*\(|unauthorized|NextResponse\.json\([^)]{0,800}40[13]|new Response\([^)]{0,800}40[13]/i.test(code) || /export\s*\{\s*auth\s+as/.test(code) || /withAuth|authMiddleware/.test(code);
    if (!blocks) continue;
    // matcher
    const mm = code.match(/matcher\s*:\s*(\[[\s\S]*?\]|['"`][^'"`]{1,800}['"`])/);
    if (mm) {
      const pats = [...mm[1].matchAll(/['"`]([^'"`]{1,800})['"`]/g)].map((x) => x[1]);
      if (pats.length && !pats.some((p) => matcherToRegex(p).test(testUrl))) continue;
    }
    // Route matchers (Clerk createRouteMatcher, custom arrays)
    const rm = [...code.matchAll(/(?:const|let)\s+(\w+)\s*=\s*createRouteMatcher\(\s*\[([\s\S]*?)\]\s*\)/g)];
    if (rm.length) {
      let decided = null;
      for (const [, name, list] of rm) {
        const pats = [...list.matchAll(/['"`]([^'"`]{1,800})['"`]/g)].map((x) => x[1]);
        const hit = pats.some((p) => matcherToRegex(p).test(testUrl));
        if (new RegExp(`!\\s*${name}\\s*\\(`).test(code)) decided = decided === true ? true : !hit; // public list
        else if (new RegExp(`\\b${name}\\s*\\(`).test(code)) decided = decided === true ? true : hit; // protected list
      }
      if (decided === false) continue;
    }
    // Simple startsWith('/x') guards
    const starts = [...code.matchAll(/pathname\.startsWith\(\s*['"`]([^'"`]{1,800})['"`]\s*\)/g)].map((x) => x[1]);
    if (starts.length && !rm.length) {
      const neg = /!\s*(?:request\.nextUrl\.|req\.nextUrl\.|url\.)?pathname\.startsWith/.test(code);
      const hit = starts.some((s) => testUrl.startsWith(s));
      if (!neg && !hit) continue;
    }
    return { protects: true, file: mw.path };
  }
  return { protects: false };
}

export function exportedMethods(code) {
  const methods = new Set();
  for (const m of code.matchAll(/export\s+(?:async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE)\b|export\s+const\s+(GET|POST|PUT|PATCH|DELETE)\s*=/g)) methods.add(m[1] || m[2]);
  for (const m of code.matchAll(/export\s*(?:const\s*)?\{([^}]{0,800})\}/g)) {
    for (const x of m[1].matchAll(/\b(GET|POST|PUT|PATCH|DELETE)\b/g)) methods.add(x[1]);
  }
  return methods;
}

export const SKIP_ROUTE = /\/(?:api\/)?(?:auth|oauth|webhooks?|hooks?|stripe|clerk|svix|cron|health|healthz|status|ping|og|opengraph-image|twitter-image|icon|apple-icon|sitemap|robots|manifest|feed|rss|trpc|inngest|uploadthing|_next|\.well-known)(?:\/|$)|\[\.\.\.nextauth\]|\[\.\.\.all\]|\[\.\.\.auth\]|better-auth|\[\.\.\.trpc\]|\[\.\.\.route\]/i;
export const AUTH_ENDPOINT = /\/(?:login|log-in|signin|sign-in|signup|sign-up|register|forgot-password|forgot|reset-password|otp|verify-otp|verify-email|magic-link|send-code|resend-code|resend-verification)(?:\/|$)/i;

export function isWebhookRoute(f, code) {
  return /webhook|\/hooks?\//i.test(f.path) || (/event\.type|evt\.type|payload\.type/.test(code) && /checkout\.session|invoice\.|customer\.subscription|payment_intent|user\.created|order_created|subscription_created/.test(code));
}

// Project functions that check the user and fail without one, such as
// `getServerProfile()` that calls supabase.auth.getUser() and throws "User not found".
// A route that calls one of them is authenticated even though the check lives elsewhere.
const NOT_HELPERS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS', 'default', 'handler', 'middleware', 'proxy', 'config', 'main',
  'loader', 'action', 'clientLoader', 'clientAction', 'meta', 'links', 'headers', 'generateMetadata', 'generateStaticParams', 'getServerSideProps', 'getStaticProps', 'getStaticPaths', 'load']);
const WHO = String.raw`[\w$.?]{0,40}(?:user|session|profile|viewer|account|auth|claims|identity|member|principal|caller)[\w$.?]{0,40}`;
const GUARD_FAIL = new RegExp(String.raw`if\s*\(\s*!\s*${WHO}\s*\)\s*\{?\s*(?:throw\b|return\s+(?:NextResponse|Response|res\b|redirect|null\b|false\b|undefined\b|new\s|unauthori|json\(|c\.json|error)|redirect\s*\(|notFound\s*\(|unauthori)|${WHO}\s*(?:\?\?|\|\|)\s*(?:throw|redirect\s*\(|unauthori|notFound\s*\()|if\s*\(\s*!\s*${WHO}\s*\)\s*\{?\s*[^}]{0,200}?(?:\b40[13]\b|unauthori[sz]ed\s*\(|forbidden\s*\()`, 'i');
// Helper names that say what they do: get the user/session/profile, or guard on it.
const HELPER_NAME = /auth|session|user|profile|viewer|account|member|login|guard|protect|require|ensure|verify|current|admin|permission|role|owner|access|^me$|getMe\b|^parse\w*Request$|^handle\w*Request$|^get\w*Context$/i;
export function authHelpers(ctx) {
  if (ctx._authHelpers) return ctx._authHelpers;
  const names = new Set();
  for (const f of ctx.files) {
    if (f.lang !== 'js' || f.isBuilt || f.isNonProd || f.isClient || f.isRoute) continue;
    const code = view(f)?.code;
    if (!code || !AUTH_SIGNAL.test(code)) continue;
    for (const m of matches(code, /export\s+(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_$][\w$]*)|export\s+const\s+([A-Za-z_$][\w$]*)\s*(?::[^=]{0,80})?=\s*(?:async\s*)?(?:\([^)]{0,800}\)|[A-Za-z_$][\w$]*)\s*(?::[^=]{0,80})?=>|export\s+const\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?function/g)) {
      const name = m[1] || m[2] || m[3];
      if (NOT_HELPERS.has(name) || name.length < 4 || !HELPER_NAME.test(name)) continue;
      if (!/^[a-z_$]/.test(name) || /^use[A-Z]/.test(name)) continue; // components (PascalCase) and hooks run in the browser
      const next = code.slice(m.index + 10).search(/\nexport\s/);
      const body = code.slice(m.index, next === -1 ? Math.min(code.length, m.index + 4000) : m.index + 10 + Math.min(next, 4000));
      if (!AUTH_SIGNAL.test(body.replace(/^export[^\n(]*/, ''))) continue;
      // It must fail when there is no user: `if (!user) throw ...`, `if (!session) redirect(...)`, `?? unauthorized()`.
      if (!GUARD_FAIL.test(body)) continue;
      names.add(name);
    }
  }
  // Helpers built on helpers: `errorAccess()` calls `parseRequest()` (which rejects anonymous callers) and returns its error.
  if (names.size) {
    const known = new RegExp(`(?<![\\w$.])(?:${[...names].map((n) => escapeRe(n)).join('|')})\\s*\\(`);
    for (const f of ctx.files) {
      if (f.lang !== 'js' || f.isBuilt || f.isNonProd || f.isClient || f.isRoute) continue;
      const code = view(f)?.code;
      if (!code || !known.test(code)) continue;
      for (const m of matches(code, /export\s+(?:async\s+)?function\s+([A-Za-z_$][\w$]*)|export\s+const\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?\(/g)) {
        const name = m[1] || m[2];
        if (names.has(name) || NOT_HELPERS.has(name) || !HELPER_NAME.test(name) || !/^[a-z_$]/.test(name)) continue;
        const next = code.slice(m.index + 10).search(/\nexport\s/);
        const body = code.slice(m.index, next === -1 ? Math.min(code.length, m.index + 4000) : m.index + 10 + Math.min(next, 4000));
        if (known.test(body) && /\b(?:error|response)\b/.test(body)) names.add(name);
      }
    }
  }
  const re = names.size ? new RegExp(`(?<![\\w$.])(?<!function\\s{1,8})(?<!function\\*\\s{0,8})(?:${[...names].map((n) => escapeRe(n)).join('|')})\\s*\\(`) : null;
  ctx._authHelpers = { names, calls: (code) => !!re && re.test(code) };
  return ctx._authHelpers;
}

export function checkAuth(ctx) {
  const out = [];
  const mountedAuth = ctx.files.some((f) => f.lang === 'js' && /\.use\(\s*['"`]\/[^'"`]{0,800}['"`]\s*,\s*[\w.]*(?:auth|protect|require|verify|ensure|jwt|passport|session|guard)\w*/i.test(view(f)?.code || ''));

  for (const f of ctx.files) {
    if (f.isBuilt || f.isNonProd) continue;
    const v = view(f);
    if (!v) continue;
    const code = v.code;

    if (f.lang === 'js') {
      jsRouteChecks(ctx, f, v, code, out, mountedAuth);
      jsTokenChecks(ctx, f, v, code, out);
    } else if (f.lang === 'py') {
      pyChecks(ctx, f, v, code, out);
    } else if (f.isEnv && !isEnvTemplate(f.path)) {
      for (const e of parseEnv(v.raw)) {
        if (!/^(JWT_SECRET|NEXTAUTH_SECRET|AUTH_SECRET|SESSION_SECRET|COOKIE_SECRET|SECRET_KEY|APP_KEY|BETTER_AUTH_SECRET|ENCRYPTION_KEY|TOKEN_SECRET|ACCESS_TOKEN_SECRET|REFRESH_TOKEN_SECRET|IRON_SESSION_PASSWORD|SECRET_KEY_BASE|PAYLOAD_SECRET)$/.test(e.key)) continue;
        const val = e.value || '';
        if (!val || /^\$\{|^\$\(/.test(val)) continue;
        const weak = val.length < 32 || /^(secret|changeme|change-me|mysecret|supersecret|super-secret|password|123456|keyboard cat|your[-_ ]?secret.{0,800}|test|dev|development|jwt[-_]?secret|my[-_]?secret.{0,800}|s3cr3t)$/i.test(val);
        if (!weak) continue;
        // `SECRET_KEY=changethis` in a committed default .env is a template value: real, but only if deployed as is.
        const placeholder = isPlaceholder(val);
        const prod = (/prod/i.test(f.base) || f.base === '.env') && !placeholder;
        out.push(finding('auth/weak-secret-env', {
          file: f,
          line: e.line,
          // Dev, test and devcontainer env files hold local-only values by design.
          severity: prod ? 'high' : envFileKind(f.path) !== 'prod' || f.isNonProd || /(^|\/)\.devcontainer\//.test(f.path) ? 'low' : 'medium',
          message: placeholder
            ? `\`${e.key}\` is still the placeholder value. Replace it with a long random value before deploying anywhere.`
            : `\`${e.key}\` is ${val.length < 32 ? `only ${val.length} characters` : 'a well-known value'}. ${prod ? 'This file looks like production config.' : 'Make sure production uses a different, random value.'}`,
          snippet: `${e.key}=${'*'.repeat(Math.min(val.length, 12))}`,
          matchKey: e.key,
        }));
      }
    }
  }
  adminChecks(ctx, out);
  return out;
}

/**
 * A route file that only re-exports its handlers (`export { POST } from "@/modules/x/route"`, or
 * `export const POST = forwardToApi` with an imported function): the handler code, and its auth, live in that module.
 */
export function routeHandlerCode(ctx, f, code) {
  if (!f.isRoute) return { code, delegated: false, proxy: false };
  const extra = [];
  const imported = new Map();
  for (const m of code.matchAll(/import\s*\{([^}]{1,800})\}\s*from\s*['"]([^'"]+)['"]/g)) {
    for (const part of m[1].split(',')) {
      const [orig, alias] = part.trim().replace(/^type\s+/, '').split(/\s+as\s+/);
      if (orig) imported.set((alias || orig).trim(), m[2]);
    }
  }
  const specs = new Set();
  for (const m of code.matchAll(/export\s*\{([^}]{1,800})\}\s*from\s*['"]([^'"]+)['"]/g)) if (/\b(?:GET|POST|PUT|PATCH|DELETE)\b/.test(m[1])) specs.add(m[2]);
  for (const m of code.matchAll(/export\s*\{([^}]{1,800})\}(?!\s*from)/g)) for (const n of m[1].split(',').map((x) => x.trim().split(/\s+as\s+/)[0])) if (imported.has(n)) specs.add(imported.get(n));
  for (const m of code.matchAll(/export\s+const\s+(?:GET|POST|PUT|PATCH|DELETE)\s*=\s*([A-Za-z_$][\w$]*)\s*;/g)) if (imported.has(m[1])) specs.add(imported.get(m[1]));
  for (const n of ['GET', 'POST', 'PUT', 'PATCH', 'DELETE']) if (imported.has(n)) specs.add(imported.get(n));
  // Handlers that hand the request to an imported function (`return revalidate(req)`): that function is the handler.
  const follow = new Set();
  for (const [name, spec] of imported) if (new RegExp(String.raw`(?<![\w$.])${escapeRe(name)}\s*\(\s*(?:req|request|ctx|c|event)\b`).test(code)) follow.add(spec);
  for (const spec of follow) {
    const target = resolveImport(ctx, f.path, spec);
    const tc = target && view(target)?.code;
    if (tc) extra.push(tc);
  }
  for (const spec of specs) {
    const target = resolveImport(ctx, f.path, spec);
    const tc = target && view(target)?.code;
    if (tc) extra.push(tc);
  }
  const proxy = /export\s+const\s+(?:GET|POST|PUT|PATCH|DELETE)\s*=\s*\w*(?:forward|proxy|passthrough|relay)\w*\s*;|(?<![\w$.])\w*(?:forward|proxy|Proxy|Forward)\w*\(\s*(?:req|request)\b|createProxy|httpProxy|http-proxy|apiProxy\w*/.test(code);
  return { code: extra.length ? `${code}\n${extra.join('\n')}` : code, delegated: specs.size > 0 && !extra.length, proxy };
}

function jsRouteChecks(ctx, f, v, code0, out, mountedAuth) {
  const handler = routeHandlerCode(ctx, f, code0);
  // Handlers re-exported from a module we cannot read, and proxies to an API that does its own auth: nothing to judge here.
  const delegated = handler.delegated || handler.proxy;
  // Decisions (is there auth, a rate limit, a write?) use the handler module too; findings point into this file only.
  const code = code0;
  const full = handler.code;
  const wrapper = code.match(/export\s+const\s+(?:GET|POST|PUT|PATCH|DELETE)\s*=\s*([A-Za-z_$][\w$]*)\s*\(/);
  // Route handlers wrapped in a higher-order function (withWorkspace(...), withAuth(...), handler(...)) usually do auth there.
  const authWrapper = wrapper && /auth|session|user|workspace|admin|protect|secure|guard|require|team|org|tenant|permission|account|partner|member|api|cron|verify|signature|key|token/i.test(wrapper[1]);
  // A record looked up by a secret from the request (a one-time token, an OTP, a signed link) is a capability check.
  const capability = /\bwhere\s*:\s*\{[^}]{0,200}\b(?:token|oneTimePassword|otp|verificationToken|secret|hashedToken|tokenHash|token_hash|keyHash|key_hash|secretHash)\s*[:,}]/.test(full) || /\$token\b|\[token\]|params\.token\b/.test(f.path + full.slice(0, 2000));
  const hasAuth = delegated || capability || AUTH_SIGNAL.test(full) || !!authWrapper || authHelpers(ctx).calls(full);
  const hasRate = RATE_LIMIT_SIGNAL.test(full);

  // ---- Next.js route handlers / pages API / serverless functions ----
  if (f.isRoute) {
    const url = routeUrl(f.path);
    const methods = /pages\/api\/|^api\/|netlify\/functions|supabase\/functions/.test(f.path)
      ? new Set(/req\.method\s*(?:===?|!==?)\s*['"](GET)['"]/.test(code) && !/['"](POST|PUT|PATCH|DELETE)['"]/.test(code) ? ['GET'] : ['POST'])
      : exportedMethods(code);
    const mutating = [...methods].some((x) => x !== 'GET');
    const webhook = isWebhookRoute(f, code);
    const edge = f.path.match(/supabase\/functions\/([^/]{1,800})\//);
    const gatewayAuth = edge ? !supabaseVerifyJwtDisabled(ctx, edge[1]) : false;
    if (mutating && !webhook && !gatewayAuth && !SKIP_ROUTE.test(url) && !hasAuth) {
      const mw = middlewareProtects(ctx, url);
      if (!mw.protects) {
        const writes = DB_WRITE.test(full);
        if (writes) {
          out.push(finding('auth/unprotected-mutation', {
            file: f,
            confidence: wrapper ? 'low' : undefined,
            severity: wrapper ? 'medium' : undefined,
            line: lineOf(v, /export\s+(?:async\s+)?function\s+(?:POST|PUT|PATCH|DELETE)|export\s+const\s+(?:POST|PUT|PATCH|DELETE)|export\s+default/) || 1,
            message: `\`${url}\` (${[...methods].filter((x) => x !== 'GET').join('/')}) writes to the database and never checks who is calling.`,
            matchKey: `route:${url}`,
          }));
        } else if (!hasRate && !wrapper && !AUTH_ENDPOINT.test(url) && !/chat\.completions|\.responses\.create|\.messages\.create|\b(?:generateText|streamText|generateObject|streamObject)\s*\(|generateContent/.test(full)) {
          out.push(finding('auth/public-endpoint', {
            file: f,
            line: lineOf(v, /export\s+(?:async\s+)?function\s+(?:POST|PUT|PATCH|DELETE)|export\s+const\s+(?:POST|PUT|PATCH|DELETE)|export\s+default/) || 1,
            message: `\`${url}\` accepts ${[...methods].filter((x) => x !== 'GET').join('/')} from anyone with no auth check and no rate limit.`,
            matchKey: `route:${url}`,
          }));
        }
      }
    }
    if (mutating && AUTH_ENDPOINT.test(url) && !hasRate && !hasAuth && !handler.delegated && !SKIP_ROUTE.test(url.replace(/\/auth\//, '/x/'))) {
      out.push(finding('auth/no-rate-limit-auth', { file: f, line: 1, message: `\`${url}\` handles credentials or codes with no visible rate limiting.`, matchKey: `rl:${url}` }));
    }
  }

  // ---- Server Actions ----
  if (f.isAction) {
    for (const m of matches(code, /export\s+(?:async\s+function\s+(\w+)|const\s+(\w+)\s*=\s*(?:async|\w+\.(?:action|inputSchema|schema|use|metadata)))/g)) {
      const name = m[1] || m[2];
      const next = code.slice(m.index + 10).search(/\nexport\s/);
      const body = code.slice(m.index, next === -1 ? code.length : m.index + 10 + next);
      if (!DB_WRITE.test(body)) continue;
      if (AUTH_SIGNAL.test(body) || authHelpers(ctx).calls(body) || /authActionClient|authenticatedAction|authAction|protectedAction|withUser|actionClient\.use/.test(body)) continue;
      out.push(finding('auth/server-action-unprotected', { file: f, index: m.index, message: `Server Action \`${name}\` writes data but never checks the user. It is callable by anyone with a POST request.`, matchKey: `action:${name}` }));
    }
  } else if (/['"]use server['"]/.test(code) && !f.isServer) {
    for (const m of matches(code, /['"]use server['"]/g)) {
      const before = code.slice(Math.max(0, m.index - 300), m.index);
      const fn = [...before.matchAll(/(?:async\s+function\s+(\w+)|(\w+)\s*=\s*async)/g)].pop();
      const body = code.slice(m.index, m.index + 2500).split(/\n\s*}\s*\n/)[0];
      if (!DB_WRITE.test(body) || AUTH_SIGNAL.test(body) || authHelpers(ctx).calls(body)) continue;
      const name = fn ? fn[1] || fn[2] : 'inline action';
      out.push(finding('auth/server-action-unprotected', { file: f, index: m.index, message: `Inline Server Action \`${name}\` writes data without checking the user.`, matchKey: `action:${name}` }));
    }
  }

  // ---- Express / Hono / Fastify style routes ----
  if (f.isExpressLike && !mountedAuth) {
    const globalAuth = /\.use\(\s*[^)]{0,800}(?:auth|protect|requireUser|verify|jwt|passport\.authenticate|session|clerk)[^)]{0,800}\)/i.test(code);
    if (!globalAuth) {
      const defs = [...matches(code, /\b(?:app|router|server|api|r|routes)\.(post|put|patch|delete)\(\s*(['"`])([^'"`]{1,800})\2\s*,([^\n]*)/g)];
      defs.forEach((m, i) => {
        const args = m[4];
        if (/auth|protect|require|verify|ensure|isLoggedIn|jwt|passport|session|guard|clerk|permission|role/i.test(args)) return;
        const end = i + 1 < defs.length ? defs[i + 1].index : Math.min(code.length, m.index + 4000);
        const body = code.slice(m.index, end);
        if (AUTH_SIGNAL.test(body) || /webhook/i.test(m[3]) || SKIP_ROUTE.test(m[3])) return;
        if (DB_WRITE.test(body)) {
          out.push(finding('auth/unprotected-mutation', { file: f, index: m.index, confidence: 'low', message: `\`${m[1].toUpperCase()} ${m[3]}\` writes data with no auth middleware or check in sight.`, matchKey: `route:${m[1]}:${m[3]}` }));
        }
      });
    }
  }

  if (!(f.isServer || f.isAction || f.isRoute)) return;

  // ---- client-supplied identity (only where an end user is the caller) ----
  const internal = /(^|\/)(cron|crons|jobs?|workers?|queues?|inngest|trigger|tasks?|webhooks?|hooks|admin|internal|migrations?)(\/|$)/i.test(f.path) || /adminProcedure|isAdmin|requireAdmin|role\s*===?\s*['"](?:admin|owner)|assertAdmin|checkRole|hasPermission|canManage|assert\w*Permission|verifySignature|CRON_SECRET/.test(code);
  const endpoint = f.isRoute || f.isAction || f.isExpressLike || /publicProcedure/.test(code);
  const selfCompare = /(?:userId|user_id|ownerId|owner_id)\s*!==?\s*(?:session|user|auth|currentUser|ctx)|(?:session|user|currentUser)\S*\.id\s*!==?\s*(?:userId|user_id|ownerId|owner_id|body)/.test(code);
  // A permission check on the caller (`canUpdateTeam(auth, teamId)`) means a userId in the body names the target, not the caller.
  const permissionCheck = /\bcan[A-Z]\w*\(\s*(?:auth|session|user|ctx|currentUser)\b|hasPermission\(|checkPermission\w*\(|authorize\w*\(|assertCan\w*\(/.test(code);
  if (!selfCompare && endpoint && !internal && !permissionCheck) {
    const reported = new Set();
    const idRx = /\b(?:body|req\.body|request\.body|input|payload|values|parsed)\??\.(userId|user_id|ownerId|owner_id|authorId|author_id|accountId|account_id|role|isAdmin|is_admin)\b|formData\.get\(\s*['"](userId|user_id|ownerId|owner_id|role|isAdmin|is_admin)['"]\s*\)/g;
    for (const m of matches(code, idRx)) {
      const field = m[1] || m[2];
      if (reported.has(field)) continue;
      const priv = /role|admin/i.test(field);
      if (priv && !DB_WRITE.test(code)) continue; // a role used as a filter is not escalation
      reported.add(field);
      out.push(finding('auth/client-supplied-identity', {
        file: f,
        index: m.index,
        severity: priv || (DB_WRITE.test(code) && !hasAuth) ? 'high' : 'medium',
        message: priv ? `\`${field}\` comes from the request: a user can grant themselves elevated privileges.` : `\`${field}\` comes from the request instead of the session, so a caller can act as any user.`,
        matchKey: `id:${field}`,
      }));
    }
    for (const m of matches(code, /(?:const|let|var)\s*\{([^}]{0,800})\}\s*=\s*(?:await\s+)?(?:req\.json\(\)|request\.json\(\)|req\.body|request\.body|body|input|payload|args|await\s+req\.json\(\)|await\s+request\.json\(\))/g)) {
      const names = m[1].split(',').map((x) => x.split(':')[0].trim());
      for (const field of names) {
        if (!/^(userId|user_id|ownerId|owner_id|authorId|author_id|accountId|account_id|role|isAdmin|is_admin)$/.test(field) || reported.has(field)) continue;
        const priv = /role|admin/i.test(field);
        if (priv && !DB_WRITE.test(code)) continue;
        reported.add(field);
        out.push(finding('auth/client-supplied-identity', {
          file: f,
          index: m.index,
          severity: priv || (DB_WRITE.test(code) && !hasAuth) ? 'high' : 'medium',
          message: priv ? `\`${field}\` is destructured from the request body: users can set their own role.` : `\`${field}\` is destructured from the request body instead of read from the session.`,
          matchKey: `id:${field}`,
        }));
      }
    }
  }

  // ---- mass assignment ----
  if (internal && !f.isRoute) return;
  const validatedBody = /(?:const|let)\s+(?:body|data|input|payload)\s*=\s*(?:await\s+)?[\w.]*(?:parse|safeParse|parseAsync|validate|validateSync)\s*\(/.test(code)
    || (nestWhitelist(ctx) && !/req(?:uest)?\.body/.test(code));
  if (!validatedBody) {
    // `data: body` (Prisma) or a DB client / model receiver: prisma.x.update(body), User.create(req.body), supabase.from('t').insert(body)
    const rx = /(?:\bdata\s*:\s*|(?:\b(?:prisma|db|tx|knex|collection|[A-Z]\w*|\w*Model|\w*Repo(?:sitory)?)(?:\.\w+)?|\.from\([^)]{0,800}\))\.(?:create|insert|update|upsert|insertOne|updateOne|replaceOne|findByIdAndUpdate|findOneAndUpdate|set)\(\s*(?:[^,()\n]{1,800},\s*)?)(?:\{\s*\.\.\.\s*)?(?:await\s+)?(?:req\.body|request\.body|body|input|payload|await\s+req\.json\(\)|await\s+request\.json\(\)|req\.json\(\))\s*[,})]/g;
    const rawBody = /Buffer\.isBuffer\(\s*req(?:uest)?\.body\s*\)|express\.raw\(|bodyParser\.raw\(|\braw\(\s*\{\s*type|req\.rawBody|request\.arrayBuffer\(\)/.test(code);
    for (const m of matches(code, rx)) {
      // A bare `body` / `input` / `payload` counts only when this file binds it to the request:
      // an object the code builds field by field (`const payload: Prisma.X = { ...(name ? { name } : {}) }`) is the safe pattern.
      const bare = (m[0].match(/\b(body|input|payload)\s*[,})]$/) || [])[1];
      if (bare && !/req\.body|request\.body|\.json\(\)/.test(m[0])) {
        const fromRequest = new RegExp(String.raw`(?:const|let|var)\s+${bare}\b[^=\n]{0,120}=\s*(?:await\s+)?(?:req|request|ctx\.request|c\.req|event)\b|\{[^}]{0,300}\b${bare}\b[^}]{0,300}\}\s*=\s*(?:await\s+)?(?:req|request|ctx|c\.req|event|opts|args)\b|\.input\([^)]{0,800}\)[\s\S]{0,200}\{\s*[^}]{0,120}\b${bare}\b`).test(code);
        const builtLocally = new RegExp(String.raw`(?:const|let|var)\s+${bare}\b[^=\n]{0,120}=\s*\{`).test(code);
        if (builtLocally || !fromRequest) continue;
      }
      // `data: body` only counts inside an ORM write call (prisma.x.create({ data: ... })).
      if (/^\s*data\s*:/.test(m[0]) && !/\.(?:create|createMany|update|updateMany|upsert)\s*\(\s*\{[^;]{0,400}$/.test(code.slice(Math.max(0, m.index - 400), m.index))) continue;
      if (rawBody && /req(?:uest)?\.body/.test(m[0])) continue; // a raw-body route: req.body is a Buffer, not fields
      out.push(finding('auth/mass-assignment', { file: f, index: m.index, confidence: /\bz\.object|yup\.object|v\.object|Joi\.object/.test(code) ? 'low' : 'medium' }));
    }
    for (const m of matches(code, /new\s+[A-Z]\w*\(\s*req\.body\s*\)|Object\.assign\(\s*\w+\s*,\s*req\.body\s*\)/g)) {
      out.push(finding('auth/mass-assignment', { file: f, index: m.index }));
    }
  }

  // ---- IDOR suspicion ----
  // Not for routes addressed by a secret token, nor admin routes that check the admin role (admins may open any record).
  const adminOnly = /(^|[\/.])admin[\/.]/.test(f.path) && /isAdmin|requireAdmin|admin\s*\)|role\s*[!=]==?\s*['"]admin|requireUser\w*Admin|admin\w*Guard/i.test(full);
  if (hasAuth && !capability && !adminOnly && !OWNERSHIP.test(code) && !/createServerClient|createClient\(\s*\)|createRouteHandlerClient|createServerComponentClient/.test(code)) {
    const idFromReq = /params\??\.\w*[iI]d\b|\{\s*params\s*\}|searchParams\.get\(\s*['"]\w*[iI]d['"]|req\.(?:query|params|body)\.\w*[iI]d\b|body\.\w*[iI]d\b/.test(code);
    const dbById = /where\s*:\s*\{\s*id\b|\.eq\(\s*['"]id['"]|findById(?:AndUpdate|AndDelete)?\(|\.doc\(\s*(?:params|id)|WHERE\s+id\s*=|\.findOne\(\s*\{\s*_?id\b/i;
    const m = code.match(dbById);
    if (idFromReq && m) {
      out.push(finding('auth/idor-suspect', { file: f, index: m.index, matchKey: `idor:${f.path}` }));
    }
  }

  // ---- getSession on the server (Supabase) ----
  if (/\.auth\.getSession\s*\(/.test(code) && !/\.auth\.(?:getUser|getClaims)\s*\(/.test(code) && /supabase/i.test(code)) {
    const m = code.match(/\.auth\.getSession\s*\(/);
    out.push(finding('auth/supabase-getsession-server', { file: f, index: m.index }));
  }
}

function jsTokenChecks(ctx, f, v, code, out) {
  for (const m of matches(code, /algorithms\s*:\s*\[[^\]]{0,800}['"]none['"]/gi)) out.push(finding('auth/jwt-alg-none', { file: f, index: m.index }));
  if (!f.isClient) {
    if (!/jwt\.verify|jwtVerify|\.verify\s*\(/.test(code)) {
      // Decoding after a guard has verified the token (passport-jwt, a JwtStrategy, a verify call elsewhere) is common and fine.
      ctx._jwtVerifiedElsewhere ??= ctx.files.some((x) => x.lang === 'js' && !x.isNonProd && /JwtStrategy|passport-jwt|jwt\.verify\s*\(|jwtVerify\s*\(|verifyToken\s*\(|AuthGuard\(\s*['"]jwt['"]|express-jwt|@nestjs\/jwt/.test(view(x)?.code || ''));
      for (const m of matches(code, /\bjwt\.decode\s*\(|\bjwtDecode\s*\(|\bdecodeJwt\s*\(/g)) {
        // An OIDC id_token received straight from the provider's token endpoint over TLS may be decoded without
        // re-checking the signature (OpenID Connect Core 3.1.3.7); it never comes from the browser.
        if (/^[^)]{0,80}\b(?:id_?token|idToken)\b/i.test(code.slice(m.index + m[0].length, m.index + m[0].length + 100)) && /oauth|oidc|openid|passport|strategy|callback|tokenset|token_?endpoint|params\.id_token/i.test(code)) {
          out.push(finding('auth/jwt-decode-unverified', { file: f, index: m.index, severity: 'low', confidence: 'low', message: 'This decodes an OpenID Connect id_token without verifying it. That is allowed only when the token comes straight from the provider\'s token endpoint over TLS (as in an OAuth callback), never from the browser.' }));
          continue;
        }
        out.push(finding('auth/jwt-decode-unverified', ctx._jwtVerifiedElsewhere
          ? { file: f, index: m.index, severity: 'low', confidence: 'low', message: 'This decodes a JWT without verifying it. The project verifies tokens elsewhere (a guard or strategy): make sure every path that reaches this code went through that check first.' }
          : { file: f, index: m.index }));
      }
    }
  }
  for (const m of matches(code, /jwt\.(?:sign|verify)\s*\([^,()]{1,800}(?:\([^)]{0,800}\))?\s*,\s*(['"`])(?!\$\{[^}]{1,200}\}\1)[^'"`]{1,}\1/g)) out.push(finding('auth/hardcoded-signing-secret', { file: f, index: m.index, snippet: v.near(m.index, 120).text.replace(/(['"`])[^'"`]{3,}\1/g, "'***'").replace(/(['"`])[^'"`]*$/, "'***'").trim() }));
  if (/SignJWT|jwtVerify/.test(code)) {
    for (const m of matches(code, /new\s+TextEncoder\(\)\.encode\(\s*(['"`])[^'"`]{1,}\1\s*\)/g)) out.push(finding('auth/hardcoded-signing-secret', { file: f, index: m.index, snippet: '[jose secret literal]' }));
  }
  for (const m of matches(code, /(?<![\w$.])(?:session|cookieSession|expressSession|ironSession|getIronSession|sealData)\s*\(\s*\{[^}]{0,800}?\b(?:secret|password)\s*:\s*(['"`])[^'"`]{1,}\1/g)) out.push(finding('auth/hardcoded-signing-secret', { file: f, index: m.index, snippet: '[session secret literal]' }));
  for (const m of matches(code, /cookieParser\(\s*(['"`])[^'"`]{1,800}\1/g)) out.push(finding('auth/hardcoded-signing-secret', { file: f, index: m.index, severity: 'medium', snippet: 'cookieParser("***")' }));

  for (const m of matches(code, /httpOnly\s*:\s*false/gi)) {
    const near = code.slice(Math.max(0, m.index - 300), m.index + 100);
    // Judge by the cookie's own name when we can see it: a CSRF token, an "is logged in" flag or a list of
    // remembered workspaces is meant to be readable by the page.
    const named = [...code.slice(Math.max(0, m.index - 400), m.index).matchAll(/(?:\.(?:cookie|setCookie|set)\(\s*|\[\s*\w*\.?)(['"`]?)([\w.-]{2,60})\1\s*[,\]]/g)].pop();
    const sensitiveCookie = named ? isAuthCookieName(named[2].split('.').pop()) : /token|session|auth|jwt|refresh|access/i.test(near) && !/csrf|xsrf/i.test(near + f.path);
    out.push(finding('auth/insecure-cookie', { file: f, index: m.index, severity: sensitiveCookie ? 'high' : 'low', confidence: sensitiveCookie ? 'high' : 'low', message: sensitiveCookie ? 'An auth/session cookie is set with `httpOnly: false`, so any script on the page (including injected ones) can steal it.' : 'A cookie is set with `httpOnly: false`. Fine for UI preferences (theme, locale), never for anything auth-related.' }));
  }
  for (const m of matches(code, /\bsecure\s*:\s*false/g)) {
    const near = code.slice(Math.max(0, m.index - 300), m.index + 100);
    // Only the options of a cookie this app sets (res.cookie / cookies().set / serialize / session middleware),
    // not a cookie editor or HTTP client cookie jar, and not a branch that only runs over plain HTTP in development.
    if (!/\b(?:res|reply|response|ctx)\.(?:cookie|setCookie|cookies\.set)\(|cookies\(\)\.set\(|\bserialize\(|\b(?:session|cookieSession|expressSession)\(\s*\{|cookie\s*:\s*\{[^}]*$/i.test(near.slice(0, 300))) continue;
    if (/cookie-?jar|cookieJar|CookieJar|AllModal|interceptor/i.test(f.path + near)) continue;
    if (/NODE_ENV|isDev|isProd|https|protocol|\?\s*$/.test(code.slice(Math.max(0, m.index - 200), m.index))) continue;
    out.push(finding('auth/insecure-cookie', { file: f, index: m.index, severity: 'medium', message: 'A cookie is set with `secure: false`, so it can travel over plain HTTP. Use `secure: process.env.NODE_ENV === "production"` at minimum.' }));
  }
  // Only when the cookie's own name says auth; analytics session ids (PostHog, GA) are not credentials.
  const analytics = /posthog|analytics|telemetry|tracking|amplitude|mixpanel|segment|gtag|consent/i.test(f.path);
  for (const m of matches(code, /document\.cookie\s*=\s*[`'"]?\s*(?:\$\{\s*)?([\w.-]{1,60})(?:\s*\})?\s*=/g)) {
    const name = m[1];
    if (!isAuthCookieName(name)) continue;
    if (/is[_-]?(?:authenticated|logged[_-]?in)|logged[_-]?in|csrf|xsrf/i.test(name)) continue; // flags and CSRF tokens are meant to be readable
    if (analytics || /^(?:ph_|_ga|_gid|ajs_|amplitude|mp_)/i.test(name)) continue;
    out.push(finding('auth/insecure-cookie', { file: f, index: m.index, message: `An auth cookie (\`${name}\`) is written to \`document.cookie\` from JavaScript, so it can never be HttpOnly and any injected script can read it.` }));
  }
  for (const m of matches(code, /localStorage\.setItem\(\s*(['"`])[^'"`]{0,800}(?:token|jwt|session|auth|access|refresh|apikey|api_key)[^'"`]{0,800}\1/gi)) out.push(finding('auth/token-in-localstorage', { file: f, index: m.index }));

  // Passwords
  for (const m of matches(code, /\b(?:user|account|row|record|found|existing|dbUser|data|result)\??\.password\s*(?:===?|!==?)\s*[\w.?]{1,120}|(?<![\w.?])[\w.?]{1,120}\s*(?:===?|!==?)\s*(?:user|account|row|record|found|existing|dbUser|data|result)\??\.password\b/g)) {
    if (f.isClient || /confirm|repeat|retype|password2|passwordAgain|verifyPassword|newPassword|currentPassword|oldPassword/i.test(m[0]) || /undefined|null|['"`]/.test(m[0])) continue;
    // Compared with a constant (a placeholder marker, a known seed hash): a sentinel check, not a login.
    if (/(?:===?|!==?)\s*[A-Z][A-Z0-9_]{2,}\b|\b[A-Z][A-Z0-9_]{2,}\s*(?:===?|!==?)|HASH|PLACEHOLDER/.test(m[0])) continue;
    out.push(finding('auth/plaintext-password', { file: f, index: m.index, message: 'A password is compared with `===` against a stored value, which means passwords are stored in plain text.' }));
  }
  const hashes = /bcrypt|argon2|scrypt|pbkdf2|hashPassword|hashSync|\bhash\s*\(|Bun\.password|createHash/.test(code);
  if (!hashes && DB_WRITE.test(code)) {
    const readsRequest = /req\.body|request\.(?:json|formData)\(|\.formData\(\)|\binput\b|ctx\.input|@Body\(|parsed\.data|credentials/.test(code);
    for (const m of matches(code, /\bpassword\s*:\s*(?:body|req\.body|data|input|values|credentials|parsed\.data|args)?\.?password\b|data\s*:\s*\{[^}]{0,800}\bpassword\s*[,}]/g)) {
      // A meeting password returned from a provider API is not a user's password being stored.
      if (!readsRequest || !DB_WRITE.test(code.slice(Math.max(0, m.index - 500), m.index + 50))) continue;
      out.push(finding('auth/plaintext-password', { file: f, index: m.index, message: 'A password from the request is written to the database without hashing.' }));
    }
  }
  for (const m of matches(code, /createHash\(\s*['"](md5|sha1|sha256|sha512)['"]\s*\)/g)) {
    const ln = v.pos(m.index).line;
    // Code only (comments stripped): "no need to add salts like with passwords" is not a password hash.
    const near = code.split('\n').slice(Math.max(0, ln - 4), ln + 3).join('\n');
    if (/api.?key|apikey|token|webhook|checksum|etag|digest\(\s*['"]base64|fingerprint/i.test(near) && !/\bpassword\b/i.test(near.replace(/['"`][^'"`\n]{0,800}['"`]/g, ''))) continue;
    if (/hibp|pwned|haveibeenpwned|k-?anonymity|range\//i.test(code)) continue; // the breached-password API is queried by SHA-1 prefix by design
    if (/pass(word|wd)?/i.test(near)) out.push(finding('auth/weak-password-hash', { file: f, index: m.index, message: `Passwords are hashed with ${m[1].toUpperCase()}.` }));
  }
  for (const m of matches(code, /Math\.random\(\)/g)) {
    const line = v.near(m.index, 200).text;
    // Judge by what the value is stored in (`const otp = ...`, `token: ...`), not by any word on the line (`resetAtUnixEpoch`).
    const before = code.slice(Math.max(0, m.index - 160), m.index);
    let target = (before.match(/(?:(?:const|let|var)\s+|\b)([A-Za-z_$][\w$]*)\s*(?::\s*[\w<>| ]+)?\s*[:=]\s*[^;=\n]*$/) || [])[1] || '';
    // `return Math.random()...` inside `function makeResetToken()`: the function name says what it is.
    if (!target && /return\s+[^;\n]*$/.test(before)) {
      const fn = [...code.slice(Math.max(0, m.index - 400), m.index).matchAll(/function\s+([A-Za-z_$][\w$]*)|([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?\([^)]*\)\s*=>/g)].pop();
      target = fn ? fn[1] || fn[2] : '';
    }
    const words = target.replace(/([a-z0-9])([A-Z])/g, '$1 $2').toLowerCase();
    const secretName = /\b(?:token|secret|password|passwd|otp|pin|salt|reset ?token|invite|verification|verify|code|api ?key|apikey|(?:secret|private|access|signing|encryption|license|activation) ?key|session|coupon|voucher|referral|nonce|csrf|state)\b/.test(words);
    if (/nonce|state/.test(words) && (f.isClient || /(^|\/)components?\//.test(f.path))) continue; // a UI re-render nonce, not a cryptographic one
    if (secretName && !/color|animation|delay|duration|position|width|height|opacity|rotate|jitter|backoff|retry|sample|shuffle|placeholder|mock|fake|demo/i.test(line)) {
      out.push(finding('auth/insecure-random', { file: f, index: m.index }));
    }
  }
  for (const m of matches(code, /allowDangerousEmailAccountLinking\s*:\s*true/g)) {
    // Providers that only hand out verified email addresses make linking by email reasonable (Auth.js documents this).
    const provider = [...code.slice(Math.max(0, m.index - 600), m.index).matchAll(/\b(\w+?)(?:Provider)?\s*\(\s*\{|\bid\s*:\s*['"`]([\w-]+)['"`]/g)].pop();
    const name = provider ? provider[1] || provider[2] : '';
    const verifies = /^(?:Google|Apple|AzureAD|AzureADB2C|MicrosoftEntraID|Okta|Auth0|Keycloak|Cognito|WorkOS|google|apple|azure-ad|microsoft-entra-id|okta|auth0|keycloak|cognito|workos)$/.test(name);
    out.push(finding('auth/dangerous-account-linking', { file: f, index: m.index, severity: verifies ? 'low' : undefined, message: verifies ? `Email account linking is enabled for ${name}, which only issues verified email addresses. Reasonable; keep it off for providers that do not verify emails.` : undefined }));
  }
}

function pyChecks(ctx, f, v, code, out) {
  // Views authenticated by a token header (API keys, bearer tokens) do not use cookies, so CSRF does not apply.
  const tokenAuth = /authenticator\.authenticate|TokenAuthentication|authentication_classes|HTTP_AUTHORIZATION|Authorization['"]\]|get_authorization_header|Bearer/.test(code);
  for (const m of matches(code, /@csrf_exempt\b/g)) out.push(finding('auth/csrf-exempt', { file: f, index: m.index, severity: tokenAuth ? 'low' : undefined, message: tokenAuth ? '`@csrf_exempt` on a view that authenticates with a token header. Fine as long as it never falls back to the session cookie.' : undefined }));
  const lines = v.lines;
  for (const m of matches(code, /@(?:\w+)\.(post|put|patch|delete)\(\s*['"]([^'"]{0,800})['"]|@(?:\w+)\.route\(\s*['"]([^'"]{0,800})['"][^)]{0,800}methods\s*=\s*\[[^\]]{0,800}(?:POST|PUT|PATCH|DELETE)/g)) {
    const ln = v.pos(m.index).line;
    const block = lines.slice(Math.max(0, ln - 4), ln + 40).join('\n');
    const scope = block;
    if (/Depends\(\s*\w*(?:current|auth|verify|require|user|token)\w*|login_required|jwt_required|permission_classes|IsAuthenticated|current_user|request\.user\.is_authenticated|verify_token|auth_required|requires_auth|Security\(/i.test(scope)) continue;
    if (!/\.(?:add|commit|delete|insert|insert_one|update_one|delete_one|update|save|create|execute)\(|session\.(?:add|delete|commit)/.test(scope)) continue;
    const path = m[2] || m[3];
    if (/webhook|login|signup|register|token|health/i.test(path)) continue;
    // A router module that the app only mounts in local development (`if settings.ENVIRONMENT == "local": include_router(private.router)`).
    const mod = f.base.replace(/\.py$/, '');
    if (ctx.files.some((x) => x.lang === 'py' && new RegExp(String.raw`if\s+[^\n]{0,120}(?:local|debug|dev|development|testing)[^\n]{0,40}:\s*\n\s+[^\n]{0,80}include_router\(\s*${mod}\.router`, 'i').test(view(x)?.code || ''))) continue;
    out.push(finding('auth/python-route-unprotected', { file: f, index: m.index, message: `\`${(m[1] || 'POST').toUpperCase()} ${path}\` writes data with no visible auth dependency or decorator.`, matchKey: `py:${path}` }));
  }
}

function adminChecks(ctx, out) {
  if (!ctx.has.next) return;
  const pages = ctx.files.filter((f) => f.lang === 'js' && /(?:^|\/)app\/(?:.{0,800}\/)?(?:admin|\(admin\))(?:\/.{0,800})?\/page\.[jt]sx?$/.test(f.path));
  const roots = new Map();
  for (const p of pages) {
    const m = p.path.match(/^(.{0,800}?\/(?:admin|\(admin\)))(?:\/|$)/);
    if (!m) continue;
    if (!roots.has(m[1])) roots.set(m[1], []);
    roots.get(m[1]).push(p);
  }
  const ROLE = /\brole\b|isAdmin|is_admin|hasRole|checkRole|requireAdmin|requireRole|permission|isSuperuser|is_staff|app_metadata|publicMetadata|sessionClaims|adminOnly|ADMIN_EMAILS?|admins?\.includes|isStaff|isOwner/;
  for (const [root, list] of roots) {
    const url = routeUrl(`${root}/page.tsx`);
    const mw = middlewareProtects(ctx, url === '/' ? '/admin' : url);
    let serverAuth = mw.protects;
    let roleCheck = false;
    let clientGuard = false;
    const related = [];
    for (const p of list) {
      let dir = posix.dirname(p.path);
      const files = [p];
      while (dir.length >= root.length) {
        for (const ext of ['tsx', 'jsx', 'ts', 'js']) {
          const lf = ctx.fileMap.get(`${dir}/layout.${ext}`);
          if (lf) files.push(lf);
        }
        if (dir === root) break;
        dir = posix.dirname(dir);
      }
      // A layout above the admin dir can protect it too (e.g. app/(dashboard)/layout.tsx)
      let up = posix.dirname(root);
      while (up && up !== '.' && /app/.test(up)) {
        for (const ext of ['tsx', 'jsx', 'ts', 'js']) {
          const lf = ctx.fileMap.get(`${up}/layout.${ext}`);
          if (lf) files.push(lf);
        }
        if (/\/app$|^app$/.test(up)) break;
        up = posix.dirname(up);
      }
      for (const x of files) {
        const c = view(x)?.code || '';
        related.push(x.path);
        if (x.isClient) {
          if (/useSession|useUser|useAuth|onAuthStateChange|router\.(?:push|replace)\(\s*['"]\/(?:login|sign)/.test(c)) clientGuard = true;
          continue;
        }
        if (AUTH_SIGNAL.test(c)) serverAuth = true;
        if (ROLE.test(c)) roleCheck = true;
      }
    }
    if (mw.protects) {
      const c = view(ctx.fileMap.get(mw.file))?.code || '';
      if (ROLE.test(c)) roleCheck = true;
    }
    const first = list[0];
    // Pages that render no data on the server (client components that call APIs) leak nothing by themselves:
    // the APIs are what must check the role, and those are checked route by route.
    const inArea = [...list, ...related.map((p) => ctx.fileMap.get(p)).filter(Boolean)].filter((x) => x.path.includes(`${root}/`) || x.path.startsWith(root));
    const serverData = inArea.some((x) => !x.isClient && /\bprisma\b|\bdb\.|supabase|\bsql`|\bfetch\(|\.findMany\(|\.findUnique\(|\.query\(|getServerSideProps|cookies\(\)|headers\(\)/.test(view(x)?.code || ''));
    // Every page just renders a client component (which loads its data from APIs in the browser).
    const uiOnly = list.every((p) => [...(view(p)?.code || '').matchAll(/import\s+[^'"]{1,200}\s+from\s+['"]([^'"]+)['"]/g)].some((im) => resolveImport(ctx, p.path, im[1])?.isClient));
    if (!serverAuth && !serverData && uiOnly && !clientGuard) {
      out.push(finding('auth/client-only-guard', {
        file: first,
        line: 1,
        message: `The admin area at \`${url}\` renders no data on the server and has no server-side check; any guard is in browser code. Make sure every API it calls checks the admin role.`,
        matchKey: `admin:${root}`,
      }));
    } else if (!serverAuth) {
      out.push(finding(clientGuard ? 'auth/client-only-guard' : 'auth/admin-unprotected', {
        file: first,
        line: 1,
        message: clientGuard
          ? `The admin area at \`${url}\` only redirects in the browser. Its data must be protected by server-side checks.`
          : `The admin area at \`${url}\` (${list.length} page${list.length > 1 ? 's' : ''}) has no server-side auth in its pages, layouts or middleware.`,
        matchKey: `admin:${root}`,
      }));
    } else if (!roleCheck) {
      out.push(finding('auth/admin-no-role-check', { file: first, line: 1, message: `The admin area at \`${url}\` requires login, but no admin/role check is visible in its pages, layouts or middleware.`, matchKey: `adminrole:${root}` }));
    }
  }
}

export function supabaseVerifyJwtDisabled(ctx, name) {
  const cfg = ctx.files.find((f) => /(^|\/)supabase\/config\.toml$/.test(f.path));
  const txt = cfg ? view(cfg)?.code || '' : '';
  const esc = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return new RegExp(`\\[functions\\.${esc}\\][^\\[]{0,800}verify_jwt\\s*=\\s*false`).test(txt);
}

export function lineOf(v, re) {
  const m = v.code.match(re);
  return m ? v.pos(m.index).line : null;
}

// NestJS with a global ValidationPipe({ whitelist: true }) drops every field a DTO does not declare.
function nestWhitelist(ctx) {
  if (ctx._nestWhitelist === undefined) {
    ctx._nestWhitelist = ctx.files.some((f) => f.lang === 'js' && !f.isNonProd && /ValidationPipe\s*\(\s*\{[^}]{0,800}whitelist\s*:\s*true/.test(view(f)?.code || ''));
  }
  return ctx._nestWhitelist;
}

/** A cookie name that holds a credential: split into words, so `sidebar_state` is not `sid`. */
export function isAuthCookieName(name) {
  const words = String(name).replace(/([a-z0-9])([A-Z])/g, '$1 $2').toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
  return words.some((w) => ['token', 'jwt', 'auth', 'sid', 'sess', 'session', 'sessionid', 'accesstoken', 'refreshtoken', 'idtoken', 'authtoken', 'bearer'].includes(w));
}
