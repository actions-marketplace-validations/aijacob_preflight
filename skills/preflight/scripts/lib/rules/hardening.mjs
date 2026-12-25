// Hardening checks behind the 27-point pre-launch checklist: HTTPS enforcement, server-side
// validation, password policy, login lockout, security logging, CSRF, reset links, cookie flags,
// upload types, debug error handlers, unused packages and sensitive files in served folders.
import { defineRules, finding, matches } from './registry.mjs';
import { view } from '../context.mjs';
import { DB_WRITE, RATE_LIMIT_SIGNAL, isWebhookRoute, routeUrl } from './auth.mjs';

defineRules([
  { id: 'web/https-not-enforced', category: 'web', severity: 'medium', title: 'HTTPS not enforced', why: 'The app is configured to accept plain HTTP or to tell browsers not to insist on HTTPS. Logins, cookies and API keys can then travel unencrypted and be read or changed on public Wi-Fi.', fix: 'Redirect every HTTP request to HTTPS and send `Strict-Transport-Security: max-age=63072000; includeSubDomains` (Django: `SECURE_SSL_REDIRECT = True`, `SECURE_HSTS_SECONDS = 63072000`; Rails: `config.force_ssl = true`; helmet: keep `hsts` on).', cwe: 'CWE-319' },
  { id: 'web/no-input-validation', category: 'web', severity: 'medium', confidence: 'low', title: 'Request data saved without server-side validation', why: 'The handler takes data from the request and writes it to the database without checking types, ranges or lengths on the server. Browser-side checks do not count: anyone can send a quantity of -3, a 10 MB name or an object where a string belongs.', fix: 'Parse the body with a schema before using it, e.g. zod: `const input = z.object({ quantity: z.number().int().min(1).max(10), name: z.string().trim().min(1).max(100) }).parse(await req.json())`. Reject anything that fails with a 400. Python: pydantic or a Django form/serializer `is_valid()`; PHP: `$request->validate([...])` or `filter_var`.', cwe: 'CWE-20' },
  { id: 'web/upload-no-type-check', category: 'web', severity: 'medium', confidence: 'medium', title: 'File upload accepts any file type', why: 'Uploads are saved without checking the file type. Attackers upload HTML or SVG that runs scripts on your domain, or, on PHP servers, a file like invoice.php that the server executes.', fix: 'Allow only the types you need (e.g. image/jpeg and image/png), check the real content (magic bytes, e.g. the `file-type` package), cap the size (5 MB is plenty for images), generate your own file name, and store uploads outside the web root or on object storage.', cwe: 'CWE-434' },
  { id: 'web/debug-error-handler', category: 'web', severity: 'medium', title: 'Development error handler in production code', why: 'The `errorhandler` middleware (and similar dev error pages) send full stack traces and source snippets to whoever triggers an error.', fix: 'Only mount it in development: `if (process.env.NODE_ENV === "development") app.use(errorhandler())`. In production return a generic message and log the details server-side.', cwe: 'CWE-209' },
  { id: 'auth/weak-password-policy', category: 'auth', severity: 'medium', confidence: 'medium', title: 'Sign-up accepts weak passwords', why: 'Accounts are created without a minimum password length, so users can sign up with "123" and attackers can guess them in seconds.', fix: 'Require at least 8 characters (12+ is better) on the server, e.g. `z.string().min(12).max(128)`, and reject the most common passwords (zxcvbn or a breached-password check). Django: keep `AUTH_PASSWORD_VALIDATORS`; Supabase: raise `minimum_password_length`.', cwe: 'CWE-521' },
  { id: 'auth/no-login-lockout', category: 'auth', severity: 'medium', confidence: 'medium', title: 'Login without lockout or throttling', why: 'Passwords are checked here, but nothing counts failed attempts. Attackers can try thousands of passwords per account.', fix: 'Count failed logins per account and per IP. After 5 failures, lock the account for 15 minutes (or add an increasing delay / CAPTCHA) and return HTTP 429. Libraries: @upstash/ratelimit, rate-limiter-flexible, express-rate-limit, django-axes, Flask-Limiter.', cwe: 'CWE-307' },
  { id: 'auth/csrf-missing', category: 'auth', severity: 'medium', confidence: 'low', title: 'Cookie sessions without CSRF protection', why: 'The app authenticates with session cookies and accepts state-changing requests, but has no CSRF token check and no SameSite=Lax/Strict session cookie. Another website can submit forms as your logged-in users.', fix: 'Add CSRF tokens to every state-changing form and reject requests without a valid one with 403 (csrf-csrf / csrf-sync for Express, Flask-WTF `CSRFProtect`, Django `CsrfViewMiddleware`), and set the session cookie to `sameSite: "lax"`.', cwe: 'CWE-352' },
  { id: 'auth/reset-token-no-expiry', category: 'auth', severity: 'high', confidence: 'medium', title: 'Password reset link never expires', why: 'Reset tokens are created or accepted without an expiry. A link found in an old email, a log or a browser history resets the password weeks later.', fix: 'Store an expiry with the token (15 minutes is a good default) and reject the token when `expiresAt < now`. Store a hash of the token, not the token itself.', cwe: 'CWE-640' },
  { id: 'auth/reset-token-long-lived', category: 'auth', severity: 'low', confidence: 'medium', title: 'Password reset link valid for a long time', why: 'Reset links that stay valid for hours or days widen the window for anyone who gets hold of the email.', fix: 'Expire reset links after 15 to 60 minutes.', cwe: 'CWE-640' },
  { id: 'auth/reset-token-reusable', category: 'auth', severity: 'medium', confidence: 'low', title: 'Password reset token can be used again', why: 'The password is changed but the reset token is not cleared, so the same link works again until it expires.', fix: 'Delete the token (or set `usedAt`) in the same update that changes the password, and reject tokens that were already used.', cwe: 'CWE-640' },
  { id: 'ready/auth-failures-not-logged', category: 'ready', severity: 'low', confidence: 'low', title: 'Failed logins are not logged', why: 'Failed sign-ins are rejected silently. Without a log line you cannot see a brute-force attack or credential stuffing while it happens, or investigate it afterwards.', fix: 'Log every failed login with the account, IP and reason (never the password), and alert on spikes, e.g. more than 5 failures for one account in a minute.', cwe: 'CWE-778' },
  { id: 'ready/no-security-logging', category: 'ready', severity: 'low', confidence: 'low', title: 'No error monitoring or security logging', why: 'The app has server code and authentication but no error tracking or structured logging. Attacks, failed logins and crashes in production go unnoticed.', fix: 'Add an error tracker and a logger (Sentry, Axiom, Better Stack, Datadog, pino or winston; Python: sentry-sdk with structlog/logging) and alert on unusual spikes in 401/403/429 responses.', cwe: 'CWE-778' },
  { id: 'deps/unused-dependency', category: 'deps', severity: 'low', confidence: 'medium', title: 'Dependency is never used', why: 'This package is installed for production but nothing in the code imports it. Every unused package is attack surface (install scripts, future compromised releases) with no benefit.', fix: 'Remove it: `npm uninstall <name>` (or pnpm/yarn/bun remove). If only a build tool or CLI uses it, move it to devDependencies.', cwe: 'CWE-1104' },
  { id: 'exposure/public-sensitive-file', category: 'exposure', severity: 'critical', title: 'Sensitive file inside a publicly served folder', why: 'Everything in public/, static/ and similar folders is downloadable by anyone at your domain. Env files, database dumps, backups and keys there are public the moment you deploy.', fix: 'Delete it from the served folder (keep secrets and backups outside the repo entirely), rotate anything it contained, and redeploy.', cwe: 'CWE-538' },
]);

const SERVED_DIR = /(^|\/)(public|static|www|wwwroot|htdocs|public_html|web\/public)\//;
const PUBLIC_SENSITIVE = [
  [/(^|\/)\.env(\.[\w.-]+)?$/i, 'critical', 'environment file'],
  [/\.(sql|sql\.gz|dump)$/i, 'critical', 'database dump'],
  [/\.(sqlite3?|db)$/i, 'critical', 'database file'],
  [/(^|\/)(id_rsa|id_ed25519|id_ecdsa)$|\.(pem|key|p12|pfx|ppk)$/i, 'critical', 'private key or certificate'],
  [/(^|\/)\.htpasswd$/, 'critical', 'password file'],
  [/(^|\/)[^/]{0,120}(backup|dump|export|db)[^/]{0,120}\.(zip|tar|tgz|tar\.gz|7z|rar)$/i, 'high', 'backup archive'],
  [/\.(bak|backup|old|orig|save|swp)$/i, 'high', 'backup copy'],
  [/\.log$/i, 'medium', 'log file'],
  [/(^|\/)(credentials|secrets?|service[-_]?account[\w-]*)\.(json|ya?ml|txt)$/i, 'critical', 'credentials file'],
  [/\.map$/i, 'low', 'source map'],
];

const serverJs = (f) => f.lang === 'js' && !f.isBuilt && !f.isNonProd && !f.isClient && (f.isServer || f.isRoute || f.isAction || f.isExpressLike);
const prodFile = (f) => !f.isBuilt && !f.isNonProd && !f.isLockfile;
const devSettings = (f) => /(^|[/_.-])(dev|develop|development|local|test|testing|ci)([/_.-]|\.py$)/i.test(f.path);

const VALIDATION = /\bz\.\w+\(|\.safeParse(?:Async)?\(|\.parse(?:Async)?\(\s*(?:await\s+)?(?:body|data|input|payload|req|request|raw|json|formData|Object\.fromEntries)|\bJoi\.|\byup\.|\bv\.(?:object|string|number|parse|safeParse)\(|valibot|class-validator|@Is[A-Z]\w*\(|\bvalidate\w*\s*\(|express-validator|\bbody\(\s*['"`]|\bcheck\(\s*['"`]|\bajv\b|superstruct|Type\.Object|\.input\(\s*[\w.]*(?:z\.|schema|Schema)|\w+Schema\.|typia|arktype|\bisValid\w*\(|Number\.isInteger\(|Number\.isFinite\(|withValidation|validator\.\w+\(|\bzValidator\b|\bvalidator\(|zodResolver|createInsertSchema|\bassert\w*\(/;
const BODY_READ = /\breq\.body\b|\brequest\.body\b|\b(?:req|request)\.json\(\)|\.formData\(\)|\bc\.req\.(?:json|parseBody)\(|\bctx\.request\.body\b/;
const PASSWORD_VERIFY = /\bbcrypt(?:js)?\.compare(?:Sync)?\s*\(|\bcompare(?:Sync)?\(\s*[\w.?]*password|\bargon2\.verify\s*\(|(?<!function\s{1,4})(?<!def\s{1,4})\b(?:verify|compare|check)Password(?:Hash|Sync)?\s*\(|\bverify\(\s*[\w.?]*(?:hash|password)|Bun\.password\.verify\s*\(|\bscrypt(?:Sync)?\(\s*[\w.?]*password[\s\S]{0,400}timingSafeEqual/;
const LOCKOUT = /failed_?(?:login|attempt)s?|loginAttempts|login_attempts|failedAttempts|failed_attempts|attempts\s*(?:>=?|<)\s*\w|lock(?:ed)?_?[Uu]ntil|lockout|isLocked|account_?locked|maxAttempts|MAX_(?:LOGIN_)?ATTEMPTS|bruteForce|brute-force|captcha|turnstile/i;
// A password check counts as a login only on a sign-in path, not when a signed-in user re-confirms
// their current password (change password, delete account) or inside the hashing helper itself.
const LOGIN_CONTEXT = /log[-_ ]?in|sign[-_ ]?in|signin|authorize|credentials|authenticat|createSession|access[-_]?token|password[-_]?grant/i;
const NOT_LOGIN = /current_?[Pp]assword|old_?[Pp]assword|isSamePassword|same_?password|confirm\w*[Pp]assword|change_?[Pp]assword|update_?[Pp]assword|delete(?:Me|Account|_account)|re-?auth|email[_-]?change|change[_-]?email|deactivat|delete[_-]?user|account[_-]?delet|set[_-]?password|recipient|\bpasscode|linkId|dashboardId|share/i;
const HELPER_FN = /^(?:verify|compare|check|validate|match|is[A-Z]\w*)\w*[Pp]assword\w*$|^[Pp]assword\w*(?:Verify|Compare|Check|Matches|Valid)\w*$|^(?:verify|compare)(?:Hash|Secret)?$/;
function enclosingFn(code, index) {
  const before = code.slice(Math.max(0, index - 1500), index);
  const all = [...before.matchAll(/(?:function\s*\*?\s*([A-Za-z_$][\w$]*)\s*\(|(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:function|\([^)]{0,300}\)\s*(?::[^=]{0,80})?=>)|\bdef\s+([A-Za-z_]\w*)\s*\(|(?:async\s+)?([A-Za-z_$][\w$]*)\s*\([^)]{0,300}\)\s*(?::[^{]{0,80})?\{)/g)];
  for (let i = all.length - 1; i >= 0; i--) {
    const name = all[i][1] || all[i][2] || all[i][3] || all[i][4];
    if (!/^(?:if|for|while|switch|catch|with|return|await|function|async)$/.test(name)) return name;
  }
  return '';
}
function isLoginCheck(f, code, index) {
  const fn = enclosingFn(code, index);
  if (HELPER_FN.test(fn)) return false;
  const near = code.slice(Math.max(0, index - 300), index + 200);
  if (NOT_LOGIN.test(near) || NOT_LOGIN.test(fn) || NOT_LOGIN.test(f.path)) return false;
  return LOGIN_CONTEXT.test(f.path) || LOGIN_CONTEXT.test(fn) || LOGIN_CONTEXT.test(code.slice(Math.max(0, index - 800), index + 200));
}
/** First login-path password check in a file (only the first 25 candidates are examined). */
function firstLoginCheck(f, code, re) {
  let n = 0;
  for (const m of matches(code, re)) {
    if (++n > 25) return null;
    if (isLoginCheck(f, code, m.index)) return m;
  }
  return null;
}
const LOGGING = /console\.(?:warn|error|info|log)\s*\(|\blogger\.\w+\s*\(|\blog\.\w+\s*\(|\blogging\.\w+\(|\bapp\.logger\.|audit\w*\s*\(|captureMessage|captureException|Sentry\.|\btrack\w*\s*\(|logEvent|\blogger\b|error_log\s*\(|\bLog::\w+\(/;
const LOGGER_DEPS = /^(@sentry\/|pino$|pino-|winston$|bunyan$|@logtail\/|@axiomhq\/|next-axiom$|dd-trace$|@datadog\/|newrelic$|@highlight-run\/|@opentelemetry\/|log4js$|@betterstack\/|@baselime\/|@vercel\/otel$|rollbar$|bugsnag|@bugsnag\/|honeybadger|@honeybadger-io\/|@logdna|loglevel$|consola$|signale$|@hyperdx\/|posthog-node$)/;

export function checkHardening(ctx) {
  const out = [];
  const staged = ctx.options.staged || ctx.options.diff;
  https(ctx, out);
  validation(ctx, out);
  passwords(ctx, out);
  csrf(ctx, out, staged);
  resetLinks(ctx, out);
  cookies(ctx, out);
  uploads(ctx, out);
  debugHandlers(ctx, out);
  publicFiles(ctx, out);
  if (!staged) {
    securityLogging(ctx, out);
    unusedDeps(ctx, out);
  }
  return out;
}

// ---------------------------------------------------------------- 4. HTTPS
function https(ctx, out) {
  for (const f of ctx.files) {
    if (!prodFile(f)) continue;
    const v = view(f);
    if (!v) continue;
    const code = v.code;
    if (f.lang === 'py' && /settings|config/i.test(f.path) && !devSettings(f)) {
      for (const m of matches(code, /^SECURE_SSL_REDIRECT\s*=\s*False\b/gm)) out.push(finding('web/https-not-enforced', { file: f, index: m.index, message: 'Django `SECURE_SSL_REDIRECT = False`: plain HTTP requests are served instead of redirected.' }));
      for (const m of matches(code, /^SECURE_HSTS_SECONDS\s*=\s*0\b/gm)) out.push(finding('web/https-not-enforced', { file: f, index: m.index, severity: 'low', message: 'Django `SECURE_HSTS_SECONDS = 0`: browsers are never told to insist on HTTPS.' }));
    }
    if (f.lang === 'py') {
      for (const m of matches(code, /Talisman\([^)]{0,800}force_https\s*=\s*False/g)) out.push(finding('web/https-not-enforced', { file: f, index: m.index, message: 'Flask-Talisman with `force_https=False`.' }));
    }
    if (f.ext === '.rb' && /(^|\/)config\/environments\/production\.rb$/.test(f.path)) {
      for (const m of matches(v.raw, /^[^\S\r\n]*config\.force_ssl\s*=\s*false\b/gm)) out.push(finding('web/https-not-enforced', { file: f, index: m.index, message: 'Rails production has `config.force_ssl = false`.' }));
    }
    if (f.lang === 'js' || f.lang === 'json' || f.base === '_headers' || f.lang === 'toml') {
      for (const m of matches(code, /Strict-Transport-Security['"]?\s*[,:=]?\s*[^\n]{0,80}?max-age=0\b/gi)) out.push(finding('web/https-not-enforced', { file: f, index: m.index, message: '`Strict-Transport-Security` is sent with `max-age=0`, which switches HSTS off.' }));
      if (f.lang === 'js') for (const m of matches(code, /helmet\(\s*\{[^}]{0,800}?\b(?:hsts|strictTransportSecurity)\s*:\s*false/g)) out.push(finding('web/https-not-enforced', { file: f, index: m.index, severity: 'low', message: 'helmet is configured with HSTS turned off.' }));
    }
  }
}

// ---------------------------------------------------------------- 6. server-side validation
function validation(ctx, out) {
  for (const f of ctx.files) {
    if (!prodFile(f)) continue;
    const v = view(f);
    if (!v) continue;
    const code = v.code;
    if (serverJs(f)) {
      if (isWebhookRoute(f, code) || /(^|\/)(cron|webhooks?|inngest|trigger)\//i.test(f.path)) continue;
      const read = code.match(BODY_READ);
      if (!read || !DB_WRITE.test(code) || VALIDATION.test(code)) continue;
      // tRPC procedures and NestJS DTOs validate outside the handler.
      if (/\.input\(|@Body\(\)\s+\w+\s*:\s*\w+Dto/.test(code)) continue;
      out.push(finding('web/no-input-validation', {
        file: f,
        index: read.index,
        message: `${f.isRoute ? `\`${routeUrl(f.path)}\`` : 'This handler'} writes request data to the database without validating it on the server (types, ranges, lengths).`,
        matchKey: `validate:${f.path}`,
      }));
    } else if (f.lang === 'py') {
      // Flask: request.json / request.form written to the DB without a schema or form.
      const read = code.match(/\brequest\.(?:get_json\(|json\b|form\b|values\b)/);
      if (read && /\.(?:add|commit|insert_one|update_one|execute|save|create)\(/.test(code) && !/BaseModel|marshmallow|Schema\(|\.load\(|validate|wtforms|FlaskForm|is_valid\(\)|pydantic|cerberus|voluptuous|jsonschema/.test(code)) {
        out.push(finding('web/no-input-validation', { file: f, index: read.index, message: 'Request data is written to the database without a schema (pydantic, marshmallow) or form validation.', matchKey: `validate:${f.path}` }));
        continue;
      }
      // Django: request.POST / request.data saved without a form or serializer.
      const dj = code.match(/\brequest\.(?:POST|data)\b/);
      if (dj && /\.(?:save|create|update)\(/.test(code) && !/is_valid\(\)|Form\(|Serializer\(|validate|full_clean\(\)/.test(code)) {
        out.push(finding('web/no-input-validation', { file: f, index: dj.index, message: 'Request data is saved without a Django form or serializer `is_valid()` check.', matchKey: `validate:${f.path}` }));
      }
    } else if (f.lang === 'php') {
      const read = code.match(/\$_(?:POST|REQUEST)\[|\$request->(?:all|input|post)\(/);
      if (read && /->(?:query|prepare|execute|exec|insert|update|create|save)\(|mysqli_query\(/.test(code) && !/filter_var|filter_input|->validate\(|Validator::make|validated\(\)|is_numeric|ctype_|preg_match|FormRequest|intval\(|\(int\)/.test(code)) {
        out.push(finding('web/no-input-validation', { file: f, index: read.index, message: 'Request data is written to the database without server-side validation (`$request->validate()`, `filter_var`).', matchKey: `validate:${f.path}` }));
      }
    }
  }
}

// ---------------------------------------------------------------- 1, 5, 8. passwords, lockout, failed-login logs
const MANAGED_SIGNUP = /supabase\.auth\.signUp|auth\(\)\.createUser|createUserWithEmailAndPassword|clerk|@clerk|auth0|signUp\.create|betterAuth|better-auth|lucia|stack-auth|kinde/i;
function passwords(ctx, out) {
  const projectLimiter = ctx.middleware.some((f) => RATE_LIMIT_SIGNAL.test(view(f)?.code || ''))
    || ['express-rate-limit', 'rate-limiter-flexible', '@upstash/ratelimit', 'express-slow-down', 'express-brute', '@fastify/rate-limit', 'hono-rate-limiter', '@arcjet/next', 'arcjet', 'limiter'].some((d) => ctx.deps.has(d) && ctx.files.some((f) => f.lang === 'js' && !f.isNonProd && (view(f)?.code || '').includes(d)));
  // A shared password schema or strength check anywhere in the app covers sign-up code that receives validated data.
  const projectPolicy = ctx.files.some((f) => f.lang === 'js' && !f.isNonProd && !f.isBuilt && /\bisPasswordValid\b|isStrongPassword|zxcvbn|\b\w*[pP]asswordSchema\b|\bpassword\w*\s*:\s*z\.string\(\)[^\n]{0,120}\.min\(\s*(?:[89]|\d\d)|checkPasswordStrength|passwordStrength/.test(view(f)?.code || ''));
  const pyLimiter = ['django-axes', 'django-ratelimit', 'django-defender', 'slowapi', 'flask-limiter', 'fastapi-limiter'].some((p) => ctx.python.has(p));

  for (const f of ctx.files) {
    if (!prodFile(f)) continue;
    const v = view(f);
    if (!v) continue;
    const code = v.code;

    // Any non-browser JS/TS: NestJS services, lib/auth helpers and server folders all hold login code.
    if (f.lang === 'js' && !f.isClient && !f.isServerComponent) {
      // ---- sign-up without a password length rule ----
      const signup = /sign[-_]?up|register|create[-_]?account|createUser|onboard/i.test(f.path + '\n' + code.slice(0, 4000));
      const hashesNew = /\b(?:bcrypt(?:js)?\.hash(?:Sync)?|argon2\.hash|hashPassword|Bun\.password\.hash|scrypt(?:Sync)?)\s*\(/.test(code);
      const pwFromReq = /\b(?:body|req\.body|data|input|values|credentials|parsed\.data|formData\.get\(\s*['"]password['"]\s*\)|args)\??\.password\b|\{[^}]{0,300}\bpassword\b[^}]{0,300}\}\s*=\s*(?:await\s+)?(?:req\.body|req\.json\(\)|request\.json\(\)|body|input|data)/.test(code);
      if (signup && hashesNew && pwFromReq && !MANAGED_SIGNUP.test(code)) {
        const rule = code.match(/password[^\n;]{0,120}?\.length\s*(?:<|<=|>=|>)\s*(\d+)|\bpassword\s*:\s*z\.string\(\)[^\n]{0,120}?\.min\(\s*(\d+)|\.min\(\s*(\d+)\s*(?:,[^)]{0,800})?\)[^\n]{0,80}password|minLength\s*[:=]\s*(\d+)|isStrongPassword|zxcvbn|passwordStrength|PASSWORD_MIN\w*|MIN_PASSWORD\w*|minPasswordLength/i);
        const min = rule ? Number(rule[1] || rule[2] || rule[3] || rule[4] || 99) : 0;
        if (!rule && !projectPolicy) {
          const m = code.match(/\b(?:bcrypt(?:js)?\.hash(?:Sync)?|argon2\.hash|hashPassword|Bun\.password\.hash|scrypt(?:Sync)?)\s*\(/);
          out.push(finding('auth/weak-password-policy', { file: f, index: m.index, message: 'New passwords are hashed and saved without any minimum length or strength check on the server.', matchKey: `pwpolicy:${f.path}` }));
        } else if (min && min < 8) {
          out.push(finding('auth/weak-password-policy', { file: f, index: rule.index, severity: 'low', message: `The minimum password length is ${min}. Use at least 8 (12 is better).`, matchKey: `pwpolicy:${f.path}` }));
        }
      }
      // ---- login: lockout and logging ----
      const verify = firstLoginCheck(f, code, PASSWORD_VERIFY);
      if (verify) {
        const url = f.isRoute ? routeUrl(f.path) : '';
        const covered = RATE_LIMIT_SIGNAL.test(code) || LOCKOUT.test(code) || projectLimiter;
        // The route rule auth/no-rate-limit-auth already reports login routes with no limiter at all.
        const routeAlready = f.isRoute && /login|signin|sign-in|auth|session|token/i.test(url);
        if (!covered && !routeAlready) {
          out.push(finding('auth/no-login-lockout', { file: f, index: verify.index, message: 'Passwords are verified here with no failed-attempt counter, lockout or rate limit.', matchKey: `lockout:${f.path}` }));
        }
        if (!LOGGING.test(code)) {
          out.push(finding('ready/auth-failures-not-logged', { file: f, index: verify.index, message: 'Failed password checks here are rejected without being logged.', matchKey: `authlog:${f.path}` }));
        }
      }
      // ---- bcrypt cost too low ----
      for (const m of matches(code, /\bbcrypt(?:js)?\.(?:hash(?:Sync)?\(\s*[^,()]{1,200},\s*|genSalt(?:Sync)?\(\s*)(\d{1,2})\s*\)/g)) {
        if (Number(m[1]) < 10) out.push(finding('auth/weak-password-hash', { file: f, index: m.index, severity: 'medium', message: `bcrypt cost factor ${m[1]} is too low; use 12 (or switch to argon2id).` }));
      }
    }

    if (f.lang === 'py' && !f.isNonProd) {
      const verify = firstLoginCheck(f, code, /(?<!def\s{1,4})\b(?:check_password|checkpw|verify_password|check_password_hash)\(|\bpwd_context\.verify\(|(?<![\w.])authenticate\(\s*(?:request\s*=\s*)?request\s*,[^)]{0,200}\bpassword\s*=/g);
      if (verify && !pyLimiter && !RATE_LIMIT_SIGNAL.test(code) && !LOCKOUT.test(code)) {
        out.push(finding('auth/no-login-lockout', { file: f, index: verify.index, message: 'Passwords are verified with no failed-attempt counter, lockout or rate limit (django-axes, Flask-Limiter or slowapi would cover this).', matchKey: `lockout:${f.path}` }));
      }
      if (verify && !/\blogger\.|\blogging\.|\blog\.\w+\(|structlog|sentry_sdk|app\.logger|print\(/.test(code)) {
        out.push(finding('ready/auth-failures-not-logged', { file: f, index: verify.index, message: 'Failed password checks here are rejected without being logged.', matchKey: `authlog:${f.path}` }));
      }
      if (/settings/.test(f.path) && !devSettings(f)) {
        for (const m of matches(code, /^AUTH_PASSWORD_VALIDATORS\s*=\s*\[\s*\]/gm)) out.push(finding('auth/weak-password-policy', { file: f, index: m.index, message: 'Django `AUTH_PASSWORD_VALIDATORS` is empty, so any password is accepted.' }));
      }
      for (const m of matches(code, /bcrypt\.gensalt\(\s*(?:rounds\s*=\s*)?(\d{1,2})\s*\)/g)) {
        if (Number(m[1]) < 10) out.push(finding('auth/weak-password-hash', { file: f, index: m.index, severity: 'medium', message: `bcrypt rounds ${m[1]} is too low; use 12 (or argon2id).` }));
      }
    }

    if (f.lang === 'php') {
      const verify = firstLoginCheck(f, code, /\bpassword_verify\s*\(|Auth::attempt\s*\(/g);
      if (verify && !/RateLimiter|throttle|ThrottlesLogins|attempts/i.test(code) && !ctx.files.some((x) => x.lang === 'php' && /throttle:|RateLimiter::for/.test(view(x)?.code || ''))) {
        out.push(finding('auth/no-login-lockout', { file: f, index: verify.index, message: 'Passwords are verified with no lockout or throttling (Laravel: the `throttle` middleware or `RateLimiter`).', matchKey: `lockout:${f.path}` }));
      }
    }

    if (f.base === 'config.toml' && /(^|\/)supabase\//.test(f.path)) {
      const m = v.raw.match(/^[^\S\r\n]*minimum_password_length\s*=\s*(\d+)/m);
      if (m && Number(m[1]) < 8) out.push(finding('auth/weak-password-policy', { file: f, index: m.index, severity: 'low', message: `Supabase \`minimum_password_length = ${m[1]}\`. Use at least 8 (12 is better) and set \`password_requirements\`.` }));
    }
  }
}

// ---------------------------------------------------------------- 8. monitoring
function securityLogging(ctx, out) {
  const hasServer = ctx.files.some((f) => !f.isNonProd && (f.isRoute || f.isAction || f.isExpressLike)) || ['django', 'flask', 'fastapi'].some((p) => ctx.python.has(p));
  const hasAuthCode = ctx.files.some((f) => !f.isNonProd && !f.isBuilt && (f.lang === 'js' || f.lang === 'py' || f.lang === 'php') && /\b(?:password|signIn|sign_in|login|getServerSession|currentUser|authenticate|jwt|jsonwebtoken|getSession)\b|\bauth\(\)|\bgetUser\(\)|supabase\.auth\./.test(view(f)?.code || ''));
  if (!hasServer || !hasAuthCode) return;
  const jsLogger = [...ctx.deps.keys()].some((d) => LOGGER_DEPS.test(d));
  const pyLogger = ['sentry-sdk', 'structlog', 'loguru', 'rollbar', 'bugsnag', 'newrelic', 'ddtrace', 'opentelemetry-sdk', 'logtail-python', 'honeybadger'].some((p) => ctx.python.has(p));
  const pyLogging = ctx.files.some((f) => f.lang === 'py' && !f.isNonProd && /logging\.getLogger|LOGGING\s*=\s*\{/.test(view(f)?.code || ''));
  const platform = ctx.files.some((f) => /(^|\/)(instrumentation)\.[cm]?[jt]s$/.test(f.path) || f.base === 'sentry.server.config.ts' || f.base === 'sentry.server.config.js');
  if (jsLogger || pyLogger || pyLogging || platform) return;
  out.push(finding('ready/no-security-logging', { path: '(project)', message: 'The app has server-side code and authentication but no error tracker or logging library, so failed logins, attacks and production errors go unnoticed.', matchKey: 'monitoring' }));
}

// ---------------------------------------------------------------- 16. CSRF
const CSRF_SIGNAL = /csurf|csrf-csrf|doubleCsrf|csrf-sync|csrfSync|lusca|@fastify\/csrf|tiny-csrf|csrfProtection|_csrf|x-csrf-token|x-xsrf-token|csrfToken|verifyCsrf|csrf\(\)/i;
function csrf(ctx, out, staged) {
  // Framework switches that turn CSRF off.
  for (const f of ctx.files) {
    if (!prodFile(f)) continue;
    const v = view(f);
    if (!v) continue;
    const code = v.code;
    if (f.lang === 'php') {
      for (const m of matches(code, /(?:protected\s+\$except\s*=\s*\[|validateCsrfTokens\(\s*except\s*:\s*\[)\s*['"]\/?\*['"]/g)) out.push(finding('auth/csrf-exempt', { file: f, index: m.index, severity: 'high', message: 'Laravel CSRF checks are disabled for every route (`*` in the exception list).' }));
    }
    if (f.ext === '.rb') {
      for (const m of matches(v.raw, /^[^\S\r\n]*skip_before_action\s+:verify_authenticity_token\b(?![^\n]{0,800}\bonly:)/gm)) out.push(finding('auth/csrf-exempt', { file: f, index: m.index, message: 'Rails CSRF verification is skipped for every action in this controller.' }));
    }
    if (['.java', '.kt'].includes(f.ext)) {
      for (const m of matches(v.raw, /\.csrf\(\s*\)\s*\.disable\(\)|\.csrf\(\s*(?:\w+\s*->\s*\w+\.disable\(\)|AbstractHttpConfigurer::disable|CsrfConfigurer::disable)\s*\)/g)) out.push(finding('auth/csrf-exempt', { file: f, index: m.index, confidence: 'medium', message: 'Spring Security CSRF protection is disabled. Fine for a stateless token API; unsafe with cookie sessions.' }));
    }
    if (f.lang === 'py') {
      for (const m of matches(code, /^[^\S\r\n]*WTF_CSRF_ENABLED\s*=\s*False/gm)) if (!devSettings(f)) out.push(finding('auth/csrf-exempt', { file: f, index: m.index, message: 'Flask-WTF CSRF protection is switched off.' }));
      for (const m of matches(code, /@csrf\.exempt\b/g)) out.push(finding('auth/csrf-exempt', { file: f, index: m.index }));
      if (/settings/.test(f.path) && !devSettings(f)) {
        const mw = code.match(/^MIDDLEWARE\s*=\s*\[([\s\S]{0,4000}?)\]/m);
        if (mw && /SessionMiddleware/.test(mw[1]) && !/CsrfViewMiddleware/.test(mw[1])) out.push(finding('auth/csrf-missing', { file: f, index: mw.index, confidence: 'high', message: 'Django `MIDDLEWARE` has sessions but no `CsrfViewMiddleware`.' }));
      }
    }
  }
  if (staged) return;

  // Express / Koa / Fastify with cookie sessions and no CSRF defence.
  const sessionFile = ctx.files.find((f) => f.lang === 'js' && prodFile(f) && !f.isClient && /express-session|cookie-session|@fastify\/(?:secure-)?session|koa-session|passport/.test(view(f)?.code || '') && /(?<![\w$.])(?:session|cookieSession|expressSession)\s*\(\s*\{|fastify\.register\(\s*(?:require\(['"]@fastify\/(?:secure-)?session['"]\)|fastifySession|fastifySecureSession)|passport\.session\(\)/.test(view(f)?.code || ''));
  if (sessionFile && ctx.files.some((f) => f.isExpressLike && /\.(?:post|put|patch|delete)\(/.test(view(f)?.code || ''))) {
    const all = ctx.files.filter((f) => f.lang === 'js' && prodFile(f)).map((f) => view(f)?.code || '').join('\n');
    const sameSite = /sameSite\s*:\s*['"`]?(?:lax|strict)|sameSite\s*:\s*true/i.test(all);
    if (!CSRF_SIGNAL.test(all) && !sameSite) {
      const code = view(sessionFile).code;
      const m = code.match(/(?<![\w$.])(?:session|cookieSession|expressSession)\s*\(\s*\{|fastify\.register|passport\.session\(\)/);
      out.push(finding('auth/csrf-missing', { file: sessionFile, index: m ? m.index : 0, message: 'Cookie-based sessions with POST/PUT/DELETE routes, but no CSRF token middleware and no `sameSite: "lax"` on the session cookie.', matchKey: 'csrf:express' }));
    }
  }
  // Flask sessions with forms and no CSRFProtect.
  if (ctx.python.has('flask') && (ctx.python.has('flask-login') || ctx.files.some((f) => f.lang === 'py' && /\bsession\[/.test(view(f)?.code || ''))) && !ctx.python.has('flask-wtf') && !ctx.python.has('flask-seasurf')) {
    const f = ctx.files.find((x) => x.lang === 'py' && prodFile(x) && /methods\s*=\s*\[[^\]]{0,200}POST/.test(view(x)?.code || ''));
    if (f) {
      const code = view(f).code;
      if (!CSRF_SIGNAL.test(code) && !/SESSION_COOKIE_SAMESITE\s*=\s*['"](?:Lax|Strict)/.test(code)) {
        out.push(finding('auth/csrf-missing', { file: f, index: code.search(/methods\s*=\s*\[[^\]]{0,200}POST/), message: 'Flask app with sessions and POST routes but no CSRF protection (Flask-WTF `CSRFProtect`).', matchKey: 'csrf:flask' }));
      }
    }
  }
  // Plain PHP forms that use $_SESSION and accept POST without a token.
  for (const f of ctx.files) {
    if (f.lang !== 'php' || !prodFile(f)) continue;
    const code = view(f)?.code || '';
    if (/\$_SERVER\[\s*['"]REQUEST_METHOD['"]\s*\]\s*===?\s*['"]POST['"]|\$_POST\[/.test(code) && /\$_SESSION\[/.test(code) && !/csrf|_token|token_verify|hash_equals/i.test(code) && !/Illuminate|Symfony|namespace\s+App\\/.test(code)) {
      out.push(finding('auth/csrf-missing', { file: f, index: code.search(/\$_POST\[|\$_SERVER\[\s*['"]REQUEST_METHOD/), message: 'This page changes data on POST using the session but never checks a CSRF token.', matchKey: `csrf:${f.path}` }));
    }
  }
}

// ---------------------------------------------------------------- 17. reset links
const RESET = /reset[-_ ]?(?:password|token|link|code)|password[-_ ]?reset|forgot[-_ ]?password|resetToken|reset_token|passwordResetToken|password_reset_token|recover[-_ ]?password|password[-_ ]?recovery/i; // "recovery token" alone is often onboarding or 2FA, not password reset
const TOKEN_GEN = /randomBytes\(|randomUUID\(|\bnanoid\(|\buuid(?:v4)?\(|\bv4\(\)|createId\(|cuid\(|token_urlsafe\(|token_hex\(|secrets\.token|Str::random\(|random_bytes\(|generateToken\w*\(|crypto\.getRandomValues/;
const EXPIRY = /expir|expires|expiresAt|expires_at|valid_?until|\bttl\b|timedelta|Date\.now\(\)\s*\+|addMinutes|addHours|subMinutes|add\(\s*\d+\s*,\s*['"]|setMinutes|setHours|\bmaxAge\b|['"]EX['"]|\bsetex\b|\bPX\b|getTime\(\)\s*[-+]|\bcreated_?[Aa]t\b[\s\S]{0,80}(?:<|>)|PASSWORD_RESET_TIMEOUT|\bexp\s*:|Cache::(?:set|put|add|remember)\([^;]{0,300},\s*[\d(]|now\(\)->add|->expires|cache\.set\([^)]{0,300},\s*\d/i;
const TOKEN_STORE = new RegExp(`${DB_WRITE.source}|\\.save\\(|\\.set\\(|\\.setex\\(|\\.insert\\(|\\.update\\(|->save\\(|->update\\(|->insert\\(|objects\\.create\\(|session\\.add\\(`);
const TOKEN_LOOKUP = /(?:where\s*:\s*\{[^}]{0,200}|findOne\(\s*\{[^}]{0,200}|\.eq\(\s*['"]|filter(?:_by)?\([^)]{0,200}|get\([^)]{0,200}|WHERE\s+[^;]{0,200})\b(?:reset_?[Tt]oken|resetPasswordToken|reset_password_token|password_?[Rr]eset_?[Tt]oken|recovery_?[Tt]oken|token_hash|tokenHash|hashedToken)\b/;
const TOKEN_CLEAR = /(?:reset_?[Tt]oken|resetPasswordToken|reset_password_token|password_?[Rr]eset_?[Tt]oken|recovery_?[Tt]oken|tokenHash|token_hash)\s*[:=]\s*(?:null|None|undefined|''|""|NULL)|\.delete(?:Many|One)?\(|\.destroy\(|->delete\(|\.del\(|\bDEL\b|used_?[Aa]t|\bused\s*[:=]\s*(?:true|True|1)|consumed|invalidate|\.remove\(|DELETE\s+FROM/i;

function resetLinks(ctx, out) {
  for (const f of ctx.files) {
    if (!prodFile(f) || !['js', 'py', 'php'].includes(f.lang) || f.isClient) continue;
    const v = view(f);
    if (!v) continue;
    const code = v.code;
    if (!RESET.test(code) && !RESET.test(f.path)) continue;
    const managed = /resetPasswordForEmail|sendPasswordResetEmail|generatePasswordResetLink|PasswordResetView|PasswordResetTokenGenerator|default_token_generator|Password::sendResetLink|Password::reset|Password::createToken|Password::broker|forgetPassword|requestPasswordReset|auth\.api\.\w*[Pp]assword/.test(code);
    if (managed) continue;
    const gen = code.match(TOKEN_GEN);
    const creates = gen && TOKEN_STORE.test(code) && RESET.test(code.slice(Math.max(0, gen.index - 1500), gen.index + 1500));
    const lookup = code.match(TOKEN_LOOKUP);
    const CHANGES_PW = /password\s*[:=]|set_password\(|->password\s*=|passwordHash|password_hash|hashedPassword/;
    const changesPassword = lookup ? CHANGES_PW.test(code.slice(lookup.index, lookup.index + 2500)) : false;
    const hasExpiry = EXPIRY.test(code);
    if ((creates || (lookup && changesPassword)) && !hasExpiry) {
      out.push(finding('auth/reset-token-no-expiry', {
        file: f,
        index: creates ? gen.index : lookup.index,
        message: creates ? 'A password reset token is created and stored without any expiry time.' : 'The reset token is accepted without checking when it expires.',
        matchKey: `reset-exp:${f.path}`,
      }));
    } else if (creates && hasExpiry) {
      const mins = resetLifetimeMinutes(code);
      if (mins && mins > 60) {
        out.push(finding('auth/reset-token-long-lived', { file: f, index: gen.index, message: `Reset links stay valid for about ${mins >= 1440 ? `${Math.round(mins / 1440)} day(s)` : `${Math.round(mins / 60)} hour(s)`}. Keep them under an hour (15 minutes is a good default).`, matchKey: `reset-life:${f.path}` }));
      }
    }
    // Single use: the token must be cleared somewhere in the reset code (often a separate handler in the same file).
    if (lookup && changesPassword && !TOKEN_CLEAR.test(code)) {
      out.push(finding('auth/reset-token-reusable', { file: f, index: lookup.index, message: 'The password is updated with this token, but the token is never cleared or marked as used.', matchKey: `reset-reuse:${f.path}` }));
    }
  }
  // Framework settings.
  for (const f of ctx.files) {
    if (!prodFile(f)) continue;
    const v = view(f);
    if (!v) continue;
    if (f.lang === 'py' && /settings/.test(f.path) && !devSettings(f)) {
      const m = v.code.match(/^PASSWORD_RESET_TIMEOUT\s*=\s*([\d_ *]+)$/m);
      if (m) {
        const secs = evalProduct(m[1]);
        if (secs > 3600) out.push(finding('auth/reset-token-long-lived', { file: f, index: m.index, message: `Django \`PASSWORD_RESET_TIMEOUT\` is ${Math.round(secs / 3600)} hour(s).` }));
      }
    }
    if (f.lang === 'php' && /(^|\/)config\/auth\.php$/.test(f.path)) {
      const m = v.code.match(/['"]expire['"]\s*=>\s*(\d+)/);
      if (m && Number(m[1]) > 60) out.push(finding('auth/reset-token-long-lived', { file: f, index: m.index, message: `Laravel reset links expire after ${m[1]} minutes.` }));
    }
    if (f.base === 'config.toml' && /(^|\/)supabase\//.test(f.path)) {
      const m = v.raw.match(/^[^\S\r\n]*otp_expiry\s*=\s*(\d+)/m);
      if (m && Number(m[1]) > 3600) out.push(finding('auth/reset-token-long-lived', { file: f, index: m.index, message: `Supabase email links (including password recovery) stay valid for ${Math.round(Number(m[1]) / 3600)} hour(s).` }));
    }
  }
}

function evalProduct(s) {
  const parts = String(s).replace(/_/g, '').split('*').map((x) => Number(x.trim()));
  return parts.every((n) => Number.isFinite(n)) ? parts.reduce((a, b) => a * b, 1) : 0;
}

/** Best-effort lifetime of a reset token in minutes, from the first expiry expression near the token. */
function resetLifetimeMinutes(code) {
  let m = code.match(/Date\.now\(\)\s*\+\s*([\d_ *]+)(?![\w.])/);
  if (m) return evalProduct(m[1]) / 60000;
  m = code.match(/timedelta\(\s*(days|hours|minutes)\s*=\s*(\d+)/);
  if (m) return Number(m[2]) * { days: 1440, hours: 60, minutes: 1 }[m[1]];
  m = code.match(/add(Minutes|Hours|Days)\(\s*\w+\s*,\s*(\d+)|add\(\s*(\d+)\s*,\s*['"](minutes?|hours?|days?|m|h|d)['"]/);
  if (m) {
    const unit = (m[1] || m[4] || '').toLowerCase()[0];
    return Number(m[2] || m[3]) * ({ m: 1, h: 60, d: 1440 }[unit] || 0);
  }
  m = code.match(/expiresIn\s*:\s*['"](\d+)\s*([mhd])['"]/);
  if (m) return Number(m[1]) * { m: 1, h: 60, d: 1440 }[m[2]];
  return 0;
}

// ---------------------------------------------------------------- 15. cookies
const SENSITIVE_COOKIE = /^(?:[\w-]*(?:token|session|sess|sid|auth|jwt|refresh|access)[\w-]*)$/i;
function cookies(ctx, out) {
  for (const f of ctx.files) {
    if (!prodFile(f)) continue;
    const v = view(f);
    if (!v) continue;
    const code = v.code;
    if (f.lang === 'js' && !f.isClient) {
      // res.cookie('session', value) / cookies().set('token', value) with no options: not HttpOnly, not Secure.
      // res.cookie / reply.setCookie / cookies().set / cookieStore.set / ctx.cookies.set. Never Hono's c.set(), which stores a context variable.
      for (const m of matches(code, /(?:\b(?:res|reply|response)\.(?:cookie|setCookie)|\b(?:res|response|ctx)\.cookies\.set|\bcookieStore\.set|(?:\(\s*await\s+cookies\(\)\s*\)|\bcookies\(\))\.set)\(\s*(['"`])([\w-]{1,80})\1\s*,\s*([^()]{0,300}?(?:\([^()]{0,200}\)[^()]{0,100}?)?)\)/g)) {
        if (!SENSITIVE_COOKIE.test(m[2])) continue;
        // Koa (ctx.cookies.set) defaults to httpOnly: true, and to secure on HTTPS requests.
        if (/ctx\.cookies\.set/.test(m[0]) && !/httpOnly\s*:\s*false|secure\s*:\s*false/.test(m[3])) continue;
        const rest = m[3];
        if (/,\s*\{|,\s*\w*(?:opts|options|cookieOptions|COOKIE|config)\w*\s*$/i.test(rest) && !/,\s*\{[^}]{0,300}\}/.test(rest)) continue; // options passed by name
        const opts = rest.match(/,\s*(\{[\s\S]{0,400}\})\s*$/);
        if (opts && /httpOnly\s*:\s*true/i.test(opts[1]) && /secure\s*:/.test(opts[1])) continue;
        if (opts && /httpOnly\s*:\s*false|secure\s*:\s*false/i.test(opts[1])) continue; // reported by auth/insecure-cookie
        const missing = [!(opts && /httpOnly\s*:\s*true/i.test(opts[1])) && 'HttpOnly', !(opts && /secure\s*:/.test(opts[1])) && 'Secure'].filter(Boolean);
        out.push(finding('auth/insecure-cookie', { file: f, index: m.index, severity: missing.includes('HttpOnly') ? 'high' : 'medium', message: `The \`${m[2]}\` cookie is set without ${missing.join(' or ')}. Pass \`{ httpOnly: true, secure: true, sameSite: "lax", path: "/" }\`.`, matchKey: `cookie:${m[2]}:${f.path}` }));
      }
      // sameSite: 'none' on an auth cookie.
      for (const m of matches(code, /sameSite\s*:\s*['"`]none['"`]/gi)) {
        const near = code.slice(Math.max(0, m.index - 300), m.index + 100);
        if (!/token|session|auth|jwt|sid|refresh|access/i.test(near)) continue;
        out.push(finding('auth/insecure-cookie', { file: f, index: m.index, severity: 'medium', message: 'An auth cookie uses `sameSite: "none"`, so it is sent on requests from any other website. Use "lax" unless you truly need cross-site cookies (and then add CSRF tokens).' }));
      }
      // express-session / cookie-session without cookie.secure.
      const sessionLib = /express-session|cookie-session|@fastify\/session|@fastify\/secure-session|koa-session/.test(code) || ['express-session', 'cookie-session', 'koa-session'].some((d) => ctx.deps.has(d));
      for (const m of matches(code, /(?<![\w$.])(?:session|expressSession|cookieSession)\(\s*\{([\s\S]{0,1200}?)\}\s*\)/g)) {
        if (!sessionLib) break; // a method or helper named session(), not the session middleware
        if (!/\bsecret|\bkeys|\bstore|\bresave|\bsaveUninitialized|\bname\s*:/.test(m[1])) continue;
        if (/\bsecure\s*:/.test(m[1])) continue;
        out.push(finding('auth/insecure-cookie', { file: f, index: m.index, severity: 'medium', confidence: 'medium', message: 'The session cookie is not marked Secure (express-session and cookie-session default to `secure: false`). Add `cookie: { secure: true, httpOnly: true, sameSite: "lax" }` behind `app.set("trust proxy", 1)`.' }));
      }
    }
    if (f.lang === 'py' && /settings/.test(f.path) && !devSettings(f)) {
      for (const m of matches(code, /^(SESSION_COOKIE_SECURE|CSRF_COOKIE_SECURE|SESSION_COOKIE_HTTPONLY)\s*=\s*False\b/gm)) out.push(finding('auth/insecure-cookie', { file: f, index: m.index, severity: m[1] === 'SESSION_COOKIE_HTTPONLY' ? 'high' : 'medium', message: `Django \`${m[1]} = False\`.` }));
      for (const m of matches(code, /^SESSION_COOKIE_SAMESITE\s*=\s*(?:None|['"]None['"])/gm)) out.push(finding('auth/insecure-cookie', { file: f, index: m.index, severity: 'medium', message: 'Django `SESSION_COOKIE_SAMESITE = None` sends the session cookie on cross-site requests.' }));
    }
    if (f.lang === 'py') {
      for (const m of matches(code, /\.set_cookie\(\s*['"]([\w-]{1,80})['"][^)]{0,600}\)/g)) {
        if (!SENSITIVE_COOKIE.test(m[1]) || /httponly\s*=\s*True/i.test(m[0])) continue;
        out.push(finding('auth/insecure-cookie', { file: f, index: m.index, severity: 'high', message: `The \`${m[1]}\` cookie is set without \`httponly=True\`${/secure\s*=\s*True/.test(m[0]) ? '' : ' or `secure=True`'}.`, matchKey: `cookie:${m[1]}:${f.path}` }));
      }
    }
    if (f.lang === 'php') {
      for (const m of matches(code, /ini_set\(\s*['"]session\.cookie_(httponly|secure)['"]\s*,\s*['"]?(?:0|false|off)['"]?\s*\)/gi)) out.push(finding('auth/insecure-cookie', { file: f, index: m.index, severity: 'medium', message: `PHP \`session.cookie_${m[1]}\` is turned off.` }));
    }
  }
}

// ---------------------------------------------------------------- 18. uploads
const TYPE_CHECK = /\.type\s*(?:===?|!==?|\.startsWith|\.includes|\.match)|\.mimetype|mime_?type|ALLOWED_(?:TYPES|MIME\w*|EXT\w*|FILE\w*)|allowed(?:Types|Mime\w*|Ext\w*|Files)|acceptedTypes|fileTypeFromBuffer|fileTypeFromFile|file-type|magic|extname\(|\.endsWith\(\s*['"]\.(?:png|jpe?g|webp|pdf)|fileFilter|image\/(?:png|jpe?g|webp)|contentType\s*(?:===?|!==?)|validateFile\w*\(|isImage\w*\(/i;
const SIZE_CHECK = /\.size\s*(?:>|<|>=|<=)|MAX_(?:FILE_)?(?:UPLOAD_)?SIZE|maxSize|max_size|maxFileSize|fileSizeLimit|bodySizeLimit|limits\s*:|content-length|contentLength/i;
function uploads(ctx, out) {
  for (const f of ctx.files) {
    if (!prodFile(f)) continue;
    const v = view(f);
    if (!v) continue;
    const code = v.code;
    if (f.lang === 'js' && !f.isClient) {
      const typeChecked = TYPE_CHECK.test(code.replace(/\bmulter\s*\(/g, ''));
      for (const m of matches(code, /\bmulter\s*\(\s*(?:\)|\{[^}]{0,800}\})/g)) {
        if (/fileFilter/.test(m[0]) || typeChecked) continue;
        out.push(finding('web/upload-no-type-check', { file: f, index: m.index, severity: /(^|\/)admin\//.test(f.path) ? 'low' : undefined, message: `multer is set up without a \`fileFilter\`, so any file type is accepted.${/(^|\/)admin\//.test(f.path) ? ' This is an admin route, so only signed-in admins can upload.' : ''}` }));
      }
      for (const m of matches(code, /\bfileUpload\(\s*\)/g)) out.push(finding('web/upload-without-limits', { file: f, index: m.index, message: '`express-fileupload` with no `limits` accepts uploads of any size.' }));
      // Next.js route handlers / server actions reading a File from FormData.
      if (f.isRoute || f.isAction || f.isServer) {
        const file = code.match(/(?:formData|data|form|body)\.get\(\s*['"`][\w-]{0,40}['"`]\s*\)\s*as\s+(?:File|Blob)|instanceof\s+File\b|\.getAll\(\s*['"`]files?['"`]\s*\)/);
        const stores = /\.arrayBuffer\(\)|writeFile|\.upload\(|\bput\(|PutObjectCommand|createWriteStream|\.uploadStream|storage\.from\(/.test(code);
        if (file && stores) {
          if (!TYPE_CHECK.test(code)) out.push(finding('web/upload-no-type-check', { file: f, index: file.index, message: 'An uploaded File is stored without checking its type.', matchKey: `uptype:${f.path}` }));
          if (!SIZE_CHECK.test(code)) out.push(finding('web/upload-without-limits', { file: f, index: file.index, severity: 'medium', message: 'An uploaded File is stored without checking its size.', matchKey: `upsize:${f.path}` }));
        }
      }
    }
    if (f.lang === 'php') {
      const move = code.search(/move_uploaded_file\s*\(/);
      if (move !== -1 && !/pathinfo\(|mime_content_type|finfo_|getimagesize|exif_imagetype|in_array\(\s*\$\w*ext|->extension\(\)|->getMimeType\(\)|mimes:|image\|/i.test(code)) {
        out.push(finding('web/upload-no-type-check', { file: f, index: move, severity: 'high', message: 'Uploaded files are moved into place without checking the extension or MIME type. A file like invoice.php can be uploaded and then executed by the server.' }));
      }
      if (/move_uploaded_file\s*\(/.test(code) && !/\['size'\]|filesize\(|max:\d+|upload_max_filesize/i.test(code)) {
        out.push(finding('web/upload-without-limits', { file: f, index: code.search(/move_uploaded_file\s*\(/), severity: 'low', message: 'Uploads are accepted without a size check in code (only php.ini limits apply).' }));
      }
    }
    if (f.lang === 'py') {
      for (const m of matches(code, /request\.files\[[^\]]{1,80}\][\s\S]{0,400}?\.save\(|\b\w+\.save\(\s*os\.path\.join\([^)]{0,200}\.filename/g)) {
        if (/allowed_file|ALLOWED_EXTENSIONS|mimetype|content_type|imghdr|filetype|magic|PIL|Image\.open/.test(code)) continue;
        out.push(finding('web/upload-no-type-check', { file: f, index: m.index, message: 'Uploaded files are saved without checking the extension or content type.', matchKey: `uptype:${f.path}` }));
        break;
      }
    }
  }
  // Supabase storage buckets with no MIME or size restriction.
  for (const f of ctx.files) {
    if (f.lang !== 'sql' || !prodFile(f)) continue;
    const code = view(f)?.code || '';
    for (const m of matches(code, /insert\s+into\s+storage\.buckets\s*\(([^)]{0,400})\)/gi)) {
      if (/allowed_mime_types/i.test(m[1]) && /file_size_limit/i.test(m[1])) continue;
      out.push(finding('web/upload-without-limits', { file: f, index: m.index, severity: 'low', message: 'A storage bucket is created without `allowed_mime_types` and `file_size_limit`, so any file of any size can be uploaded to it.' }));
    }
  }
}

// ---------------------------------------------------------------- 20. debug error pages
function debugHandlers(ctx, out) {
  for (const f of ctx.files) {
    if (f.lang !== 'js' || !prodFile(f) || f.isClient) continue;
    const code = view(f)?.code || '';
    if (!/require\(\s*['"]errorhandler['"]\s*\)|from\s+['"]errorhandler['"]/.test(code)) continue;
    for (const m of matches(code, /\.use\(\s*errorhandler\(\s*\)\s*\)/gi)) {
      const before = code.slice(Math.max(0, m.index - 200), m.index);
      if (/NODE_ENV|development|isDev|env\s*===?\s*['"]dev/.test(before)) continue;
      out.push(finding('web/debug-error-handler', { file: f, index: m.index }));
    }
  }
}

// ---------------------------------------------------------------- 23. served folders
function served(path) {
  const m = path.match(SERVED_DIR);
  return m ? path.slice(m.index + m[0].length) : path;
}
// A served folder is a web root: public/ or static/ next to a project manifest (or at the repo root),
// or a www/htdocs/public_html folder that holds an index page. A database schema called "public" is not one.
function webRoot(ctx, path) {
  const m = path.match(SERVED_DIR);
  if (!m) return null;
  const root = path.slice(0, m.index + m[0].length).replace(/\/$/, '');
  const parent = root.includes('/') ? root.slice(0, root.lastIndexOf('/')) : '';
  if (/(^|\/)(schemas?|migrations?|supabase|sql|db|database|docs?)(\/|$)/i.test(parent)) return null;
  const name = root.split('/').pop();
  if (/^(public|static)$/.test(name) || name === 'web/public') {
    const manifest = ['package.json', 'composer.json', 'Gemfile', 'pyproject.toml', 'requirements.txt', 'manage.py', 'go.mod', 'index.html'].some((b) => ctx.fileMap.has(parent ? `${parent}/${b}` : b));
    return manifest || parent === '' ? root : null;
  }
  // www, wwwroot, htdocs, public_html: only when it actually serves pages.
  return ['index.html', 'index.php', 'index.htm'].some((b) => ctx.fileMap.has(`${root}/${b}`)) ? root : null;
}
function publicFiles(ctx, out) {
  for (const f of ctx.files) {
    if (!SERVED_DIR.test(f.path) || /node_modules\//.test(f.path) || f.isTest) continue;
    if (!webRoot(ctx, f.path)) continue;
    if (ctx.git.isRepo && !f.tracked && !f.untracked) continue; // gitignored: never deployed from the repo
    for (const [re, sev, label] of PUBLIC_SENSITIVE) {
      if (!re.test(f.base) && !re.test(f.path)) continue;
      if (label === 'environment file' && /example|sample|template/i.test(f.base)) break;
      if (label === 'private key or certificate' && /\.(pem|key)$/i.test(f.base) && !/PRIVATE KEY/.test(view(f)?.raw || '')) break; // public certificates are fine
      out.push(finding('exposure/public-sensitive-file', {
        file: f,
        line: 1,
        severity: sev,
        message: `\`${f.path}\` is a ${label} inside a folder your web server serves as-is: anyone can download it at /${served(f.path)}.`,
        snippet: f.path,
        matchKey: f.path,
      }));
      break;
    }
  }
}

// ---------------------------------------------------------------- 22. unused dependencies
const IMPLICIT = new Set([
  'react', 'react-dom', 'next', 'typescript', 'tslib', '@babel/runtime', 'core-js', 'regenerator-runtime', 'sharp', 'server-only', 'client-only',
  'tailwindcss', 'postcss', 'autoprefixer', '@tailwindcss/postcss', '@tailwindcss/typography', '@tailwindcss/forms', 'tailwindcss-animate', 'tw-animate-css',
  'eslint', 'prettier', 'vite', 'nuxt', 'vue', '@sveltejs/kit', 'svelte', 'astro', 'expo', 'react-native', 'electron', '@prisma/client', 'prisma',
  'pg', 'pg-native', 'mysql2', 'sqlite3', 'better-sqlite3', 'tedious', 'oracledb', '@libsql/client', 'bufferutil', 'utf-8-validate', 'encoding', 'react-is',
  '@types/node', 'dotenv', 'cross-env', 'concurrently', 'nodemon', 'ts-node', 'tsx', 'husky', 'lint-staged', 'pm2', 'serve', 'http-server', 'sass', 'less',
  'babel-plugin-react-compiler', '@vercel/analytics', '@vercel/speed-insights', 'critters', 'webpack', 'turbo', 'expo-router', 'react-native-reanimated',
  '@nestjs/platform-express', '@nestjs/platform-socket.io', 'react-native-gesture-handler', 'react-native-screens', 'react-native-safe-area-context', 'expo-dev-client', 'expo-status-bar', 'zone.js', 'rxjs',
  '@angular/compiler', '@angular/platform-browser-dynamic', '@angular/animations', 'reflect-metadata', 'pino-pretty', 'source-map-support', 'npm-run-all', 'rimraf',
]);
const KNOWN_PEERS = {
  '@supabase/ssr': ['@supabase/supabase-js'], '@supabase/auth-helpers-nextjs': ['@supabase/supabase-js'], '@auth/prisma-adapter': ['@prisma/client'],
  '@auth/drizzle-adapter': ['drizzle-orm'], '@next-auth/prisma-adapter': ['@prisma/client', 'next-auth'], 'drizzle-orm': ['postgres', 'pg', 'mysql2', '@neondatabase/serverless', '@libsql/client'],
  '@prisma/adapter-pg': ['pg'], '@prisma/adapter-neon': ['@neondatabase/serverless'], '@trpc/react-query': ['@tanstack/react-query', '@trpc/client', '@trpc/server'],
  '@trpc/next': ['@trpc/client', '@trpc/server', '@trpc/react-query'], 'react-hook-form': [], '@hookform/resolvers': ['react-hook-form'], 'next-themes': [],
  '@radix-ui/react-slot': [], 'class-variance-authority': [], '@react-email/components': ['react-email'], 'resend': ['@react-email/render'],
  'mongoose': ['mongodb'], '@langchain/openai': ['@langchain/core'], '@langchain/anthropic': ['@langchain/core'], 'langchain': ['@langchain/core'],
  '@nestjs/swagger': ['swagger-ui-express', '@fastify/swagger'], 'next-auth': ['@simplewebauthn/server', '@simplewebauthn/browser', 'nodemailer', '@auth/core'], '@auth/core': ['@simplewebauthn/server', '@simplewebauthn/browser', 'nodemailer'],
  '@ai-sdk/react': ['ai'], '@ai-sdk/openai': ['ai'], '@ai-sdk/anthropic': ['ai'], 'socket.io': ['socket.io-adapter'], 'nodemailer': [], 'ws': ['bufferutil', 'utf-8-validate'],
};
function peerMap(ctx) {
  const map = new Map(Object.entries(KNOWN_PEERS));
  for (const f of ctx.lockfiles) {
    if (f.isNonProd) continue;
    if (f.base === 'pnpm-lock.yaml') {
      const txt = view(f)?.raw || '';
      for (const m of txt.matchAll(/^ {2}['"]?\/?(@?[^@\s'"/]+(?:\/[^@\s'"]+)?)@[^:\n]{1,300}:\n((?: {4}[^\n]*\n){1,200})/gm)) {
        const peer = m[2].match(/^ {4}peerDependencies:\n((?: {6}[^\n]*\n){1,100})/m);
        if (!peer) continue;
        const ps = [...peer[1].matchAll(/^ {6}['"]?(@?[^:'"\s]+)['"]?:/gm)].map((x) => x[1]);
        if (ps.length) map.set(m[1], [...(map.get(m[1]) || []), ...ps]);
      }
      continue;
    }
    if (f.base !== 'package-lock.json') continue;
    let j;
    try {
      j = JSON.parse(view(f)?.raw || '');
    } catch {
      continue;
    }
    for (const [k, val] of Object.entries(j.packages || {})) {
      const m = k.match(/(?:^|\/)node_modules\/((?:@[^/]+\/)?[^/]+)$/);
      if (!m || !val || typeof val !== 'object') continue;
      const ps = Object.keys(val.peerDependencies || {});
      if (ps.length) map.set(m[1], [...(map.get(m[1]) || []), ...ps]);
    }
  }
  return map;
}
function rootName(spec) {
  if (spec.startsWith('@')) {
    const [scope, name] = spec.split('/');
    return name ? `${scope}/${name}` : null;
  }
  return spec.split('/')[0];
}
function unusedDeps(ctx, out) {
  if (!ctx.packages.length) return;
  // When the project was too big to read every file, "nothing imports it" cannot be known.
  if (ctx.truncated) return;
  const used = new Set();
  const take = (s) => {
    const n = rootName(s.replace(/^~|^npm:/, ''));
    if (n) used.add(n);
  };
  for (const f of ctx.files) {
    if (f.isLockfile || f.base === 'package.json' || f.isBuilt) continue;
    if (!['js', 'json', 'yaml', 'toml', 'html', 'text'].includes(f.lang) && !['.css', '.scss', '.sass', '.less', '.mdx', '.md', '.prisma'].includes(f.ext)) continue;
    const raw = view(f)?.raw;
    if (!raw) continue;
    for (const m of raw.matchAll(/['"`(]~?(@?[a-z0-9][\w.-]{0,213}(?:\/[\w.-]{1,213})?)/gi)) take(m[1]);
    for (const m of raw.matchAll(/@import\s+['"]?~?(@?[\w.-]+(?:\/[\w.-]+)?)/g)) take(m[1]);
    for (const m of raw.matchAll(/node_modules\/(@?[\w.-]+(?:\/[\w.-]+)?)/g)) take(m[1]);
  }
  for (const p of ctx.packages) {
    for (const s of Object.values(p.json.scripts || {})) for (const w of String(s).split(/[\s&|;]+/)) if (w) take(w);
    // Packages named in config blocks of package.json (eslintConfig, prettier, babel, jest, browserslist...).
    for (const [k, val] of Object.entries(p.json)) {
      if (['dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies', 'scripts', 'name', 'version', 'description'].includes(k)) continue;
      for (const m of JSON.stringify(val).matchAll(/"(@?[a-z0-9][\w.-]{0,213}(?:\/[\w.-]{1,213})?)/gi)) take(m[1]);
    }
  }
  // Peers of packages that are used count as used (@supabase/ssr needs @supabase/supabase-js installed).
  const peers = peerMap(ctx);
  for (const name of [...used]) for (const p of peers.get(name) || []) used.add(p);
  for (const p of ctx.packages) {
    if (/(^|\/)(examples?|test|tests|fixtures?|templates?|docs?)(\/|$)/.test(p.dir)) continue;
    const deps = Object.entries(p.json.dependencies || {});
    if (!deps.length) continue;
    const peers = new Set(Object.keys(p.json.peerDependencies || {}));
    const unused = deps.filter(([name, range]) => {
      if (IMPLICIT.has(name) || peers.has(name) || name.startsWith('@types/') || used.has(name)) return false;
      if (/^(eslint|prettier|@typescript-eslint|babel|@babel|postcss|stylelint|@tailwindcss|tailwindcss)-?/.test(name)) return false;
      if (/^(workspace:|file:|link:)/.test(String(range))) return false;
      if (ctx.packages.some((q) => q.json.name === name)) return false; // workspace package
      // Plugins named by convention: `@scope/plugin-x` loaded via a short name somewhere.
      const short = name.replace(/^@[^/]+\//, '').replace(/^(?:eslint-plugin-|eslint-config-|babel-plugin-|vite-plugin-|postcss-|remark-|rehype-)/, '');
      if (short !== name && used.has(short)) return false;
      // CLIs run by their bin name in scripts: @snyk/protect -> snyk-protect.
      if (name.startsWith('@') && used.has(`${name.slice(1).split('/')[0]}-${name.split('/')[1]}`)) return false;
      return true;
    });
    // When most dependencies look unused, the source was probably not scanned (generated code, unusual layout): stay quiet.
    if (unused.length > 6 && unused.length > deps.length / 2) continue;
    const f = ctx.fileMap.get(p.path);
    const lines = view(f)?.lines || [];
    for (const [name] of unused) {
      const line = lines.findIndex((l) => l.includes(`"${name}"`)) + 1 || 1;
      out.push(finding('deps/unused-dependency', { file: f, line, message: `\`${name}\` is in dependencies but nothing in the code imports or references it.`, matchKey: `unused:${p.path}:${name}` }));
    }
  }
}

