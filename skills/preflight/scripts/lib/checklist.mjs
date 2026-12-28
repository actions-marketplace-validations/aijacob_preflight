// The 27-point pre-launch checklist: every rule maps to one or more items, and every scan
// gives each item a verdict (pass, fail, warn, n/a, not run, manual, action) with evidence.
// `compare()` diffs two scans so a re-scan can show what was fixed, what is open and what is new.
import { readFileSync } from 'node:fs';
import { view } from './context.mjs';
import { RULES } from './rules/registry.mjs';
import { SEVERITY_RANK } from './util.mjs';

export const CHECKLIST = [
  { n: 1, title: 'Authentication', goal: 'A real login: server-issued sessions, a password policy, lockout after 5 failed tries, and an auth check on every endpoint that changes data.', rules: ['auth/unprotected-mutation', 'auth/server-action-unprotected', 'auth/python-route-unprotected', 'auth/public-endpoint', 'auth/client-only-guard', 'auth/client-supplied-identity', 'auth/idor-suspect', 'auth/jwt-*', 'auth/supabase-getsession-server', 'auth/hardcoded-signing-secret', 'auth/weak-secret-env', 'auth/insecure-random', 'auth/dangerous-account-linking', 'auth/token-in-localstorage', 'auth/weak-password-policy', 'auth/no-login-lockout', 'auth/no-rate-limit-auth', 'auth/route-outlier', 'auth/session-not-regenerated', 'auth/reply-to-identity', 'ai/tool-edits-identity'], applies: (x) => x.server || x.auth },
  { n: 2, title: 'Hide API keys', goal: 'Keys live on the server only, never in browser code, the bundle, logs or the repo.', rules: ['secrets/*', 'exposure/public-env-secret', 'exposure/admin-client-in-browser', 'exposure/client-imports-server-module', 'exposure/env-inlined-into-bundle', 'ai/browser-api-key', 'live/secret-in-bundle', 'infra/dockerfile-secret', 'ci/secret-in-logs', 'ready/secrets-in-logs', 'ready/env-dump', 'web/token-in-request-url'], applies: () => true },
  { n: 3, title: 'Lock the database', goal: 'Owner-only rows: RLS or rules on every table, and anyone else gets access denied.', rules: ['database/*', 'live/supabase-*', 'live/firebase-*', 'live/firestore-readable', 'auth/idor-suspect'], applies: (x) => x.db },
  { n: 4, title: 'Enforce HTTPS', goal: 'Encrypted in transit: HTTP redirects to HTTPS, HSTS on, certificate checks never disabled.', rules: ['web/https-not-enforced', 'web/insecure-http', 'web/tls-verification-disabled', 'live/no-https-redirect', 'live/missing-hsts'], applies: (x) => x.web || x.server },
  { n: 5, title: 'Hash passwords', goal: 'Argon2id (or bcrypt cost 12+): one-way, salted, never plain text or a fast hash.', rules: ['auth/plaintext-password', 'auth/weak-password-hash'], applies: (x) => x.passwords, managed: (x) => x.managedAuth },
  { n: 6, title: 'Server-side validation', goal: 'Every input is checked on the server (types, ranges like quantity 1 to 10, lengths). Never trust what the browser sends.', rules: ['web/no-input-validation', 'auth/mass-assignment', 'auth/client-supplied-identity', 'injection/prototype-pollution', 'ai/model-from-client', 'web/unbounded-page-size', 'ai/tool-edits-identity'], applies: (x) => x.server },
  { n: 7, title: 'Block XSS', goal: 'User content is escaped so it shows as text and never runs; a CSP limits the damage of any bug.', rules: ['injection/xss', 'web/svg-images-allowed', 'live/weak-csp', 'ai/llm-output-to-sink', 'web/svg-exact-type-check', 'injection/regex-html-sanitizer', 'web/message-from-url'], applies: (x) => x.web },
  { n: 8, title: 'Log suspicious activity', goal: 'Failed logins are logged and spikes alert someone (e.g. 6 failures in 2 seconds).', rules: ['ready/auth-failures-not-logged', 'ready/no-security-logging', 'ready/admin-actions-not-logged', 'auth/client-ip-first-forwarded'], applies: (x) => x.server && x.auth },
  { n: 9, title: 'Lock admin routes', goal: 'Admin pages and APIs check the role on the server, not just that someone is logged in.', rules: ['auth/admin-unprotected', 'auth/admin-no-role-check', 'auth/route-role-outlier', 'ready/debug-endpoint'], applies: (x) => x.admin || x.server },
  { n: 10, title: 'Parameterized queries', goal: 'Input is data, never code: no string-built SQL, shell commands, eval or file paths.', rules: ['injection/sql', 'injection/nosql', 'injection/command', 'injection/code-eval', 'injection/path-traversal', 'injection/ssrf', 'web/image-proxy-wildcard', 'injection/deserialization', 'injection/regex-dos', 'injection/open-redirect', 'ai/prompt-injection-system', 'ai/llm-shell-access', 'ai/llm-output-to-sink', 'ai/mcp-tool-shell', 'injection/like-wildcards'], applies: (x) => x.server || x.db },
  { n: 11, title: 'Env variables', goal: 'Secrets in server-side env vars only: never in NEXT_PUBLIC_/VITE_ vars, committed .env files or hardcoded fallbacks.', rules: ['exposure/env-file-*', 'exposure/gitignore-missing-env', 'exposure/public-env-secret', 'secrets/hardcoded-fallback', 'ready/no-env-example', 'infra/docker-copies-env', 'auth/weak-secret-env'], applies: () => true },
  { n: 12, title: 'Rate limiting', goal: 'Repeated requests are capped and get HTTP 429: logins, sign-ups, AI calls and public forms.', rules: ['ai/no-rate-limit', 'ai/no-output-cap', 'auth/no-rate-limit-auth', 'auth/no-login-lockout', 'auth/public-endpoint', 'web/unbounded-page-size', 'auth/public-form-no-bot-check', 'auth/client-ip-first-forwarded'], applies: (x) => x.server },
  { n: 13, title: 'Restrict CORS', goal: 'Only your own domains can call the API from a browser.', rules: ['web/cors-*', 'live/cors-reflects-origin', 'web/server-actions-any-origin'], applies: (x) => x.server },
  { n: 14, title: 'Security headers', goal: 'Content-Security-Policy, Strict-Transport-Security, frame protection, nosniff and a referrer policy.', rules: ['web/missing-security-headers', 'live/missing-*', 'live/clickjacking', 'live/weak-csp', 'live/version-disclosure'], applies: (x) => x.web },
  { n: 15, title: 'Secure cookies', goal: 'Session cookies are HttpOnly, Secure and SameSite=Lax.', rules: ['auth/insecure-cookie', 'live/insecure-cookie', 'auth/token-in-localstorage'], applies: (x) => x.cookies || x.auth },
  { n: 16, title: 'CSRF protection', goal: 'A token on every state-changing form (no token, 403), or SameSite cookies plus an Origin check.', rules: ['auth/csrf-*', 'web/server-actions-any-origin'], applies: (x) => x.server && (x.cookies || x.auth) },
  { n: 17, title: 'Expiring reset links', goal: 'Reset links expire in about 15 minutes, work once, then are dead.', rules: ['auth/reset-token-*', 'web/allowed-hosts-any', 'auth/token-redeemed-two-steps'], applies: (x) => x.reset, managed: (x) => x.managedAuth && !x.customReset },
  { n: 18, title: 'Upload limits', goal: 'Only the file types you allow (e.g. JPG/PNG, max 5 MB); executables like invoice.php are rejected.', rules: ['web/upload-without-limits', 'web/upload-no-type-check', 'database/public-bucket', 'web/svg-exact-type-check'], applies: (x) => x.uploads },
  { n: 19, title: 'Verify prices', goal: 'Prices come from your database or the payment provider on the server, never from the browser.', rules: ['payments/*'], applies: (x) => x.payments },
  { n: 20, title: 'Debug mode off', goal: 'Production shows a generic error message, never a stack trace, debug page or source map.', rules: ['web/debug-mode', 'web/debug-error-handler', 'web/stack-trace-leak', 'web/graphql-introspection', 'web/public-source-maps', 'ready/debug-endpoint', 'ready/build-checks-disabled', 'live/source-maps-exposed'], applies: (x) => x.server || x.web },
  { n: 21, title: 'Update dependencies', goal: 'No package with a known vulnerability (OSV.dev / npm audit: 0), nothing deprecated or far behind.', rules: ['deps/known-vulnerability', 'deps/vulnerable-*', 'deps/deprecated-package', 'deps/outdated-major', 'deps/no-lockfile', 'deps/unpinned-version'], applies: (x) => x.packages, needs: 'deps' },
  { n: 22, title: 'Remove unused packages', goal: 'Fewer packages, less attack surface: nothing unused, misspelled, nonexistent or brand new without a reason.', rules: ['deps/unused-dependency', 'deps/nonexistent-package', 'deps/possible-typosquat', 'deps/very-new-package', 'deps/fresh-release', 'deps/git-dependency'], applies: (x) => x.packages },
  { n: 23, title: 'Exposed files', goal: '/.env, /.git/config, backups, dumps and .map files are never served from the public web.', rules: ['exposure/public-sensitive-file', 'exposure/env-file-committed', 'git/sensitive-file', 'live/exposed-file', 'live/source-maps-exposed', 'web/public-source-maps'], applies: () => true },
  { n: 24, title: 'Scan Git history', goal: 'Every past commit is checked for secrets, not just the current files.', rules: ['git/secret-in-history'], applies: (x) => x.git, needs: 'history' },
  { n: 25, title: 'Revoke leaked keys', goal: 'Every key that leaked is revoked and replaced. Deleting it from the code does not un-leak it.', rules: [], applies: () => true },
  { n: 26, title: 'Full security review', goal: 'A final pass over auth, secrets, data, inputs, payments, files, headers, packages, CI and infrastructure, including what static analysis cannot see.', rules: ['ci/*', 'infra/*', 'workspace/*', 'ready/security-todo', 'ready/localhost-url', 'ready/max-plus-one-number'], applies: () => true },
  { n: 27, title: 'Test + report', goal: 'Every fix is tested and re-scanned, then reported as fixed, still open and verified.', rules: [], applies: () => true },
];

const LEAK_RULES = (id) => id.startsWith('secrets/') && id !== 'secrets/stripe-test-secret' || ['git/secret-in-history', 'exposure/public-env-secret', 'exposure/env-file-committed', 'live/secret-in-bundle', 'exposure/admin-client-in-browser', 'infra/dockerfile-secret'].includes(id);

function ruleMatches(pattern, id) {
  return pattern.endsWith('*') ? id.startsWith(pattern.slice(0, -1)) : pattern === id;
}

/** Checklist items a rule belongs to (every rule maps to at least one; unmapped rules fall back to 26). */
export function itemsForRule(id) {
  const hits = CHECKLIST.filter((it) => it.rules.some((p) => ruleMatches(p, id))).map((it) => it.n);
  return hits.length ? hits : [26];
}

/** What the project contains, so items that cannot apply are marked n/a instead of pass. */
export function projectFacts(ctx) {
  if (!ctx) return { server: true, auth: true, db: true, web: true, passwords: true, cookies: true, reset: true, uploads: true, payments: true, admin: true, packages: true, git: true };
  if (ctx._facts) return ctx._facts;
  const src = ctx.files.filter((f) => !f.isBuilt && !f.isNonProd && ['js', 'py', 'php', 'sql', 'rules'].includes(f.lang));
  const any = (re, files = src) => files.some((f) => re.test(view(f)?.code || '') || re.test(f.path));
  const dep = (...names) => names.some((n) => ctx.deps.has(n) || ctx.python.has(n));
  const server = ctx.files.some((f) => !f.isNonProd && (f.isServer || f.isRoute || f.isAction || f.isExpressLike)) || dep('django', 'flask', 'fastapi', '@nestjs/core', 'express', 'fastify', 'koa', 'hono', '@hapi/hapi', 'h3', 'elysia') || src.some((f) => f.lang === 'php');
  const managedAuth = dep('@clerk/nextjs', '@clerk/clerk-react', '@clerk/express', '@auth0/nextjs-auth0', '@kinde-oss/kinde-auth-nextjs', 'firebase', '@stackframe/stack', '@workos-inc/authkit-nextjs') || (ctx.has.supabase && any(/supabase\.auth\./));
  const passwords = any(/\b(?:bcrypt|argon2|scrypt|hashPassword|password_hash|password_verify|make_password|set_password|check_password|Bun\.password)\b/);
  const facts = {
    server,
    web: ctx.has.next || ctx.has.spa || server || ['nuxt', '@sveltejs/kit', 'astro', '@remix-run/node', 'vue', '@angular/core'].some((d) => ctx.deps.has(d)) || ctx.files.some((f) => f.lang === 'html' && !f.isNonProd),
    auth: managedAuth || passwords || dep('next-auth', '@auth/core', 'better-auth', 'lucia', 'passport', 'express-session', 'django', 'flask-login', 'iron-session', 'jsonwebtoken', 'jose') || any(/\b(?:getServerSession|currentUser|signIn|signOut|login_required|requireAuth|verifyToken|jwt|jsonwebtoken|getSession|useSession|authenticate)\b|supabase\.auth\.|\bauth\(\)/),
    managedAuth,
    passwords,
    db: ctx.has.supabase || ctx.has.firebase || dep('@prisma/client', 'prisma', 'drizzle-orm', 'mongoose', 'mongodb', 'pg', 'postgres', 'mysql2', 'better-sqlite3', 'sqlalchemy', 'django', 'psycopg2', 'psycopg', 'pymongo', 'knex', 'sequelize', 'typeorm', 'kysely', '@neondatabase/serverless', '@planetscale/database', 'convex') || ctx.files.some((f) => f.lang === 'sql'),
    cookies: any(/\bcookies\(\)|res\.cookie\(|set_cookie\(|setcookie\(|Set-Cookie|express-session|cookie-session|iron-session|\$_SESSION|request\.session/),
    reset: any(/reset[-_ ]?password|password[-_ ]?reset|forgot[-_ ]?password|resetPasswordForEmail|sendPasswordResetEmail|PasswordResetView/i),
    customReset: any(/resetToken|reset_token|passwordResetToken|password_reset_token/),
    uploads: any(/\bmulter\b|formidable|busboy|express-fileupload|\.formData\(\)[\s\S]{0,600}\bFile\b|request\.files|\$_FILES|move_uploaded_file|UploadFile|storage\.from\([^)]{0,80}\)\.upload|uploadthing|PutObjectCommand|FileField|ImageField/),
    payments: ctx.has.stripe || dep('@lemonsqueezy/lemonsqueezy.js', 'razorpay', '@paypal/checkout-server-sdk', '@paddle/paddle-node-sdk', 'braintree', 'square', '@polar-sh/sdk', 'dodopayments', 'stripe') || any(/checkout|payment_intent|createCheckoutSession/i),
    admin: ctx.files.some((f) => /(^|\/)admin(\/|\.|$)|\/dashboard\/admin/i.test(f.path)),
    packages: ctx.packages.length > 0 || ctx.python.size > 0,
    git: !!ctx.git?.isRepo,
  };
  // Positive evidence for items that pass, so a pass says what was found rather than nothing.
  const firstDep = (list) => list.find((n) => ctx.deps.has(n) || ctx.python.has(n));
  facts.evidence = {
    1: managedAuth ? 'Auth handled by a managed provider.' : (firstDep(['next-auth', '@auth/core', 'better-auth', 'lucia', 'passport', 'iron-session', 'django', 'flask-login']) ? `Auth library: ${firstDep(['next-auth', '@auth/core', 'better-auth', 'lucia', 'passport', 'iron-session', 'django', 'flask-login'])}.` : ''),
    5: passwords ? `Password hashing: ${['argon2', '@node-rs/argon2', 'bcrypt', 'bcryptjs', 'argon2-cffi', 'passlib'].filter((n) => ctx.deps.has(n) || ctx.python.has(n)).join(', ') || 'library calls found'}.` : '',
    6: firstDep(['zod', 'valibot', 'yup', 'joi', '@sinclair/typebox', 'class-validator', 'superstruct', 'arktype', 'ajv', 'pydantic', 'marshmallow']) ? `Validation library: ${firstDep(['zod', 'valibot', 'yup', 'joi', '@sinclair/typebox', 'class-validator', 'superstruct', 'arktype', 'ajv', 'pydantic', 'marshmallow'])}.` : '',
    8: (() => { const d = [...ctx.deps.keys()].find((n) => /^(@sentry\/|pino$|winston$|@axiomhq\/|next-axiom$|@logtail\/|dd-trace$|newrelic$|@opentelemetry\/)/.test(n)) || firstDep(['sentry-sdk', 'structlog', 'loguru']); return d ? `Monitoring/logging: ${d}.` : ''; })(),
    12: firstDep(['@upstash/ratelimit', 'express-rate-limit', 'rate-limiter-flexible', '@fastify/rate-limit', 'hono-rate-limiter', '@arcjet/next', 'arcjet', 'slowapi', 'flask-limiter', 'django-ratelimit', 'django-axes']) ? `Rate limiter: ${firstDep(['@upstash/ratelimit', 'express-rate-limit', 'rate-limiter-flexible', '@fastify/rate-limit', 'hono-rate-limiter', '@arcjet/next', 'arcjet', 'slowapi', 'flask-limiter', 'django-ratelimit', 'django-axes'])}.` : '',
    16: firstDep(['csrf-csrf', 'csrf-sync', 'csurf', 'lusca', '@fastify/csrf-protection', 'flask-wtf']) ? `CSRF library: ${firstDep(['csrf-csrf', 'csrf-sync', 'csurf', 'lusca', '@fastify/csrf-protection', 'flask-wtf'])}.` : (ctx.has.next ? 'Server Actions check the Origin header; cookies default to SameSite=Lax.' : ''),
    21: ctx.lockfiles.length ? 'Lockfile committed; no known-vulnerable versions in the offline snapshot.' : '',
  };
  ctx._facts = facts;
  return facts;
}

/**
 * Verdict per item. `findings` are all active (unsuppressed) findings.
 * Statuses: fail (medium+), warn (low only), pass, n/a, not-run, manual, action.
 */
export function buildChecklist(ctx, findings, options = {}, comparison = null) {
  const facts = projectFacts(ctx);
  const byItem = new Map(CHECKLIST.map((it) => [it.n, []]));
  for (const f of findings) for (const n of itemsForRule(f.ruleId)) byItem.get(n).push(f);
  const audit = ctx?._audit;
  const ran = {
    deps: !!(options.deps || options.fortKnox) && !!audit && audit.ran > 0 && !audit.failed,
    depsTried: !!(options.deps || options.fortKnox),
    verifyDeps: !!(options.verifyDeps || options.fortKnox),
    history: !!(options.history || options.fortKnox) && ctx?._historyRan !== false,
  };
  const inHistory = findings.filter((f) => f.inHistory);
  const fixedBy = new Map();
  if (comparison) for (const f of comparison.fixed) for (const n of itemsForRule(f.ruleId)) fixedBy.set(n, (fixedBy.get(n) || 0) + 1);

  return CHECKLIST.map((it) => {
    const hits = byItem.get(it.n);
    const worst = hits.reduce((a, f) => (SEVERITY_RANK[f.severity] > SEVERITY_RANK[a] ? f.severity : a), 'info');
    const rules = [...new Set(hits.map((f) => f.ruleId))];
    let status;
    let note = '';
    if (it.n === 25) {
      const leaks = findings.filter((f) => LEAK_RULES(f.ruleId));
      status = leaks.length ? 'action' : 'pass';
      note = leaks.length ? `${leaks.length} leaked secret finding(s): revoke and rotate each key at its provider. Removing it from code is not enough.` : 'No leaked keys found in the files scanned.';
      return { n: it.n, title: it.title, goal: it.goal, status, worst: leaks.length ? 'critical' : null, count: leaks.length, rules: [...new Set(leaks.map((f) => f.ruleId))], fixed: 0, note };
    }
    if (it.n === 26) {
      status = hits.some((f) => SEVERITY_RANK[f.severity] >= 2) ? 'fail' : 'manual';
      note = status === 'fail' ? '' : 'Static checks cannot see business logic. Work through references/fort-knox-review.md (authorization matrix, tenant isolation, backups, monitoring).';
    } else if (it.n === 27) {
      if (comparison) {
        const openSerious = findings.filter((f) => SEVERITY_RANK[f.severity] >= 2).length;
        status = comparison.new.length || openSerious ? 'fail' : 'pass';
        note = `Re-scan: ${comparison.fixed.length} fixed, ${comparison.suppressed.length} suppressed (not fixed), ${comparison.open.length} still open, ${comparison.new.length} new.`;
      } else {
        status = 'manual';
        note = 'After fixing, re-scan with --compare <previous.json>, run the project tests, and test each fix by hand (see references/verify-playbook.md).';
      }
    } else if (SEVERITY_RANK[worst] >= 2) status = 'fail';
    else if (hits.length) status = 'warn';
    else if (it.needs === 'history' && !ran.history) {
      status = facts.git ? 'not-run' : 'n/a';
      note = facts.git ? 'Run with --history (or --fort-knox) to scan every past commit.' : 'Not a git repository.';
    } else if (it.managed && it.managed(facts) && !it.applies(facts)) {
      status = 'pass';
      note = 'Handled by your auth provider.';
    } else if (!it.applies(facts)) {
      status = 'n/a';
      note = naNote(it.n);
    } else {
      status = 'pass';
      note = facts.evidence?.[it.n] || 'No findings.';
    }
    if (it.needs === 'deps' && !ran.deps && (status === 'pass' || status === 'warn')) {
      if (ran.depsTried) {
        // Asked for, but the audit did not run (no lockfile, tool missing, network): never call that a pass.
        status = 'not-run';
        note = audit && audit.failed ? `The dependency audit could not run (${audit.failed} lockfile(s) failed; see the notes). Run your package manager's audit by hand.` : 'No lockfile, so no dependency audit could run. Commit a lockfile and re-run with --deps.';
      } else {
        status = 'partial';
        note = 'Offline checks passed. Run with --deps (live OSV.dev check of every lockfile) and --verify-deps to finish this item.';
      }
    }
    if (it.n === 21 && ran.deps && status === 'pass') {
      note = audit.source === 'osv' ? `OSV.dev checked ${audit.ran} lockfile(s): no known vulnerabilities.` : `The package manager audit checked ${audit.ran} lockfile(s): no known vulnerabilities.`;
    }
    if (it.n === 24 && inHistory.length && status !== 'fail') {
      status = 'fail';
      note = `${inHistory.length} secret(s) still in the code are also in git history (reported once, under item 2). Rotate them.`;
    }
    if (it.n === 22 && ctx.truncated && status === 'pass' && facts.packages) {
      status = 'partial';
      note = 'The project is larger than one scan reads, so unused packages were not checked. Scan each app or package folder on its own to finish this item.';
    } else if (it.n === 22 && !ran.verifyDeps && status === 'pass' && facts.packages) note = 'No unused packages found. --verify-deps also checks every package exists and is not brand new.';
    return { n: it.n, title: it.title, goal: it.goal, status, worst: hits.length ? worst : null, count: hits.length, rules, fixed: fixedBy.get(it.n) || 0, note };
  });
}

function naNote(n) {
  return {
    3: 'No database code found.',
    5: 'No password handling in this code.',
    8: 'No server-side auth found.',
    15: 'No cookies or sessions found.',
    16: 'No cookie-based sessions found.',
    17: 'No password reset flow found.',
    18: 'No file uploads found.',
    19: 'No payments found.',
    21: 'No package manifest found.',
    22: 'No package manifest found.',
  }[n] || 'Not applicable to this project.';
}

export function checklistSummary(items) {
  const count = (s) => items.filter((i) => i.status === s).length;
  return { pass: count('pass') + count('partial'), fail: count('fail'), warn: count('warn'), action: count('action'), notRun: count('not-run'), manual: count('manual'), na: count('n/a') };
}

// ---------------------------------------------------------------- before / after
export function loadPrevious(path) {
  const j = JSON.parse(readFileSync(path, 'utf8'));
  if (!Array.isArray(j.findings)) throw new Error(`${path} is not a preflight JSON report (no findings array).`);
  return j;
}

/** Diff two scans: a finding is fixed when neither its fingerprint nor its rule+file is still reported. */
export function compare(previous, current, suppressedNow = []) {
  const curFp = new Set(current.map((f) => f.fingerprint));
  const curLoose = new Set(current.map((f) => `${f.ruleId}\0${f.file}`));
  const prevFp = new Set(previous.findings.map((f) => f.fingerprint));
  const prevLoose = new Set(previous.findings.map((f) => `${f.ruleId}\0${f.file}`));
  const supFp = new Set(suppressedNow.map((f) => f.fingerprint));
  const supLoose = new Set(suppressedNow.map((f) => `${f.ruleId}\0${f.file}`));
  const gone = previous.findings.filter((f) => !curFp.has(f.fingerprint) && !curLoose.has(`${f.ruleId}\0${f.file}`));
  // Gone because it was suppressed or baselined is not the same as fixed: the code did not change.
  const isSuppressed = (f) => supFp.has(f.fingerprint) || supLoose.has(`${f.ruleId}\0${f.file}`);
  const fixed = gone.filter((f) => !isSuppressed(f));
  const suppressed = gone.filter(isSuppressed);
  const open = current.filter((f) => prevFp.has(f.fingerprint) || prevLoose.has(`${f.ruleId}\0${f.file}`));
  const added = current.filter((f) => !prevFp.has(f.fingerprint) && !prevLoose.has(`${f.ruleId}\0${f.file}`));
  return {
    previousScore: previous.score?.value ?? null,
    previousScannedAt: previous.scannedAt || null,
    fixed: fixed.map((f) => ({ ruleId: f.ruleId, title: f.title || RULES.get(f.ruleId)?.title || f.ruleId, severity: f.severity, file: f.file, line: f.line })),
    suppressed: suppressed.map((f) => ({ ruleId: f.ruleId, title: f.title || RULES.get(f.ruleId)?.title || f.ruleId, severity: f.severity, file: f.file, line: f.line })),
    open,
    new: added,
  };
}
