// `preflight threat-model`: a first draft of THREAT-MODEL.md, built from what the scan can see.
// The draft names the system, who uses it, what is worth stealing, every entry point and the rules that must hold.
// Everything the code cannot tell (what the product is for, who should see what) is left as a TODO for a person.
import { view } from './context.mjs';
import { entryPoints, isMutating } from './surface.mjs';
import { laravelModels, railsModels } from './surface-frameworks.mjs';
import { parseEnv } from './rules/exposure.mjs';
import { isEnvTemplate } from './walk.mjs';
import { SEVERITY_RANK } from './util.mjs';

const OWNER_COL = /\b(?:user_?id|owner_?id|author_?id|created_?by|creator_?id|account_?id|tenant_?id|org(?:anization)?_?id|team_?id|workspace_?id|project_?id|member_?id)\b/i;

/** Data models from Prisma, Drizzle, Supabase/SQL migrations, Django, SQLAlchemy and Mongoose. */
function dataModels(ctx) {
  const models = new Map();
  const add = (name, file, body) => {
    if (!name || models.has(name.toLowerCase())) return;
    const owner = (body.match(OWNER_COL) || [])[0] || null;
    models.set(name.toLowerCase(), { name, file: file.path, owner });
  };
  for (const f of ctx.files) {
    if (f.isBuilt || f.isNonProd) continue;
    const v = view(f);
    const code = v?.code;
    if (!code) continue;
    if (f.ext === '.prisma') for (const m of code.matchAll(/^model\s+(\w+)\s*\{([\s\S]*?)^\}/gm)) add(m[1], f, m[2]);
    if (f.lang === 'sql') for (const m of code.matchAll(/create\s+table\s+(?:if\s+not\s+exists\s+)?(?:["`]?\w+["`]?\.)?["`]?(\w+)["`]?\s*\(([\s\S]*?)\);/gi)) add(m[1], f, m[2]);
    if (f.lang === 'js') {
      for (const m of code.matchAll(/(?:pgTable|mysqlTable|sqliteTable)\s*\(\s*['"`](\w+)['"`]\s*,\s*\{([\s\S]{0,4000}?)\}\s*[,)]/g)) add(m[1], f, m[2]);
      for (const m of code.matchAll(/mongoose\.model\s*\(\s*['"`](\w+)['"`]|model\s*<[^>]*>\s*\(\s*['"`](\w+)['"`]/g)) add(m[1] || m[2], f, code.slice(Math.max(0, m.index - 3000), m.index));
    }
    if (f.lang === 'py') {
      for (const m of code.matchAll(/^class\s+(\w+)\s*\(([^)]*)\)\s*:([\s\S]*?)(?=^\S|$(?![\s\S]))/gm)) {
        const bases = m[2];
        // Database tables: Django models, SQLAlchemy declarative classes, SQLModel with table=True, ODM documents.
        const table = /table\s*=\s*True/.test(bases) || (!/\bSQLModel\b/.test(bases) && /\bmodels\.Model\b|\b(?:Base|DeclarativeBase|Model|Document)\b(?!\w)/.test(bases.replace(/\b\w+Base\b|BaseModel|BaseSettings/g, '')));
        if (!table || /^(?:Base|BaseModel|TimestampMixin)$/.test(m[1])) continue;
        add(m[1], f, m[3]);
      }
    }
  }
  laravelModels(ctx, add);
  railsModels(ctx, add);
  return [...models.values()];
}

/** Secret names (never values) from env templates and env reads, grouped by what they unlock. */
function secretNames(ctx) {
  const names = new Set();
  for (const f of ctx.files) {
    if (f.isBuilt) continue;
    if (f.isEnv && isEnvTemplate(f.path)) for (const e of parseEnv(view(f)?.raw || '')) names.add(e.key);
  }
  if (!names.size) {
    for (const f of ctx.files) {
      if (f.isBuilt || f.isNonProd || (f.lang !== 'js' && f.lang !== 'py')) continue;
      for (const m of (view(f)?.code || '').matchAll(/process\.env\.([A-Z][A-Z0-9_]{2,})|os\.(?:environ\.get|getenv)\(\s*['"]([A-Z][A-Z0-9_]{2,})|os\.environ\[\s*['"]([A-Z][A-Z0-9_]{2,})/g)) names.add(m[1] || m[2] || m[3]);
    }
  }
  const groups = [
    ['Database', /DATABASE|DB_|POSTGRES|MYSQL|MONGO|REDIS|SUPABASE_SERVICE|SERVICE_ROLE|PRISMA|NEON|TURSO|PLANETSCALE/],
    ['Auth and sessions', /AUTH|JWT|SESSION|SECRET_KEY|COOKIE|NEXTAUTH|CLERK|OAUTH|CLIENT_SECRET|GOOGLE_CLIENT|GITHUB_CLIENT|APP_KEY|ENCRYPTION/],
    ['Payments', /STRIPE|PADDLE|LEMON|PAYPAL|RAZORPAY|POLAR|BRAINTREE/],
    ['AI providers', /OPENAI|ANTHROPIC|GEMINI|GOOGLE_AI|GROQ|MISTRAL|REPLICATE|HUGGINGFACE|TOGETHER|OPENROUTER|COHERE|ELEVENLABS|FAL_/],
    ['Email and messaging', /RESEND|SENDGRID|POSTMARK|MAILGUN|SMTP|TWILIO|SLACK|DISCORD|NOVU/],
    ['Storage and infrastructure', /AWS|S3_|R2_|BLOB|CLOUDINARY|UPLOADTHING|GCP|AZURE|VERCEL|CLOUDFLARE|SENTRY|DATADOG|POSTHOG/],
    ['Webhooks and cron', /WEBHOOK|WHSEC|CRON|SIGNING/],
  ];
  const out = [];
  const used = new Set();
  for (const [label, re] of groups) {
    const list = [...names].filter((n) => !used.has(n) && re.test(n) && !/^(?:NEXT_PUBLIC_|VITE_|PUBLIC_|EXPO_PUBLIC_|REACT_APP_)/.test(n));
    list.forEach((n) => used.add(n));
    if (list.length) out.push([label, list.sort()]);
  }
  return out;
}

function deployment(ctx) {
  const hits = [];
  const has = (re) => ctx.files.some((f) => re.test(f.path));
  if (has(/(^|\/)vercel\.json$/) || ctx.has.next) hits.push('Vercel (or any Next.js host)');
  if (has(/(^|\/)netlify\.toml$/)) hits.push('Netlify');
  if (has(/(^|\/)wrangler\.(toml|jsonc?)$/)) hits.push('Cloudflare Workers');
  if (has(/(^|\/)fly\.toml$/)) hits.push('Fly.io');
  if (has(/(^|\/)render\.yaml$/)) hits.push('Render');
  if (has(/(^|\/)(Dockerfile|docker-compose\.ya?ml|compose\.ya?ml)$/i)) hits.push('Docker containers');
  if (has(/(^|\/)(serverless\.ya?ml|template\.ya?ml|samconfig\.toml)$/)) hits.push('AWS Lambda');
  if (has(/(^|\/)firebase\.json$/)) hits.push('Firebase');
  if (has(/(^|\/)supabase\/config\.toml$/)) hits.push('Supabase (database, auth, edge functions)');
  if (has(/(^|\/)\.github\/workflows\//)) hits.push('GitHub Actions (CI/CD)');
  return [...new Set(hits)];
}

function authProvider(ctx) {
  const d = (n) => ctx.deps.has(n) || ctx.python.has(n);
  if (d('@clerk/nextjs') || d('@clerk/clerk-react') || d('@clerk/express')) return 'Clerk';
  if (ctx.has.supabase && ctx.files.some((f) => /supabase\.auth\./.test(view(f)?.code || ''))) return 'Supabase Auth';
  if (d('next-auth') || d('@auth/core')) return 'Auth.js (NextAuth)';
  if (d('better-auth')) return 'Better Auth';
  if (d('lucia')) return 'Lucia';
  if (d('@kinde-oss/kinde-auth-nextjs')) return 'Kinde';
  if (d('@auth0/nextjs-auth0')) return 'Auth0';
  if (d('firebase') || d('firebase-admin')) return 'Firebase Auth';
  if (d('@workos-inc/authkit-nextjs')) return 'WorkOS';
  if (d('passport')) return 'Passport';
  if (d('express-session')) return 'express-session (server sessions)';
  if (d('django')) return 'Django auth';
  if (d('jsonwebtoken') || d('jose') || d('pyjwt') || d('python-jose')) return 'custom JWTs';
  if (d('fastapi') && entryPoints(ctx).some((e) => e.kind === 'python-route' && e.auth)) return 'FastAPI dependencies (OAuth2 bearer tokens)';
  if (ctx.files.some((f) => f.base === 'composer.json' && /laravel\/framework/.test(view(f)?.raw || ''))) return /laravel\/sanctum/.test(ctx.files.filter((f) => f.base === 'composer.json').map((f) => view(f)?.raw || '').join('')) ? 'Laravel auth (sessions, Sanctum tokens)' : 'Laravel auth (sessions)';
  if (ctx.files.some((f) => f.base === 'Gemfile' && /devise/.test(view(f)?.raw || ''))) return 'Devise (Rails)';
  if (ctx.files.some((f) => f.base === 'Gemfile' && /\brails\b/.test(view(f)?.raw || ''))) return 'Rails sessions';
  return null;
}

const cell = (s) => String(s).replace(/\|/g, '\\|').replace(/\n/g, ' ');

export function buildThreatModel(result, version) {
  const ctx = result._ctx;
  const eps = entryPoints(ctx);
  const models = dataModels(ctx);
  const secrets = secretNames(ctx);
  const provider = authProvider(ctx);
  const deploy = deployment(ctx);
  const admin = eps.some((e) => e.role) || ctx.files.some((f) => /(^|\/)admin(\/|\.|$)/i.test(f.path) && !f.isNonProd);
  const multiTenant = models.some((m) => /tenant|org|team|workspace/i.test(m.owner || ''));
  const ai = ctx.files.some((f) => !f.isNonProd && f.lang === 'js' && /\.chat\.completions\.create|\.messages\.create|\b(?:generateText|streamText|generateObject)\s*\(|generateContent/.test(view(f)?.code || '')) || ['openai', 'anthropic', 'langchain'].some((p) => ctx.python.has(p));
  const webhooks = eps.filter((e) => e.webhook);
  const crons = eps.filter((e) => /cron/i.test(e.path));
  const payments = ctx.has.stripe || ['@lemonsqueezy/lemonsqueezy.js', 'razorpay', '@paddle/paddle-node-sdk', '@polar-sh/sdk'].some((d) => ctx.deps.has(d));
  const uploads = ctx.files.some((f) => !f.isNonProd && /\bmulter\b|formidable|busboy|UploadFile|storage\.from\([^)]{0,80}\)\.upload|uploadthing|PutObjectCommand|createPresignedPost|getSignedUrl/.test(view(f)?.code || ''));
  const unprotected = eps.filter((e) => !e.auth && !e.publicByDesign && !e.devOnly && (isMutating(e) || e.reads));
  const high = result.findings.filter((f) => SEVERITY_RANK[f.severity] >= SEVERITY_RANK.high);

  const L = [];
  const today = new Date().toISOString().slice(0, 10);
  L.push(`# Threat model: ${result.projectName}`, '');
  L.push(`> First draft written by preflight ${version} on ${today} from the code alone. Lines marked **TODO** need someone who knows the product. Keep this file in the repo, edit it like code, and update it when the product changes: reviewers (people and agents) read it before every review.`, '');

  L.push('## System', '');
  L.push('- **What it does:** TODO one sentence, in the words you would use with a customer.');
  L.push(`- **Stack:** ${result.stack.length ? result.stack.join(', ') : 'not detected'}.`);
  if (deploy.length) L.push(`- **Runs on:** ${deploy.join(', ')} (detected from config files; TODO confirm).`);
  if (ctx.packages.length > 1) L.push(`- **Parts:** ${ctx.packages.filter((p) => p.dir).slice(0, 12).map((p) => `\`${p.dir}\``).join(', ')}${ctx.packages.length > 13 ? ', ...' : ''}.`);
  L.push(`- **Entry points found:** ${eps.length} (${[...new Set(eps.map((e) => e.kind))].join(', ') || 'none'}). Full list under Surfaces.`);
  L.push('- **Out of scope:** TODO what this review does not cover (third-party dashboards, the mobile app, ...).', '');

  L.push('## Principals', '', 'Who can send requests, and how the app knows who they are.', '');
  L.push('| Principal | Identified by | Notes |', '|---|---|---|');
  L.push('| Anonymous visitor | nothing | Can call every route that does not check the caller, including ones hidden in the UI. |');
  L.push(`| Signed-in user | ${provider || 'TODO (no auth library detected)'} | ${provider ? 'Identity must come from the verified session on the server, never from the request body.' : 'TODO how users sign in.'} |`);
  if (multiTenant) L.push('| Team / organization member | membership rows (tenant, org, team or workspace id) | Every query must be scoped to the caller\'s own tenant. |');
  if (admin) L.push('| Admin | TODO where the role is stored (a roles table, provider metadata) | The role must be something users cannot set themselves. |');
  for (const w of webhooks.slice(0, 6)) L.push(`| Webhook sender (\`${cell(w.path)}\`) | signature header | Accept only with a valid signature; never trust the payload otherwise. |`);
  if (crons.length) L.push(`| Scheduler (cron) | shared secret (for example \`CRON_SECRET\`) | ${crons.length} cron route(s); each must reject calls without the secret. |`);
  if (ai) L.push('| The AI model | n/a | Treat as untrusted: it follows instructions found in user messages and in any content it reads. |');
  if (ctx.files.some((f) => /(^|\/)\.github\/workflows\//.test(f.path))) L.push('| CI/CD pipeline | repository permissions | Can read secrets and deploy; pull requests from forks must not reach them. |');
  L.push('');

  L.push('## Assets', '', 'What an attacker would want.', '');
  if (models.length) {
    L.push(`**Data (${models.length} model${models.length > 1 ? 's' : ''}).** Owner column, where one is visible, is what scopes each row to its owner:`, '');
    L.push('| Model | Owner column | Defined in |', '|---|---|---|');
    for (const m of models.slice(0, 40)) L.push(`| ${cell(m.name)} | ${m.owner ? `\`${m.owner}\`` : 'none visible (TODO: shared, public or admin-only?)'} | \`${cell(m.file)}\` |`);
    if (models.length > 40) L.push(`| ... ${models.length - 40} more | | |`);
    L.push('');
  } else L.push('- **Data:** TODO no models or tables were found in the code (hosted database, CMS or external API?).');
  if (secrets.length) {
    L.push('**Secrets** (names only):', '');
    for (const [label, list] of secrets) L.push(`- ${label}: ${list.slice(0, 12).map((n) => `\`${n}\``).join(', ')}${list.length > 12 ? ', ...' : ''}`);
    L.push('');
  }
  if (payments) L.push('- **Money:** payments are processed; prices, discounts, credits and plan limits are assets too.');
  if (ai) L.push('- **AI spend:** every model call costs money; unauthenticated or unlimited calls are a denial-of-wallet risk.');
  if (uploads) L.push('- **Uploaded files:** private files must only be reachable through signed URLs or authorized routes.');
  L.push('- TODO anything else that would hurt to lose or leak (business data, reputation, availability during launches).', '');

  L.push('## Wanted', '', 'What each principal is allowed to do. Prefilled from the code; correct it.', '');
  L.push('- Anonymous visitors: sign up, sign in, read public pages' + (eps.some((e) => e.publicByDesign && !e.webhook) ? `, and use the public-by-design routes (${eps.filter((e) => e.publicByDesign && !e.webhook).slice(0, 4).map((e) => `\`${cell(e.path)}\``).join(', ')}${eps.filter((e) => e.publicByDesign && !e.webhook).length > 4 ? ', ...' : ''}).` : '.'));
  const owned = models.filter((m) => m.owner);
  L.push(`- Signed-in users: read and change their own ${owned.length ? owned.slice(0, 6).map((m) => m.name).join(', ') + (owned.length > 6 ? ', ...' : '') : 'data'}.`);
  if (multiTenant) L.push('- Members: read and change data of the teams they belong to, within their role.');
  if (admin) L.push('- Admins: TODO exactly what (manage users? refunds? impersonation?).');
  L.push('');

  L.push('## Not wanted', '', 'The rules that must always hold. A finding is anything that breaks one of these.', '');
  const nw = [];
  for (const m of owned.slice(0, 10)) nw.push(`A user can never read, change or delete another user's ${m.name} (rows are scoped by \`${m.owner}\`).`);
  if (multiTenant) nw.push('Nothing crosses tenants: lists, search, exports, counts, caches and background jobs all filter by the caller\'s tenant.');
  if (admin) nw.push('Only admins reach admin pages and APIs; the check runs on the server in every admin handler, not just the page.');
  nw.push('No route that changes data runs without checking who is calling, except the ones listed as public by design.');
  nw.push('Identity, role, plan, credits, price and owner fields are never taken from the request.');
  if (payments) nw.push('Prices and amounts come from the server or the payment provider; orders are fulfilled only from a verified webhook.');
  if (webhooks.length) nw.push('Webhooks are processed only after their signature is verified, and each event is processed once.');
  if (ai) nw.push('Model output is never executed, never inserted as raw HTML and never used to build a query; tools the model can call are limited to what the current user may do.');
  if (uploads) nw.push('Uploads are limited by type and size, stored outside the web root and served only to people allowed to see them.');
  nw.push('Secrets never reach the browser bundle, logs, error messages or the repository.');
  nw.push('Sessions and tokens expire, are revoked at sign-out and password change, and login starts a fresh session.');
  nw.forEach((x, i) => L.push(`${i + 1}. ${x}`));
  L.push('', 'TODO add product-specific rules (for example "a free plan can create at most 3 projects", "a refund can only be issued once").', '');

  L.push('## Surfaces', '', `Every entry point the scan found (${eps.length}). "none" in the auth column means no check is visible in the handler, its wrapper, a helper or middleware: either it is public by design, or it is a finding.`, '');
  if (eps.length) {
    L.push('| Method | Path or name | Kind | Auth | Role check | Writes | Location |', '|---|---|---|---|---|---|---|');
    const sorted = [...eps].sort((a, b) => Number(a.auth) - Number(b.auth) || Number(isMutating(b)) - Number(isMutating(a)) || a.path.localeCompare(b.path));
    for (const e of sorted.slice(0, 400)) {
      const auth = e.auth ? `yes (${e.authVia})` : e.devOnly ? 'none (mounted in local development only)' : e.publicByDesign ? 'none (public by design?)' : '**none**';
      L.push(`| ${e.method} | \`${cell(e.path)}\` | ${e.kind} | ${cell(auth)} | ${e.role ? 'yes' : ''} | ${e.writes ? 'yes' : ''} | \`${cell(e.file.path)}:${e.line}\` |`);
    }
    if (eps.length > 400) L.push(`| | ... ${eps.length - 400} more (run \`preflight threat-model --format json\` for all) | | | | | |`);
    L.push('');
  } else L.push('No route handlers, Server Actions, API routes or procedures were recognised. TODO list the entry points by hand.', '');
  if (unprotected.length) L.push(`**${unprotected.length === 1 ? '1 entry point has' : `${unprotected.length} entry points have`} no visible auth check and ${unprotected.length === 1 ? 'is' : 'are'} not obviously public.** Decide for each: public by design (write it under Wanted) or a missing check (fix it).`, '');

  L.push('## Global invariants', '', 'Where the checks live, so a reviewer can confirm each route goes through them.', '');
  const mws = (ctx.middleware || []).map((f) => `\`${f.path}\``);
  if (mws.length) L.push(`- Middleware: ${mws.join(', ')}. It must not be the only protection for any route (handlers check again).`);
  const via = [...new Set(eps.filter((e) => e.auth).map((e) => e.authVia).filter((x) => !/^(?:handler|none)$/.test(x)))].slice(0, 10);
  if (via.length) L.push(`- Auth enforcement points seen: ${via.map((x) => `\`${cell(x)}\``).join(', ')}.`);
  if (ctx.has.supabase) L.push('- Supabase: Row Level Security on every table in exposed schemas; the service-role key only in server code.');
  if (ctx.has.firebase) L.push('- Firebase: security rules for Firestore, Storage and Realtime Database are the access control.');
  L.push('- TODO anything else every request passes through (an API gateway, a tenant resolver, a permission service).', '');

  L.push('## Validation', '', 'How to prove a finding before reporting it, and a fix after making it.', '');
  L.push('- Local run: TODO the command that starts the app (for example `npm run dev`) and the URL.');
  L.push('- Test accounts: TODO two ordinary users in different teams, plus one admin. Never use production accounts.');
  L.push('- A finding is confirmed when a request from the wrong principal succeeds (or code reading shows the missing check with no other layer in front of it).');
  L.push('- Re-run `preflight --compare <before.json>` after every fix; anything new is a regression.', '');

  if (high.length) {
    L.push('## Open scanner findings that break these rules', '');
    for (const f of high.slice(0, 15)) L.push(`- [${f.severity}] \`${f.ruleId}\` ${f.file ? `\`${f.file}${f.line ? `:${f.line}` : ''}\`` : ''}: ${f.message.replace(/\n/g, ' ').slice(0, 200)}`);
    if (high.length > 15) L.push(`- ... ${high.length - 15} more in the scan report.`);
    L.push('');
  }
  const md = L.join('\n');
  const json = {
    project: result.projectName,
    generatedBy: `preflight ${version}`,
    date: today,
    stack: result.stack,
    deployment: deploy,
    authProvider: provider,
    principals: { anonymous: true, user: !!provider, member: multiTenant, admin, webhooks: webhooks.map((w) => w.path), cron: crons.map((c) => c.path), aiModel: ai },
    assets: { models, secrets: Object.fromEntries(secrets), payments, ai, uploads },
    notWanted: nw,
    surfaces: eps.map((e) => ({ kind: e.kind, method: e.method, path: e.path, file: e.file.path, line: e.line, auth: e.auth, authVia: e.authVia, role: e.role, writes: e.writes, reads: e.reads, publicByDesign: e.publicByDesign, devOnly: !!e.devOnly })),
  };
  return { md, json };
}
