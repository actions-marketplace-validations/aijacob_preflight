// Env files and anything that ships server secrets to the browser.
import { posix } from 'node:path';
import { defineRules, finding, matches } from './registry.mjs';
import { view } from '../context.mjs';
import { isEnvTemplate, isGitIgnored } from '../walk.mjs';
import { isPlaceholder, mask, sha } from '../util.mjs';
import { scanTextForSecrets } from './secrets.mjs';

export const PUBLIC_PREFIXES = ['NEXT_PUBLIC_', 'VITE_', 'REACT_APP_', 'EXPO_PUBLIC_', 'NUXT_PUBLIC_', 'GATSBY_', 'VUE_APP_', 'NG_APP_', 'PUBLIC_'];
const SENSITIVE_NAME = /(SECRET|SERVICE_ROLE|SERVICE_KEY|PRIVATE_KEY|PASSWORD$|PASSWD|_PASS$|ADMIN_KEY|MASTER_KEY|DATABASE_URL|DB_URL|POSTGRES_URL|MONGO(DB)?_URI|REDIS_URL|SIGNING_(?:KEY|SECRET)|ACCESS_TOKEN|AUTH_TOKEN|REFRESH_TOKEN|API_TOKEN|BOT_TOKEN|OPENAI_(?:API_)?KEY|ANTHROPIC_(?:API_)?KEY|CLAUDE_(?:API_)?KEY|GROQ_(?:API_)?KEY|REPLICATE_(?:API_)?(?:KEY|TOKEN)|ELEVENLABS_(?:API_)?KEY|RESEND_(?:API_)?KEY|SENDGRID_(?:API_)?KEY|MAILGUN_(?:API_)?KEY|TWILIO_AUTH|STRIPE_SK|AWS_ACCESS_KEY|MISTRAL_(?:API_)?KEY|COHERE_(?:API_)?KEY|GEMINI_(?:API_)?KEY|GOOGLE_AI_(?:API_)?KEY|GENAI_(?:API_)?KEY|DEEPSEEK_(?:API_)?KEY|PERPLEXITY_(?:API_)?KEY|XAI_(?:API_)?KEY|OPENROUTER_(?:API_)?KEY|TOGETHER_(?:API_)?KEY|FIREWORKS_(?:API_)?KEY|HUGGING\w*_(?:KEY|TOKEN)|HF_TOKEN|PINECONE_(?:API_)?KEY|JWT_(?:SECRET|PRIVATE|KEY)|ENCRYPTION_KEY|GITHUB_TOKEN|NPM_TOKEN)/;
const PUBLIC_OK = /(PUBLISHABLE|ANON|PUBLIC_KEY|SITE_KEY|SITEKEY|CLIENT_ID|MEASUREMENT|FIREBASE_API_KEY|MAPS_API_KEY|VAPID_PUBLIC|POSTHOG|SENTRY_DSN|_DSN$|GA_|GTM|PIXEL|_URL$|_URI$|_DOMAIN$|_HOST$|_ENDPOINT$|_PATH$|PROJECT_ID|APP_ID|SENDER_ID|BUCKET|DISABLE|ENABLE|ALLOW|SHOW|HIDE|FEATURE|FLAG|CONTACT|SIGNUP|SIGNIN|LOGIN|LENGTH|_MIN|_MAX|POLICY|REQUIRED|_NAME$|_MODE$|_TYPE$|_VERSION|_EMAIL$|_TIMEOUT|_TTL|EXPIR|_COUNT$|_LIMIT$|_SIZE$|_REGION$|STRENGTH|RESET|FORGOT|_LABEL$|_HINT$)/;

defineRules([
  {
    id: 'exposure/public-env-secret',
    category: 'exposure',
    severity: 'critical',
    title: 'Secret in a browser-exposed env variable',
    why: 'Variables with a public prefix (NEXT_PUBLIC_, VITE_, REACT_APP_, EXPO_PUBLIC_, PUBLIC_...) are inlined into the JavaScript bundle at build time. Every visitor can read them in DevTools.',
    fix: 'Rename the variable without the public prefix, use it only in server code (API route, server action, edge function), and call that from the client. Then rotate the key: it has already shipped in every build.',
    cwe: 'CWE-200',
  },
  {
    id: 'exposure/env-inlined-into-bundle',
    category: 'exposure',
    severity: 'critical',
    title: 'Entire process.env inlined into the client bundle',
    why: 'The bundler config injects the whole environment into browser code, so every server secret (database URL, API keys) ships to every visitor.',
    fix: 'Only expose specific, non-secret values (e.g. `define: { __APP_VERSION__: JSON.stringify(v) }`) or use the framework public prefix for safe variables.',
    cwe: 'CWE-200',
  },
  {
    id: 'exposure/admin-client-in-browser',
    category: 'exposure',
    severity: 'critical',
    title: 'Admin credentials used in client-side code',
    why: 'Code that runs in the browser creates a privileged client (Supabase service_role, firebase-admin, Stripe secret key). In a client bundle that means the credential ships to users; in any case it is the wrong place for it.',
    fix: 'Create privileged clients only in server-only modules (add `import "server-only"` at the top) and expose narrow API routes or server actions that check the caller first.',
    cwe: 'CWE-522',
  },
  {
    id: 'exposure/client-imports-server-module',
    category: 'exposure',
    severity: 'high',
    title: 'Client component imports a server-only module',
    why: 'A browser component imports a module that holds privileged credentials. Bundlers will try to include it in the client bundle.',
    fix: 'Add `import "server-only"` to the privileged module so the build fails if it is ever imported from the client, and call it through a route handler or server action instead.',
    confidence: 'medium',
    cwe: 'CWE-200',
  },
  {
    id: 'exposure/env-file-committed',
    category: 'exposure',
    severity: 'critical',
    title: 'Env file committed to git',
    why: 'A real .env file is tracked by git, so every value in it is in your repository history and visible to anyone with access (everyone, if the repo is public).',
    fix: 'Run `git rm --cached <file>`, add `.env*` (with `!.env.example`) to .gitignore, commit, and rotate every secret the file contained. History still has it: rotation is the real fix.',
    cwe: 'CWE-538',
  },
  {
    id: 'exposure/env-file-unignored',
    category: 'exposure',
    severity: 'high',
    title: 'Env file is not gitignored',
    why: 'This env file is not committed yet, but nothing stops `git add .` from committing it.',
    fix: 'Add `.env*` and `!.env.example` to .gitignore. Run `npx github:aijacob/preflight --fix` to do it automatically.',
    cwe: 'CWE-538',
  },
  {
    id: 'exposure/gitignore-missing-env',
    category: 'exposure',
    severity: 'medium',
    title: '.gitignore does not cover .env files',
    why: 'Nothing in .gitignore excludes .env files, so the first secret anyone puts in one is one `git add .` away from being published.',
    fix: 'Add these lines to .gitignore:\n.env\n.env.*\n!.env.example\nOr run `preflight --fix`.',
    cwe: 'CWE-538',
  },
]);

export function parseEnv(text) {
  const entries = [];
  const lines = text.split('\n');
  for (let i = 0; i < lines.length; i++) {
    const m = lines[i].match(/^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*=\s*(.*)$/);
    if (!m) continue;
    let value = m[2].trim();
    if (/^["']/.test(value)) {
      const q = value[0];
      const end = value.indexOf(q, 1);
      value = end > 0 ? value.slice(1, end) : value.slice(1);
    } else {
      value = value.replace(/\s+#.*$/, '');
    }
    entries.push({ key: m[1], value, line: i + 1 });
  }
  return entries;
}

export function publicPrefix(key) {
  return PUBLIC_PREFIXES.find((p) => key.startsWith(p)) || null;
}

export function isSensitiveName(key) {
  const bare = key.replace(new RegExp(`^(${PUBLIC_PREFIXES.join('|')})`), '');
  return SENSITIVE_NAME.test(bare) && !PUBLIC_OK.test(bare);
}

export function resolveImport(ctx, fromPath, spec) {
  let base;
  if (spec.startsWith('./') || spec.startsWith('../')) base = posix.normalize(posix.join(posix.dirname(fromPath), spec));
  else if (spec.startsWith('@/') || spec.startsWith('~/')) base = spec.slice(2);
  else return null;
  const candidates = [];
  for (const prefix of ['', 'src/', 'app/']) {
    const b = spec.startsWith('@/') || spec.startsWith('~/') ? prefix + base : base;
    for (const ext of ['', '.ts', '.tsx', '.js', '.jsx', '.mjs', '/index.ts', '/index.tsx', '/index.js']) candidates.push(b + ext);
    if (!(spec.startsWith('@/') || spec.startsWith('~/'))) break;
  }
  for (const c of candidates) if (ctx.fileMap.has(c)) return ctx.fileMap.get(c);
  return null;
}

// A module holds privileged credentials when it reads them (or imports an admin SDK), not when it merely
// mentions the words, e.g. an analytics event typed `keyType: 'legacy_service_role'`.
const PRIVILEGED = /(?:process\.env\.|import\.meta\.env\.|env\.get\(\s*['"]|getenv\(\s*['"])[A-Z0-9_]*(?:SERVICE_ROLE|SECRET_KEY)|\bsb_secret_[\w-]{10,}|from\s+['"]firebase-admin(?:\/[\w-]+)?['"]|require\(\s*['"]firebase-admin['"]|new\s+Stripe\(\s*process\.env\.(?!NEXT_PUBLIC)/;

/** Values that look secret by name but are public, encrypted or fake by construction. */
export function isHarmlessEnvValue(value) {
  const v = String(value || '').trim().replace(/^['"]|['"]$/g, '');
  if (!v) return true;
  if (/^encrypted:/.test(v)) return true; // dotenvx: encrypted at rest, meant to be committed
  if (/"apiKey"\s*:\s*"AIza[\w-]{30,}"/.test(v) && /"(?:authDomain|projectId|appId)"/.test(v)) return true; // Firebase web config: public by design
  if (/^eyJ/.test(v)) {
    try {
      const payload = JSON.parse(Buffer.from(v.split('.')[1] || '', 'base64url').toString('utf8'));
      if (payload && payload.iss === 'supabase-demo') return true; // the well-known local `supabase start` keys
    } catch {
      /* not a JWT */
    }
  }
  if (/(?:^|[^a-z])(example|sample|test[-_]?(?:secret|key|token|password))(?:[^a-z]|$)/i.test(v) || /fake|dummy|placeholder|changeme|change[-_]?me|not[-_]?a[-_]?real|notreal|insecure/i.test(v)) return true;
  // Obvious stand-ins: "123", "abc", "SG.123", "xxx".
  return /^(?:[A-Za-z]{0,3}[._-])?(?:1234?5?6?7?8?9?0?|abc(?:123)?|x{3,}|test|fake)$/i.test(v);
}

/** What kind of environment a committed env file configures, from its name and folder. */
export function envFileKind(path) {
  const base = path.split('/').pop().toLowerCase();
  if (/(^|\/)(tests?|__tests__|e2e|cypress|playwright|fixtures?|spec)\//i.test(path) || /\.(test|testing|ci|e2e|spec|cypress|playwright)([.-]|$)/.test(base)) return 'test';
  // .env.local is NOT here: it is where Next.js and Vite keep a developer's real keys.
  if (/\.(development|dev|agent|docker|sample|demo|preview)(\.|$)/.test(base)) return 'dev';
  return 'prod';
}

export function checkExposure(ctx) {
  const out = [];
  const envNamesSeen = new Set();

  for (const f of ctx.files) {
    if (!f.isEnv) continue;
    const v = view(f);
    if (!v) continue;
    const entries = parseEnv(v.raw);
    const template = isEnvTemplate(f.path);

    // Public-prefixed secrets: leak at build time whether or not the file is committed.
    for (const e of entries) {
      const prefix = publicPrefix(e.key);
      if (!prefix) continue;
      envNamesSeen.add(e.key);
      if (isHarmlessEnvValue(e.value) && e.value) continue;
      const hits = e.value ? scanTextForSecrets(e.value) : [];
      const sensitive = isSensitiveName(e.key);
      if (!hits.length && !sensitive) continue;
      const kind = envFileKind(f.path);
      const hasValue = e.value && !isPlaceholder(e.value);
      const what = hits.length ? hits[0].name : 'a secret (by its name)';
      out.push(finding('exposure/public-env-secret', {
        file: f,
        line: e.line,
        // A real value is a leak; an empty template entry is a naming problem that becomes one on deploy.
        severity: kind === 'test' ? 'low' : kind === 'dev' && !hits.length ? 'low' : hits.length || (hasValue && !template) ? 'critical' : hasValue ? 'high' : template ? 'low' : 'medium',
        confidence: hits.length ? 'high' : 'medium',
        message: `\`${e.key}\` holds ${what}, and the ${prefix} prefix bundles it into client JavaScript${hasValue ? ` (value ${mask(e.value)})` : ''}.`,
        snippet: `${e.key}=${e.value ? mask(e.value) : ''}`,
        matchKey: e.key,
      }));
    }

    if (template) continue;
    // Committed / unignored real env files.
    const bareKey = (k) => k.replace(new RegExp(`^(${PUBLIC_PREFIXES.join('|')})`), '');
    const secretish = entries.filter((e) => e.value && !isHarmlessEnvValue(e.value) && (scanTextForSecrets(e.value).length > 0
      || (!isPlaceholder(e.value) && !PUBLIC_OK.test(bareKey(e.key)) && (isSensitiveName(e.key) || /KEY|TOKEN|SECRET|PASS/i.test(e.key)))));
    const kind = envFileKind(f.path);
    if (f.tracked) {
      // Test and CI env files are committed on purpose; dev files usually hold local-only values.
      const providerHit = secretish.some((e) => scanTextForSecrets(e.value).some((h) => h.severity === 'critical'));
      // No secrets in it: a hygiene note, not a leak.
      const severity = !secretish.length ? 'low' : (kind === 'test' || kind === 'dev') && !providerHit ? 'low' : 'critical';
      out.push(finding('exposure/env-file-committed', {
        file: f,
        line: 1,
        severity,
        confidence: secretish.length && kind !== 'prod' ? 'medium' : 'high',
        message: secretish.length
          ? `\`${f.path}\` is committed with ${secretish.length} secret-looking value(s): ${secretish.slice(0, 5).map((e) => e.key).join(', ')}${secretish.length > 5 ? ', ...' : ''}.${kind === 'test' ? ' It is test configuration, which is normal to commit: just make sure none of these values work anywhere real.' : kind === 'dev' ? ' It looks like local development configuration: make sure none of these values are used in production.' : ''}`
          : `\`${f.path}\` is committed. It has no obvious secrets today${kind === 'prod' ? ', but it trains everyone to put the next secret in a tracked file' : ''}.`,
        snippet: f.path,
        matchKey: f.path,
      }));
    } else if (f.untracked) {
      out.push(finding('exposure/env-file-unignored', {
        file: f,
        line: 1,
        severity: secretish.length ? 'high' : 'medium',
        message: `\`${f.path}\` is not gitignored${secretish.length ? ` and contains ${secretish.length} secret-looking value(s)` : ''}. One \`git add .\` publishes it.`,
        snippet: f.path,
        matchKey: f.path,
      }));
    }
  }

  // .gitignore coverage
  if (ctx.git.isRepo && !ctx.options.staged) {
    // Frameworks like Next.js allow committing a defaults-only `.env`, so `.env.local` is the
    // file that must always be ignored. A plain `.env` with secrets is caught by the rules above.
    // Only the files this stack actually reads: `.env.local` for Next.js/Vite-style frameworks, `.env` for
    // anything that loads one (dotenv, python-dotenv, Laravel, django-environ, an .env.example to copy from).
    const dep = (...names) => names.some((n) => ctx.deps.has(n));
    const usesLocal = ctx.has.next || dep('vite', 'nuxt', 'react-scripts', '@sveltejs/kit', 'astro', '@remix-run/dev', 'gatsby', '@angular/core', 'expo');
    const envTracked = ctx.files.some((x) => x.base === '.env' && x.tracked);
    const usesPlain = !envTracked && (dep('dotenv', 'dotenv-flow', '@dotenvx/dotenvx', 'python-dotenv', 'django-environ', 'environs', 'pydantic-settings') || ctx.files.some((x) => /^\.env\.(example|sample|template|dist)$/.test(x.base)) || ctx.files.some((x) => x.base === 'artisan' || x.base === 'composer.json'));
    const missing = [usesLocal && !isGitIgnored(ctx.root, '.env.local') && '.env.local', usesPlain && !isGitIgnored(ctx.root, '.env') && '.env'].filter(Boolean);
    if (missing.length) {
      out.push(finding('exposure/gitignore-missing-env', { path: '.gitignore', severity: 'low', message: `.gitignore does not ignore ${missing.map((m) => `\`${m}\``).join(' or ')}, where this project keeps local secrets.`, matchKey: 'gitignore-env' }));
    }
  }

  for (const f of ctx.files) {
    if (f.lang !== 'js' || f.isBuilt || f.isNonProd) continue;
    const v = view(f);
    if (!v) continue;
    const code = v.code;

    // Public env vars with secret names referenced from code.
    for (const m of matches(code, /(?:process\.env|import\.meta\.env)\.((?:NEXT_PUBLIC_|VITE_|REACT_APP_|EXPO_PUBLIC_|NUXT_PUBLIC_|GATSBY_|VUE_APP_|PUBLIC_)[A-Z0-9_]+)/g)) {
      const key = m[1];
      if (envNamesSeen.has(key) || !isSensitiveName(key)) continue;
      envNamesSeen.add(key);
      out.push(finding('exposure/public-env-secret', {
        file: f,
        index: m.index,
        severity: 'high',
        confidence: 'medium',
        message: `\`${key}\` is named like a secret but its public prefix means its value is bundled into client JavaScript.`,
        matchKey: key,
      }));
    }

    // Bundler config that inlines the whole environment.
    if (/(^|\/)(vite|webpack|rollup|rsbuild|craco|next)\.config\.[cm]?[jt]s$/.test(f.path)) {
      const rx = /['"]?process\.env['"]?\s*:\s*(?:JSON\.stringify\(\s*)?process\.env\s*\)?\s*[,}\n]/g;
      for (const m of matches(code, rx)) out.push(finding('exposure/env-inlined-into-bundle', { file: f, index: m.index }));
      // `loadEnv(mode, cwd, '')` loads EVERY variable (no VITE_ filter); defining it wholesale leaks them all.
      if (/loadEnv\([^)]{0,800},\s*(['"])\1\s*\)/.test(code)) {
        for (const m of matches(code, /['"]?process\.env['"]?\s*:\s*(?:JSON\.stringify\(\s*)?env\s*\)?\s*[,}\n]/g)) {
          out.push(finding('exposure/env-inlined-into-bundle', { file: f, index: m.index }));
        }
      }
      const envSpread = /define\s*:\s*\{[^}]{0,800}\.\.\.\s*Object\.(?:fromEntries|entries)\([^)]{0,800}(?:process\.env|env)\b/g;
      for (const m of matches(code, envSpread)) out.push(finding('exposure/env-inlined-into-bundle', { file: f, index: m.index, confidence: 'medium' }));
    }

    if (!f.isClient) continue;
    // Privileged clients created in browser code.
    const priv = [
      [/createClient\s*\([^)]{0,800}(?:SERVICE_ROLE|service_role|SECRET_KEY|sb_secret_)/g, 'a Supabase client with the service_role/secret key'],
      [/from\s+['"]firebase-admin(?:\/[a-z-]+)?['"]|require\(\s*['"]firebase-admin['"]\s*\)/g, 'firebase-admin'],
      [/new\s+Stripe\s*\(\s*(?:process\.env\.|import\.meta\.env\.)?(?!NEXT_PUBLIC|VITE_PUBLIC|pk_)[A-Z_]*SECRET/g, 'a Stripe client with the secret key'],
    ];
    for (const [rx, what] of priv) {
      for (const m of matches(view(f).structural, rx)) out.push(finding('exposure/admin-client-in-browser', { file: f, index: m.index, message: `Client-side file creates ${what}.` }));
    }
    for (const m of matches(code, /import\s+(?:[^'"]{1,800}?\s+from\s+)?['"]([^'"]{1,800})['"]/g)) {
      const target = resolveImport(ctx, f.path, m[1]);
      if (!target || target.isClient) continue;
      const tv = view(target);
      if (!tv || !PRIVILEGED.test(tv.code)) continue;
      if (/['"]server-only['"]/.test(tv.code)) continue; // build will fail loudly instead
      out.push(finding('exposure/client-imports-server-module', {
        file: f,
        index: m.index,
        message: `This client file imports \`${m[1]}\` (${target.path}), which holds privileged credentials.`,
        matchKey: `${f.path}->${target.path}`,
      }));
    }
  }
  return out;
}

export { sha };
