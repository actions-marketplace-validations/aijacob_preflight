// Ship readiness: things that are not vulnerabilities on their own but bite in production.
import { defineRules, finding, matches } from './registry.mjs';
import { view } from '../context.mjs';
import { routeUrl } from './auth.mjs';

defineRules([
  { id: 'ready/debug-endpoint', category: 'ready', severity: 'medium', title: 'Debug/test endpoint will ship to production', why: 'Routes like /api/test, /api/debug or /api/seed are usually written without auth and do things (reset data, dump env, seed users) nobody should be able to trigger in production.', fix: 'Delete it, or guard it: `if (process.env.NODE_ENV === "production") return new Response(null, { status: 404 })` plus an auth check.', cwe: 'CWE-489' },
  { id: 'ready/env-dump', category: 'ready', severity: 'critical', title: 'Endpoint returns environment variables', why: 'Returning `process.env` (or a large part of it) from an endpoint hands every server secret to whoever calls it.', fix: 'Remove it. If you need a health check, return only a fixed status.', cwe: 'CWE-215' },
  { id: 'ready/secrets-in-logs', category: 'ready', severity: 'medium', title: 'Secrets or credentials written to logs', why: 'Logs end up in hosting dashboards, log drains and error trackers that many people and tools can read.', fix: 'Log ids and statuses, never tokens, passwords, API keys or full env.', cwe: 'CWE-532' },
  { id: 'ready/localhost-url', category: 'ready', severity: 'low', title: 'Hardcoded localhost URL', why: 'A localhost URL in app code breaks in production (or silently calls nothing).', fix: 'Use an env var such as `process.env.NEXT_PUBLIC_APP_URL`, or relative URLs.', cwe: null },
  { id: 'ready/build-checks-disabled', category: 'ready', severity: 'low', title: 'Type/lint errors ignored during build', why: 'Shipping with type errors ignored hides real bugs, including security checks that silently stopped compiling as intended.', fix: 'Remove `ignoreBuildErrors` / `ignoreDuringBuilds` and fix the errors.', cwe: null },
  { id: 'ready/security-todo', category: 'ready', severity: 'low', confidence: 'medium', title: 'Unfinished security work in a TODO', why: 'A TODO/FIXME mentions auth, validation, permissions or rate limiting, which usually means the protection is not there yet.', fix: 'Finish it or open a tracked issue before launch.', cwe: null },
  { id: 'ready/no-env-example', category: 'ready', severity: 'low', title: 'No .env.example', why: 'Without a template, collaborators (and AI assistants) guess variable names and tend to paste real secrets into committed files.', fix: 'Commit a .env.example with every variable name and empty or dummy values. `preflight --fix` creates one from your .env.', cwe: null },
]);

export function checkReady(ctx) {
  const out = [];
  let usesEnv = false;
  for (const f of ctx.files) {
    if (f.lang !== 'js' || f.isBuilt || f.isNonProd) continue;
    const v = view(f);
    if (!v) continue;
    const code = v.code;
    if (/process\.env\.[A-Z]|import\.meta\.env\.[A-Z]/.test(code)) usesEnv = true;

    if (f.isRoute) {
      const url = routeUrl(f.path);
      if (/\/(?:test|tests|debug|seed|seeds|reset-db|dev|playground|tmp|temp|_debug|admin-seed|migrate|fixtures|env|test-email|test-webhook)(?:\/|$)/i.test(url) && !/NODE_ENV\s*[!=]==?\s*['"]production|VERCEL_ENV|notFound\(\)/.test(code)) {
        out.push(finding('ready/debug-endpoint', { file: f, line: 1, message: `\`${url}\` looks like a development-only endpoint and has no production guard.`, matchKey: url }));
      }
    }
    if (f.isServer || f.isRoute || f.isAction) {
      for (const m of matches(code, /(?:json|send|Response\.json|NextResponse\.json|new\s+Response)\s*\(\s*(?:JSON\.stringify\(\s*)?(?:\{\s*(?:env\s*:\s*)?)?process\.env\s*[,)}]/g)) out.push(finding('ready/env-dump', { file: f, index: m.index }));
    }
    // A command-line tool prints to the terminal of the person running it; that is output, not a log.
    const cliOutput = /(^|\/)(cli|bin|commands?|scripts?)\//.test(f.path) || /\.command\.[cm]?[jt]s$/.test(f.path);
    for (const m of matches(code, /console\.(?:log|info|debug|warn|error)\s*\(([^;\n]*)/g)) {
      if (cliOutput) break;
      const args = m[1];
      // Variables only: words inside the message text ("Failed to reveal secret key") and properties that are not
      // the secret itself (`apiKey.id`, `token.length`) are fine to log.
      const vars = args.replace(/'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"/g, '""').replace(/`(?:\\.|[^`\\$]|\$(?!\{))*`/g, '""').replace(/`[^`]*`/g, (t) => (t.match(/\$\{[^}]*\}/g) || []).join(' '));
      if (/process\.env\s*[,)]|process\.env\.\w*(?:SECRET|KEY|TOKEN|PASSWORD)|\b(?:password|passwd|secret|apiKey|api_key|accessToken|access_token|refreshToken|privateKey|serviceRoleKey)\b(?!\s*\??\.\s*(?:id|length|name|type|prefix|last4|hint|createdAt|expiresAt)\b)(?!\s*:?\s*['"`])/i.test(vars)) {
        out.push(finding('ready/secrets-in-logs', { file: f, index: m.index }));
      }
    }
    if (!/(^|\/)(next|vite|webpack|playwright|vitest|jest|cypress|astro|nuxt|svelte|tailwind|postcss|eslint|drizzle|prisma)\.config\.|\/scripts\/|seed|setupTests/.test(f.path)) {
      for (const m of matches(code, /['"`]https?:\/\/(?:localhost|127\.0\.0\.1)(?::\d+)?[/'"`]/g)) {
        const { text: line, col } = v.near(m.index);
        const before = line.slice(0, Math.max(0, col - 1));
        if (/NODE_ENV|isDev|isLocal|development|import\.meta\.env\.DEV|\|\||\?\?|\?\s*$|:\s*$/.test(before) || /\|\|\s*$|\?\?\s*$/.test(line)) continue; // fallbacks and dev branches
        if (/\w\s*=\s*$/.test(before) && !/^\s*(?:export\s+)?(?:const|let|var)\b/.test(line)) continue; // default parameter values (e.g. email preview props)
        // Only where it is actually used as a destination in production code.
        if (!/fetch\(|axios|got\(|ky\.|redirect|success_url|cancel_url|return_url|callback|webhook|href\s*=|location|new URL\(|baseURL|BASE_URL|API_URL|endpoint/i.test(line)) continue;
        // `new URL(path, "http://localhost")` only uses localhost as a dummy base to parse a path.
        if (/new\s+URL\([^,()]{1,200}(?:\([^)]*\))?[^,()]{0,40},\s*['"`]https?:\/\/(?:localhost|127\.0\.0\.1)['"`/]?\s*\)?$/.test(line.slice(0, col + 40).replace(/['"`]https?:\/\/(?:localhost|127\.0\.0\.1)[^'"`]*['"`]\s*\).*$/, (s) => s.slice(0, s.indexOf(')') + 1)))) continue;
        // Loopback OAuth redirects for CLIs and local tools (RFC 8252) are meant to be localhost.
        if (/^['"`]?https?:\/\/(?:localhost|127\.0\.0\.1|\[::1\]):\d+\/(?:oauth\/)?callback/.test(line.slice(col - 1))) continue;
        if (/(^|\/)[\w-]*(?:tester|dev|local)[\w-]*\.[cm]?[jt]s$/.test(f.path)) continue; // a dev helper script
        out.push(finding('ready/localhost-url', { file: f, index: m.index }));
      }
    }
    if (/(^|\/)next\.config\.[cm]?[jt]s$/.test(f.path)) {
      for (const m of matches(code, /ignoreBuildErrors\s*:\s*true|ignoreDuringBuilds\s*:\s*true/g)) out.push(finding('ready/build-checks-disabled', { file: f, index: m.index }));
    }
  }
  // Security TODOs read comments, so use the raw text.
  for (const f of ctx.files) {
    if (!['js', 'py', 'php'].includes(f.lang) || f.isBuilt || f.isNonProd) continue;
    const v = view(f);
    if (!v) continue;
    for (const m of matches(v.raw, /(?:\/\/|#|\/\*|\*)\s*(?:TODO|FIXME|HACK|XXX)\b[^\n]{0,800}\b(?:auth\w*|security|secure|sanitiz\w*|validat\w*|permission\w*|rate.?limit\w*|csrf|xss|injection|encrypt\w*|hash\w*|password|admin|rls|policy|verify|verification|access control|protect\w*)\b/gi)) {
      out.push(finding('ready/security-todo', { file: f, index: m.index }));
    }
  }
  const envFiles = ctx.files.filter((f) => f.isEnv);
  const hasExample = envFiles.some((f) => /example|sample|template/i.test(f.base));
  if (usesEnv && !hasExample && !ctx.options.staged && !ctx.options.diff) {
    out.push(finding('ready/no-env-example', { path: '(project)', message: 'The code reads environment variables but there is no .env.example to document them.', matchKey: 'env-example' }));
  }
  return out;
}
