// Web/server hardening: CORS, headers, source maps, debug mode, TLS, uploads.
import { defineRules, finding, matches } from './registry.mjs';
import { view } from '../context.mjs';

defineRules([
  { id: 'web/cors-credentials-any-origin', category: 'web', severity: 'high', title: 'CORS allows any origin with credentials', why: 'Any website can make authenticated requests to your API with your users\' cookies and read the responses.', fix: 'Set an explicit allowlist of origins (`origin: ["https://yourapp.com"]`) when `credentials: true`. Never reflect the request Origin blindly.', cwe: 'CWE-942' },
  { id: 'web/cors-any-origin', category: 'web', severity: 'low', confidence: 'medium', title: 'CORS open to every origin', why: 'Every website can call this API from a visitor\'s browser. Fine for truly public, read-only data; risky for anything else.', fix: 'Restrict `origin` to your own domains unless the API is meant to be public.', cwe: 'CWE-942' },
  { id: 'web/missing-security-headers', category: 'web', severity: 'low', confidence: 'medium', title: 'Security headers missing', why: 'Without a CSP, any XSS bug can load and run arbitrary scripts. Without X-Frame-Options / frame-ancestors, your pages can be framed for clickjacking. Without Strict-Transport-Security, browsers will still try plain HTTP first.', fix: 'Add headers in next.config `headers()`, middleware, vercel.json / netlify.toml, or helmet(): `Content-Security-Policy` (with `frame-ancestors \'self\'`), `Strict-Transport-Security: max-age=63072000; includeSubDomains`, `X-Content-Type-Options: nosniff` and `Referrer-Policy: strict-origin-when-cross-origin`.', cwe: 'CWE-1021' },
  { id: 'web/public-source-maps', category: 'web', severity: 'medium', title: 'Source maps published in production', why: 'Production source maps let anyone download your original source code, including comments, internal endpoints and logic you assumed was private.', fix: 'Turn them off (`productionBrowserSourceMaps: false`, `build.sourcemap: false` or `"hidden"`), or upload them privately to your error tracker instead of serving them.', cwe: 'CWE-540' },
  { id: 'web/debug-mode', category: 'web', severity: 'high', title: 'Debug mode enabled', why: 'Debug mode shows stack traces, settings and sometimes an interactive console (the Werkzeug debugger is remote code execution) to anyone who triggers an error.', fix: 'Drive it from the environment (`DEBUG = os.environ.get("DEBUG") == "1"`) and keep it off in production.', cwe: 'CWE-489' },
  { id: 'web/tls-verification-disabled', category: 'web', severity: 'high', title: 'TLS certificate verification disabled', why: 'Turning off certificate checks lets anyone on the network path impersonate the server you are talking to and read or modify the traffic, including credentials.', fix: 'Remove it. For managed Postgres, pass the provider CA certificate (`ssl: { ca: fs.readFileSync("ca.pem") }`) instead of `rejectUnauthorized: false`.', cwe: 'CWE-295' },
  { id: 'web/allowed-hosts-any', category: 'web', severity: 'medium', title: 'ALLOWED_HOSTS accepts any host', why: 'Accepting any Host header enables host-header injection in password-reset links and cache poisoning.', fix: 'List your real domains in ALLOWED_HOSTS.', cwe: 'CWE-644' },
  { id: 'web/stack-trace-leak', category: 'web', severity: 'medium', title: 'Stack traces returned to clients', why: 'Returning `error.stack` reveals file paths, library versions and internals that help attackers.', fix: 'Log the full error server-side and return a generic message with a request id.', cwe: 'CWE-209' },
  { id: 'web/image-proxy-wildcard', category: 'web', severity: 'medium', title: 'Image optimizer accepts any remote host', why: '`remotePatterns` with `hostname: "**"` turns your image optimizer into a free, open image proxy: bandwidth and compute on your bill, and a path to SSRF and image-parser bugs.', fix: 'List the exact hosts you load images from.', cwe: 'CWE-918' },
  { id: 'web/svg-images-allowed', category: 'web', severity: 'medium', title: 'SVG allowed through the image optimizer', why: '`dangerouslyAllowSVG` serves SVGs (which can contain scripts) from your origin.', fix: 'Remove it, or also set `contentDispositionType: "attachment"` and a strict `contentSecurityPolicy` for images.', cwe: 'CWE-79' },
  { id: 'web/server-actions-any-origin', category: 'web', severity: 'high', title: 'Server Actions accept requests from any origin', why: 'Allowing `*` disables the Origin check that protects Server Actions from cross-site request forgery.', fix: 'List only your own domains in `experimental.serverActions.allowedOrigins`.', cwe: 'CWE-352' },
  { id: 'web/graphql-introspection', category: 'web', severity: 'low', title: 'GraphQL introspection forced on', why: 'Introspection hands anyone a full map of your API, including fields you did not mean to expose.', fix: 'Disable it in production: `introspection: process.env.NODE_ENV !== "production"`.', cwe: 'CWE-200' },
  { id: 'web/insecure-http', category: 'web', severity: 'low', title: 'Request over plain HTTP', why: 'Calls to http:// URLs travel unencrypted and can be read or modified in transit.', fix: 'Use https:// for every non-local endpoint.', cwe: 'CWE-319' },
  { id: 'web/upload-without-limits', category: 'web', severity: 'medium', title: 'File upload without size limits', why: 'Uploads with no size or type limits let anyone fill your disk or storage bill, or upload HTML/SVG that runs scripts on your domain.', fix: 'Cap the size (e.g. `limits: { fileSize: 5 * 1024 * 1024 }` for 5 MB) and allow only the types you need with a `fileFilter` (e.g. image/jpeg and image/png), or the equivalent in your upload library.', cwe: 'CWE-400' },
]);

export function checkWeb(ctx) {
  const out = [];
  let csp = false;
  let frame = false;
  let hsts = false;
  for (const f of ctx.files) {
    if (f.isBuilt || f.isNonProd || f.isLockfile) continue;
    const v = view(f);
    if (!v) continue;
    const code = v.code;
    if (/Content-Security-Policy|contentSecurityPolicy|helmet['"]?\s*\)?\s*\(|\bcsp\b/i.test(code)) csp = true;
    if (/X-Frame-Options|frame-ancestors|frameguard|helmet['"]?\s*\)?\s*\(/i.test(code)) frame = true;
    if (/Strict-Transport-Security|\bhsts\b|SECURE_HSTS_SECONDS|helmet['"]?\s*\)?\s*\(|Talisman\(|force_ssl/i.test(code)) hsts = true;

    if (['js', 'py', 'json', 'yaml', 'toml', 'php'].includes(f.lang) || f.base === '_headers') {
      // CORS
      const credentials = /credentials\s*:\s*true|Allow-Credentials['"]?\s*[:,]\s*['"]?true|allow_credentials\s*=\s*True|CORS_ALLOW_CREDENTIALS\s*=\s*True|supports_credentials\s*=\s*True/i.test(code);
      const wildcard = [...matches(code, /\borigin\s*:\s*(?:['"]\*['"]|true\b|\(\s*\w*\s*,\s*(?:callback|cb)\s*\)\s*=>\s*(?:callback|cb)\(\s*null\s*,\s*true\s*\))|Access-Control-Allow-Origin['"]?\s*[:,]\s*['"]\*['"]|allow_origins\s*=\s*\[\s*['"]\*['"]\s*\]|CORS_(?:ALLOW_ALL_ORIGINS|ORIGIN_ALLOW_ALL)\s*=\s*True|origins\s*=\s*['"]\*['"]/g)];
      const reflect = [...matches(code, /Access-Control-Allow-Origin['"]?\s*[:,]\s*(?:req|request)\.headers(?:\.get\(\s*['"]origin['"]\s*\)|\.origin|\[['"]origin['"]\])/gi)];
      // `origin: true` is how per-request CORS is applied after the code has checked the origin itself.
      const checksOrigin = /function\s+\w*(?:allowed|valid|trusted|whitelisted|permitted)\w*origin|is(?:Allowed|Valid|Trusted)Origin\s*\(|allowedOrigins?\.(?:includes|has|some|indexOf)|(?:white|allow)list\w*\.(?:includes|has|some|indexOf)/i.test(code);
      for (const m of [...wildcard, ...reflect]) {
        const isReflect = reflect.includes(m);
        if (/^origin\s*:\s*true/.test(m[0]) && checksOrigin) continue;
        // Credentials count only when they sit in the same options object (JS), or anywhere in a settings file.
        let creds = credentials;
        if (f.lang === 'js' && credentials) {
          const open = code.lastIndexOf('{', m.index);
          const close = code.indexOf('}', m.index);
          creds = open !== -1 && close !== -1 && /credentials\s*:\s*true/.test(code.slice(open, close));
        }
        const both = creds || isReflect;
        // A branch that only runs in development (`} else {` after an `if (isProduction)` with a real allowlist).
        const before = code.slice(Math.max(0, m.index - 600), m.index);
        const devOnly = /development settings|\bisDev(?:elopment)?\b|NODE_ENV\s*[!=]==?\s*['"](?:development|dev)['"]|DEBUG\b/.test(before.slice(-300)) || (/\bisProd(?:uction)?\b|NODE_ENV\s*===\s*['"]production['"]/.test(before) && /\}\s*else\s*\{[^{}]{0,200}$/.test(before));
        out.push(finding(both ? 'web/cors-credentials-any-origin' : 'web/cors-any-origin', {
          file: f,
          index: m.index,
          severity: devOnly ? 'low' : !both && /CORS_ALLOW_ALL|CORS_ORIGIN_ALLOW_ALL/.test(m[0]) ? 'medium' : undefined,
          message: devOnly ? 'CORS allows any origin in the development branch of this config. Fine locally; make sure production always takes the allowlist branch.' : undefined,
        }));
      }
      if (f.lang === 'js' && /\bcors\(\s*\)/.test(code)) {
        const m = code.match(/\bcors\(\s*\)/);
        out.push(finding('web/cors-any-origin', { file: f, index: m.index, message: '`cors()` with no options allows every origin.' }));
      }
    }

    if (/(^|\/)next\.config\.[cm]?[jt]s$/.test(f.path)) {
      for (const m of matches(code, /productionBrowserSourceMaps\s*:\s*true/g)) out.push(finding('web/public-source-maps', { file: f, index: m.index }));
      for (const m of matches(code, /hostname\s*:\s*['"]\*\*?['"]/g)) out.push(finding('web/image-proxy-wildcard', { file: f, index: m.index }));
      for (const m of matches(code, /domains\s*:\s*\[\s*['"]\*['"]/g)) out.push(finding('web/image-proxy-wildcard', { file: f, index: m.index }));
      if (/dangerouslyAllowSVG\s*:\s*true/.test(code) && !/contentSecurityPolicy/.test(code)) {
        out.push(finding('web/svg-images-allowed', { file: f, index: code.search(/dangerouslyAllowSVG/) }));
      }
      for (const m of matches(code, /allowedOrigins\s*:\s*\[[^\]]{0,800}['"]\*['"]/g)) out.push(finding('web/server-actions-any-origin', { file: f, index: m.index }));
    }
    if (/(^|\/)vite\.config\.[cm]?[jt]s$/.test(f.path)) {
      for (const m of matches(code, /\bsourcemap\s*:\s*(?:true|['"]inline['"])/g)) out.push(finding('web/public-source-maps', { file: f, index: m.index, severity: 'low', message: 'Vite `build.sourcemap` publishes .map files with your original source next to the bundle.' }));
    }
    if (/(^|\/)webpack\.config\.[cm]?[jt]s$/.test(f.path) && /mode\s*:\s*['"]production['"]/.test(code)) {
      for (const m of matches(code, /devtool\s*:\s*['"](?:source-map|inline-source-map|eval-source-map)['"]/g)) out.push(finding('web/public-source-maps', { file: f, index: m.index, severity: 'low' }));
    }

    if (f.lang === 'py') {
      if (/settings/.test(f.path) && !/(dev|local|test)/i.test(f.base)) for (const m of matches(code, /^DEBUG\s*=\s*True\b/gm)) out.push(finding('web/debug-mode', { file: f, index: m.index, message: 'Django `DEBUG = True` in a settings file.' }));
      for (const m of matches(code, /\.run\([^)]{0,800}debug\s*=\s*True/g)) out.push(finding('web/debug-mode', { file: f, index: m.index, message: 'Flask/FastAPI app runs with `debug=True` (the Werkzeug debugger allows code execution).' }));
      if (!/(dev|local|test)/i.test(f.base)) for (const m of matches(code, /^ALLOWED_HOSTS\s*=\s*\[\s*['"]\*['"]/gm)) out.push(finding('web/allowed-hosts-any', { file: f, index: m.index }));
      for (const m of matches(code, /\bverify\s*=\s*False\b/g)) out.push(finding('web/tls-verification-disabled', { file: f, index: m.index }));
    }
    if (f.isEnv && f.tracked) {
      // In .env.example / .env.development the debug flag is the local default developers copy, not production config.
      const localTemplate = /example|sample|template|dist|development|local|dev\b|test/i.test(f.base);
      for (const m of matches(v.raw, /^(?:FLASK_DEBUG\s*=\s*(?:1|true)|DJANGO_DEBUG\s*=\s*(?:1|true|True)|APP_DEBUG\s*=\s*true)\s*$/gim)) out.push(finding('web/debug-mode', { file: f, index: m.index, severity: localTemplate ? 'low' : 'medium', message: localTemplate ? 'Debug mode is on in this template/development env file. Fine locally; make sure production sets it to false.' : undefined }));
    }
    if (f.lang === 'php') {
      for (const m of matches(code, /ini_set\(\s*['"]display_errors['"]\s*,\s*['"]?(?:1|on|true)/gi)) out.push(finding('web/debug-mode', { file: f, index: m.index, severity: 'medium', message: 'PHP `display_errors` is enabled in code.' }));
      for (const m of matches(code, /CURLOPT_SSL_VERIFY(?:PEER|HOST)\s*,\s*(?:false|0)/g)) out.push(finding('web/tls-verification-disabled', { file: f, index: m.index }));
    }

    if (f.lang === 'js' || f.isEnv || f.lang === 'yaml' || f.lang === 'docker') {
      // Dev-only places: a development compose file, a dev env file, codegen/build tooling.
      const devOnly = /(^|\/)[^/]*\.(?:dev|development|local|test|e2e)\.[^/]*$|(^|\/)(?:docker-)?compose[.-](?:dev|development|local|test|e2e)[^/]*$|(^|\/)(codegen[^/]*|[^/]*\.config)\.[cm]?[jt]s$|(^|\/)scripts?\//i.test(f.path);
      for (const m of matches(code, /NODE_TLS_REJECT_UNAUTHORIZED['"]?\s*[=:]\s*['"]?0/g)) out.push(finding('web/tls-verification-disabled', { file: f, index: m.index, severity: devOnly ? 'low' : undefined, message: `\`NODE_TLS_REJECT_UNAUTHORIZED=0\` disables certificate checks for every HTTPS call the process makes.${devOnly ? ' This file looks development-only: fine locally, never in production.' : ''}` }));
    }
    if (f.lang === 'js') {
      for (const m of matches(code, /rejectUnauthorized\s*:\s*false/g)) {
        const near = code.slice(Math.max(0, m.index - 200), m.index);
        const wide = code.slice(Math.max(0, m.index - 300), m.index);
        if (/isLoopback|isLocalhost|localhost|127\.0\.0\.1/.test(near.slice(-150))) continue; // only for a server on this machine
        const db = /ssl\s*:\s*\{?\s*$|postgres|\bpg\b|pool|database|sequelize|knex|drizzle|prisma|mysql|redis/i.test(near) || /(^|\/)[^/]*(?:postgres|\bpg|database|prisma|sequelize|knex|mysql|redis|db)[^/]*$/i.test(f.path);
        // Only when the operator asks for it: an sslmode/sslaccept value, an "insecure" option, a non-TLS SMTP setting.
        const optIn = /case\s+['"`][^'"`]*(?:invalid|insecure|no[-_]?verify|allow|prefer|require)[^'"`]*['"`]\s*:|ssl_?mode|sslaccept|insecure|allow_?invalid|accept_?invalid|skip_?verif|self_?signed|selfSigned|SMTP_SECURE|ignoreTLS|TLS_REJECT|tlsInsecure/i.test(wide);
        const tooling = /(^|\/)(codegen[^/]*|[^/]*\.config)\.[cm]?[jt]s$|(^|\/)scripts?\//i.test(f.path);
        out.push(finding('web/tls-verification-disabled', {
          file: f,
          index: m.index,
          severity: tooling ? 'low' : optIn ? 'medium' : db ? 'medium' : 'high',
          confidence: optIn ? 'medium' : undefined,
          message: optIn
            ? 'Certificate checks are turned off when the operator configures this connection that way (an SSL mode or "insecure" setting). Document it, and default to verifying certificates.'
            : db ? 'Database connection with `rejectUnauthorized: false`: encrypted, but the server certificate is never checked.' : undefined,
        }));
      }
      // HTTP responses only: an IPC message to a parent process (`sender.send(...)`) is not sent to a client.
      for (const m of matches(code, /(?:\b(?:res|reply|response|ctx|c)\.(?:json|send|end)|\.status\(\d+\)\.(?:json|send)|\bResponse\.json|\bNextResponse\.json|\bnew\s+Response|\bjson)\s*\([^;]{0,800}\b(?:err|error|e|ex|exception)\??\.stack\b/g)) {
        if (/NODE_ENV\s*[!=]==?\s*['"](?:development|production)['"]|isDev(?:elopment)?\b|\bdev\s*\?/.test(code.slice(Math.max(0, m.index - 300), m.index + 300))) continue; // only in development
        out.push(finding('web/stack-trace-leak', { file: f, index: m.index }));
      }
      for (const m of matches(code, /introspection\s*:\s*true/g)) out.push(finding('web/graphql-introspection', { file: f, index: m.index }));
      for (const m of matches(code, /\b(?:fetch|axios\.\w+|got|ky)\s*\(\s*['"`]http:\/\/(?!localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|host\.docker\.internal|[\w-]+:\d|[\w-]+\/)/g)) out.push(finding('web/insecure-http', { file: f, index: m.index }));
      // Size checked after upload (`file.size > MAX`), or an admin-only route: a lesser concern.
      const sizeChecked = /\.size\s*>|maxFileSize|MAX_\w*SIZE|fileSize\s*[:>]|limits\s*[:=]/.test(code);
      for (const m of matches(code, /\bmulter\s*\(\s*(?:\)|\{(?![^}]{0,800}limits)[^}]{0,800}\})/g)) {
        if (sizeChecked) continue;
        out.push(finding('web/upload-without-limits', { file: f, index: m.index, severity: /(^|\/)admin\//.test(f.path) ? 'low' : undefined }));
      }
      for (const m of matches(code, /\bformidable\s*\(\s*(?:\)|\{(?![^}]{0,800}maxFileSize)[^}]{0,800}\})/g)) out.push(finding('web/upload-without-limits', { file: f, index: m.index, severity: 'low' }));
    }
  }

  const webApp = ctx.has.next || ctx.has.spa || ctx.has.express || ['nuxt', '@sveltejs/kit', 'astro', '@remix-run/node', 'fastify', 'hono', 'koa'].some((d) => ctx.deps.has(d)) || ['django', 'flask', 'fastapi'].some((p) => ctx.python.has(p));
  // Vercel, Netlify and similar hosts add HSTS themselves; self-hosted servers do not.
  const selfHosted = ctx.has.express || ['fastify', 'hono', 'koa', '@nestjs/core'].some((d) => ctx.deps.has(d)) || ['django', 'flask', 'fastapi'].some((p) => ctx.python.has(p)) || ctx.files.some((f) => f.lang === 'php' && !f.isNonProd);
  const needHsts = !hsts && selfHosted;
  if (webApp && !ctx.options.staged && !ctx.options.diff && (!csp || !frame || needHsts)) {
    const missing = [!csp && 'Content-Security-Policy', !frame && 'X-Frame-Options / frame-ancestors', needHsts && 'Strict-Transport-Security'].filter(Boolean);
    out.push(finding('web/missing-security-headers', { path: '(project)', message: `No ${missing.join(', ').replace(/, ([^,]*)$/, ' or $1')} found anywhere in the project.`, matchKey: missing.filter((m) => m !== 'Strict-Transport-Security').join(',') || 'hsts' }));
  }
  return out;
}
