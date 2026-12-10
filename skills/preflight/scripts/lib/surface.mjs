// Entry-point inventory: every place a request reaches the app's code, with how (and whether) it is authenticated.
// Used by the peer-outlier rules (a route that skips the check its siblings make) and by `preflight threat-model`.
import { posix } from 'node:path';
import { view } from './context.mjs';
import { escapeRe } from './util.mjs';
import { matches } from './rules/registry.mjs';
import { djangoEntries, laravelEntries, railsEntries, goEntries } from './surface-frameworks.mjs';
import {
  AUTH_SIGNAL, RATE_LIMIT_SIGNAL, DB_WRITE, SKIP_ROUTE, AUTH_ENDPOINT, routeUrl, middlewareProtects, authHelpers,
  isWebhookRoute, routeHandlerCode, exportedMethods, supabaseVerifyJwtDisabled,
} from './rules/auth.mjs';

export const DB_READ = /\.\w+\.(?:findMany|findFirst|findUnique|findFirstOrThrow|findUniqueOrThrow|count|aggregate|groupBy)\s*\(|\.from\(\s*['"`][\w-]+['"`]\s*\)\s*\.select\s*\(|\b(?:db|tx)\s*\.\s*(?:select|query)\b|\.(?:find|findOne|findById|findAll|findAndCountAll|findOneBy|findBy|countDocuments)\s*\(|sql`\s*SELECT\b|\.(?:query|execute)\(\s*[`'"]\s*SELECT\b|\b(?:getDoc|getDocs)\s*\(|\.collection\(\s*['"`]/i;
const PY_READ = /session\.(?:exec|get|query|execute|scalars?)\s*\(|\.objects\.(?:filter|get|all|exclude)\s*\(|\.query\s*\(|select\s*\(\s*[A-Z]\w*/;
const PY_WRITE = /\.(?:add|commit|delete|insert|insert_one|update_one|delete_one|update|save|create|execute)\s*\(|session\.(?:add|delete|commit)/;
// Signals that the caller's role or permission is checked, not only that someone is signed in.
export const ROLE_SIGNAL = /\bisAdmin\b|is_admin|isSuperAdmin|is_superuser|isSuperuser|is_staff|isStaff|requireAdmin\w*|assertAdmin\w*|ensureAdmin\w*|withAdmin\w*|admin\w*Guard|AdminGuard|adminProcedure|superAdminProcedure|get_current_active_superuser|\bhasRole\w*\s*\(|\bcheckRole\w*\s*\(|\brequireRole\w*\s*\(|@Roles\s*\(|RolesGuard|\brole\s*(?:===?|!==?|in)\s*|\broles?\??\.includes\s*\(|\bhasPermission\w*\s*\(|\bcheckPermission\w*\s*\(|\brequirePermission\w*\s*\(|@Permissions?\s*\(|permission_classes\s*=\s*\[[^\]]*(?:IsAdmin|IsSuperuser|IsStaff|DjangoModelPermissions)|@(?:staff_member_required|permission_required|superuser_required|admin_required)/;
const ADMINISH = /(?:^|[\/._-])(?:admin|admins|internal|staff|superuser|backoffice|back-office|ops|moderation|moderator)(?:[\/._-]|$)/i;
// Routes that are public on purpose: sign-in, webhooks, health, sharing links, embeds, OAuth callbacks.
const PUBLIC_BY_DESIGN = /(?:^|\/)(?:public|share|shared|s|embed|preview|invite|invites|invitation|unsubscribe|callback|callbacks|verify|confirm|og|sitemap|robots|feed|rss|status|health|healthz|ping|webhooks?|hooks?|cron|track|tracking|pixel|beacon|analytics|telemetry|newsletter|subscribe|waitlist|contact|feedback|captcha|turnstile|csp-report|report-uri)(?:\/|$)|\[\.\.\.|\(public\)/i;
// The caller's own account: any signed-in user may use it, so no role check is expected.
export const SELF_ROUTE = /(?:^|\/)(?:me|self|my|profile|account|accounts\/me|password|settings|preferences|onboarding|logout|sign-?out)(?:\/|$)|_me\b|Me\b/i;

// Words in a route path or procedure name that mean "public on purpose" (sign-in flows, links in emails, integrations).
const PUBLIC_WORDS = new Set(['public', 'unauthenticated', 'unauthed', 'anonymous', 'anon', 'guest', 'unsubscribe', 'subscribe', 'login', 'signin', 'signup', 'register', 'registration',
  'logout', 'signout', 'authentication', 'authenticate', 'verify', 'verification', 'confirm', 'confirmation', 'callback', 'callbacks', 'oauth', 'oidc', 'saml', 'sso', 'webhook', 'webhooks',
  'hook', 'hooks', 'health', 'healthz', 'ping', 'status', 'share', 'shared', 'embed', 'preview', 'invite', 'invites', 'invitation', 'otp', 'magic', 'forgot', 'reset', 'recover',
  'recovery', 'resend', 'waitlist', 'contact', 'feedback', 'newsletter', 'track', 'tracking', 'pixel', 'beacon', 'telemetry', 'analytics', 'og', 'sitemap', 'robots', 'feed', 'rss',
  'captcha', 'turnstile', 'cron', 'mfa', 'totp', '2fa', 'twofactor', 'webauthn', 'carddav', 'caldav', 'slack', 'discord', 'github', 'gitlab', 'unsplash', 'stripe', 'twilio', 'sendgrid', 'zapier', 'shopify', 'paddle', 'lemonsqueezy', 'csp', 'report']);
export function publicByName(text) {
  const words = String(text).replace(/([a-z0-9])([A-Z])/g, '$1 $2').toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
  return words.some((w) => PUBLIC_WORDS.has(w));
}
// A group that mixes sign-in and signed-in handlers on purpose (an auth router, a passkeys module).
const AUTH_AREA = /(?:^|[\/._-])(?:auth|authentication|login|session|sessions|passkeys?|webauthn|sso|oauth|saml|oidc|identity)(?:[\/._-]|$)/i;
export function isAuthArea(e) {
  return AUTH_AREA.test(e.file.path) || AUTH_AREA.test(e.path);
}
// Auth evidence strong enough to count a sibling as protected: a wrapper only counts when its name says so.
const STRONG_WRAPPER = /auth|session|user|protect|guard|require|admin|permission|member|workspace|team|org|tenant|account|owner|role/i;
export function strongAuth(e) {
  if (!e.auth) return false;
  if (/^(?:delegated module|proxied upstream|secret token)/.test(e.authVia)) return false;
  const w = e.authVia.match(/^wrapper (\w+)/);
  if (w) return STRONG_WRAPPER.test(w[1]);
  return true;
}

function lineAt(v, index) {
  return v.pos(index).line;
}

/** Functions defined in this file whose body checks auth: `async function requireUser()` used by every handler below it. */
function localAuthHelpers(code) {
  const names = [];
  for (const m of matches(code, /(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(|(?:const|let)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:\([^)]{0,200}\)|[A-Za-z_$][\w$]*)\s*=>/g)) {
    const name = m[1] || m[2];
    if (/^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|handler|default)$/.test(name)) continue;
    const body = code.slice(m.index, m.index + 1500).split(/\n(?:export\s|async\s+function\s|function\s)/)[0];
    if (AUTH_SIGNAL.test(body.replace(/^[^\n{]*/, ''))) names.push(name);
  }
  return names.length ? new RegExp(`(?<![\\w$.])(?:${names.map((n) => escapeRe(n)).join('|')})\\s*\\(`) : null;
}

function nextGroup(f, url) {
  const root = (f.path.match(/^(.*?(?:^|\/))(?:src\/)?(?:app|pages)\//) || ['', ''])[1];
  const segs = url.split('/').filter(Boolean).filter((s) => s !== 'api' && !/^v\d+$/.test(s));
  const first = segs.find((s) => !s.startsWith('['));
  return { group: `${root}::${first || '/'}`, app: root };
}

function nextRouteEntries(ctx, f, out) {
  const v = view(f);
  const code = v?.code;
  if (!code) return;
  const handler = routeHandlerCode(ctx, f, code);
  const full = handler.code;
  const url = routeUrl(f.path);
  const legacy = /pages\/api\/|^api\/|netlify\/functions|supabase\/functions|functions\/(?:src|api)\//.test(f.path);
  let methods = legacy ? null : exportedMethods(code);
  if (legacy) {
    const named = new Set([...code.matchAll(/req(?:uest)?\.method\s*(?:===?|!==?)\s*['"](GET|POST|PUT|PATCH|DELETE)['"]|case\s+['"](GET|POST|PUT|PATCH|DELETE)['"]/g)].map((m) => m[1] || m[2]));
    methods = named.size ? named : new Set(['POST']);
  }
  if (!methods.size) return;
  const wrapper = code.match(/export\s+const\s+(?:GET|POST|PUT|PATCH|DELETE)\s*=\s*([A-Za-z_$][\w$]*)\s*\(/);
  const authWrapper = !!wrapper && /auth|session|user|workspace|admin|protect|secure|guard|require|team|org|tenant|permission|account|partner|member|api|cron|verify|signature|key|token/i.test(wrapper[1]);
  const capability = /\bwhere\s*:\s*\{[^}]{0,200}\b(?:token|oneTimePassword|otp|verificationToken|secret|hashedToken|tokenHash|token_hash|keyHash|key_hash|secretHash)\s*[:,}]/.test(full) || /\$token\b|\[token\]|params\.token\b/.test(f.path + full.slice(0, 2000));
  const local = localAuthHelpers(full);
  const helper = authHelpers(ctx).calls(full) || (!!local && local.test(full));
  const inCode = AUTH_SIGNAL.test(full);
  const edge = f.path.match(/supabase\/functions\/([^/]{1,800})\//);
  const gateway = edge ? !supabaseVerifyJwtDisabled(ctx, edge[1]) : false;
  const mw = middlewareProtects(ctx, url);
  const authVia = handler.delegated ? 'delegated module' : handler.proxy ? 'proxied upstream' : inCode ? 'handler' : authWrapper ? `wrapper ${wrapper[1]}()` : helper ? 'auth helper' : gateway ? 'Supabase gateway (verify_jwt)' : mw.protects ? `middleware (${mw.file})` : capability ? 'secret token in the URL or body' : null;
  const webhook = isWebhookRoute(f, code);
  const { group, app } = nextGroup(f, url);
  const line = (v.code.match(/export\s+(?:async\s+)?function\s+(?:GET|POST|PUT|PATCH|DELETE)|export\s+const\s+(?:GET|POST|PUT|PATCH|DELETE)|export\s+default/) || { index: 0 }).index;
  for (const method of methods) {
    out.push({
      kind: legacy ? 'api-function' : 'route-handler',
      file: f,
      line: lineAt(v, line),
      method,
      path: url,
      group,
      app,
      auth: !!authVia,
      authVia: authVia || 'none',
      role: ROLE_SIGNAL.test(full) || (!!wrapper && /admin|role|permission/i.test(wrapper[1])),
      writes: DB_WRITE.test(full),
      reads: DB_READ.test(full),
      rate: RATE_LIMIT_SIGNAL.test(full),
      webhook,
      wrapped: !!wrapper,
      capability,
      publicByDesign: webhook || SKIP_ROUTE.test(url) || AUTH_ENDPOINT.test(url) || PUBLIC_BY_DESIGN.test(url) || publicByName(url),
    });
  }
}

function serverActionEntries(ctx, f, out) {
  const v = view(f);
  const code = v?.code;
  if (!code) return;
  const local = localAuthHelpers(code);
  const defs = [...matches(code, /export\s+(?:async\s+function\s+(\w+)|const\s+(\w+)\s*=\s*(?:async|\w+\.(?:action|inputSchema|schema|use|metadata)))/g)];
  defs.forEach((m, i) => {
    const name = m[1] || m[2];
    const body = code.slice(m.index, i + 1 < defs.length ? defs[i + 1].index : code.length);
    const authed = AUTH_SIGNAL.test(body) || authHelpers(ctx).calls(body) || (!!local && local.test(body)) || /authActionClient|authenticatedAction|authAction|protectedAction|withUser|actionClient\.use/.test(body);
    out.push({
      kind: 'server-action', file: f, line: lineAt(v, m.index), method: 'POST', path: `${f.path}#${name}`, group: `action::${f.path}`, app: '',
      auth: authed, authVia: authed ? 'action body' : 'none', role: ROLE_SIGNAL.test(body), writes: DB_WRITE.test(body), reads: DB_READ.test(body), rate: RATE_LIMIT_SIGNAL.test(body),
      webhook: false, wrapped: false, capability: false, publicByDesign: publicByName(name),
    });
  });
}

const EXPRESS_AUTH_ARG = /auth|protect|require|verify|ensure|isLoggedIn|loggedIn|jwt|passport|session|guard|clerk|permission|role|admin|authorize|authenticated|bearer|apiKey|api_key/i;

function expressEntries(ctx, f, out) {
  const v = view(f);
  const code = v?.code;
  if (!code) return;
  const routerAuth = /\.use\(\s*(?:['"`][^'"`]{0,200}['"`]\s*,\s*)?[^)]{0,400}?(?:auth|protect|requireUser|requireAuth|verify|jwt|passport\.authenticate|session|clerk|guard|isAuthenticated|ensureLoggedIn)[^)]{0,400}\)/i.test(code);
  const defs = [...matches(code, /\b(?:app|router|server|api|r|routes|\w+Router)\.(get|post|put|patch|delete|all)\(\s*(['"`])([^'"`]{1,300})\2\s*,([^\n]*)/g)];
  const local = localAuthHelpers(code);
  defs.forEach((m, i) => {
    const args = m[4];
    const end = i + 1 < defs.length ? defs[i + 1].index : Math.min(code.length, m.index + 4000);
    const body = code.slice(m.index, end);
    const argAuth = EXPRESS_AUTH_ARG.test(args.split(/\b(?:async\s*)?\(\s*req\b|function\s*\(/)[0]);
    const authed = routerAuth || argAuth || AUTH_SIGNAL.test(body) || (!!local && local.test(body)) || authHelpers(ctx).calls(body);
    const method = m[1].toUpperCase();
    out.push({
      kind: 'express-route', file: f, line: lineAt(v, m.index), method: method === 'ALL' ? 'POST' : method, path: m[3], group: `express::${f.path}`, app: '',
      auth: authed, authVia: routerAuth ? 'router middleware' : argAuth ? 'route middleware' : authed ? 'handler' : 'none',
      role: ROLE_SIGNAL.test(args) || ROLE_SIGNAL.test(body), writes: DB_WRITE.test(body), reads: DB_READ.test(body), rate: RATE_LIMIT_SIGNAL.test(args + body),
      webhook: /webhook/i.test(m[3]), wrapped: false, capability: /:token\b|\/token\//.test(m[3]),
      publicByDesign: /webhook/i.test(m[3]) || SKIP_ROUTE.test(m[3]) || AUTH_ENDPOINT.test(m[3]) || PUBLIC_BY_DESIGN.test(m[3]) || publicByName(m[3]),
    });
  });
}

function trpcEntries(ctx, f, out) {
  const v = view(f);
  const code = v?.code;
  if (!code || !/(?:createTRPCRouter|router|t\.router)\s*\(\s*\{/.test(code) || !/Procedure\b/.test(code)) return;
  for (const m of matches(code, /(?:^|[\s,{])([A-Za-z_$][\w$]*)\s*:\s*([A-Za-z_$][\w$]*Procedure)\b[\s\S]{0,3000}?\.(query|mutation|subscription)\s*\(/g)) {
    const proc = m[2];
    const kind = m[3];
    const authed = !/^public/i.test(proc);
    out.push({
      kind: 'trpc-procedure', file: f, line: lineAt(v, m.index + m[0].indexOf(m[1])), method: kind === 'mutation' ? 'POST' : 'GET', path: `${m[1]} (${proc}.${kind})`, group: `trpc::${f.path}`, app: '',
      auth: authed, authVia: authed ? proc : 'none', role: /admin|staff|super|owner|role|permission/i.test(proc), writes: kind === 'mutation', reads: kind !== 'mutation', rate: RATE_LIMIT_SIGNAL.test(m[0]),
      webhook: false, wrapped: false, capability: false, publicByDesign: publicByName(m[1]),
    });
  }
}

function nestEntries(ctx, f, out) {
  const v = view(f);
  const code = v?.code;
  if (!code || !/@Controller\s*\(/.test(code)) return;
  ctx._nestGlobalGuard ??= ctx.files.some((x) => x.lang === 'js' && !x.isNonProd && /provide\s*:\s*APP_GUARD|useGlobalGuards\s*\(/.test(view(x)?.code || ''));
  const classDecos = code.slice(0, code.search(/export\s+class\s/) === -1 ? 0 : code.search(/export\s+class\s/));
  const classGuard = /@UseGuards\s*\(|@Auth\w*\s*\(|@Authorized\s*\(|@ApiBearerAuth\s*\(\s*\)[\s\S]{0,200}@UseGuards/.test(classDecos);
  const prefix = (classDecos.match(/@Controller\s*\(\s*['"`]([^'"`]*)['"`]/) || [])[1] || '';
  for (const m of matches(code, /((?:\s*@\w+(?:\.\w+)?\s*\([^)]{0,400}\)\s*)+)\s*(?:public\s+|private\s+|protected\s+)?(?:async\s+)?(\w+)\s*\(/g)) {
    const decos = m[1];
    const http = decos.match(/@(Get|Post|Put|Patch|Delete|All)\s*\(\s*(?:['"`]([^'"`]*)['"`])?/);
    if (!http) continue;
    const isPublic = /@(?:Public|SkipAuth|AllowAnonymous|IsPublic|NoAuth)\s*\(/.test(decos);
    const own = /@UseGuards\s*\(|@Auth\w*\s*\(|@Authorized\s*\(|@Roles\s*\(/.test(decos);
    const authed = !isPublic && (own || classGuard || ctx._nestGlobalGuard);
    const method = http[1].toUpperCase() === 'ALL' ? 'POST' : http[1].toUpperCase();
    const path = `/${[prefix, http[2] || ''].filter(Boolean).join('/')}`.replace(/\/+/g, '/');
    const bodyStart = m.index + m[0].length;
    const body = code.slice(bodyStart, bodyStart + 2500).split(/\n\s{2}@\w+\s*\(/)[0];
    out.push({
      kind: 'nest-handler', file: f, line: lineAt(v, m.index + m[0].indexOf(http[0])), method, path, group: `nest::${f.path}`, app: '',
      auth: authed, authVia: isPublic ? 'none (@Public)' : own ? 'method guard' : classGuard ? 'controller guard' : ctx._nestGlobalGuard ? 'global guard' : 'none',
      role: ROLE_SIGNAL.test(decos) || ROLE_SIGNAL.test(classDecos), writes: DB_WRITE.test(body), reads: DB_READ.test(body), rate: RATE_LIMIT_SIGNAL.test(decos + body),
      webhook: /webhook/i.test(path), wrapped: false, capability: false,
      publicByDesign: isPublic || /webhook/i.test(path) || SKIP_ROUTE.test(path) || AUTH_ENDPOINT.test(path) || PUBLIC_BY_DESIGN.test(path) || publicByName(path),
    });
  }
}

const PY_AUTH = /Depends\(\s*\w*(?:current|auth|verify|require|user|token|admin|superuser|login|session|principal)\w*|\bCurrentUser\b|\bcurrent_user\b|login_required|jwt_required|token_required|auth_required|requires_auth|permission_classes|IsAuthenticated|request\.user\.is_authenticated|verify_token|Security\(|get_current_active_superuser|@\w*(?:auth|login)\w*_required/i;

/** How each Python router module is mounted, from every `include_router(<mod>.router, ...)` in the project (one pass). */
function pyMounts(ctx) {
  if (ctx._pyMounts) return ctx._pyMounts;
  const map = new Map();
  for (const x of ctx.files) {
    if (x.lang !== 'py') continue;
    const code = view(x)?.code || '';
    if (!code.includes('include_router')) continue;
    for (const m of code.matchAll(/include_router\(\s*(\w+)\.router\b([^)]{0,300})/g)) {
      const e = map.get(m[1]) || {};
      if (/dependencies\s*=\s*\[[^\]]{0,300}Depends\(\s*\w*(?:current|auth|verify|require|user|token|admin|superuser)/i.test(m[2])) e.auth = true;
      const before = code.slice(Math.max(0, m.index - 200), m.index);
      if (/if\s+[^\n]{0,120}(?:local|debug|dev|development|testing)[^\n]{0,40}:\s*\n\s+[^\n]{0,80}$/i.test(before)) e.devOnly = true;
      map.set(m[1], e);
    }
  }
  ctx._pyMounts = map;
  return map;
}

function pythonEntries(ctx, f, out) {
  const v = view(f);
  const code = v?.code;
  if (!code) return;
  const routerAuth = /APIRouter\s*\([^)]{0,400}dependencies\s*=\s*\[[^\]]{0,300}Depends\(\s*\w*(?:current|auth|verify|require|user|token|admin|superuser)/i.test(code) || /\.before_request\b[\s\S]{0,400}(?:login|auth|current_user|abort\(\s*401)/.test(code);
  const mod = f.base.replace(/\.py$/, '');
  const mounts = pyMounts(ctx).get(mod) || {};
  const includeAuth = !!mounts.auth;
  // A router the app only mounts in local development (`if settings.ENVIRONMENT == "local": include_router(private.router)`).
  const devOnly = !!mounts.devOnly;
  const prefix = (code.match(/\b(?:APIRouter|Blueprint)\s*\([^)]{0,300}?(?:prefix|url_prefix)\s*=\s*["']([^"']*)["']/) || [])[1] || '';
  const defs = [...matches(code, /@(\w+)\.(get|post|put|patch|delete|route|api_route)\(\s*['"]([^'"]{0,300})['"]([^)]{0,600})\)/g)];
  const lines = v.lines;
  defs.forEach((m, i) => {
    const ln = lineAt(v, m.index);
    const end = i + 1 < defs.length ? lineAt(v, defs[i + 1].index) - 1 : Math.min(lines.length, ln + 80);
    const block = lines.slice(ln - 1, end).join('\n');
    let methods = [m[2].toUpperCase()];
    if (m[2] === 'route' || m[2] === 'api_route') {
      const ms = (m[4].match(/methods\s*=\s*\[([^\]]*)\]/) || [])[1];
      methods = ms ? [...ms.matchAll(/['"](\w+)['"]/g)].map((x) => x[1].toUpperCase()) : ['GET'];
    }
    const authed = routerAuth || includeAuth || PY_AUTH.test(block);
    for (const method of methods) {
      out.push({
        kind: 'python-route', file: f, line: ln, method, path: `${prefix}${m[3]}`.replace(/\/{2,}/g, '/') || '/', group: `py::${f.path}`, app: '', devOnly,
        auth: authed, authVia: routerAuth ? 'router dependency' : includeAuth ? 'include_router dependency' : authed ? 'dependency or decorator' : 'none',
        role: ROLE_SIGNAL.test(block) || /superuser|admin|is_staff/i.test(m[4]), writes: PY_WRITE.test(block), reads: PY_READ.test(block), rate: /limiter|ratelimit|rate_limit|throttle/i.test(block),
        webhook: /webhook/i.test(m[3]), wrapped: false, capability: /\{token\}|<token>/.test(m[3]),
        publicByDesign: /webhook|login|signup|register|token|health|password-recovery|reset-password|utils/i.test(m[3]) || PUBLIC_BY_DESIGN.test(m[3]) || publicByName(m[3]),
      });
    }
  });
}

/** Every entry point in the project (cached on ctx). */
export function entryPoints(ctx) {
  if (ctx._entryPoints) return ctx._entryPoints;
  const out = [];
  for (const f of ctx.files) {
    if (f.isBuilt || f.isNonProd) continue;
    try {
      if (f.lang === 'js') {
        if (f.isRoute) nextRouteEntries(ctx, f, out);
        else if (f.isAction) serverActionEntries(ctx, f, out);
        if (f.isExpressLike) expressEntries(ctx, f, out);
        trpcEntries(ctx, f, out);
        nestEntries(ctx, f, out);
      } else if (f.lang === 'py') {
        pythonEntries(ctx, f, out);
        djangoEntries(ctx, f, out);
      } else if (f.lang === 'php') {
        laravelEntries(ctx, f, out);
      } else if (f.ext === '.rb') {
        railsEntries(ctx, f, out);
      } else if (f.ext === '.go') {
        goEntries(ctx, f, out);
      }
    } catch {
      /* one unreadable file never stops the inventory */
    }
  }
  ctx._entryPoints = out;
  return out;
}

export function isMutating(e) {
  return e.method !== 'GET' && e.method !== 'HEAD' && e.method !== 'OPTIONS';
}

export function groupLabel(e) {
  if (/^(?:express|py|trpc|nest|action|laravel|rails|go)::/.test(e.group)) return `\`${e.file.path}\``;
  if (e.group.startsWith('django::')) return `\`${e.group.slice(8)}\``;
  const seg = e.group.split('::')[1];
  return seg === '/' ? 'the API root' : `\`/${seg}\``;
}

export { posix as _posix, ADMINISH };
