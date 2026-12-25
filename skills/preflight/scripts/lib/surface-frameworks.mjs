// Entry points for server frameworks that declare routes apart from their handlers:
// Django (+ Django REST framework), Laravel, Rails and Go (gin, echo, fiber, chi, net/http).
// Each entry has the same shape as the ones in surface.mjs. When the code cannot show whether a handler is
// protected (a base class or middleware defined outside the repo), `authUnknown` is set and the outlier rules skip it.
import { posix } from 'node:path';
import { escapeRe } from './util.mjs';
import { view } from './context.mjs';
import { stripHashComments, stripJsComments } from './util.mjs';

const lineOf = (code, i) => code.slice(0, i).split('\n').length;

/** Index of the closing brace for the `{` at `open` (strings skipped), or -1. */
function closeBrace(code, open) {
  let depth = 0;
  let q = null;
  for (let i = open; i < code.length; i++) {
    const c = code[i];
    if (q) {
      if (c === '\\') i++;
      else if (c === q) q = null;
      continue;
    }
    if (c === '"' || c === "'" || c === '`') q = c;
    else if (c === '{') depth++;
    else if (c === '}' && --depth === 0) return i;
  }
  return -1;
}

const AUTH_WORD = /auth|login|logged|signed_?in|session|jwt|token|bearer|protect|require_?user|current_?user|guard|verify|sanctum|passport|doorkeeper|api_?key/i;
const ROLE_WORD = /admin|role|permission|perm\b|can:|authorize|policy|staff|superuser|rbac|casbin|scope|ability/i;

function entry(base) {
  return { app: '', rate: false, webhook: false, wrapped: false, capability: false, authUnknown: false, reads: false, ...base };
}

// ---------------------------------------------------------------- Django

const DJ_GET_ONLY = /\b(?:ListView|DetailView|TemplateView|RedirectView|ArchiveIndexView|ListAPIView|RetrieveAPIView|ReadOnlyModelViewSet)\b/;
const DJ_FORM = /\b(?:CreateView|UpdateView|DeleteView|FormView|LoginView|PasswordChangeView)\b/;
const DJ_KNOWN_BASE = /^(?:View|TemplateView|RedirectView|ListView|DetailView|CreateView|UpdateView|DeleteView|FormView|ArchiveIndexView|APIView|GenericAPIView|ViewSet|GenericViewSet|ModelViewSet|ReadOnlyModelViewSet|ListAPIView|RetrieveAPIView|CreateAPIView|UpdateAPIView|DestroyAPIView|ListCreateAPIView|RetrieveUpdateAPIView|RetrieveDestroyAPIView|RetrieveUpdateDestroyAPIView|\w*Mixin|object|LoginView|LogoutView|PasswordChangeView|PasswordResetView)$/;
const DJ_AUTH_MIXIN = /\w*(?:LoginRequired|PermissionRequired|AuthRequired|AuthenticationRequired|UserPassesTest|StaffuserRequired|SuperuserRequired|StaffRequired|AdminRequired|Access)Mixin\b|\bLoginRequired\b/;
const DJ_ROLE = /PermissionRequiredMixin|PermissionRequired\w*Mixin|permission_required|staff_member_required|superuser_required|IsAdminUser|DjangoModelPermissions|DjangoObjectPermissions|is_staff|is_superuser|has_perm|user_passes_test|StaffuserRequiredMixin|SuperuserRequiredMixin/;
const DJ_WRITE = /\.(?:save|create|delete|update|bulk_create|bulk_update|get_or_create|update_or_create)\s*\(/;
const DJ_READ = /\.objects\.|\.filter\s*\(|\.get\s*\(|queryset|get_object_or_404|\.all\s*\(/;

function pyIndex(ctx) {
  if (ctx._pyDefs) return ctx._pyDefs;
  const defs = new Map();
  for (const f of ctx.files) {
    if (f.lang !== 'py' || f.isBuilt || f.isNonProd) continue;
    const code = view(f)?.code;
    if (!code) continue;
    for (const m of code.matchAll(/^(class|def|async def)\s+(\w+)\s*(\([^)]*\))?\s*(?:->[^:]+)?:/gm)) {
      const name = m[2];
      if (!defs.has(name)) defs.set(name, []);
      defs.get(name).push({ f, index: m.index, kind: m[1] === 'class' ? 'class' : 'def', bases: (m[3] || '').slice(1, -1) });
    }
  }
  ctx._pyDefs = defs;
  return defs;
}

/** Decorators directly above a definition, and its body (until the next top-level statement). */
function pyBlock(code, index) {
  const before = code.slice(0, index).split('\n');
  const decos = [];
  for (let i = before.length - 2; i >= 0; i--) {
    const l = before[i];
    if (/^\s*@/.test(l) || (decos.length && /^\s+\S/.test(l) && !/^\s*(?:def|class)\b/.test(l))) decos.unshift(l);
    else break;
  }
  const rest = code.slice(index);
  const end = rest.slice(1).search(/\n(?=[^\s#\n])/);
  return { decos: decos.join('\n'), body: end === -1 ? rest : rest.slice(0, end + 1) };
}

function djangoSettings(ctx) {
  if (ctx._djSettings) return ctx._djSettings;
  let drfDefault = null;
  let loginMiddleware = false;
  for (const f of ctx.files) {
    if (f.lang !== 'py' || f.isNonProd || !/settings/.test(f.path)) continue;
    const code = view(f)?.code || '';
    const m = code.match(/['"]DEFAULT_PERMISSION_CLASSES['"]\s*:\s*[[(]([^\])]*)[\])]/);
    if (m) drfDefault = !/AllowAny/.test(m[1]) || /IsAuthenticated|Token|Permission(?!s?\s*$)/.test(m[1].replace(/AllowAny/g, ''));
    if (/LoginRequiredMiddleware/.test(code)) loginMiddleware = true;
  }
  ctx._djSettings = { drfDefault, loginMiddleware };
  return ctx._djSettings;
}

/** Auth of a Django view by name: { auth, role, unknown, methods, writes, reads, file, line }. */
function djangoView(ctx, name, nearDir, wrapper, depth = 0) {
  const defs = pyIndex(ctx).get(name) || [];
  const def = defs.find((d) => posix.dirname(d.f.path).startsWith(nearDir)) || defs[0];
  const st = djangoSettings(ctx);
  const wrapAuth = /login_required|staff_member_required|permission_required|user_passes_test|superuser_required/.test(wrapper || '');
  if (!def) return { auth: wrapAuth || st.loginMiddleware, role: DJ_ROLE.test(wrapper || ''), unknown: !wrapAuth && !st.loginMiddleware, methods: ['GET'], writes: false, reads: false };
  const code = view(def.f).code;
  const { decos, body } = pyBlock(code, def.index);
  const all = `${wrapper || ''}\n${decos}`;
  let auth = wrapAuth || /@(?:login_required|permission_required|staff_member_required|user_passes_test|superuser_required|\w*(?:login|auth)\w*_required)\b|@method_decorator\(\s*(?:login_required|permission_required|staff_member_required)/.test(all) || /request\.user\.is_authenticated|request\.user\.is_anonymous/.test(body);
  let role = DJ_ROLE.test(all) || DJ_ROLE.test(body);
  let unknown = false;
  let methods = ['GET'];
  const isPublic = /@login_not_required|permission_classes\s*=\s*[[(]\s*AllowAny\s*[\])]|@permission_classes\(\s*[[(]\s*AllowAny/.test(all + body);
  if (def.kind === 'def') {
    const api = all.match(/@api_view\(\s*[[(]([^\])]*)[\])]/);
    const req = all.match(/@require_http_methods\(\s*[[(]([^\])]*)[\])]/);
    if (api || req) methods = [...(api || req)[1].matchAll(/['"](\w+)['"]/g)].map((x) => x[1].toUpperCase());
    else if (/@require_POST\b/.test(all)) methods = ['POST'];
    else if (/request\.method\s*==\s*['"]POST['"]/.test(body)) methods = ['GET', 'POST'];
    if (/@permission_classes\(\s*[[(]([^\])]*)[\])]/.test(all) && !/AllowAny/.test(all)) auth = true;
    if (api && st.drfDefault && !/@permission_classes/.test(all)) auth = true;
  } else {
    const bases = def.bases;
    if (DJ_AUTH_MIXIN.test(bases)) auth = true;
    if (/permission_classes\s*=/.test(body) && !isPublic) auth = true;
    const drf = /APIView|ViewSet|GenericAPIView|\w+APIView/.test(bases);
    if (drf && st.drfDefault && !/permission_classes\s*=/.test(body)) auth = true;
    if (/def\s+dispatch\s*\([\s\S]{0,600}?(?:is_authenticated|login|PermissionDenied|raise\s+Http404)/.test(body)) auth = true;
    // Methods from handlers and generic bases.
    const own = [...body.matchAll(/^[^\S\r\n]+def\s+(get|post|put|patch|delete)\s*\(/gm)].map((x) => x[1].toUpperCase());
    const set = new Set(own);
    if (/ModelViewSet\b/.test(bases) && !/ReadOnly/.test(bases)) ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'].forEach((x) => set.add(x));
    if (DJ_GET_ONLY.test(bases)) set.add('GET');
    if (DJ_FORM.test(bases)) ['GET', 'POST'].forEach((x) => set.add(x));
    if (/CreateModelMixin|CreateAPIView|ListCreateAPIView/.test(bases)) set.add('POST');
    if (/UpdateModelMixin|UpdateAPIView|RetrieveUpdate/.test(bases)) ['PUT', 'PATCH'].forEach((x) => set.add(x));
    if (/DestroyModelMixin|DestroyAPIView|RetrieveDestroy|UpdateDestroy/.test(bases)) set.add('DELETE');
    if (/ListModelMixin|RetrieveModelMixin|ListAPIView|RetrieveAPIView/.test(bases)) set.add('GET');
    for (const a of body.matchAll(/@action\([^)]*methods\s*=\s*\[([^\]]*)\]/g)) for (const x of a[1].matchAll(/['"](\w+)['"]/g)) set.add(x[1].toUpperCase());
    methods = set.size ? [...set] : ['GET'];
    // Project base classes carry their own mixins and dispatch checks.
    if (!auth && depth >= 5) unknown = true; // too deep to follow: do not guess
    if (!auth && depth < 5) {
      for (const b of bases.split(',').map((x) => x.trim().split('.').pop().replace(/\[.*$/, '')).filter(Boolean)) {
        if (DJ_KNOWN_BASE.test(b)) continue;
        const inner = pyIndex(ctx).get(b);
        if (!inner) {
          unknown = true;
          continue;
        }
        const r = djangoView(ctx, b, nearDir, '', depth + 1);
        if (r.auth) auth = true;
        if (r.role) role = true;
        if (r.unknown) unknown = true;
      }
    }
  }
  if (st.loginMiddleware && !isPublic) auth = true;
  if (isPublic) auth = false;
  return { auth, role, unknown: !auth && unknown, methods, writes: DJ_WRITE.test(body) || /ModelViewSet|CreateView|UpdateView|DeleteView|CreateAPIView|UpdateAPIView|DestroyAPIView/.test(def.bases || ''), reads: DJ_READ.test(body) || /ListView|DetailView|ViewSet|ListAPIView|RetrieveAPIView/.test(def.bases || ''), file: def.f, line: lineOf(code, def.index), isPublic };
}

function urlsPrefixes(ctx) {
  if (ctx._djPrefixes) return ctx._djPrefixes;
  const map = new Map(); // module path suffix -> prefix
  for (const f of ctx.files) {
    if (f.lang !== 'py' || f.isNonProd || !/urls/.test(f.base)) continue;
    const code = view(f)?.code || '';
    for (const m of code.matchAll(/(?:re_)?path\(\s*r?['"]([^'"]*)['"]\s*,\s*include\(\s*(?:\(\s*)?['"]([\w.]+)['"]/g)) map.set(m[2], m[1].replace(/^\^/, ''));
  }
  ctx._djPrefixes = map;
  return map;
}

function prefixFor(ctx, f) {
  const mod = f.path.replace(/\.py$/, '').replace(/\//g, '.');
  const map = urlsPrefixes(ctx);
  let prefix = '';
  for (const [k, p] of map) if (mod === k || mod.endsWith(`.${k}`)) prefix = p;
  return prefix;
}

export function djangoEntries(ctx, f, out) {
  if (!/(^|\/)urls\.py$/.test(f.path) && !/(^|\/)urls\/[^/]+\.py$/.test(f.path)) return;
  const code = view(f)?.code;
  if (!code || !/\b(?:path|re_path|url)\s*\(|router\.register/.test(code)) return;
  const dir = posix.dirname(f.path).replace(/\/urls$/, '');
  const prefix = prefixFor(ctx, f);
  const add = (route, name, wrapper, idx) => {
    const r = djangoView(ctx, name, dir.split('/').slice(0, -1).join('/') || dir, wrapper);
    const path = `/${prefix}${route}`.replace(/\^|\$|\(\?P<(\w+)>[^)]*\)/g, (m, g) => (g ? `{${g}}` : '')).replace(/\/{2,}/g, '/');
    for (const method of r.methods) {
      out.push(entry({
        kind: 'django-view', file: r.file || f, line: r.line || lineOf(code, idx), method, path, group: `django::${f.path}`,
        auth: r.auth, authVia: r.auth ? (wrapper ? 'decorator in urls.py' : 'decorator, mixin or permission_classes') : r.isPublic ? 'none (AllowAny)' : 'none',
        role: r.role, writes: r.writes && method !== 'GET', reads: r.reads, authUnknown: r.unknown,
        publicByDesign: !!r.isPublic || /login|logout|signup|register|password|reset|verify|confirm|activate|callback|oauth|health|webhook|robots|sitemap|static|media/i.test(route),
      }));
    }
  };
  for (const m of code.matchAll(/\b(?:path|re_path|url)\(\s*r?['"]([^'"]*)['"]\s*,\s*([^\n]*)/g)) {
    const arg = m[2];
    if (/^\s*include\(|admin\.site\.urls|TemplateView\.as_view\(\s*template_name|RedirectView/.test(arg)) continue;
    const wrap = arg.match(/^\s*([\w.]+)\(\s*([\w.]+?)(?:\.as_view\([^)]*\))?\s*[,)]/);
    const cls = arg.match(/^\s*([\w.]+)\.as_view\(/);
    const fn = arg.match(/^\s*([\w.]+)\s*[,)]/);
    if (cls) add(m[1], cls[1].split('.').pop(), '', m.index);
    else if (wrap && /required|test|csrf|cache|never_cache|require_/.test(wrap[1])) add(m[1], wrap[2].split('.').pop(), wrap[1], m.index);
    else if (fn) add(m[1], fn[1].split('.').pop(), '', m.index);
  }
  for (const m of code.matchAll(/\.register\(\s*r?['"]([^'"]*)['"]\s*,\s*([\w.]+)/g)) add(`${m[1]}/`, m[2].split('.').pop(), '', m.index);
}

export function djangoModels(ctx, add) {
  for (const f of ctx.files) {
    if (f.lang !== 'py' || f.isNonProd) continue;
    const code = view(f)?.code || '';
    for (const m of code.matchAll(/^class\s+(\w+)\s*\(([^)]*models\.Model[^)]*)\)\s*:([\s\S]*?)(?=^\S|$(?![\s\S]))/gm)) add(m[1], f, m[3]);
  }
}

// ---------------------------------------------------------------- Laravel

const LARAVEL_RESOURCE = [['index', 'GET', ''], ['store', 'POST', ''], ['show', 'GET', '/{id}'], ['update', 'PUT', '/{id}'], ['destroy', 'DELETE', '/{id}'], ['create', 'GET', '/create'], ['edit', 'GET', '/{id}/edit']];

function laravelController(ctx, name) {
  ctx._laravelCtrl ??= new Map();
  if (ctx._laravelCtrl.has(name)) return ctx._laravelCtrl.get(name);
  const f = ctx.files.find((x) => x.lang === 'php' && x.base === `${name}.php` && !x.isNonProd);
  const code = f ? view(f)?.code || '' : '';
  const ctor = code.match(/function\s+__construct\s*\([^)]*\)\s*\{([\s\S]*?)\n\s{4}\}/);
  const mw = [...(ctor ? ctor[1] : '').matchAll(/->middleware\(\s*([^)]*)\)([^;]*)/g)].map((m) => ({ names: m[1], rest: m[2] }));
  const staticMw = (code.match(/static\s+function\s+middleware\s*\(\s*\)[^{]*\{([\s\S]*?)\n\s{4}\}/) || [])[1] || '';
  const r = { f, code, mw, staticMw };
  ctx._laravelCtrl.set(name, r);
  return r;
}

function laravelMethodBody(code, method) {
  const m = code.match(new RegExp(String.raw`function\s+${method}\s*\([^)]*\)[^{]*\{`));
  if (!m) return '';
  const end = closeBrace(code, m.index + m[0].length - 1);
  return code.slice(m.index, end === -1 ? m.index + 3000 : end);
}

const chainMw = (chain) => [...chain.matchAll(/middleware\(\s*([^)]*)\)|['"]middleware['"]\s*=>\s*(\[[^\]]*\]|['"][^'"]*['"])/g)].map((x) => x[1] || x[2]).join(' ');
const chainPrefix = (chain) => (chain.match(/prefix\(\s*['"]([^'"]*)['"]|['"]prefix['"]\s*=>\s*['"]([^'"]*)['"]/) || []).slice(1).find(Boolean) || '';

/** Route groups with a closure body: Route::middleware(...)->prefix(...)->group(function () { ... }) and Route::group([...], function () { ... }). */
function laravelGroups(code) {
  const groups = [];
  for (const m of code.matchAll(/Route::((?:[a-z]+\([^;{]*?\)\s*->\s*)*)group\(\s*(\[[^\]]*\]\s*,\s*)?(?:static\s+)?function\s*\([^)]*\)\s*(?::\s*\w+\s*)?\{/gi)) {
    const open = m.index + m[0].length - 1;
    const close = closeBrace(code, open);
    const chain = `${m[1] || ''} ${m[2] || ''}`;
    groups.push({ start: open, end: close === -1 ? code.length : close, mw: chainMw(chain), prefix: chainPrefix(chain) });
  }
  return groups;
}

/**
 * How each route file is mounted: `require base_path('routes/x.php')` or `require __DIR__.'/x.php'` inside a group,
 * `Route::middleware([...])->group(base_path('routes/x.php'))`, with middleware group names (`api`, `web`) expanded
 * from app/Http/Kernel.php and bootstrap/app.php so `ApiAuthenticate` in the api group counts as auth.
 */
function laravelMounts(ctx) {
  if (ctx._laravelMounts) return ctx._laravelMounts;
  const mounts = new Map();
  const groupsByName = new Map();
  const php = ctx.files.filter((x) => x.lang === 'php' && !x.isNonProd && !/(^|\/)vendor\//.test(x.path));
  for (const x of php) {
    const code = view(x)?.code || '';
    const kernel = code.match(/\$middlewareGroups\s*=\s*\[([\s\S]*?)\n\s{4}\];/);
    if (kernel) for (const g of kernel[1].matchAll(/['"](\w+)['"]\s*=>\s*\[([\s\S]*?)\]/g)) groupsByName.set(g[1], `${groupsByName.get(g[1]) || ''} ${g[2]}`);
    for (const g of code.matchAll(/\$middleware->(api|web)\(\s*(?:append|prepend)\s*:\s*\[([\s\S]*?)\]/g)) groupsByName.set(g[1], `${groupsByName.get(g[1]) || ''} ${g[2]}`);
    for (const g of code.matchAll(/appendToGroup\(\s*['"](\w+)['"]\s*,\s*\[([\s\S]*?)\]/g)) groupsByName.set(g[1], `${groupsByName.get(g[1]) || ''} ${g[2]}`);
    if (!/routes\/|__DIR__/.test(code)) continue;
    const groups = laravelGroups(code);
    for (const m of code.matchAll(/require(?:_once)?\s*\(?\s*(?:__DIR__\s*\.\s*['"]\/([\w.\/-]+\.php)['"]|base_path\(\s*['"]routes\/([\w.\/-]+\.php)['"]\s*\))/g)) {
      const inG = groups.filter((g) => m.index > g.start && m.index < g.end);
      mounts.set(posix.basename(m[1] || m[2]), { mw: inG.map((g) => g.mw).join(' '), prefix: inG.map((g) => g.prefix).filter(Boolean).join('/'), from: x.path });
    }
    for (const m of code.matchAll(/Route::((?:[a-z]+\([^;{]*?\)\s*->\s*)*)group\(\s*base_path\(\s*['"]routes\/([\w.\/-]+\.php)['"]\s*\)/gi)) {
      mounts.set(posix.basename(m[2]), { mw: chainMw(m[1] || ''), prefix: chainPrefix(m[1] || ''), from: x.path });
    }
  }
  // Expand group names inside each mount's middleware list.
  for (const mount of mounts.values()) {
    for (const [name, classes] of groupsByName) if (new RegExp(`['"]${escapeRe(name)}['"]`).test(mount.mw)) mount.mw += ` ${classes}`;
  }
  ctx._laravelMounts = { mounts, groupsByName };
  return ctx._laravelMounts;
}

export function laravelEntries(ctx, f, out) {
  if (!/(^|\/)routes\/[^/]+\.php$/.test(f.path)) return;
  const code = view(f)?.code;
  if (!code || !/Route::/.test(code)) return;
  const groups = laravelGroups(code);
  const { mounts, groupsByName } = laravelMounts(ctx);
  const mount = mounts.get(f.base) || null;
  // Laravel 11 mounts routes/api.php under the "api" group and the /api prefix unless told otherwise.
  const apiFile = f.base === 'api.php';
  const mountMw = mount ? mount.mw : apiFile ? `'api' ${groupsByName.get('api') || ''}` : '';
  const mountPrefix = mount ? mount.prefix : apiFile ? 'api' : '';
  for (const m of code.matchAll(/Route::(get|post|put|patch|delete|any|match|resource|apiResource)\(\s*(?:\[[^\]]*\]\s*,\s*)?['"]([^'"]*)['"]\s*,\s*([^;]*?)\)\s*((?:->\s*\w+\([^;]*?\)\s*)*);/gs)) {
    const verb = m[1].toLowerCase();
    const inGroups = groups.filter((g) => m.index > g.start && m.index < g.end);
    const mw = `${mountMw} ${inGroups.map((g) => g.mw).join(' ')} ${(m[4].match(/middleware\(([^)]*)\)/g) || []).join(' ')}`;
    const without = (m[4].match(/withoutMiddleware\(([^)]*)\)/) || [])[1] || '';
    const prefix = inGroups.map((g) => g.prefix).filter(Boolean).join('/');
    const target = m[3];
    const ctrl = (target.match(/(\w+)::class(?:\s*,\s*['"](\w+)['"])?/) || target.match(/['"](\w+)@(\w+)['"]/) || []);
    const list = verb === 'resource' || verb === 'apiresource'
      ? LARAVEL_RESOURCE.filter(([a]) => verb === 'resource' || !['create', 'edit'].includes(a)).map(([a, meth, suffix]) => ({ action: a, method: meth, path: `${m[2]}${suffix}` }))
      : (verb === 'match' ? [...(m[0].match(/match\(\s*\[([^\]]*)\]/)?.[1] || "'GET'").matchAll(/['"](\w+)['"]/g)].map((x) => x[1].toUpperCase()) : [verb === 'any' ? 'POST' : verb.toUpperCase()]).map((meth) => ({ action: ctrl[2] || '__invoke', method: meth, path: m[2] }));
    const c = ctrl[1] ? laravelController(ctx, ctrl[1]) : null;
    for (const r of list) {
      const ctorAuth = c && c.mw.some((x) => AUTH_WORD.test(x.names) && !(new RegExp(`except\\([^)]*['"]${r.action}['"]`).test(x.rest)) && (!/->only\(/.test(x.rest) || new RegExp(`only\\([^)]*['"]${r.action}['"]`).test(x.rest)));
      const staticAuth = c && AUTH_WORD.test(c.staticMw) && !new RegExp(`except:\\s*\\[[^\\]]*['"]${r.action}['"]`).test(c.staticMw);
      // A role or permission middleware (`administrator`, `can:manage`, `role:admin`) can only pass for a signed-in user.
      const roleMw = ROLE_WORD.test(mw.replace(/['"]?throttle[^'",)]*['"]?/g, ''));
      const auth = (AUTH_WORD.test(mw) && !AUTH_WORD.test(without)) || roleMw || !!ctorAuth || !!staticAuth;
      const body = c ? laravelMethodBody(c.code, r.action) : '';
      const path = `/${[mountPrefix, prefix, r.path].filter(Boolean).join('/')}`.replace(/\/{2,}/g, '/');
      out.push(entry({
        kind: 'laravel-route', file: f, line: lineOf(code, m.index), method: r.method, path, group: `laravel::${f.path}`,
        auth, authVia: auth ? (AUTH_WORD.test(mw) ? `route middleware (${(mw.match(/['"]([^'"]*(?:auth|sanctum|verified)[^'"]*)['"]/i) || [, 'auth'])[1]})` : 'controller middleware') : 'none',
        role: ROLE_WORD.test(mw) || /->authorize\(|Gate::|->can\(|->cannot\(|abort_unless\(|abort_if\(/.test(body) || (c && c.mw.some((x) => ROLE_WORD.test(x.names))),
        writes: r.method !== 'GET' && (!body || /->save\(|::create\(|->update\(|->delete\(|::destroy\(|->insert\(|->sync\(|->attach\(/.test(body)),
        reads: /::find|::where|->get\(|::all\(|->first\(|->paginate\(/.test(body),
        rate: /throttle/.test(mw),
        publicByDesign: /guest/.test(mw) || /login|logout|register|password|forgot|reset|verify|webhook|callback|oauth|health|status|robots|sitemap|manifest|favicon|unsubscribe|share|public|invit|sso|saml|mfa|two-factor|2fa|otp|\.well-known|^(?:api\/)?me(?:\/|$)|(?:^|\/)s\/\{/i.test(r.path),
      }));
    }
  }
}

export function laravelModels(ctx, add) {
  for (const f of ctx.files) {
    if (f.lang !== 'php' || f.isNonProd) continue;
    const code = view(f)?.code || '';
    for (const m of code.matchAll(/Schema::create\(\s*['"](\w+)['"]\s*,\s*function[^{]*\{([\s\S]*?)\n\s*\}\s*\);/g)) add(m[1], f, m[2].replace(/foreignId(?:For)?\(\s*['"]?(\w+)/g, ' $1 ').replace(/->foreignIdFor\((\w+)::class/g, ' $1_id '));
  }
}

// ---------------------------------------------------------------- Rails

const RAILS_REST = { index: 'GET', show: 'GET', new: 'GET', edit: 'GET', create: 'POST', update: 'PATCH', destroy: 'DELETE' };
const RAILS_AUTH_CB = /authenticate|require_login|require_user|require_signed_in|logged_in|signed_in|ensure_\w*user|ensure_\w*login|doorkeeper_authorize|verify_\w*token|authorize_request|require_auth/i;
const RAILS_ROLE_CB = /admin|authorize|require_role|check_permission|ensure_\w*(?:admin|owner|staff)|require_\w*(?:admin|owner|staff)|verify_authorized|load_and_authorize_resource/i;

function rubyCode(f) {
  const raw = view(f)?.raw;
  return raw == null ? null : stripHashComments(raw.replace(/#\{/g, '%{'));
}

function railsControllers(ctx) {
  if (ctx._rails) return ctx._rails;
  const map = new Map();
  for (const f of ctx.files) {
    if (f.ext !== '.rb' || f.isNonProd || !/(^|\/)app\/controllers\//.test(f.path)) continue;
    const code = rubyCode(f);
    const m = code && code.match(/^[^\S\r\n]*class\s+([\w:]+)\s*<\s*([\w:]+)/m);
    if (!m) continue;
    const callbacks = [...code.matchAll(/^[^\S\r\n]*(before_action|prepend_before_action|skip_before_action|before_filter|skip_before_filter)\s+([^\n]*)/gm)].map((x) => ({ skip: /skip/.test(x[1]), text: x[2] }));
    map.set(m[1], { f, code, parent: m[2], callbacks, name: m[1] });
  }
  ctx._rails = map;
  return map;
}

function railsApplies(cb, action) {
  const only = cb.text.match(/only:\s*(\[[^\]]*\]|:\w+|%i\[[^\]]*\])/);
  const except = cb.text.match(/except:\s*(\[[^\]]*\]|:\w+|%i\[[^\]]*\])/);
  const has = (s) => new RegExp(`(?:^|[\\s,:\\[])${action}(?:[\\s,\\]]|$)`).test(s);
  if (only) return has(only[1]);
  if (except) return !has(except[1]);
  return true;
}

function railsCheck(ctx, ctrl, action, re, depth = 0) {
  let on = false;
  const parent = railsControllers(ctx).get(ctrl.parent) || railsControllers(ctx).get(ctrl.parent.split('::').pop());
  if (parent && depth < 5) on = railsCheck(ctx, parent, action, re, depth + 1).on;
  for (const cb of ctrl.callbacks) {
    if (!re.test(cb.text.split(',')[0])) continue;
    if (!railsApplies(cb, action)) continue;
    on = !cb.skip;
  }
  const unknown = !parent && !/^(?:ActionController::(?:Base|API)|ApplicationController)$/.test(ctrl.parent);
  return { on, unknown };
}

export function railsEntries(ctx, f, out) {
  if (f.ext !== '.rb' || !/(^|\/)app\/controllers\/.+_controller\.rb$/.test(f.path)) return;
  const ctrl = [...railsControllers(ctx).values()].find((c) => c.f === f);
  if (!ctrl) return;
  const code = ctrl.code;
  const publicPart = code.split(/^[^\S\r\n]*(?:private|protected)\s*$/m)[0];
  const routes = ctx._railsRoutes ??= ctx.files.filter((x) => /(^|\/)config\/routes\.rb$/.test(x.path)).map((x) => rubyCode(x) || '').join('\n');
  const base = `/${ctrl.name.replace(/Controller$/, '').split('::').map((s) => s.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase()).join('/')}`;
  for (const m of publicPart.matchAll(/^\s{2,4}def\s+([a-z_]\w*[!?]?)/gm)) {
    const action = m[1];
    const declared = routes.match(new RegExp(`\\b(get|post|put|patch|delete)\\s+[:'"]${action}\\b`));
    const method = RAILS_REST[action] || (declared ? declared[1].toUpperCase() : 'POST');
    const a = railsCheck(ctx, ctrl, action, RAILS_AUTH_CB);
    const r = railsCheck(ctx, ctrl, action, RAILS_ROLE_CB);
    const bodyStart = m.index + m[0].length;
    const body = publicPart.slice(bodyStart, bodyStart + 2000).split(/^\s{2,4}def\s/m)[0];
    out.push(entry({
      kind: 'rails-action', file: f, line: lineOf(code, m.index), method, path: RAILS_REST[action] ? `${base}${['show', 'update', 'destroy'].includes(action) ? '/:id' : action === 'edit' ? '/:id/edit' : action === 'new' ? '/new' : ''}` : `${base}/${action}`, group: `rails::${f.path}`,
      auth: a.on || /current_user|authenticate_or_request_with_http/.test(body.slice(0, 300)) && /redirect_to|head\s+:unauthorized|render[^\n]*status:\s*:?(?:401|unauthorized)/.test(body.slice(0, 400)),
      authVia: a.on ? 'before_action' : 'none',
      role: r.on || /\bauthorize\s+[@:\w]|policy_scope|can\?\(|cannot\?\(/.test(body), writes: method !== 'GET' && /\.(?:save|create|update|destroy|delete|update_attribute|update_column|insert)\b/.test(body), reads: /\.(?:find|find_by|where|all|first|last)\b/.test(body),
      authUnknown: !a.on && a.unknown,
      publicByDesign: /session|login|logout|signup|register|password|confirmation|unlock|omniauth|callback|webhook|health|status|sitemap|robots|unsubscribe|public|share|invitation/i.test(`${ctrl.name} ${action}`) || /Devise::|Doorkeeper::/.test(ctrl.parent),
    }));
  }
}

export function railsModels(ctx, add) {
  for (const f of ctx.files) {
    if (!/(^|\/)db\/schema\.rb$/.test(f.path)) continue;
    const code = view(f)?.raw || '';
    for (const m of code.matchAll(/create_table\s+"(\w+)"[^\n]*\n([\s\S]*?)\n\s*end/g)) add(m[1], f, m[2]);
  }
}

// ---------------------------------------------------------------- Go

const GO_NON_AUTH = /logger|logging|cors|recover|gzip|compress|requestid|request_id|timeout|ratelimit|rate_limit|static|metrics|prometheus|otel|trace/i;
const goAuth = (s) => s.split(/[,()\s]+/).some((t) => t && AUTH_WORD.test(t) && !GO_NON_AUTH.test(t));

export function goEntries(ctx, f, out) {
  if (f.ext !== '.go' || /_test\.go$/.test(f.path)) return;
  const raw = view(f)?.raw;
  if (!raw || !/\.(?:GET|POST|PUT|PATCH|DELETE|Get|Post|Put|Patch|Delete|HandleFunc|Handle)\s*\(/.test(raw)) return;
  const code = stripJsComments(raw);
  // Router groups and their middleware (gin, echo, fiber): v1 := r.Group("/api", AuthRequired()); v1.Use(Auth())
  const vars = new Map();
  for (const m of code.matchAll(/(\w+)\s*:?=\s*(\w+)\.Group\(\s*"([^"]*)"\s*(?:,([^\n)]*(?:\([^)]*\))?[^\n)]*))?\)/g)) vars.set(m[1], { parent: m[2], prefix: m[3], mw: m[4] || '' });
  for (const m of code.matchAll(/(\w+)\.Use\(([^\n]*)\)/g)) {
    const v = vars.get(m[1]) || { parent: null, prefix: '', mw: '' };
    v.mw += ` ${m[2]}`;
    vars.set(m[1], v);
  }
  const chain = (name, depth = 0) => {
    const v = vars.get(name);
    if (!v || depth > 6) return { prefix: '', mw: '' };
    const up = v.parent && v.parent !== name ? chain(v.parent, depth + 1) : { prefix: '', mw: '' };
    return { prefix: up.prefix + v.prefix, mw: `${up.mw} ${v.mw}` };
  };
  // chi closures: r.Route("/x", func(r chi.Router) { r.Use(auth) ... }) and r.Group(func(r chi.Router) { ... })
  const scopes = [];
  for (const m of code.matchAll(/\.(Route|Group)\(\s*(?:"([^"]*)"\s*,\s*)?func\s*\(\s*\w+\s+\w+\.Router\s*\)\s*\{/g)) {
    const open = m.index + m[0].length - 1;
    const close = closeBrace(code, open);
    const inner = code.slice(open, close === -1 ? code.length : close);
    scopes.push({ start: open, end: close === -1 ? code.length : close, prefix: m[2] || '', mw: (inner.match(/\.Use\(([^\n]*)\)/g) || []).join(' ') });
  }
  for (const m of code.matchAll(/(\w+)(?:\.With\(([^\n]*?)\))?\.(GET|POST|PUT|PATCH|DELETE|Any|Get|Post|Put|Patch|Delete|HandleFunc|Handle|Method)\(\s*(?:"(\w+)"\s*,\s*)?"([^"]+)"\s*,([^\n]*)/g)) {
    let method = (m[3] === 'Method' ? m[4] : m[3]).toUpperCase();
    let path = m[5];
    const pat = path.match(/^(GET|POST|PUT|PATCH|DELETE)\s+(\S+)/);
    if (pat) [, method, path] = pat;
    if (method === 'HANDLEFUNC' || method === 'HANDLE' || method === 'ANY') method = 'POST';
    const c = chain(m[1]);
    const inScopes = scopes.filter((s) => m.index > s.start && m.index < s.end);
    const scopeMw = inScopes.map((s) => s.mw).join(' ');
    const routerUse = vars.get(m[1]) ? '' : (code.match(new RegExp(String.raw`\b${m[1]}\.Use\(([^\n]*)\)`)) || [])[1] || '';
    const mw = `${c.mw} ${scopeMw} ${m[2] || ''} ${routerUse} ${m[6]}`;
    const auth = goAuth(mw);
    out.push(entry({
      kind: 'go-route', file: f, line: lineOf(code, m.index), method, path: `${c.prefix}${inScopes.map((s) => s.prefix).join('')}${path}`.replace(/\/{2,}/g, '/'), group: `go::${f.path}`,
      auth, authVia: auth ? 'middleware' : 'none', role: ROLE_WORD.test(mw.replace(/\bscope\b/g, '')), writes: method !== 'GET', reads: false,
      rate: /rate|limit|throttle/i.test(mw),
      publicByDesign: /login|logout|signup|register|password|reset|verify|webhook|callback|oauth|health|ready|live|ping|metrics|status|static|public|swagger|docs/i.test(path),
    }));
  }
}
