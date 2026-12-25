// Project context: stack detection, dependency versions, file classification.
import { existsSync, readFileSync } from 'node:fs';
import { join, dirname, posix } from 'node:path';
import { readContent } from './walk.mjs';
import { stripJsComments, stripHashComments, stripSqlComments, lineIndex, posAt, rangeFloor } from './util.mjs';

const STACK_PACKAGES = [
  ['next', 'Next.js'], ['nuxt', 'Nuxt'], ['@sveltejs/kit', 'SvelteKit'], ['astro', 'Astro'],
  ['@remix-run/node', 'Remix'], ['@react-router/node', 'React Router'], ['@angular/core', 'Angular'],
  ['vite', 'Vite'], ['react-scripts', 'Create React App'], ['expo', 'Expo'], ['react-native', 'React Native'],
  ['electron', 'Electron'], ['express', 'Express'], ['fastify', 'Fastify'], ['hono', 'Hono'],
  ['koa', 'Koa'], ['@nestjs/core', 'NestJS'], ['@supabase/supabase-js', 'Supabase'],
  ['firebase', 'Firebase'], ['firebase-admin', 'Firebase Admin'], ['stripe', 'Stripe'],
  ['@lemonsqueezy/lemonsqueezy.js', 'Lemon Squeezy'], ['razorpay', 'Razorpay'], ['@paypal/checkout-server-sdk', 'PayPal'],
  ['openai', 'OpenAI'], ['@anthropic-ai/sdk', 'Anthropic'], ['ai', 'Vercel AI SDK'], ['@google/generative-ai', 'Gemini'],
  ['@google/genai', 'Gemini'], ['langchain', 'LangChain'], ['@prisma/client', 'Prisma'], ['drizzle-orm', 'Drizzle'],
  ['mongoose', 'Mongoose'], ['mongodb', 'MongoDB'], ['next-auth', 'Auth.js'], ['@auth/core', 'Auth.js'],
  ['@clerk/nextjs', 'Clerk'], ['@clerk/clerk-react', 'Clerk'], ['better-auth', 'Better Auth'], ['lucia', 'Lucia'],
  ['@kinde-oss/kinde-auth-nextjs', 'Kinde'], ['convex', 'Convex'], ['@trpc/server', 'tRPC'], ['graphql', 'GraphQL'],
];

const CLIENT_DIRECTIVE = /^(?:\s|\/\/[^\n]*\n|\/\*[^*]*\*+(?:[^/*][^*]*\*+)*\/)*['"]use client['"]/;
const SERVER_DIRECTIVE = /^(?:\s|\/\/[^\n]*\n|\/\*[^*]*\*+(?:[^/*][^*]*\*+)*\/)*['"]use server['"]/;

export function buildContext(root, files, gitState, options) {
  const ctx = {
    root,
    options,
    git: gitState,
    files,
    fileMap: new Map(files.map((f) => [f.path, f])),
    packages: [],
    deps: new Map(),
    python: new Set(),
    stack: [],
    has: {},
    lockfiles: [],
    findings: [],
  };

  // ---- package.json files (monorepo aware) ----
  for (const f of files) {
    if (f.base !== 'package.json') continue;
    const txt = readContent(f);
    if (!txt) continue;
    let json;
    try {
      json = JSON.parse(txt);
    } catch {
      continue;
    }
    const dir = posix.dirname(f.path) === '.' ? '' : posix.dirname(f.path);
    ctx.packages.push({ dir, path: f.path, json });
    for (const [field, dev] of [['dependencies', false], ['devDependencies', true], ['optionalDependencies', false], ['peerDependencies', false]]) {
      for (const [name, range] of Object.entries(json[field] || {})) {
        if (!ctx.deps.has(name)) ctx.deps.set(name, { name, range, dev, pkgPath: f.path, field });
        else if (!dev) ctx.deps.get(name).dev = false;
      }
    }
  }
  for (const f of files) if (f.isLockfile) ctx.lockfiles.push(f);

  // ---- Python ----
  ctx.pythonSources = new Map();
  const addPy = (name, f) => {
    const n = name.toLowerCase().replace(/_/g, '-');
    ctx.python.add(n);
    if (!ctx.pythonSources.has(n)) ctx.pythonSources.set(n, f.path);
  };
  for (const f of files) {
    const txt = /^requirements.*\.(txt|in)$/.test(f.base) || f.base === 'pyproject.toml' || f.base === 'Pipfile' ? readContent(f) || '' : null;
    if (txt == null) continue;
    if (f.base.startsWith('requirements')) {
      for (const line of txt.split('\n')) {
        const m = line.trim().match(/^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*(?:[<>=!~;@ ]|$)/);
        if (m && !line.trim().startsWith('-')) addPy(m[1], f);
      }
    } else if (f.base === 'pyproject.toml') {
      // `dependencies = [ ... ]` across lines (entries may hold extras like "fastapi[standard]>=0.1", so the list ends
      // at a `]` on its own line), or on one line.
      for (const arr of txt.matchAll(/^[^\S\r\n]*(?:dependencies|requires|dev-dependencies|[\w-]+)\s*=\s*\[\s*\n([\s\S]*?)^[^\S\r\n]*\]/gm)) {
        if (!/^\s*(?:dependencies|requires|dev-dependencies)\s*=/.test(arr[0]) && !/\[(?:project\.optional-dependencies|dependency-groups|tool\.uv)\][^[]*$/.test(txt.slice(0, arr.index))) continue;
        for (const m of arr[1].matchAll(/^[^\S\r\n]*["']([A-Za-z0-9][A-Za-z0-9._-]*)/gm)) addPy(m[1], f);
      }
      for (const arr of txt.matchAll(/^[^\S\r\n]*(?:dependencies|requires)\s*=\s*\[([^\n]*)\]\s*$/gm)) {
        for (const m of arr[1].matchAll(/["']([A-Za-z0-9][A-Za-z0-9._-]*)/g)) addPy(m[1], f);
      }
      for (const sec of txt.matchAll(/^\[tool\.poetry\.(?:dev-)?dependencies\]\s*\n([\s\S]*?)(?=^\[|$(?![\s\S]))/gm)) {
        for (const m of sec[1].matchAll(/^([A-Za-z0-9][A-Za-z0-9._-]*)\s*=/gm)) if (m[1].toLowerCase() !== 'python') addPy(m[1], f);
      }
    } else if (f.base === 'Pipfile') {
      for (const sec of txt.matchAll(/^\[(?:packages|dev-packages)\]\s*\n([\s\S]*?)(?=^\[|$(?![\s\S]))/gm)) {
        for (const m of sec[1].matchAll(/^["']?([A-Za-z0-9][A-Za-z0-9._-]*)["']?\s*=/gm)) addPy(m[1], f);
      }
    }
  }

  // ---- stack ----
  const seen = new Set();
  for (const [pkg, label] of STACK_PACKAGES) {
    if (ctx.deps.has(pkg) && !seen.has(label)) {
      seen.add(label);
      const v = lockedVersions(ctx, pkg)[0] || rangeFloor(ctx.deps.get(pkg).range);
      ctx.stack.push(['Next.js', 'Supabase', 'Stripe'].includes(label) && v ? `${label} ${v}` : label);
    }
  }
  for (const [py, label] of [['django', 'Django'], ['flask', 'Flask'], ['fastapi', 'FastAPI']]) {
    if (ctx.python.has(py)) ctx.stack.push(label);
  }
  const hasSupabaseDir = files.some((f) => /^(.*\/)?supabase\/(config\.toml|migrations\/)/.test(f.path));
  if (hasSupabaseDir && !seen.has('Supabase')) ctx.stack.push('Supabase');
  if (files.some((f) => f.ext === '.php') && !ctx.stack.includes('PHP')) ctx.stack.push('PHP');

  ctx.has = {
    next: ctx.deps.has('next'),
    supabase: ctx.deps.has('@supabase/supabase-js') || ctx.deps.has('@supabase/ssr') || hasSupabaseDir,
    firebase: ctx.deps.has('firebase') || ctx.deps.has('firebase-admin') || files.some((f) => ['firestore.rules', 'firebase.json'].includes(f.base)),
    stripe: ctx.deps.has('stripe'),
    spa: (ctx.deps.has('vite') || ctx.deps.has('react-scripts')) && !['next', 'nuxt', '@sveltejs/kit', 'astro', '@remix-run/node', '@react-router/node', 'express', 'fastify', 'hono'].some((d) => ctx.deps.has(d)),
    mobile: ctx.deps.has('expo') || ctx.deps.has('react-native'),
    express: ctx.deps.has('express'),
    python: ctx.python.size > 0,
  };

  // ---- per-package app kind (monorepos mix SPAs, servers and libraries) ----
  const SERVER_DEPS = ['next', 'nuxt', '@sveltejs/kit', 'astro', '@remix-run/node', '@react-router/node', 'express', 'fastify', 'hono', 'koa', '@nestjs/core', '@hapi/hapi', 'h3', 'elysia', '@trpc/server', 'firebase-admin', 'firebase-functions', '@aws-sdk/client-s3', 'pg', 'mongoose', '@prisma/client', 'drizzle-orm', 'typeorm', 'sequelize', 'bullmq', 'ioredis', 'nodemailer'];
  const pkgKinds = ctx.packages
    .map((p) => {
      const deps = new Set([...Object.keys(p.json.dependencies || {}), ...Object.keys(p.json.devDependencies || {}), ...Object.keys(p.json.peerDependencies || {})]);
      const server = SERVER_DEPS.some((d) => deps.has(d)) || !!p.json.bin;
      return {
        dir: p.dir,
        spa: (deps.has('vite') || deps.has('react-scripts')) && !server,
        mobile: (deps.has('expo') || deps.has('react-native')) && !server,
      };
    })
    .sort((a, b) => b.dir.length - a.dir.length);
  const kindOf = (path) => pkgKinds.find((k) => k.dir === '' || path === k.dir || path.startsWith(k.dir + '/')) || null;

  // ---- classify JS files ----
  for (const f of files) {
    f.isClient = false;
    f.isServer = false;
    f.isRoute = false;
    f.isAction = false;
    if (f.lang !== 'js' || f.isBuilt) continue;
    const src = readContent(f) || '';
    const head = src.slice(0, 600);
    const p = f.path;
    if (CLIENT_DIRECTIVE.test(head)) f.isClient = true;
    if (SERVER_DIRECTIVE.test(head)) {
      f.isServer = true;
      f.isAction = true;
    }
    if (/(^|\/)app\/(.*\/)?route\.[cm]?[jt]sx?$/.test(p)) f.isRoute = f.isServer = true;
    if (/(^|\/)pages\/api\//.test(p)) f.isRoute = f.isServer = true;
    if (/(^|\/)(netlify\/functions|supabase\/functions|functions\/src|functions\/api)\//.test(p)) f.isRoute = f.isServer = true;
    if (/^(api)\/[^/]+\.[cm]?[jt]s$/.test(p) || /^api\/.+\.[cm]?[jt]s$/.test(p)) f.isRoute = f.isServer = true;
    if (/(^|\/)(middleware|proxy|instrumentation)\.[cm]?[jt]s$/.test(p)) f.isServer = true;
    if (/(^|\/)(server|backend|api|routes|controllers|handlers|services\/server)\//.test(p) && !f.isClient) f.isServer = true;
    if (/\.server\.[cm]?[jt]sx?$/.test(p) || /(^|\/)lib\/server\//.test(p)) f.isServer = true;
    if (/server-only/.test(head)) f.isServer = true;
    if (!f.isClient && !f.isServer && /(^|\/)app\/(.*\/)?(page|layout|template|default|loading|not-found)\.[jt]sx?$/.test(p) && ctx.has.next) {
      f.isServerComponent = true;
    }
    const srcCode = src.includes('`') && /\b(app|router|server|api)\./.test(src) ? blankTemplates(src) : src;
    if (/\b(app|router|server|api)\.(get|post|put|patch|delete|all|use)\(\s*['"`/]/.test(srcCode) && /\b(express|fastify|hono|koa|Router)\b/.test(srcCode)) {
      f.isServer = true;
      f.isExpressLike = true;
    }
    // Browser code by app kind: decided by the file's own package, so a Vite app in a monorepo
    // does not turn the API server's src/ into "client" code.
    const kind = kindOf(p);
    const spaPkg = kind ? kind.spa : ctx.has.spa;
    const mobilePkg = kind ? kind.mobile : ctx.has.mobile;
    if (spaPkg && !f.isServer && /^(.*\/)?src\//.test(p)) f.isClient = true;
    if (mobilePkg && !f.isServer && /^(.*\/)?(app|src|components|screens|hooks)\//.test(p)) f.isClient = true;
    if (/\.(vue|svelte)$/.test(f.ext) && !/(^|\/)server\//.test(p)) f.isClient = true;
  }

  // ---- middleware (Next.js `middleware.ts` / Next 16 `proxy.ts`) ----
  ctx.middleware = files.filter((f) => f.lang === 'js' && /(^|\/)(src\/)?(middleware|proxy)\.[cm]?[jt]s$/.test(f.path));
  return ctx;
}

/** All versions of a package recorded in any lockfile (deduplicated). */
/** Versions of `name` resolved in lockfiles (all of them, or just `only`). Lockfiles of tests and examples are skipped. */
export function lockedVersions(ctx, name, only = null) {
  ctx._lockCache ||= new Map();
  const key = only ? `${name}\0${only.map((f) => f.path).join('\0')}` : name;
  if (ctx._lockCache.has(key)) return ctx._lockCache.get(key);
  const versions = new Set();
  const esc = name.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&');
  for (const f of only || ctx.lockfiles.filter((x) => !x.isNonProd)) {
    const txt = readContent(f);
    if (!txt) continue;
    if (f.base === 'package-lock.json') {
      try {
        const j = JSON.parse(txt);
        for (const [k, v] of Object.entries(j.packages || {})) {
          if (k === `node_modules/${name}` || k.endsWith(`/node_modules/${name}`)) if (v?.version) versions.add(v.version);
        }
        const walk = (deps) => {
          for (const [k, v] of Object.entries(deps || {})) {
            if (k === name && v?.version) versions.add(v.version);
            if (v?.dependencies) walk(v.dependencies);
          }
        };
        walk(j.dependencies);
      } catch {
        /* ignore malformed lockfile */
      }
    } else if (f.base === 'pnpm-lock.yaml') {
      for (const m of txt.matchAll(new RegExp(`^\\s+['"]?/?${esc}@(\\d+\\.\\d+\\.\\d+[^:'"(\\s]*)`, 'gm'))) versions.add(m[1]);
    } else if (f.base === 'yarn.lock') {
      for (const m of txt.matchAll(new RegExp(`^"?${esc}@[^\\n]*:\\n\\s+version:?\\s+"?([^"\\n]+)"?`, 'gm'))) versions.add(m[1].trim());
    } else if (f.base === 'bun.lock') {
      for (const m of txt.matchAll(new RegExp(`"${esc}@(\\d+\\.\\d+\\.\\d+[^"]*)"`, 'g'))) versions.add(m[1]);
    }
  }
  const out = [...versions];
  ctx._lockCache.set(key, out);
  return out;
}

/** Per-file derived views: raw text, comment-stripped code, line index. */
// Rules match identifiers with patterns like (\w+)\s*=, which take quadratic time on a
// single enormous word (a base64 blob, a minified data URI, hostile input). No real identifier
// is 256 characters long, so put a space every 256 characters of such a run. Length, offsets
// and line numbers are unchanged. Secret scanning reads the raw text, never this view.
const LONG_RUN = /[\w$]{257,}/g;
function breakLongRuns(code) {
  if (code.length < 257) return code;
  return code.replace(LONG_RUN, (run) => run.replace(/([\w$]{256})[\w$]/g, '$1 '));
}

/**
 * Blank out the inside of multi-line template literals (keeping newlines, so offsets and line numbers
 * stay valid). Those are code samples, email bodies or generated files, not code this project runs.
 * `${...}` expressions inside them are blanked too.
 */
export function blankTemplates(code, minLines = 3) {
  let out = null;
  let i = 0;
  const n = code.length;
  let quote = null; // ' or "
  while (i < n) {
    const c = code[i];
    if (quote) {
      if (c === '\\') i += 2;
      else {
        if (c === quote || c === '\n') quote = null;
        i++;
      }
      continue;
    }
    if (c === "'" || c === '"') {
      quote = c;
      i++;
      continue;
    }
    if (c !== '`') {
      i++;
      continue;
    }
    // Find the closing backtick, skipping escapes and nested ${ ... } (with nested templates).
    let j = i + 1;
    let depth = 0;
    let lines = 0;
    while (j < n) {
      const d = code[j];
      if (d === '\\') {
        j += 2;
        continue;
      }
      if (d === '\n') lines++;
      if (depth === 0 && d === '`') break;
      if (d === '$' && code[j + 1] === '{') {
        depth++;
        j += 2;
        continue;
      }
      if (depth > 0 && d === '}') depth--;
      else if (depth > 0 && d === '`') {
        // nested template inside ${}: skip to its end
        j++;
        while (j < n && code[j] !== '`') j += code[j] === '\\' ? 2 : 1;
      }
      j++;
    }
    if (lines >= minLines - 1) {
      out ??= code.split('');
      for (let k = i + 1; k < Math.min(j, n); k++) if (out[k] !== '\n') out[k] = ' ';
    }
    i = j + 1;
  }
  return out ? out.join('') : code;
}

export function view(f) {
  if (f._view) return f._view;
  const raw = readContent(f);
  if (raw == null) return (f._view = null);
  let code = raw;
  if (f.isLockfile) code = raw; // parsed for versions only: no comment stripping on multi-megabyte files
  else if (f.lang === 'js' || f.lang === 'rules') code = stripJsComments(raw);
  else if (['py', 'yaml', 'toml', 'env', 'docker'].includes(f.lang)) code = stripHashComments(raw);
  else if (f.lang === 'sql') code = stripSqlComments(raw);
  else if (f.lang === 'php') code = stripJsComments(raw);
  if (!f.isLockfile) code = breakLongRuns(code);
  const starts = lineIndex(raw);
  const lines = raw.split('\n');
  f._view = {
    raw,
    code,
    lines,
    pos: (i) => posAt(starts, i),
    // Code with multi-line template literals blanked: for "does this file run X" questions.
    get structural() {
      if (this._structural === undefined) this._structural = f.lang === 'js' && !f.isLockfile && code.includes('`') ? blankTemplates(code) : code;
      return this._structural;
    },
    line: (n) => lines[n - 1] ?? '',
    // The line around offset i, cut to `r` characters each side on huge (minified) lines.
    // Returns { text, col } where col is the 1-based column of i inside text.
    near: (i, r = 300) => {
      const p = posAt(starts, i);
      const line = lines[p.line - 1] ?? '';
      if (line.length <= 2 * r) return { text: line, col: p.column };
      const from = Math.max(0, p.column - 1 - r);
      return { text: line.slice(from, p.column - 1 + r), col: p.column - from };
    },
  };
  return f._view;
}

export function readJsonSafe(path) {
  try {
    return JSON.parse(readFileSync(path, 'utf8'));
  } catch {
    return null;
  }
}

export { existsSync, join, dirname };
