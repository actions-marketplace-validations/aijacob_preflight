// Supply chain: known-vulnerable framework versions (offline snapshot),
// typosquats, unpinned/unlocked deps, live npm audit and registry checks.
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { join } from 'node:path';
import { defineRules, finding } from './registry.mjs';
import { lockedVersions, view } from '../context.mjs';
import { cmpVersion, parseVersion, rangeFloor, levenshtein, satisfies } from '../util.mjs';

const execFileP = promisify(execFile);

/** Date the offline advisory snapshot was last reviewed. */
export { typosquatOf };

export const ADVISORY_SNAPSHOT = '2026-12-08';

defineRules([
  { id: 'deps/vulnerable-next', category: 'deps', severity: 'critical', title: 'Next.js version with known security vulnerabilities', why: 'The installed Next.js version is affected by published security advisories.', fix: 'Upgrade to the latest patch of a supported line: 16.x (Active LTS) or 15.5.x (Maintenance LTS). Next.js ships scheduled monthly security releases, so keep upgrading.', cwe: 'CWE-1395' },
  { id: 'deps/vulnerable-react-server-dom', category: 'deps', severity: 'critical', title: 'Vulnerable React Server Components package', why: 'react-server-dom-* versions in this range are affected by CVE-2025-55182 (React2Shell, unauthenticated RCE) and/or the follow-up DoS and source-exposure CVEs.', fix: 'Upgrade react-server-dom-webpack/parcel/turbopack to 19.0.3, 19.1.4, 19.2.3 or later (and check for newer advisories with `preflight --deps`).', cwe: 'CWE-1395' },
  { id: 'deps/vulnerable-sharp', category: 'deps', severity: 'high', title: 'sharp version vulnerable through Next.js Image Optimization', why: 'CVE-2026-96889: a memory-safety bug in the image library used by Next.js Image Optimization can lead to remote code execution with SVG input on glibc Linux.', fix: 'Upgrade Next.js to a patched release (which pulls sharp >= 0.35.5) or pin `sharp` to 0.35.5 or later.', cwe: 'CWE-1395' },
  { id: 'deps/known-vulnerability', category: 'deps', severity: 'high', title: 'Dependency with a known vulnerability', why: 'A package in your lockfile has a published security advisory.', fix: 'Run `npm audit fix` (or update the package / its parent), then re-run preflight.', cwe: 'CWE-1395' },
  { id: 'deps/possible-typosquat', category: 'deps', severity: 'medium', confidence: 'medium', title: 'Dependency name one typo away from a popular package', why: 'Malicious packages are published under near-identical names to popular ones (typosquatting), and AI assistants sometimes invent plausible package names that attackers then register (slopsquatting).', fix: 'Confirm the exact package name on npmjs.com (author, downloads, repository) and replace it with the real one if it is a typo.', cwe: 'CWE-1357' },
  { id: 'deps/nonexistent-package', category: 'deps', severity: 'critical', title: 'Dependency does not exist on the registry', why: 'This package name is not on the public registry. If it was suggested by an AI, anyone can register it tomorrow with malware inside, and your next install will run it.', fix: 'Remove it or replace it with the real package. If it is a private package, scope it (`@yourorg/name`) and configure the registry in .npmrc.', cwe: 'CWE-1357' },
  { id: 'deps/very-new-package', category: 'deps', severity: 'medium', confidence: 'medium', title: 'Dependency published very recently', why: 'Brand-new packages have no track record. Most malicious packages are caught within days of publishing.', fix: 'Check the author, repository and source before trusting it, or wait for it to mature.', cwe: 'CWE-1357' },
  { id: 'deps/fresh-release', category: 'deps', severity: 'medium', confidence: 'medium', title: 'Locked version published in the last three days', why: 'Hijacked releases are usually found and removed within hours or a few days. A version this new has not been through that time yet. Most of the npm and PyPI attacks of 2026 only reached projects that updated at once.', fix: 'Go back to the previous version for a few days, unless this one fixes a security problem. Let your tools wait for you: `min-release-age` (npm), `minimumReleaseAge` (pnpm), `exclude-newer` (uv), `cooldown` (Dependabot).', cwe: 'CWE-1357' },
  { id: 'deps/unpinned-version', category: 'deps', severity: 'medium', title: 'Dependency allows any version', why: '`*`, `latest` or an empty range installs whatever is published next, including a compromised release.', fix: 'Pin a caret range (`^1.2.3`) and commit your lockfile.', cwe: 'CWE-1357' },
  { id: 'deps/git-dependency', category: 'deps', severity: 'low', title: 'Dependency installed from a git URL', why: 'Git dependencies bypass registry security checks and can change under you if not pinned to a commit.', fix: 'Use a published version, or pin the git dependency to a full commit SHA.', cwe: 'CWE-1357' },
  { id: 'deps/deprecated-package', category: 'deps', severity: 'medium', title: 'Deprecated dependency', why: 'The installed version is marked deprecated by its maintainers, usually because it is unmaintained, insecure or replaced. It will not get security fixes.', fix: 'Upgrade to a supported version or switch to the replacement the deprecation notice names, then run your tests.', cwe: 'CWE-1104' },
  { id: 'deps/outdated-major', category: 'deps', severity: 'low', confidence: 'medium', title: 'Dependency several major versions behind', why: 'Old major versions stop receiving security patches. The further behind you are, the harder the emergency upgrade when an advisory lands.', fix: 'Plan the upgrade now: read the changelog for each major version, upgrade one major at a time, and run your tests. `npm outdated` lists every package.', cwe: 'CWE-1104' },
  { id: 'deps/no-lockfile', category: 'deps', severity: 'medium', title: 'No lockfile committed', why: 'Without a lockfile every install can resolve different (possibly compromised) versions, and audits cannot see what you actually run.', fix: 'Commit package-lock.json / pnpm-lock.yaml / yarn.lock / bun.lock and use `npm ci` in CI.', cwe: 'CWE-1357' },
]);

const POPULAR = ['react', 'react-dom', 'next', 'express', 'lodash', 'axios', 'moment', 'dayjs', 'chalk', 'commander', 'dotenv', 'zod', 'prisma', '@prisma/client', 'typescript', 'eslint', 'prettier', 'webpack', 'vite', 'jest', 'vitest', 'mongoose', 'sequelize', 'mysql', 'mysql2', 'redis', 'ioredis', 'jsonwebtoken', 'bcrypt', 'bcryptjs', 'cors', 'helmet', 'body-parser', 'cookie-parser', 'nodemailer', 'stripe', 'openai', '@anthropic-ai/sdk', '@supabase/supabase-js', '@supabase/ssr', 'firebase', 'firebase-admin', 'tailwindcss', 'postcss', 'autoprefixer', 'uuid', 'nanoid', 'date-fns', 'clsx', 'classnames', 'react-router', 'react-router-dom', 'react-hook-form', 'framer-motion', 'motion', '@tanstack/react-query', 'swr', 'zustand', 'redux', '@reduxjs/toolkit', 'socket.io', 'socket.io-client', 'multer', 'sharp', 'jsdom', 'cheerio', 'puppeteer', 'playwright', 'node-fetch', 'cross-env', 'nodemon', 'ts-node', 'tsx', 'esbuild', 'rollup', '@babel/core', 'lucide-react', 'react-icons', 'next-auth', '@clerk/nextjs', 'drizzle-orm', 'drizzle-kit', 'knex', 'typeorm', 'graphql', '@apollo/client', 'mongodb', 'aws-sdk', '@aws-sdk/client-s3', 'googleapis', 'twilio', '@sendgrid/mail', 'resend', 'ai', '@ai-sdk/openai', '@ai-sdk/anthropic', 'langchain', '@langchain/core', 'express-session', 'passport', 'joi', 'yup', 'validator', 'sanitize-html', 'dompurify', 'isomorphic-dompurify', 'marked', 'markdown-it', 'highlight.js', 'chart.js', 'recharts', 'three', 'd3', 'moment-timezone', 'luxon', 'request', 'colors', 'color', 'debug', 'minimist', 'yargs', 'inquirer', 'ora', 'glob', 'rimraf', 'fs-extra', 'semver', 'qs', 'async', 'bluebird', 'underscore', 'ramda', 'immer', 'styled-components', '@emotion/react', 'sass', 'react-native', 'expo', 'electron', 'vue', 'nuxt', 'svelte', '@sveltejs/kit', 'astro', '@angular/core', 'jquery', 'bootstrap', 'preact', 'react-dnd', 'tslint', 'class-variance-authority', 'tailwind-merge', '@radix-ui/react-dialog', 'sonner', 'react-toastify', 'react-hot-toast', 'next-themes', '@vercel/analytics', 'pg', 'postgres', '@neondatabase/serverless', '@upstash/redis', '@upstash/ratelimit', 'svix', 'jose', 'cookie', 'iron-session', 'better-auth', 'lucia', 'hono', 'fastify', 'koa', 'nestjs', '@nestjs/core', 'puppeteer-core', 'formidable', 'busboy', 'xlsx', 'papaparse', 'pdfkit', 'jspdf', 'web3', 'ethers', 'viem', 'wagmi'];
const POPULAR_SET = new Set(POPULAR);
const KNOWN_NEAR_MISSES = new Set(['preact', 'react-dnd', 'tslint', 'mysql2', 'color', 'colors', 'nanoid', 'motion', 'ioredis', 'redux', 'pino', 'vitest', 'react-dom', 'react-is', 'postgres', 'astro', 'ajv', 'chai', 'nock', 'yarn', 'pnpm', 'tsup', 'tsc', 'nuxi', 'execa', 'ky', 'got', 'zx', 'listr', 'listr2', 'mobx', 'koa', 'hapi', 'jade', 'pug', 'ejs', 'hbs', 'next-intl', 'nextra', 'react-use', 'redis-om', 'swiper', 'sentry', 'knex', 'kysely', 'luxon', 'sharp', 'sass', 'less', 'svgo', 'serve', 'server', 'express-ws', 'graphql-ws', 'socket', 'bunyan', 'winston', 'morgan', 'helmet', 'compression', 'uuid4', 'cuid', 'cuid2', 'clsx', 'lowdb', 'immer', 'immutable', 'expo', 'execa', 'fastq', 'react-redux', 'reselect', 'remix', 'vue-router', 'vuex', 'pinia']);

function typosquatOf(name) {
  if (POPULAR_SET.has(name) || KNOWN_NEAR_MISSES.has(name) || name.length < 5) return null;
  for (const p of POPULAR) {
    if (p.length < 5 || Math.abs(p.length - name.length) > 1) continue;
    // Scoped packages only squat within the same scope (@evil/core vs @langchain/core are just different packages).
    if (name.startsWith('@') !== p.startsWith('@')) continue;
    if (name.startsWith('@') && name.split('/')[0] !== p.split('/')[0]) continue;
    if (levenshtein(name, p, 1) === 1) {
      // Ignore pluralization and numeric suffix variants of genuinely different packages.
      if (name.replace(/[-_.]/g, '') === p.replace(/[-_.]/g, '')) return p; // dashes/dots swapped: classic squat
      if (/\d$/.test(name) && name.slice(0, -1) === p) continue;
      return p;
    }
  }
  return null;
}

function nextAdvisories(ver, hasMiddleware) {
  const v = parseVersion(ver);
  if (!v) return null;
  const notes = [];
  let severity = null;
  const bump = (s) => {
    const r = { critical: 3, high: 2, medium: 1 };
    if (!severity || r[s] > r[severity]) severity = s;
  };
  const lt = (x) => cmpVersion(v, x) < 0;
  const inRange = (a, b) => cmpVersion(v, a) >= 0 && cmpVersion(v, b) < 0;

  // CVE-2025-29927: middleware authorization bypass
  if (inRange('11.1.4', '12.3.5') || inRange('13.0.0', '13.5.9') || inRange('14.0.0', '14.2.25') || inRange('15.0.0', '15.2.3')) {
    notes.push(`CVE-2025-29927 middleware authorization bypass${hasMiddleware ? ' (you use middleware)' : ''}`);
    bump(hasMiddleware ? 'critical' : 'high');
  }
  // CVE-2025-55182 / CVE-2025-66478 React2Shell RCE (App Router)
  const r2s = [['15.0.0', '15.0.5'], ['15.1.0', '15.1.9'], ['15.2.0', '15.2.6'], ['15.3.0', '15.3.6'], ['15.4.0', '15.4.8'], ['15.5.0', '15.5.7'], ['16.0.0', '16.0.7']];
  if (r2s.some(([a, b]) => inRange(a, b)) || (v.major === 14 && v.minor === 3 && v.pre)) {
    notes.push('CVE-2025-55182 "React2Shell" unauthenticated remote code execution');
    bump('critical');
  }
  // Supported lines as of the snapshot: 16.x Active LTS, 15.5.x Maintenance LTS.
  if (v.major >= 16) {
    if (lt('16.4.1')) {
      notes.push('Oct 14 2026 release: critical RCEs in `use cache` and Image Optimization (fixed in 16.4.1)');
      bump('critical');
    }
    if (lt('16.4.5')) {
      notes.push('Nov 3 2026 release: cross-tenant cache disclosure and 6 more (fixed in 16.4.5)');
      bump('high');
    }
  } else if (v.major === 15 && v.minor === 5) {
    if (lt('15.5.28')) {
      notes.push('Oct 14 2026 release: critical RCEs (fixed in 15.5.28)');
      bump('critical');
    }
    if (lt('15.5.29')) {
      notes.push('Nov 3 2026 release: cache disclosure and more (fixed in 15.5.29)');
      bump('high');
    }
  } else if (v.pre) {
    notes.push(`${v.raw} is a canary (prerelease) build of a line with no stable support, and canaries never get security backports, so every 2026 advisory stays unpatched`);
    bump(v.major === 15 ? 'critical' : 'high');
  } else {
    notes.push(`Next.js ${v.major}.${v.minor} no longer receives security fixes, so every 2026 advisory stays unpatched`);
    bump(v.major === 15 ? 'critical' : 'high');
  }
  return severity ? { severity, notes } : null;
}

function rsdAdvisory(ver) {
  const v = parseVersion(ver);
  if (!v || v.major !== 19) return null;
  const rce = (v.minor === 0 && v.patch === 0) || (v.minor === 1 && v.patch <= 1) || (v.minor === 2 && v.patch === 0);
  const dos = (v.minor === 0 && v.patch < 3) || (v.minor === 1 && v.patch < 4) || (v.minor === 2 && v.patch < 3);
  if (rce) return { severity: 'critical', note: 'CVE-2025-55182 React2Shell RCE + CVE-2025-55184/67779 DoS + CVE-2025-55183 source exposure' };
  if (dos) return { severity: 'high', note: 'CVE-2025-55184/CVE-2025-67779 DoS and CVE-2025-55183 source exposure (incomplete earlier fixes)' };
  return null;
}

export function checkDeps(ctx) {
  const out = [];

  // ---- Next.js ----
  // Every package.json that installs next (monorepos often hold several apps on different versions).
  // A lockfile version is attributed only to the package.json whose range it satisfies.
  // A library that lists next only as a peer and dev dependency does not ship it: the app that installs it does.
  const nextDecls = ctx.packages
    .map((p) => ({ path: p.path, range: p.json.dependencies?.next || (p.json.peerDependencies?.next ? null : p.json.devDependencies?.next) }))
    .filter((d) => d.range && !ctx.files.find((f) => f.path === d.path)?.isNonProd);
  const lockedNext = lockedVersions(ctx, 'next');
  const seenNext = new Set();
  for (const d of nextDecls) {
    const file = ctx.files.find((f) => f.path === d.path);
    const matching = lockedNext.filter((ver) => satisfies(ver, d.range));
    const fromLock = matching.length > 0;
    const versions = fromLock ? matching : lockedNext.length ? [] : [rangeFloor(d.range)].filter(Boolean);
    for (const ver of versions) {
      if (seenNext.has(ver)) continue;
      seenNext.add(ver);
      const adv = nextAdvisories(ver, (ctx.middleware || []).length > 0);
      if (!adv) continue;
      // Without a lockfile a caret/tilde/>= range installs the newest matching release, which may well be patched:
      // the range only *allows* the vulnerable floor.
      const floating = !fromLock && /^[\^~>]/.test(String(d.range).trim());
      out.push(finding('deps/vulnerable-next', {
        file,
        line: lineOfDep(file, 'next'),
        severity: floating ? 'medium' : adv.severity,
        confidence: fromLock ? 'high' : floating ? 'low' : 'medium',
        message: fromLock
          ? `next@${ver} is affected by: ${adv.notes.join('; ')}.`
          : floating
            ? `The range "${d.range}" allows next@${ver}, which is affected by: ${adv.notes.join('; ')}. There is no lockfile here, so a fresh install picks the newest matching release; commit a lockfile and raise the minimum to a patched version so a vulnerable one can never be installed.`
            : `next@${ver} (no lockfile found) is affected by: ${adv.notes.join('; ')}.`,
        fix: `Upgrade: \`npm install next@16\` (latest 16.x, at least 16.4.5) or \`npm install next@15.5.29\` if you must stay on 15. Advisory snapshot: ${ADVISORY_SNAPSHOT}. Next.js has a scheduled security release on 2026-12-15 that ships on the 16.5.x line, so moving to 16.5 now keeps that patch a small update. Run \`preflight --deps\` for live data.`,
        matchKey: `next@${ver}`,
      }));
    }
  }
  for (const pkg of ['react-server-dom-webpack', 'react-server-dom-parcel', 'react-server-dom-turbopack']) {
    for (const ver of lockedVersions(ctx, pkg)) {
      const adv = rsdAdvisory(ver);
      if (adv) out.push(finding('deps/vulnerable-react-server-dom', { path: ctx.lockfiles[0]?.path, severity: adv.severity, message: `${pkg}@${ver}: ${adv.note}.`, matchKey: `${pkg}@${ver}` }));
    }
  }
  if (nextDecls.length) {
    const seenSharp = new Set();
    for (const lf of ctx.lockfiles.filter((x) => !x.isNonProd)) {
      const bad = lockedVersions(ctx, 'sharp', [lf]).filter((ver) => !seenSharp.has(ver) && cmpVersion(ver, '0.35.5') < 0).sort(cmpVersion);
      if (!bad.length) continue;
      bad.forEach((ver) => seenSharp.add(ver));
      out.push(finding('deps/vulnerable-sharp', { path: lf.path, message: `sharp@${bad.join(', sharp@')} ${bad.length > 1 ? 'are' : 'is'} installed next to Next.js (fixed in 0.35.5).`, matchKey: `sharp@${bad.join(',')}` }));
    }
  }

  // ---- manifest hygiene ----
  const localNames = new Set(ctx.packages.map((p) => p.json.name).filter(Boolean));
  for (const pkg of ctx.packages) {
    const f = ctx.fileMap.get(pkg.path);
    for (const field of ['dependencies', 'devDependencies', 'optionalDependencies']) {
      for (const [name, range] of Object.entries(pkg.json[field] || {})) {
        if (typeof range !== 'string') continue;
        if ((range === '*' || range === 'latest' || range.trim() === '' || range === 'x') && !localNames.has(name)) {
          // A committed lockfile still pins what is installed; the range only decides what the next update takes.
          const locked = ctx.lockfiles.some((l) => !l.isNonProd && (l.path.includes('/') ? pkg.path.startsWith(l.path.slice(0, l.path.lastIndexOf('/') + 1)) : true));
          const nonProd = f?.isNonProd;
          out.push(finding('deps/unpinned-version', { file: f, line: lineOfDep(f, name), severity: locked || nonProd ? 'low' : undefined, message: `\`${name}\` is "${range}".${locked ? ' The lockfile pins the installed version, but the next update takes whatever is newest.' : ''}`, matchKey: `${name}` }));
        }
        if (/^(git\+|git:|github:|gitlab:|bitbucket:|https?:\/\/.{0,800}\.git)/.test(range) || /^[\w-]+\/[\w.-]+(#.{0,800})?$/.test(range)) {
          if (!/#[0-9a-f]{40}$/.test(range)) out.push(finding('deps/git-dependency', { file: f, line: lineOfDep(f, name), message: `\`${name}\` comes from ${range}.`, matchKey: name }));
        }
      }
    }
    const hasDeps = Object.keys(pkg.json.dependencies || {}).length + Object.keys(pkg.json.devDependencies || {}).length > 0;
    const isWorkspaceChild = pkg.dir && ctx.packages.some((p) => !p.dir && (p.json.workspaces || ctx.files.some((x) => x.base === 'pnpm-workspace.yaml')));
    const lockHere = ctx.lockfiles.some((l) => (l.path.includes('/') ? l.path.slice(0, l.path.lastIndexOf('/')) : '') === pkg.dir);
    if (hasDeps && !lockHere && !isWorkspaceChild && !ctx.files.some((x) => x.base === 'bun.lockb')) {
      out.push(finding('deps/no-lockfile', { file: f, line: 1, message: `\`${pkg.path}\` has dependencies but no lockfile next to it.`, matchKey: pkg.path }));
    }
  }
  return out;
}

function lineOfDep(f, name) {
  const v = f && view(f);
  if (!v) return 1;
  // The dependency entry (`"name": "range"`), not the same word in keywords or files lists.
  let i = v.raw.search(new RegExp(`"${name.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&')}"\\s*:`));
  if (i === -1) i = v.raw.indexOf(`"${name}"`);
  if (i === -1) i = v.raw.search(new RegExp(`^\\s*${name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`, 'mi'));
  return i === -1 ? 1 : v.pos(i).line;
}

// ---------- live checks (network) ----------

const SEV_MAP = { critical: 'critical', high: 'high', moderate: 'medium', medium: 'medium', low: 'low', info: 'info' };

export async function npmAudit(ctx) {
  const out = [];
  const notes = [];
  let ran = 0;
  let failed = 0;
  for (const lock of ctx.lockfiles) {
    const dir = lock.path.includes('/') ? lock.path.slice(0, lock.path.lastIndexOf('/')) : '';
    const cwd = join(ctx.root, dir);
    let cmd;
    if (lock.base === 'package-lock.json') cmd = ['npm', ['audit', '--json']];
    else if (lock.base === 'pnpm-lock.yaml') cmd = ['pnpm', ['audit', '--json']];
    else if (lock.base === 'yarn.lock') cmd = ['yarn', ['npm', 'audit', '--json', '--all', '--recursive']];
    else continue;
    let stdout = '';
    try {
      // On Windows npm/pnpm/yarn are .cmd shims that execFile cannot start without a shell. The arguments are fixed strings.
      ({ stdout } = await execFileP(cmd[0], cmd[1], { cwd, maxBuffer: 64 * 1024 * 1024, timeout: 120000, shell: process.platform === 'win32' }));
    } catch (e) {
      stdout = e.stdout || ''; // audit exits non-zero when it finds vulnerabilities
      if (!stdout) {
        notes.push(`${cmd[0]} audit could not run in ${dir || '.'}: ${(e.stderr || e.message || '').split('\n')[0]}`);
        failed++;
        continue;
      }
    }
    let json;
    try {
      json = JSON.parse(stdout);
    } catch {
      notes.push(`${cmd[0]} audit returned unreadable output in ${dir || '.'}.`);
      failed++;
      continue;
    }
    ran++;
    if (json.vulnerabilities) {
      for (const [name, vuln] of Object.entries(json.vulnerabilities)) {
        const advisories = (vuln.via || []).filter((x) => typeof x === 'object');
        if (!advisories.length) continue; // transitive-only entry; the root advisory is reported on its own package
        const sev = SEV_MAP[vuln.severity] || 'medium';
        const titles = [...new Set(advisories.map((a) => a.title))].slice(0, 3);
        const urls = [...new Set(advisories.map((a) => a.url).filter(Boolean))].slice(0, 2);
        out.push(finding('deps/known-vulnerability', {
          path: lock.path,
          severity: sev,
          message: `${name}@${vuln.range}: ${titles.join('; ')}${vuln.isDirect ? ' (direct dependency)' : ''}.`,
          fix: `${vuln.fixAvailable ? (vuln.fixAvailable === true ? 'Run `npm audit fix`.' : `Upgrade ${vuln.fixAvailable.name} to ${vuln.fixAvailable.version}${vuln.fixAvailable.isSemVerMajor ? ' (major version bump: check the changelog)' : ''}.`) : 'No fix released yet: consider replacing the package or mitigating the specific issue.'} ${urls.join(' ')}`,
          matchKey: `audit:${name}:${titles.join('|')}`,
        }));
      }
    } else if (json.advisories) {
      for (const adv of Object.values(json.advisories)) {
        out.push(finding('deps/known-vulnerability', {
          path: lock.path,
          severity: SEV_MAP[adv.severity] || 'medium',
          message: `${adv.module_name} ${adv.vulnerable_versions}: ${adv.title}.`,
          fix: `Upgrade ${adv.module_name} to ${adv.patched_versions}. ${adv.url || ''}`,
          matchKey: `audit:${adv.module_name}:${adv.id}`,
        }));
      }
    }
  }
  return { findings: out, notes, ran, failed };
}

async function getJson(url, headers = {}) {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), 15000);
  try {
    const res = await fetch(url, { headers: { 'user-agent': 'preflight-security-scanner', ...headers }, signal: ctrl.signal });
    if (res.status === 404) return { status: 404 };
    if (!res.ok) return { status: res.status };
    return { status: 200, json: await res.json() };
  } catch (e) {
    return { status: 0, error: e.message };
  } finally {
    clearTimeout(t);
  }
}

export async function verifyRegistry(ctx) {
  const out = [];
  const notes = [];
  const local = new Set(ctx.packages.map((p) => p.json.name).filter(Boolean));
  const npmrc = ctx.files.filter((f) => f.base === '.npmrc').map((f) => view(f)?.raw || '').join('\n');
  const privateScopes = new Set([...npmrc.matchAll(/^(@[\w-]+):registry\s*=/gm)].map((m) => m[1]));
  const names = [];
  for (const [name, d] of ctx.deps) {
    if (local.has(name) || typeof d.range !== 'string' || /^(workspace:|file:|link:|git|github:|https?:|npm:|portal:|patch:)/.test(d.range)) continue;
    if (name.startsWith('@') && privateScopes.has(name.split('/')[0])) continue;
    names.push(name);
  }
  let i = 0;
  let unreachable = 0;
  const worker = async () => {
    while (i < names.length) {
      const name = names[i++];
      const enc = name.startsWith('@') ? `@${encodeURIComponent(name.slice(1))}` : encodeURIComponent(name);
      const r = await getJson(`https://registry.npmjs.org/${enc}`, {});
      const f = ctx.fileMap.get(ctx.deps.get(name).pkgPath);
      const squat = typosquatOf(name);
      if (r.status === 404) {
        out.push(finding('deps/nonexistent-package', { file: f, line: lineOfDep(f, name), message: `\`${name}\` is not published on the npm registry.${squat ? ` It looks like a typo of \`${squat}\`.` : ''}`, matchKey: name }));
      }
      if (r.status === 200 && r.json?.versions) {
        const installed = lockedVersions(ctx, name)[0] || rangeFloor(ctx.deps.get(name).range);
        const meta = installed ? r.json.versions[installed] : null;
        if (meta?.deprecated && typeof meta.deprecated === 'string') {
          out.push(finding('deps/deprecated-package', { file: f, line: lineOfDep(f, name), message: `\`${name}@${installed}\` is deprecated: "${meta.deprecated.replace(/\s+/g, ' ').slice(0, 160)}"`, matchKey: `deprecated:${name}` }));
        }
        const latest = r.json['dist-tags']?.latest;
        const a = parseVersion(installed || '');
        const b = parseVersion(latest || '');
        if (a && b && !/-/.test(latest) && b.major - a.major >= 2 && !ctx.deps.get(name).dev) {
          out.push(finding('deps/outdated-major', { file: f, line: lineOfDep(f, name), message: `\`${name}\` is on ${installed}; the latest release is ${latest} (${b.major - a.major} major versions ahead).`, matchKey: `outdated:${name}` }));
        }
      }
      if (r.status === 404) {
        // reported above
      } else if (r.status === 200 && r.json?.time?.created) {
        const ageDays = (Date.now() - Date.parse(r.json.time.created)) / 86400000;
        const noRepo = !r.json.repository;
        if (squat && (ageDays < 180 || noRepo)) {
          out.push(finding('deps/possible-typosquat', { file: f, line: lineOfDep(f, name), severity: 'high', message: `\`${name}\` is one character away from \`${squat}\` and is ${ageDays < 180 ? `only ${Math.round(ageDays)} days old` : 'missing a source repository'}. Did you mean \`${squat}\`?`, matchKey: name }));
        }
        const locked = lockedVersions(ctx, name)[0];
        const released = locked && r.json.time[locked];
        const hours = released ? (Date.now() - Date.parse(released)) / 36e5 : null;
        if (hours !== null && hours >= 0 && hours < 72) out.push(finding('deps/fresh-release', { file: f, line: lineOfDep(f, name), message: `\`${name}@${locked}\` was published ${hours < 48 ? `${Math.max(1, Math.round(hours))} hour(s)` : `${Math.round(hours / 24)} days`} ago.`, matchKey: `fresh:${name}@${locked}` }));
        if (!squat && ageDays < 30) out.push(finding('deps/very-new-package', { file: f, line: lineOfDep(f, name), message: `\`${name}\` was first published ${Math.max(0, Math.round(ageDays))} day(s) ago.`, matchKey: name }));
      } else if (r.status !== 200) unreachable++;
    }
  };
  await Promise.all(Array.from({ length: Math.min(8, names.length) }, worker));
  // Python
  for (const pyName of ctx.python) {
    if (!/^[a-z0-9][a-z0-9._-]*$/.test(pyName) || pyName === 'python') continue;
    const r = await getJson(`https://pypi.org/pypi/${encodeURIComponent(pyName)}/json`);
    const f = ctx.fileMap.get(ctx.pythonSources.get(pyName));
    if (r.status === 404) out.push(finding('deps/nonexistent-package', { file: f, line: f ? lineOfDep(f, pyName) : 1, message: `\`${pyName}\` is not on PyPI.`, matchKey: `py:${pyName}` }));
    else if (r.status !== 200) unreachable++;
  }
  if (unreachable) notes.push(`Registry check could not reach the registry for ${unreachable} package(s).`);
  return { findings: out, notes };
}
