// File discovery with git awareness. Knows which files are tracked, untracked
// (one `git add .` away from being committed) or ignored.
import { execFileSync } from 'node:child_process';
import { readdirSync, lstatSync, readlinkSync, readFileSync, openSync, readSync, closeSync } from 'node:fs';
import { join, dirname, isAbsolute, resolve, relative, basename, extname, sep } from 'node:path';
import { matchesAny } from './util.mjs';

export const DEFAULT_IGNORE_DIRS = new Set([
  'node_modules', '.git', '.hg', '.svn', '.next', '.nuxt', '.svelte-kit', '.output', '.turbo',
  '.vercel', '.netlify', '.cache', '.parcel-cache', 'coverage', '.nyc_output', '__pycache__',
  '.venv', 'venv', '.tox', '.mypy_cache', '.pytest_cache', '.ruff_cache', 'vendor', 'Pods',
  '.gradle', 'target', 'bower_components', '.expo', '.yarn', '.pnpm-store', '.terraform',
  '.angular', '.docusaurus', 'storybook-static', '.wrangler', '.serverless', '.aws-sam',
  'site-packages', '.dart_tool', 'DerivedData', '.preflight',
]);

const BUILT_DIR_RE = /(^|\/)(dist|build|out|public\/build|\.vite|lib-cjs|lib-esm)\//;
const MAX_FILES = 30000;
export const MAX_BYTES = 1_500_000;

const TEXT_EXT = new Set([
  '.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.vue', '.svelte', '.astro', '.py', '.php', '.rb',
  '.go', '.java', '.kt', '.kts', '.swift', '.cs', '.rs', '.dart', '.sql', '.json', '.jsonc',
  '.json5', '.yml', '.yaml', '.toml', '.ini', '.cfg', '.conf', '.config', '.env', '.properties',
  '.xml', '.plist', '.gradle', '.html', '.htm', '.md', '.mdx', '.mdc', '.txt', '.rules', '.sh', '.bash',
  '.zsh', '.ps1', '.tf', '.tfvars', '.hcl', '.tfstate', '.pem', '.key', '.ppk', '.npmrc',
  '.pypirc', '.netrc', '.htpasswd', '.graphql', '.gql', '.prisma', '.lock', '.log', '.csv', '.css', '.scss', '.sass', '.less',
  '.bak', '.backup', '.dist', '.example', '.sample', '.template', '.local', '.vars', '.erb',
  '.twig', '.blade', '.liquid', '.ejs', '.hbs', '.pug', '.r', '.scala', '.ex', '.exs', '.lua',
]);

const LOCKFILES = new Set(['package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lock', 'composer.lock', 'poetry.lock', 'Cargo.lock', 'Gemfile.lock', 'uv.lock', 'Pipfile.lock']);

export function isEnvFile(path) {
  const b = basename(path);
  return /^\.env(\..+)?$/.test(b) || /^\.dev\.vars(\..+)?$/.test(b) || /\.env$/.test(b) || /^\.env\.[\w.-]+$/.test(b);
}

export function isEnvTemplate(path) {
  return /\.(example|sample|template|dist|defaults?|schema)$/i.test(basename(path)) || /example|sample|template/i.test(basename(path));
}

// Hardened: a scanned repo's .git/config must never be able to run commands through us.
export const GIT_SAFE = ['-c', 'core.fsmonitor=false', '-c', 'core.hooksPath=/dev/null', '-c', 'core.pager=cat'];

function git(root, args, opts = {}) {
  return execFileSync('git', [...GIT_SAFE, '-C', root, ...args], {
    encoding: 'utf8',
    maxBuffer: 256 * 1024 * 1024,
    stdio: ['ignore', 'pipe', 'ignore'],
    ...opts,
  });
}

export function gitInfo(root) {
  try {
    const top = git(root, ['rev-parse', '--show-toplevel']).trim();
    const prefix = git(root, ['rev-parse', '--show-prefix']).trim();
    return { isRepo: true, top, prefix };
  } catch {
    return { isRepo: false };
  }
}

function splitZ(out) {
  return out.split('\0').filter(Boolean);
}

function inIgnoredDir(path) {
  const parts = path.split('/');
  parts.pop();
  return parts.some((p) => DEFAULT_IGNORE_DIRS.has(p));
}

function walkFs(root, extraIgnore) {
  const results = [];
  const stack = [''];
  // Read past the cap (bounded) so the truncation below can keep the most important files.
  while (stack.length && results.length <= MAX_FILES * 3) {
    const rel = stack.pop();
    let entries;
    try {
      entries = readdirSync(join(root, rel), { withFileTypes: true });
    } catch {
      continue;
    }
    for (const e of entries) {
      const p = rel ? `${rel}/${e.name}` : e.name;
      if (e.isDirectory()) {
        if (DEFAULT_IGNORE_DIRS.has(e.name)) continue;
        if (matchesAny(p, extraIgnore)) continue;
        stack.push(p);
      } else if (e.isFile() || e.isSymbolicLink()) {
        results.push(p);
      }
    }
  }
  return results;
}

function readHead(abs, n = 8000) {
  const fd = openSync(abs, 'r');
  try {
    const buf = Buffer.alloc(n);
    const read = readSync(fd, buf, 0, n, 0);
    return buf.subarray(0, read);
  } finally {
    closeSync(fd);
  }
}

/**
 * Collect files to scan.
 * @returns {{ files: object[], git: object, truncated: boolean }}
 */
export function collectFiles(root, { ignore = [], only = null } = {}) {
  const g = gitInfo(root);
  let tracked = new Set();
  let untracked = new Set();
  let ignoredEnv = new Set();
  let paths;

  if (g.isRepo) {
    try {
      // Run from the scan root, git lists paths relative to it (and only below it).
      tracked = new Set(splitZ(git(root, ['ls-files', '-z', '--cached'])));
      untracked = new Set(splitZ(git(root, ['ls-files', '-z', '--others', '--exclude-standard'])));
      // Ignored env-style files still matter: a NEXT_PUBLIC_ secret in an ignored
      // .env.local ships to every browser at build time.
      ignoredEnv = new Set(
        splitZ(git(root, ['ls-files', '-z', '--others', '--ignored', '--exclude-standard', '--',
          ':(glob)**/.env', ':(glob)**/.env.*', ':(glob)**/*.env', ':(glob)**/.dev.vars', ':(glob)**/.dev.vars.*']))
          .filter((p) => !inIgnoredDir(p)),
      );
      paths = [...new Set([...tracked, ...untracked, ...ignoredEnv])];
      // A folder that a parent repository ignores lists nothing: fall back to the filesystem.
      if (!tracked.size && !untracked.size) {
        g.isRepo = false;
        g.ignoredByParent = true;
      }
    } catch {
      g.isRepo = false;
    }
  }
  if (!g.isRepo) paths = walkFs(root, ignore);

  paths = paths.filter((p) => !inIgnoredDir(p) && !matchesAny(p, ignore));
  if (only) {
    const onlySet = new Set(only);
    paths = paths.filter((p) => onlySet.has(p));
  }
  const truncated = paths.length > MAX_FILES;
  if (truncated) {
    // Keep what matters most, not the first N in alphabetical order (that dropped a monorepo's root lockfile):
    // manifests, lockfiles, env and infra config first, then app code, then tests, docs and examples.
    const rank = (p) => {
      const base = p.slice(p.lastIndexOf('/') + 1);
      if (LOCKFILES.has(base) || /^(package\.json|composer\.json|pyproject\.toml|requirements[\w.-]*\.txt|Gemfile|go\.mod|Dockerfile[\w.-]*|\.gitignore|\.dockerignore|firebase\.json|[\w.-]*\.rules|vercel\.json|netlify\.toml|_headers|middleware\.[cm]?[jt]s|proxy\.[cm]?[jt]s|next\.config\.[cm]?[jt]s)$/i.test(base) || /^\.env|\.env$/.test(base) || /(^|\/)(docker-)?compose[\w.-]*\.ya?ml$|(^|\/)\.github\/workflows\//.test(p)) return 0;
      if (/(^|\/)(__tests__|tests?|spec|e2e|fixtures?|docs?|examples?|samples?|stories|__mocks__|mocks?|locales?|i18n|translations?)\//i.test(p) || /\.(test|spec|stories)\.\w+$/.test(base)) return 2;
      if (/\.(png|jpe?g|gif|svg|webp|ico|woff2?|ttf|eot|mp4|webm|mp3|wav|pdf|zip|gz|map|snap|lock)$/i.test(base)) return 3;
      return 1 + Math.min(p.split('/').length, 12) / 100; // shallower code first
    };
    const keep = new Set(paths.map((p, i) => [rank(p), i, p]).sort((a, b) => a[0] - b[0] || a[1] - b[1]).slice(0, MAX_FILES).map((x) => x[2]));
    paths = paths.filter((p) => keep.has(p));
  }

  const files = [];
  const links = [];
  for (const p of paths) {
    const abs = join(root, p.split('/').join(sep));
    let st;
    try {
      st = lstatSync(abs);
    } catch {
      continue; // deleted in working tree
    }
    // Symlinks are skipped: git commits the link, not its target, and following one could pull a
    // file from outside the project (~/.aws/credentials) into a report that gets shared.
    if (st.isSymbolicLink() && (!g.isRepo || tracked.has(p) || untracked.has(p))) {
      try {
        const target = readlinkSync(abs);
        const inside = relative(resolve(root), resolve(dirname(abs), target));
        links.push({ path: p, target, resolved: inside.startsWith('..') || isAbsolute(inside) ? null : inside.split(sep).join('/') });
      } catch {
        /* gone */
      }
    }
    if (!st.isFile()) continue;
    files.push(makeFile(p, abs, st.size, {
      tracked: g.isRepo ? tracked.has(p) : null,
      untracked: g.isRepo ? untracked.has(p) : null,
      ignored: g.isRepo ? ignoredEnv.has(p) : null,
    }));
  }
  return { files, git: g, truncated, links };
}

function makeFile(path, abs, size, status) {
  const base = basename(path);
  const ext = extname(base).toLowerCase();
  const file = {
    path,
    abs,
    base,
    ext,
    size,
    ...status,
    isEnv: isEnvFile(path),
    isLockfile: LOCKFILES.has(base),
    isBuilt: BUILT_DIR_RE.test(path) || /\.min\.(js|css)$/.test(base) || /\.(chunk|bundle)\.js$/.test(base),
    isTest: /(^|\/)(__tests__|__mocks__|tests?|testing|spec|specs|e2e|cypress|playwright|fixtures?|__fixtures__|testdata|test-data|test-utils|mocks?|stories|app-tests)\//i.test(path)
      || /\.(test|spec|stories|story|e2e|cy)\.[a-z]+$/i.test(base)
      || /^(playwright|vitest|jest|cypress|karma|vite\.test)\.config\./.test(base)
      || /^(testing|test-?utils?|test-?helpers?|test-?setup|setup-?tests?|global-?(?:setup|teardown)|testcontainers?|conftest|test-?keys?)\.[a-z]+$/i.test(base)
      || /\.(fixture|fixtures|mock|mocks|stub|stubs)\.[a-z]+$/i.test(base)
      || /(^|\/)(e2e|tests?|testing|integration-tests?)[-_][\w-]+\//i.test(path)
      || /^test_\w+\.py$|_tests?\.(py|go|rb)$|_spec\.rb$|Tests?\.(php|java|kt|cs|swift)$/.test(base)
      // Env files that configure the test suite: .env.test, .env.ci, .env.e2e (committed on purpose).
      || /^\.env\.(test|testing|ci|e2e|spec|cypress|playwright)(\.|$)/i.test(base),
    isDoc: ['.md', '.mdx', '.txt', '.rst', '.adoc'].includes(ext),
    _content: undefined,
    _binary: undefined,
  };
  file.lang = langOf(file);
  // Code that never runs in production: tests plus seeds, scripts, examples and benchmarks.
  file.isNonProd = file.isTest || /(^|\/)(seeds?|scripts?|examples?|example-apps?|samples?|benchmarks?|__examples__|demos?|playground|\.github|\.claude|\.cursor|\.agents?|starters?|boilerplates?|scaffolds?|generated|__generated__|\.generated)\//i.test(path) || /(^|\/)registry\/(?:default|new-york|[\w-]+)\/(?:blocks?|platform|examples?|ui)\//.test(path) || /(^|\/)(?:commands?|cli|create-[\w-]+)\/(?:[\w-]+\/)*templates?\//i.test(path) || /(^|\/)(seed|seeds|populate|seed-\w+|\w+-seed)\.[cm]?[jt]s$/.test(path) || /(^|\/)(dev|local|development)\/[^/]+\.sql$/i.test(path);
  return file;
}

function langOf(f) {
  if (f.isEnv) return 'env';
  if (['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.vue', '.svelte', '.astro'].includes(f.ext)) return 'js';
  if (f.ext === '.py') return 'py';
  if (f.ext === '.php') return 'php';
  if (f.ext === '.sql') return 'sql';
  if (f.ext === '.rules' || ['firestore.rules', 'storage.rules', 'database.rules.json'].includes(f.base)) return 'rules';
  if (/^dockerfile/i.test(f.base) || /\.dockerfile$/i.test(f.base) || /^containerfile/i.test(f.base)) return 'docker';
  if (['.yml', '.yaml'].includes(f.ext)) return 'yaml';
  if (['.json', '.jsonc', '.json5'].includes(f.ext)) return 'json';
  if (f.ext === '.toml') return 'toml';
  if (['.html', '.htm'].includes(f.ext)) return 'html';
  return 'text';
}

export function isTextCandidate(f) {
  if (f.isEnv) return true;
  if (TEXT_EXT.has(f.ext)) return true;
  if (!f.ext) return true; // Dockerfile, Procfile, id_rsa, .npmrc ...
  if (f.base === 'go.mod') return true;
  return /^\.(npmrc|pypirc|netrc|htpasswd|gitconfig|bashrc|zshrc|profile|dockerignore|gitignore)$/.test(f.base);
}

/** Lazily read file content. Returns null for binaries and oversized files. */
export function readContent(f) {
  if (f._content !== undefined) return f._content;
  f._content = null;
  // Lockfiles of big monorepos run to tens of MB; they are only parsed for versions, never scanned line by line.
  if (f.size > (f.isLockfile ? 64_000_000 : MAX_BYTES) || !isTextCandidate(f)) return null;
  try {
    const head = readHead(f.abs);
    if (head.includes(0)) {
      f._binary = true;
      return null;
    }
    f._content = readFileSync(f.abs, 'utf8');
  } catch {
    f._content = null;
  }
  return f._content;
}

export function stagedFiles(root) {
  try {
    return splitZ(git(root, ['diff', '--cached', '--name-only', '-z', '--diff-filter=ACMR']));
  } catch {
    return [];
  }
}

export function changedFilesSince(root, ref) {
  try {
    const committed = splitZ(git(root, ['diff', '--name-only', '-z', '--diff-filter=ACMR', `${ref}...HEAD`]));
    const working = splitZ(git(root, ['diff', '--name-only', '-z', '--diff-filter=ACMR', 'HEAD']));
    const untracked = splitZ(git(root, ['ls-files', '-z', '--others', '--exclude-standard']));
    return [...new Set([...committed, ...working, ...untracked])];
  } catch {
    throw new Error(`Could not diff against "${ref}". Is it a valid git ref?`);
  }
}

export function isGitIgnored(root, path) {
  try {
    execFileSync('git', [...GIT_SAFE, '-C', root, 'check-ignore', '-q', '--no-index', path], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
}

export { git as runGit, relative };
