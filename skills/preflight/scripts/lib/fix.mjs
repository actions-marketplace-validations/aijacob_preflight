// Safe, mechanical fixes only. Never edits application code.
import { existsSync, readFileSync, writeFileSync, appendFileSync } from 'node:fs';
import { join } from 'node:path';
import { execFileSync } from 'node:child_process';
import { isGitIgnored, isEnvTemplate, GIT_SAFE } from './walk.mjs';
import { parseEnv } from './rules/exposure.mjs';
import { view } from './context.mjs';
import { removeHidden } from './audit/workspace.mjs';
import { parseYaml, get, items, lineOf } from './audit/yaml.mjs';

export function applyFixes(result) {
  const ctx = result._ctx;
  const root = ctx.root;
  const actions = [];

  // 1. .gitignore must cover env files.
  if (ctx.git.isRepo) {
    const missing = !isGitIgnored(root, '.env.local');
    if (missing) {
      const gi = join(root, '.gitignore');
      const prefix = existsSync(gi) && !readFileSync(gi, 'utf8').endsWith('\n') ? '\n' : '';
      appendFileSync(gi, `${prefix}\n# Environment files (added by preflight)\n.env\n.env.*\n!.env.example\n!.env.sample\n!.env.template\n.dev.vars\n`);
      actions.push('Added .env patterns to .gitignore.');
    }
  }

  // 2. Untrack committed env files that hold secrets (keeps them on disk). A defaults-only
  //    .env that a framework expects to be committed is left alone.
  const leaking = new Set(result.findings.filter((x) => x.ruleId === 'exposure/env-file-committed' && x.severity === 'critical').map((x) => x.file));
  for (const f of ctx.files) {
    if (!f.isEnv || !f.tracked || isEnvTemplate(f.path) || !leaking.has(f.path)) continue;
    try {
      execFileSync('git', [...GIT_SAFE, '-C', root, 'rm', '--cached', '--quiet', '--', f.path], { stdio: 'ignore' });
      actions.push(`Untracked ${f.path} (still on disk). Commit this change, then ROTATE every secret it contained: it is still in git history.`);
    } catch {
      actions.push(`Could not untrack ${f.path}; run: git rm --cached ${f.path}`);
    }
  }

  // 3. Create .env.example from the real env file, with values removed.
  const hasExample = ctx.files.some((f) => f.isEnv && isEnvTemplate(f.path) && !f.path.includes('/'));
  if (!hasExample) {
    const source = ['.env.local', '.env', '.env.development', '.env.development.local'].map((n) => ctx.fileMap.get(n)).find(Boolean);
    if (source) {
      const v = view(source);
      const keys = parseEnv(v?.raw || '').map((e) => e.key);
      if (keys.length) {
        const target = join(root, '.env.example');
        if (!existsSync(target)) {
          writeFileSync(target, `# Copy to .env.local and fill in real values. Never commit real secrets.\n${[...new Set(keys)].map((k) => `${k}=`).join('\n')}\n`);
          actions.push(`Created .env.example with ${keys.length} variable name(s) from ${source.path} (values left empty).`);
        }
      }
    }
  }

  // 4. Invisible characters in files AI agents read. Nothing a person can see changes.
  for (const path of new Set(result.findings.filter((x) => x.ruleId === 'workspace/hidden-text').map((x) => x.file))) {
    const before = readFileSync(join(root, path), 'utf8');
    const after = removeHidden(before);
    if (after === before) continue;
    writeFileSync(join(root, path), after);
    actions.push(`Removed ${before.length - after.length} invisible character(s) from ${path}. Find out who added them: \`git log -p -- ${path}\`.`);
  }

  // 5. A waiting period before Dependabot offers a new version. Security updates are not delayed.
  for (const path of new Set(result.findings.filter((x) => x.ruleId === 'ci/dependabot-no-cooldown').map((x) => x.file))) {
    const before = readFileSync(join(root, path), 'utf8');
    const after = addCooldown(before);
    if (after === before) continue;
    writeFileSync(join(root, path), after);
    actions.push(`Added a 7-day cooldown to ${path}, so hijacked releases have time to be found before they reach you.`);
  }
  return actions;
}

/** Insert `cooldown` into every update entry that has none. Returns the text unchanged when it cannot be sure. */
export function addCooldown(source) {
  const doc = parseYaml(source);
  const lines = source.split('\n');
  const eol = /\r$/.test(lines[0]) ? '\r' : '';
  const at = [];
  for (const u of items(get(doc, 'updates'))) {
    const line = lineOf(u, 'package-ecosystem');
    if (!line || get(u, 'cooldown')) continue;
    const m = lines[line - 1].match(/^(\s*(?:-\s+)?)["']?package-ecosystem["']?\s*:/);
    if (m) at.push([line, ' '.repeat(m[1].length)]);
  }
  for (const [line, pad] of at.reverse()) lines.splice(line, 0, `${pad}cooldown:${eol}`, `${pad}  default-days: 7${eol}`);
  const next = lines.join('\n');
  const check = items(get(parseYaml(next), 'updates'));
  return check.length && check.every((u) => get(u, 'cooldown', 'default-days')) ? next : source;
}
