// Safe, mechanical fixes only. Never edits application code.
import { existsSync, readFileSync, writeFileSync, appendFileSync } from 'node:fs';
import { join } from 'node:path';
import { execFileSync } from 'node:child_process';
import { isGitIgnored, isEnvTemplate, GIT_SAFE } from './walk.mjs';
import { parseEnv } from './rules/exposure.mjs';
import { view } from './context.mjs';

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
  return actions;
}
