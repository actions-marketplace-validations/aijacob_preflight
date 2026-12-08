#!/usr/bin/env node
// preflight guard: a Claude Code PreToolUse hook that stops an agent from
// writing live secrets into source files, committing them, or staging .env files.
// Exit 2 blocks the tool call and shows stderr to Claude. Never crashes: any
// internal error allows the action (exit 0). Disable with PREFLIGHT_GUARD=off.
import { execFileSync } from 'node:child_process';
import { dirname, basename, resolve, isAbsolute } from 'node:path';
import { scanTextForSecrets } from './lib/rules/secrets.mjs';
import { parseEnv, publicPrefix, isSensitiveName } from './lib/rules/exposure.mjs';
import { isEnvFile, isEnvTemplate, GIT_SAFE } from './lib/walk.mjs';

function readStdin() {
  return new Promise((res) => {
    let data = '';
    process.stdin.setEncoding('utf8');
    process.stdin.on('data', (c) => (data += c));
    process.stdin.on('end', () => res(data));
    process.stdin.on('error', () => res(''));
  });
}

function ignoredByGit(file) {
  try {
    execFileSync('git', [...GIT_SAFE, '-C', dirname(file), 'check-ignore', '-q', '--no-index', basename(file)], { stdio: 'ignore', timeout: 5000 });
    return true;
  } catch {
    return false;
  }
}

function inRepo(dir) {
  try {
    execFileSync('git', [...GIT_SAFE, '-C', dir, 'rev-parse', '--git-dir'], { stdio: 'ignore', timeout: 5000 });
    return true;
  } catch {
    return false;
  }
}

function secretsIn(text) {
  const lines = text.split('\n');
  return scanTextForSecrets(text, { minSeverity: 'high', onlyHighConfidence: true }).filter((h) => {
    const lineNo = text.slice(0, h.index).split('\n').length - 1;
    return !/preflight-ignore/.test(lines[lineNo] || '') && !/preflight-ignore-next-line/.test(lines[lineNo - 1] || '');
  });
}

function block(msg) {
  process.stderr.write(`preflight guard blocked this action.\n${msg}\nIf this is a false positive, add a \`preflight-ignore\` comment on that line, or set PREFLIGHT_GUARD=off.\n`);
  process.exit(2);
}

function describe(hits) {
  return [...new Map(hits.map((h) => [h.secret, h])).values()].slice(0, 5).map((h) => `  - ${h.name}: ${h.masked}`).join('\n');
}

async function main() {
  if (/^(off|0|false)$/i.test(process.env.PREFLIGHT_GUARD || '')) return;
  const raw = await readStdin();
  let input;
  try {
    input = JSON.parse(raw);
  } catch {
    return;
  }
  const tool = input.tool_name || '';
  const ti = input.tool_input || {};
  const cwd = input.cwd || process.cwd();

  if (['Write', 'Edit', 'MultiEdit'].includes(tool)) {
    const file = ti.file_path ? (isAbsolute(ti.file_path) ? ti.file_path : resolve(cwd, ti.file_path)) : '';
    const texts = tool === 'Write' ? [ti.content] : tool === 'Edit' ? [ti.new_string] : (ti.edits || []).map((e) => e.new_string);
    const text = texts.filter((t) => typeof t === 'string').join('\n');
    if (!text) return;
    if (isEnvFile(file)) {
      // Public-prefixed secrets leak at build time even from a gitignored file.
      const exposed = parseEnv(text).filter((e) => publicPrefix(e.key) && e.value && (secretsIn(e.value).length || isSensitiveName(e.key)));
      if (exposed.length) {
        block(`${exposed.map((e) => e.key).join(', ')} would put a secret in a browser-exposed variable (${publicPrefix(exposed[0].key)} values are bundled into client JavaScript).\nUse a name without the public prefix and read it only in server code (route handler / server action).`);
      }
      const hits = secretsIn(text);
      if (hits.length && !isEnvTemplate(file) && inRepo(dirname(file)) && !ignoredByGit(file)) {
        block(`${basename(file)} is not gitignored, and this write puts live credentials in it:\n${describe(hits)}\nAdd \`.env*\` and \`!.env.example\` to .gitignore first.`);
      }
      if (hits.length && isEnvTemplate(file)) {
        block(`${basename(file)} is a template that gets committed, but this write puts real credentials in it:\n${describe(hits)}\nLeave values empty in templates; put real values in .env.local.`);
      }
      return;
    }
    const hits = secretsIn(text);
    if (hits.length) {
      block(`This edit to ${basename(file) || 'a file'} hardcodes live credentials:\n${describe(hits)}\nPut the value in .env.local (gitignored), read it with process.env.NAME on the server, and never in client code.`);
    }
    return;
  }

  if (tool === 'Bash') {
    const cmd = String(ti.command || '');
    if (/\bgit\s+add\b/.test(cmd)) {
      const envArg = cmd.split(/\s+/).find((t) => /(^|\/)\.env(\.[\w.-]+)?$/.test(t.replace(/['"]/g, '')) && !/example|sample|template/.test(t));
      if (envArg) block(`\`${cmd.trim()}\` stages an env file (${envArg}). Env files hold secrets and must stay out of git.`);
      if (/\s-f\b|--force/.test(cmd) && /\.env/.test(cmd)) block('Force-adding an ignored env file to git.');
    }
    if (/\bgit\s+commit\b/.test(cmd) && inRepo(cwd)) {
      let diff = '';
      try {
        diff = execFileSync('git', [...GIT_SAFE, '-C', cwd, 'diff', '--cached', '-U0', '--no-color', '--no-ext-diff', '--no-textconv'], { encoding: 'utf8', maxBuffer: 32 * 1024 * 1024, timeout: 10000 });
      } catch {
        return;
      }
      if (/\s-a\b|--all\b|\s-am\b/.test(cmd)) {
        try {
          diff += execFileSync('git', [...GIT_SAFE, '-C', cwd, 'diff', '-U0', '--no-color', '--no-ext-diff', '--no-textconv'], { encoding: 'utf8', maxBuffer: 32 * 1024 * 1024, timeout: 10000 });
        } catch {
          /* ignore */
        }
      }
      const added = diff.split('\n').filter((l) => l.startsWith('+') && !l.startsWith('+++')).map((l) => l.slice(1)).join('\n');
      const hits = secretsIn(added);
      if (hits.length) block(`This commit would add live credentials:\n${describe(hits)}\nUnstage them (\`git restore --staged <file>\`), move the values to a gitignored .env.local, and rotate anything that was already pushed.`);
    }
  }
}

main().catch(() => process.exit(0));
