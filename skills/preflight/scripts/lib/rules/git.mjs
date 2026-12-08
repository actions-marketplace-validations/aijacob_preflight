// Repository hygiene: sensitive files in the repo, secrets buried in git history.
import { spawn } from 'node:child_process';
import { defineRules, finding } from './registry.mjs';
import { view } from '../context.mjs';
import { scanTextForSecrets } from './secrets.mjs';
import { sha } from '../util.mjs';
import { GIT_SAFE } from '../walk.mjs';

defineRules([
  { id: 'git/sensitive-file', category: 'git', severity: 'critical', title: 'Sensitive file in the repository', why: 'This kind of file holds credentials, keys or private data and should never be in version control.', fix: 'Remove it from git (`git rm --cached <file>`), add it to .gitignore, rotate any credential it contains, and purge it from history (git filter-repo) if the repo was ever shared.', cwe: 'CWE-538' },
  { id: 'git/secret-in-history', category: 'git', severity: 'critical', title: 'Secret found in git history', why: 'A secret was committed at some point. Even if the current code no longer has it, anyone who clones the repo can read every past commit.', fix: 'Rotate the secret first (that is the real fix). Then optionally rewrite history with `git filter-repo` and force-push, and ask collaborators to re-clone.', cwe: 'CWE-538' },
]);

const SENSITIVE = [
  [/(^|\/)id_(rsa|dsa|ecdsa|ed25519)$/, 'critical', 'SSH private key'],
  [/\.(p12|pfx|jks|keystore|ppk)$/i, 'critical', 'certificate/keystore with a private key'],
  [/\.(pem|key)$/i, 'check-key', 'key file'],
  [/(^|\/)\.npmrc$/, 'check-npmrc', '.npmrc'],
  [/(^|\/)\.pypirc$/, 'check-password', '.pypirc'],
  [/(^|\/)\.netrc$/, 'high', '.netrc credentials file'],
  [/(^|\/)\.htpasswd$/, 'high', '.htpasswd password hashes'],
  [/(^|\/)(credentials|client_secret[\w-]*)\.json$/i, 'check-gcp', 'OAuth client / credentials file'],
  [/(^|\/)([\w-]*service[-_]?account[\w-]*|[\w-]*-firebase-adminsdk-[\w-]+)\.json$/i, 'check-gcp', 'service account key'],
  [/\.tfstate(\.backup)?$/, 'critical', 'Terraform state (contains resource secrets in plain text)'],
  [/\.tfvars$/, 'medium', 'Terraform variables file'],
  [/(^|\/)\.aws\/credentials$/, 'critical', 'AWS credentials file'],
  [/(^|\/)\.docker\/config\.json$/, 'high', 'Docker registry auth'],
  [/(^|\/)(kubeconfig|\.kube\/config)$/, 'critical', 'Kubernetes config'],
  [/\.(sqlite3?|db)$/i, 'medium', 'database file'],
  [/(^|\/)(?![^/]*\/)(?:[^/]{0,200}[^a-z/])?(dump|backup|bak|prod|production)(?:[^a-z][^/]{0,200})?\.sql(\.gz)?$/i, 'high', 'database dump'],
  [/\.(bak|backup|old|orig|swp)$/i, 'low', 'backup/editor file'],
  [/(^|\/)\.DS_Store$/, 'low', '.DS_Store (leaks file and folder names)'],
  [/(^|\/)\.vscode\/sftp\.json$/, 'check-password', 'VS Code SFTP config'],
  [/(^|\/)\.idea\/dataSources\.local\.xml$/, 'high', 'JetBrains database credentials'],
  [/(^|\/)wp-config\.php$/, 'check-wp', 'WordPress config'],
  [/(^|\/)\.(bash|zsh)_history$/, 'high', 'shell history'],
  [/(^|\/)(secrets?|credentials?)\.(ya?ml|json|txt|env)$/i, 'high', 'secrets file'],
];

export function checkGit(ctx) {
  const out = [];
  for (const f of ctx.files) {
    if (ctx.git.isRepo && !f.tracked && !f.untracked) continue; // ignored = fine
    for (const [re, sev, label] of SENSITIVE) {
      if (!re.test(f.path)) continue;
      if (label === 'database dump' && /(^|\/)(migrations?|migrate|schema|schemas|seeds?|fixtures?)\//i.test(f.path)) break; // schema changes, not data
      let severity = sev;
      let note = '';
      const txt = sev.startsWith('check-') ? view(f)?.raw || '' : '';
      if (sev === 'check-key') {
        if (!/PRIVATE KEY/.test(txt)) break;
        severity = 'critical';
        note = 'private key';
      } else if (sev === 'check-npmrc') {
        if (!/_authToken\s*=\s*(?!\$\{)\S+|_auth\s*=\s*\S+|_password\s*=/.test(txt)) break;
        severity = 'critical';
        note = 'npm auth token';
      } else if (sev === 'check-password') {
        if (!/"?password"?\s*[:=]\s*["']?[^"'\s,}]{3,}/i.test(txt)) break;
        severity = 'high';
      } else if (sev === 'check-gcp') {
        if (!/private_key|client_secret/.test(txt)) break;
        severity = /private_key/.test(txt) ? 'critical' : 'high';
      } else if (sev === 'check-wp') {
        if (!/define\(\s*['"]DB_PASSWORD['"]\s*,\s*['"][^'"]{3,}['"]/.test(txt)) break;
        severity = 'high';
        note = 'database password';
      }
      // A Helm/Kubernetes template or a file of ${VAR} references holds no secret values.
      if (label === 'secrets file' && /\{\{[\s\S]{0,200}\}\}|\$\{\w+\}/.test(view(f)?.raw || '') && !/:\s*["']?[A-Za-z0-9+/]{24,}={0,2}["']?\s*$/m.test((view(f)?.raw || '').replace(/\{\{[^}]*\}\}/g, ''))) break;
      // Test fixtures (TLS keys for a test database, sample keystores) are generated for tests, not stolen from production.
      if (f.isTest || f.isNonProd) {
        severity = 'low';
        note = `${note || label} in a test or example folder (if it is a generated fixture, this is fine; if it was ever used for anything real, rotate it)`;
      }
      out.push(finding('git/sensitive-file', {
        file: f,
        line: 1,
        severity,
        message: `\`${f.path}\` is a ${note || label}${f.untracked ? ' and it is not gitignored (not committed yet)' : ctx.git.isRepo ? ' committed to the repository' : ''}.`,
        snippet: f.path,
        matchKey: f.path,
      }));
      break;
    }
  }
  return out;
}

/** Stream `git log -p` and scan added lines for provider secrets. */
export function scanHistory(ctx, { maxCommits = 0 } = {}) {
  return new Promise((resolve) => {
    const out = [];
    if (!ctx.git.isRepo) return resolve({ findings: out, notes: ['Not a git repository: history scan skipped.'] });
    const args = [...GIT_SAFE, '-C', ctx.root, 'log', '--all', '-p', '-U0', '--no-color', '--no-ext-diff', '--no-textconv', '--diff-filter=AM', '--format=@@PFCOMMIT %H %aI'];
    if (maxCommits) args.push(`--max-count=${maxCommits}`);
    const child = spawn('git', args, { stdio: ['ignore', 'pipe', 'ignore'] });
    const seen = new Set();
    let commit = '';
    let date = '';
    let file = '';
    let buf = '';
    let commits = 0;
    const currentSecrets = ctx._currentSecretHashes || new Set();
    const alsoInHistory = new Map();
    const handle = (line) => {
      if (line.startsWith('@@PFCOMMIT ')) {
        [, commit, date] = line.split(' ');
        commits++;
        return;
      }
      if (line.startsWith('+++ ')) {
        file = line.slice(4).replace(/^b\//, '');
        return;
      }
      if (!line.startsWith('+') || line.startsWith('+++')) return;
      if (line.length > 5000) return;
      if (/(^|\/)(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lock)$/.test(file)) return;
      for (const hit of scanTextForSecrets(line.slice(1), { minSeverity: 'high', onlyHighConfidence: true })) {
        const key = sha(hit.secret);
        if (seen.has(key)) continue;
        seen.add(key);
        // A secret that is still in the current code is reported once, on its current-code finding, with this commit as evidence.
        if (currentSecrets.has(key)) {
          alsoInHistory.set(key, { commit: commit.slice(0, 8), date: date.slice(0, 10), file });
          continue;
        }
        out.push(finding('git/secret-in-history', {
          path: file,
          severity: hit.severity === 'critical' ? 'critical' : 'high',
          message: `${hit.name} (${hit.masked}) was committed in ${commit.slice(0, 8)} (${date.slice(0, 10)}) in \`${file}\`, and later removed: it is still readable in history.`,
          fix: `Rotate it: ${hit.rotate} Then consider purging history with git filter-repo.`,
          snippet: `${file} @ ${commit.slice(0, 8)}`,
          matchKey: key,
        }));
      }
    };
    child.stdout.setEncoding('utf8');
    child.stdout.on('data', (chunk) => {
      buf += chunk;
      let nl;
      while ((nl = buf.indexOf('\n')) !== -1) {
        handle(buf.slice(0, nl));
        buf = buf.slice(nl + 1);
      }
    });
    child.on('close', () => {
      if (buf) handle(buf);
      resolve({ findings: out, notes: [`History scan covered ${commits} commit(s).`], alsoInHistory });
    });
    child.on('error', () => resolve({ findings: out, notes: ['git is not available: history scan skipped.'], alsoInHistory, failed: true }));
  });
}
