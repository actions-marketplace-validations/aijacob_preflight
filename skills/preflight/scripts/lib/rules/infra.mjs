// Containers and CI/CD pipelines.
import { defineRules, finding, matches } from './registry.mjs';
import { view } from '../context.mjs';
import { isPlaceholder } from '../util.mjs';

defineRules([
  { id: 'infra/dockerfile-secret', category: 'infra', severity: 'high', title: 'Secret baked into a Docker image', why: 'ENV/ARG values are stored in the image layers and visible to anyone who can pull the image (`docker history`).', fix: 'Pass secrets at runtime (`docker run -e`, orchestrator secrets) or use BuildKit `--mount=type=secret` for build-time secrets.', cwe: 'CWE-538' },
  { id: 'infra/docker-copies-env', category: 'infra', severity: 'high', title: 'Docker build copies .env into the image', why: '`COPY . .` without a .dockerignore that excludes .env bakes your local secrets into the image.', fix: 'Add a .dockerignore with `.env*`, `.git`, `node_modules` and anything else private.', cwe: 'CWE-538' },
  { id: 'infra/dockerfile-root', category: 'infra', severity: 'low', title: 'Container runs as root', why: 'If the app is compromised, the attacker is root inside the container, which makes escaping or tampering much easier.', fix: 'Add a non-root user: `USER node` (official Node images) or `RUN adduser -D app && USER app`.', cwe: 'CWE-250' },
  { id: 'infra/compose-exposed-db', category: 'infra', severity: 'medium', title: 'Database port published on all interfaces', why: 'Mapping a database port as `5432:5432` publishes it on every network interface of the host, and Docker bypasses ufw/firewalld rules. On a VPS that is the open internet.', fix: 'Bind to localhost (`"127.0.0.1:5432:5432"`) or remove the port mapping and connect over the compose network.', cwe: 'CWE-668' },
  { id: 'infra/compose-default-password', category: 'infra', severity: 'medium', title: 'Default database password in compose file', why: 'Well-known passwords like "postgres" or "password" are the first thing scanners try.', fix: 'Use `${POSTGRES_PASSWORD}` from an untracked .env file and a long random value.', cwe: 'CWE-1393' },
  { id: 'ci/pwn-request', category: 'ci', severity: 'critical', title: 'pull_request_target checks out untrusted PR code', why: 'Workflows on `pull_request_target` run with repository secrets and write access. Checking out the PR head and running it lets any fork author steal your secrets or push to your repo.', fix: 'Use `pull_request` for builds/tests. If you need `pull_request_target`, never check out or execute the PR head ref.', cwe: 'CWE-829' },
  { id: 'ci/script-injection', category: 'ci', severity: 'high', title: 'Untrusted input interpolated into a workflow script', why: '`${{ github.event.* }}` values like issue titles, PR bodies and branch names are attacker-controlled. Inlined into `run:`, they execute as shell code with your workflow\'s secrets.', fix: 'Pass them through an environment variable: `env: TITLE: ${{ github.event.issue.title }}` then use `"$TITLE"` in the script.', cwe: 'CWE-94' },
  { id: 'ci/unpinned-action', category: 'ci', severity: 'low', title: 'Third-party action not pinned to a commit SHA', why: 'Tags like `@v1` can be moved by the action owner (or whoever compromises them) to malicious code, as happened with tj-actions/changed-files in 2025.', fix: 'Pin third-party actions to a full commit SHA (`uses: owner/action@<40-char sha> # v1.2.3`) and let Dependabot/Renovate update them.', cwe: 'CWE-829' },
  { id: 'ci/write-all-permissions', category: 'ci', severity: 'medium', title: 'Workflow token has write-all permissions', why: 'Every step (including third-party actions) gets a token that can push code, edit releases and change settings.', fix: 'Set `permissions: contents: read` at the top and grant only what each job needs.', cwe: 'CWE-250' },
  { id: 'ci/secret-in-logs', category: 'ci', severity: 'high', title: 'Secret echoed in a workflow step', why: 'Printing a secret (even partly, or transformed) can bypass GitHub\'s log masking and leak it in public logs.', fix: 'Never echo secrets. Pass them as env vars to the commands that need them.', cwe: 'CWE-532' },
]);

const UNTRUSTED_CTX = /\$\{\{\s*(?:github\.event\.(?:issue\.(?:title|body)|pull_request\.(?:title|body|head\.ref|head\.label|head\.repo\.default_branch)|comment\.body|review\.body|review_comment\.body|pages\.[^}]{0,800}\.page_name|commits\.[^}]{0,800}\.(?:message|author\.(?:email|name))|head_commit\.(?:message|author\.(?:email|name))|discussion\.(?:title|body)|workflow_run\.(?:head_branch|head_commit\.message|display_title))|github\.head_ref)\s*\}\}/;

export function checkInfra(ctx) {
  const out = [];
  const dockerignore = ctx.files.find((f) => f.base === '.dockerignore');
  const ignoresEnv = dockerignore && /^\s*(?:\*\*\/)?\.env/m.test(view(dockerignore)?.raw || '');
  const hasEnvFile = ctx.files.some((f) => f.isEnv && !/example|sample|template/i.test(f.base));

  for (const f of ctx.files) {
    const v = view(f);
    if (!v) continue;
    if (f.lang === 'docker') {
      const code = v.code;
      for (const m of matches(code, /^[ \t]*(ENV|ARG)[ \t]+([A-Za-z_]*(?:SECRET|PASSWORD|PASSWD|TOKEN|API_KEY|APIKEY|PRIVATE_KEY|ACCESS_KEY|DATABASE_URL|CREDENTIALS)[A-Za-z_]*)(?:[ \t]*=[ \t]*|[ \t]+)(["']?)([^\s"'$]{1,800})\3/gim)) {
        if (isPlaceholder(m[4]) || m[4].length < 6) continue;
        out.push(finding('infra/dockerfile-secret', { file: f, index: m.index, message: `\`${m[1]} ${m[2]}\` has a literal value in the Dockerfile.`, snippet: `${m[1]} ${m[2]}=***` }));
      }
      if (/^\s*(?:COPY|ADD)\s+(?:--[\w=:-]+\s+)*\.\s+/m.test(code) && hasEnvFile && !ignoresEnv) {
        const m = code.match(/^\s*(?:COPY|ADD)\s+(?:--[\w=:-]+\s+)*\.\s+/m);
        out.push(finding('infra/docker-copies-env', { file: f, index: m.index, message: dockerignore ? '.dockerignore exists but does not exclude .env files.' : 'There is no .dockerignore, and an .env file exists in the build context.' }));
      }
      const stages = code.split(/^\s*FROM\s+/im);
      const last = stages[stages.length - 1] || '';
      if (stages.length > 1 && !/^\s*USER\s+(?!root\b|0\b)\S+/im.test(last) && !/distroless[^\n]{0,800}nonroot|:nonroot|chainguard|-unprivileged|rootless/i.test(last.split('\n')[0])) {
        const froms = [...matches(code, /^[ \t]*FROM[ \t]+(?:--\S+[ \t]+)*(\S+)(?:[ \t]+AS[ \t]+(\S+))?/gim)];
        const lastFrom = froms[froms.length - 1];
        const multi = froms.length > 1;
        const stage = lastFrom ? `\`FROM ${lastFrom[1]}${lastFrom[2] ? ` AS ${lastFrom[2]}` : ''}\`` : 'the final stage';
        out.push(finding('infra/dockerfile-root', {
          file: f,
          index: lastFrom ? lastFrom.index : 0,
          message: `The final stage (${stage}) never switches to a non-root USER, so the container runs as root.${multi ? ' A USER set in an earlier build stage does not carry over to the final image.' : ''}`,
          matchKey: f.path,
        }));
      }
    }
    if (f.lang === 'yaml' && /(^|\/)(docker-)?compose[\w.-]*\.ya?ml$/.test(f.path)) {
      const code = v.code;
      for (const m of matches(code, /^\s*-\s*["']?(?:0\.0\.0\.0:)?(5432|3306|27017|6379|9200|5984|8086|11211|1433|26257|7687|9042)(?::\d+)?["']?\s*$/gm)) {
        out.push(finding('infra/compose-exposed-db', { file: f, index: m.index, message: `Port ${m[1]} is published on all host interfaces.` }));
      }
      for (const m of matches(code, /(POSTGRES_PASSWORD|MYSQL_ROOT_PASSWORD|MYSQL_PASSWORD|MONGO_INITDB_ROOT_PASSWORD|MARIADB_ROOT_PASSWORD|REDIS_PASSWORD|RABBITMQ_DEFAULT_PASS)\s*[:=]\s*["']?(postgres|password|root|admin|example|secret|changeme|123456|mysql|mongo|test|pass)["']?\s*$/gim)) {
        out.push(finding('infra/compose-default-password', { file: f, index: m.index, message: `\`${m[1]}\` is "${m[2]}".` }));
      }
    }
    if (f.lang === 'yaml' && /(^|\/)\.github\/workflows\/[^/]{1,800}\.ya?ml$/.test(f.path)) {
      const raw = v.raw;
      if (/pull_request_target/.test(raw)) {
        const m = raw.match(/ref\s*:\s*\$\{\{\s*github\.event\.pull_request\.head\.(?:sha|ref)\s*\}\}|ref\s*:\s*refs\/pull\/\$\{\{[^}]{0,800}\}\}\/(?:merge|head)|github\.head_ref/);
        if (m && /actions\/checkout/.test(raw)) out.push(finding('ci/pwn-request', { file: f, index: m.index }));
      }
      const lines = raw.split('\n');
      let inRun = false;
      let runIndent = -1;
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        const indent = line.search(/\S/);
        const rm = line.match(/^(\s*)(?:-\s*)?run\s*:\s*(.*)$/);
        if (rm) {
          inRun = true;
          runIndent = rm[1].length;
          if (UNTRUSTED_CTX.test(rm[2])) out.push(finding('ci/script-injection', { file: f, line: i + 1, message: `\`run:\` interpolates ${rm[2].match(UNTRUSTED_CTX)[0]} directly into the shell.` }));
          if (printsSecret(rm[2])) out.push(finding('ci/secret-in-logs', { file: f, line: i + 1 }));
          continue;
        }
        if (inRun) {
          if (line.trim() && indent <= runIndent) inRun = false;
          else {
            const um = line.match(UNTRUSTED_CTX);
            if (um) out.push(finding('ci/script-injection', { file: f, line: i + 1, message: `\`run:\` script interpolates ${um[0]} directly into the shell.` }));
            if (printsSecret(line)) out.push(finding('ci/secret-in-logs', { file: f, line: i + 1 }));
          }
        }
      }
      const unpinned = [...raw.matchAll(/^\s*(?:-\s*)?uses\s*:\s*["']?([\w.-]+\/[\w./-]+)@([\w.-]+)["']?/gm)].filter((m) => !/^(actions|github)\//.test(m[1]) && !/^[0-9a-f]{40}$/.test(m[2]));
      if (unpinned.length) {
        const first = unpinned[0];
        out.push(finding('ci/unpinned-action', { file: f, index: first.index, message: `${unpinned.length} third-party action(s) pinned to a movable tag: ${[...new Set(unpinned.map((m) => `${m[1]}@${m[2]}`))].slice(0, 4).join(', ')}.`, matchKey: f.path }));
      }
      for (const m of matches(raw, /^\s*permissions\s*:\s*write-all\s*$/gm)) out.push(finding('ci/write-all-permissions', { file: f, index: m.index }));
    }
  }
  return out;
}

// `echo ${{ secrets.X }}` prints to the log; `echo "...${{ secrets.X }}" > .npmrc` writes a file.
function printsSecret(line) {
  if (!/\b(?:echo|printf)\b[^\n]{0,800}\$\{\{\s*secrets\./.test(line)) return false;
  if (/\|\s*tee\b/.test(line)) return true;
  return !/(?<![0-9&>])>{1,2}\s*(?!&)["']?[\w.\/~$-]/.test(line.slice(line.indexOf('secrets.')));
}
