// GitHub Actions audit. Reads the workflow as a structure (triggers, jobs, steps), so a check can combine facts a
// line pattern cannot: who can start this workflow, what it checks out, which secrets the job holds, what it runs.
//
// The checks are written from scratch. The weakness classes come from public research, mainly zizmor (MIT), poutine
// (Apache-2.0) and the agentic workflow vectors documented by Trail of Bits.
import { parseYaml, get, lineOf, text, entries, items, strings } from './yaml.mjs';

/** key -> severity, title, cwe, why it matters, how to fix it. Both the CLI and the docs read this table. */
export const WORKFLOW_CHECKS = {
  'script-injection': { severity: 'critical', cwe: 'CWE-78', title: 'Untrusted GitHub context interpolated into a script', why: 'Issue titles, pull request bodies and branch names are written by strangers. GitHub pastes them into the script before the shell or Node reads it, so they run as code with the job\'s token and secrets.', fix: 'Pass the value through `env:` and use "$NAME" in the script (or `process.env.NAME` in actions/github-script).' },
  'untrusted-checkout': { severity: 'critical', cwe: 'CWE-829', title: 'Privileged workflow checks out code from a fork', why: 'pull_request_target, workflow_run and issue_comment run with the repository\'s secrets, a write token and the shared cache. Building or testing a fork\'s code there hands all of them to its author. The TanStack and AsyncAPI npm compromises of 2026 started this way.', fix: 'Build and test forks under `pull_request`, which has no secrets. Pass results to a separate privileged workflow as plain data, and never check out or run the pull request head there.' },
  'env-file-injection': { severity: 'high', cwe: 'CWE-78', title: 'Privileged workflow writes untrusted data to GITHUB_ENV or GITHUB_PATH', why: 'A newline in the value adds another variable such as LD_PRELOAD or NODE_OPTIONS, which runs code in every later step.', fix: 'Write to GITHUB_OUTPUT instead, or check the value against a strict pattern (for example digits only) before writing it.' },
  'cache-in-release': { severity: 'medium', cwe: 'CWE-349', title: 'Release job restores a shared build cache', why: 'Any workflow that runs on the default branch\'s cache scope can plant an entry. A release job that restores it ships the attacker\'s files with your signature. This is how the TanStack packages were poisoned in May 2026.', fix: 'Turn caching off in jobs that publish (`cache: false`, `no-cache: true`, remove actions/cache). Release builds are rare enough to start clean.' },
  'credentials-in-artifact': { severity: 'high', cwe: 'CWE-522', title: 'Repository token can end up in an uploaded artifact', why: 'actions/checkout before v6 stores the job token in .git/config, and this job uploads the whole folder. Anyone who can download the artifact gets the token while the workflow is still running.', fix: 'Add `persist-credentials: false` to the checkout step and upload only the build output folder.' },
  'all-secrets-exposed': { severity: 'high', cwe: 'CWE-522', title: 'Every repository secret handed to one step', why: '`toJSON(secrets)` or a computed secret name puts all secrets into the runner\'s memory, so one bad dependency or action takes everything. Stealer worms add exactly this line to the repositories they infect.', fix: 'Name each secret a step needs: `env: { NPM_TOKEN: ${{ secrets.NPM_TOKEN }} }`.' },
  'secrets-inherit': { severity: 'medium', cwe: 'CWE-522', title: 'All secrets passed to a workflow in another repository', why: '`secrets: inherit` gives the called workflow every secret of this repository, including ones added later.', fix: 'List the secrets that workflow needs under `secrets:`.' },
  'spoofable-bot-check': { severity: 'high', cwe: 'CWE-290', title: 'Bot check that anyone can pass', why: '`github.actor` is whoever triggered the latest event, not who opened the pull request. An attacker gets Dependabot to act last on their own pull request, and the check passes.', fix: 'Compare `github.event.pull_request.user.login` instead, and also require `github.event.pull_request.head.repo.full_name == github.repository`.' },
  'insecure-commands': { severity: 'high', cwe: 'CWE-78', title: 'Unsafe workflow commands switched back on', why: 'With ACTIONS_ALLOW_UNSECURE_COMMANDS, any line a step prints can set environment variables for later steps, so untrusted text in a log becomes code.', fix: 'Remove the variable and write to $GITHUB_ENV or $GITHUB_OUTPUT.' },
  'container-password': { severity: 'high', cwe: 'CWE-798', title: 'Registry password written in a workflow', why: 'Everyone who can read the repository can read the password.', fix: 'Rotate it and use `password: ${{ secrets.REGISTRY_PASSWORD }}`.' },
  'self-hosted-pr': { severity: 'medium', cwe: 'CWE-250', title: 'Pull requests run on a self-hosted runner', why: 'On a public repository a fork\'s pull request runs its own code on your machine. Unless the runner is destroyed after each job, it can stay there and wait for the next one, which may hold secrets.', fix: 'Use GitHub-hosted runners for pull requests, or ephemeral runners with approval required for all outside contributors.' },
  'hijacked-action': { severity: 'high', cwe: 'CWE-506', title: 'Action whose tags were hijacked before, still used by tag', why: 'Attackers moved this action\'s version tags to credential-stealing code. A tag can be moved again; a commit cannot.', fix: 'Pin the full commit SHA of a release you have checked. If the workflow ran during the incident, rotate every secret it could reach.' },
  'unpinned-action': { severity: 'low', cwe: 'CWE-829', title: 'Third-party action not pinned to a commit', why: 'Whoever controls the action, or steals its maintainer\'s token, can move the tag to new code that runs with your secrets.', fix: 'Pin the full commit SHA with the version in a comment, and let Dependabot or Renovate update it.' },
  'write-all': { severity: 'medium', cwe: 'CWE-250', title: 'Workflow token can write everything', why: 'Every step, including third-party actions, gets a token that can push code and change releases.', fix: 'Set `permissions: contents: read` at the top and add single permissions to the jobs that need them.' },
  'no-permissions': { severity: 'medium', cwe: 'CWE-276', title: 'Workflow strangers can start does not limit its token', why: 'Without a `permissions:` block the token gets the repository default, which is write access to everything on older repositories.', fix: 'Add `permissions: contents: read` at the top and only what each job needs below it.' },
  'long-lived-publish-token': { severity: 'low', cwe: 'CWE-522', title: 'Package published with a long-lived token', why: 'A stored publish token works from anywhere until someone revokes it. Stolen ones were behind the cline, Trivy and LiteLLM releases of 2026.', fix: 'Use trusted publishing (OIDC) on npm, PyPI, crates.io or RubyGems: add `permissions: id-token: write`, register the workflow with the registry, then delete the token.' },
  'always-true-condition': { severity: 'medium', cwe: 'CWE-571', title: 'Condition that is always true', why: 'Text outside `${{ }}` in an `if:` turns the result into a non-empty string, which counts as true. The guard never stops anything.', fix: 'Write the whole condition without `${{ }}`: `if: github.actor == \'me\' && inputs.deploy`.' },
  'bypassable-contains': { severity: 'low', cwe: 'CWE-183', title: 'Allowlist check that matches part of a name', why: '`contains(\'main develop\', github.ref_name)` looks for a piece of text, so a branch called `mai` passes too.', fix: 'Check a real list: `contains(fromJSON(\'["main", "develop"]\'), github.ref_name)`.' },
  'agent-open-to-all': { severity: 'critical', cwe: 'CWE-862', title: 'Anyone on GitHub can give instructions to this workflow\'s AI agent', why: 'The action normally answers only people with write access. `*` removes that limit, so a stranger\'s comment steers an agent that holds the job\'s token and secrets.', fix: 'Remove the wildcard and list the users who may trigger it.' },
  'agent-no-guardrails': { severity: 'high', cwe: 'CWE-1427', title: 'AI agent runs without limits on text strangers write', why: 'The agent reads issues, comments or pull requests from outside and may run any command. Instructions hidden in that text can make it print secrets or push code.', fix: 'Drop the bypass flag, allow only the exact tools needed, give the job a read-only token, and keep other secrets out of it.' },
  'agent-untrusted-prompt': { severity: 'medium', cwe: 'CWE-1427', title: 'Text from strangers goes straight into an AI agent\'s prompt', why: 'A title, comment or branch name becomes part of the instructions, so its author can add their own.', fix: 'Have the agent fetch the text itself as data, tell it that content is untrusted, and give the job a read-only token without other secrets.' },
  'agent-output-executed': { severity: 'high', cwe: 'CWE-94', title: 'AI agent\'s answer pasted into a script', why: 'The answer can be steered by whatever the agent read, and here it becomes shell or JavaScript code.', fix: 'Pass it through `env:` and treat it as data. Check it against an allowlist before acting on it.' },
};

// ---------- what counts as untrusted ----------
const EXPR = /\$\{\{([\s\S]{0,2000}?)\}\}/g;
const STRANGER_FIELD = /\bgithub\s*\.\s*(?:event\s*\.\s*(?:issue\s*\.\s*(?:title|body)|pull_request\s*\.\s*(?:title|body|head\s*\.\s*(?:ref|label|repo\s*\.\s*(?:default_branch|description|homepage)))|(?:comment|review|review_comment)\s*\.\s*body|discussion\s*\.\s*(?:title|body)|pages\b[^\s)]{0,40}page_name|(?:head_commit|commits\b[^\s)]{0,20})\s*\.\s*(?:message|author\s*\.\s*(?:name|email)|committer\s*\.\s*(?:name|email))|workflow_run\s*\.\s*(?:head_branch|display_title|head_commit\s*\.\s*message|pull_requests\b[^\s)]{0,40}ref))|head_ref)\b|toJSON\(\s*github(?:\s*\.\s*event(?:\s*\.\s*(?:issue|pull_request|comment|discussion|review|head_commit|commits|workflow_run))?)?\s*\)/i;
const PR_HEAD = /github\s*\.\s*event\s*\.\s*pull_request\s*\.\s*head\s*\.\s*(?:sha|ref|repo)|github\s*\.\s*head_ref|github\s*\.\s*event\s*\.\s*workflow_run\s*\.\s*(?:head_sha|head_branch|head_repository|head_commit)|refs\/pull\//i;
const AUTHOR_GATE = /author_association|getCollaboratorPermissionLevel|collaborators\/[^\s"']{0,80}\/permission|check-user-permission|get-user-permission/i;
const SAME_REPO_GATE = /head\s*\.\s*repo\s*\.\s*(?:full_name|fork|owner)|head_repository\s*\.\s*(?:full_name|fork)|github\.event\.pull_request\.head\.repo/i;

/** The untrusted value an expression would paste, or null. Comparisons and contains() only ever give true or false. */
export function strangerValue(value) {
  for (const m of String(value).matchAll(EXPR)) {
    const inner = m[1].replace(/\b(?:contains|startsWith|endsWith|hashFiles)\s*\((?:[^()]|\([^()]*\))*\)/gi, 'true');
    const hit = inner.match(STRANGER_FIELD);
    if (!hit) continue;
    const at = inner.slice(hit.index + hit[0].length);
    if (/^\s*(?:[!=]=|[<>])/.test(at) || /[!=]=\s*$/.test(inner.slice(0, hit.index))) continue;
    // `a && 'x' || 'y'` uses the value as a yes or no, unless it is the last operand.
    if (/^\s*&&/.test(at)) continue;
    return m[0].replace(/\s+/g, ' ');
  }
  return null;
}

const PRIVILEGED = ['pull_request_target', 'workflow_run', 'issue_comment'];
const OUTSIDER = [...PRIVILEGED, 'issues', 'discussion', 'discussion_comment', 'pull_request_review', 'pull_request_review_comment', 'fork', 'watch', 'gollum'];

const HIJACKED = /^(?:tj-actions\/(?:changed-files|eslint-changed-files)|reviewdog\/action-setup|aquasecurity\/(?:trivy-action|setup-trivy)|actions-cool\/(?:issues-helper|maintain-one-comment))$/i;
const PUBLISH_ACTION = /^(?:pypa\/gh-action-pypi-publish|softprops\/action-gh-release|ncipollo\/release-action|goreleaser\/goreleaser-action|js-devtools\/npm-publish|changesets\/action|cycjimmy\/semantic-release-action|rubygems\/release-gem|rust-lang\/crates-io-auth-action|katyo\/publish-crates|gradle\/publish|release-drafter\/release-drafter)$/i;
const PUBLISH_CMD = /\b(?:npm|pnpm|yarn(?:\s+npm)?|bun|lerna)\s+(?:run\s+)?publish\b(?![^\n]*--dry-run)|\btwine\s+upload\b|\b(?:poetry|uv|hatch|flit|pdm)\s+publish\b|\bcargo\s+publish\b(?![^\n]*--dry-run)|\bgem\s+push\b|\bgh\s+release\s+(?:create|upload)\b|\bsemantic-release\b|\bchangeset\s+publish\b|\bvsce\s+publish\b|\bdotnet\s+nuget\s+push\b/;
const CACHE_ACTION = /^(?:actions\/cache(?:\/restore)?|swatinem\/rust-cache|mozilla-actions\/sccache-action|hendrikmuys\/ccache-action)$/i;
const SETUP_WITH_CACHE = /^(?:actions\/setup-(?:node|python|java|dotnet)|ruby\/setup-ruby|pnpm\/action-setup|actions-rust-lang\/setup-rust-toolchain)$/i;

const AGENT_ACTION = /^(?:anthropics\/claude-code-(?:base-)?action|google-github-actions\/run-gemini-cli|google-gemini\/gemini-cli-action|openai\/codex-action|actions\/ai-inference|cursor\/[\w-]*action|sst\/opencode\/github|block\/goose[\w/-]*)$/i;
const AGENT_CLI = /(?:^|[\s;&|(])(?:npx\s+(?:-y\s+)?)?(?:@anthropic-ai\/claude-code|claude|codex|gemini|opencode|cursor-agent|aider|goose|copilot)\s+(?:[^\n|;&]*\s)?(?:-p\b|--print\b|exec\b|run\b|--prompt\b|--message\b|--yolo\b|--dangerously)/m;
const NO_LIMITS = /--dangerously-skip-permissions|--dangerously-bypass-approvals-and-sandbox|--allow-dangerously-skip-permissions|--yolo\b|--approval-mode[= ]yolo|danger-full-access|bypassPermissions|\bBash\(\s*\*?(?::\*)?\s*\)|(?:allowed_?tools|allowedTools)["']?[\s:=]+["']?(?:[\w(),:* ]*,\s*)?Bash(?=["',\s]|$)|--allow-all-tools\b/i;

const actionOf = (uses) => uses.split('@')[0].trim();
const major = (uses, comment) => {
  const m = `${uses.split('@')[1] || ''} ${comment}`.match(/\bv?(\d{1,3})(?:\.\d+)*\b(?![0-9a-f])/);
  return m && !/^[0-9a-f]{40}$/.test(m[0]) ? Number(m[1]) : null;
};

function triggersOf(doc) {
  const on = get(doc, 'on') || get(doc, 'true');
  if (!on) return new Map();
  if (on.k === 'map') return new Map(entries(on).map((e) => [e.key, e.value]));
  return new Map(items(on).map((x) => [text(x), null]));
}

function stepsOf(node, src) {
  return items(node).filter((s) => s.k === 'map').map((s) => {
    const uses = text(get(s, 'uses')).trim();
    const usesLine = lineOf(s, 'uses');
    return {
      node: s,
      line: s.line,
      id: text(get(s, 'id')),
      name: text(get(s, 'name')),
      uses,
      action: actionOf(uses),
      usesLine,
      comment: usesLine ? (src[usesLine - 1] || '').split('#')[1] || '' : '',
      with: get(s, 'with'),
      env: get(s, 'env'),
      run: get(s, 'run'),
      if: get(s, 'if'),
    };
  });
}

const isWorkflow = (path) => /(^|\/)\.(?:github|gitea|forgejo)\/workflows\/[^/]+\.ya?ml$/i.test(path);
const isAction = (path) => /(^|\/)action\.ya?ml$/i.test(path);
export const isPipelineFile = (path) => isWorkflow(path) || isAction(path);

/**
 * @returns {{check:string,line:number,detail:string,severity?:string}[] | null} null when the file cannot be read as YAML
 */
export function auditWorkflow(path, source) {
  const doc = parseYaml(source);
  if (!doc || doc.k !== 'map') return null;
  const src = source.split(/\r?\n/);
  const out = [];
  const seen = new Set();
  const add = (check, line, detail, severity) => {
    const k = `${check}:${line}`;
    if (seen.has(k)) return;
    seen.add(k);
    out.push({ check, line: line || 1, detail, severity: severity || WORKFLOW_CHECKS[check].severity });
  };

  if (isAction(path) && !isWorkflow(path)) {
    const steps = stepsOf(get(doc, 'runs', 'steps'), src);
    for (const s of steps) scriptChecks(s, { add, agents: agentIds(steps), privileged: true });
    pins(steps, add);
    return out;
  }
  const jobs = get(doc, 'jobs');
  if (!jobs || jobs.k !== 'map') return out;

  const on = triggersOf(doc);
  const privileged = PRIVILEGED.some((t) => on.has(t));
  const outsider = OUTSIDER.some((t) => on.has(t));
  const names = [...on.keys()].filter((t) => OUTSIDER.includes(t)).join(', ');
  const isRelease = on.has('release') || !!(on.get('push')?.k === 'map' && get(on.get('push'), 'tags') && !get(on.get('push'), 'branches'));
  const topEnv = get(doc, 'env');
  const topPerm = get(doc, 'permissions');

  if (text(topPerm) === 'write-all') add('write-all', lineOf(doc, 'permissions'), '`permissions: write-all` applies to every job.');
  insecureCommands(topEnv, add);

  for (const { key: name, value: job } of entries(jobs)) {
    if (job.k !== 'map') continue;
    const steps = stepsOf(get(job, 'steps'), src);
    const perm = get(job, 'permissions');
    const jobIf = text(get(job, 'if'));
    const uses = text(get(job, 'uses')).trim();
    if (text(perm) === 'write-all') add('write-all', lineOf(job, 'permissions'), `Job \`${name}\` has \`permissions: write-all\`.`);
    if (outsider && !topPerm && !perm && !uses) add('no-permissions', jobs.items.get(name).line, `Job \`${name}\` starts on ${names} and has no \`permissions:\` block.`);

    // Reusable workflows
    if (uses) {
      if (text(get(job, 'secrets')) === 'inherit' && !uses.startsWith('./')) add('secrets-inherit', lineOf(job, 'secrets'), `\`${uses}\` receives every secret of this repository.`);
      pinned(uses, lineOf(job, 'uses'), add);
    }
    condition(get(job, 'if'), lineOf(job, 'if'), add);
    insecureCommands(get(job, 'env'), add);

    const password = get(job, 'container', 'credentials', 'password');
    if (password && text(password) && !text(password).includes('${{')) add('container-password', password.line, `Job \`${name}\` has a literal container registry password.`);
    for (const { value: svc } of entries(get(job, 'services'))) {
      const p = get(svc, 'credentials', 'password');
      if (p && text(p) && !text(p).includes('${{')) add('container-password', p.line, 'A service container has a literal registry password.');
    }

    const runner = [...strings(get(job, 'runs-on'))].map((x) => x.value).join(' ');
    if (/\bself-hosted\b/i.test(runner) && (on.has('pull_request') || on.has('pull_request_target')) && !SAME_REPO_GATE.test(jobIf)) add('self-hosted-pr', lineOf(job, 'runs-on'), `Job \`${name}\` runs pull requests on \`${runner.trim()}\`.`);

    const agents = agentIds(steps);
    for (const s of steps) {
      scriptChecks(s, { add, agents, privileged: privileged || outsider, onlyPr: !outsider && on.has('pull_request') });
      condition(s.if, lineOf(s.node, 'if'), add);
      insecureCommands(s.env, add);
    }
    pins(steps, add);
    allSecrets(job, add);

    if (privileged) {
      forkCheckout(steps, { add, jobIf, on });
      envFiles(steps, { add, envs: [topEnv, get(job, 'env')] });
    }
    const guard = `${jobIf} ${text(get(doc, 'if'))}`;
    if (outsider) {
      agentChecks(steps, { add, guard, names, topEnv, jobEnv: get(job, 'env'), perm: perm || topPerm, job });
      for (const [node, line] of [[get(job, 'if'), lineOf(job, 'if')], ...steps.map((s) => [s.if, lineOf(s.node, 'if')])]) {
        const m = text(node).match(/github\.(?:actor|triggering_actor)\s*==\s*['"]([\w-]+\[bot\])['"]|['"]([\w-]+\[bot\])['"]\s*==\s*github\.(?:actor|triggering_actor)/);
        // It matters where the bot gets extra trust on somebody else's pull request.
        if (m && (on.has('pull_request_target') || on.has('workflow_run')) && !/pull_request\.user\.login/.test(text(node))) add('spoofable-bot-check', line, `\`${m[0]}\` decides what this ${names} workflow may do.`);
      }
    }
    releaseChecks(steps, { add, isRelease, job, doc });
    artifactCredentials(steps, add);
  }
  return out;
}

// ---------- single checks ----------
function agentIds(steps) {
  return new Set(steps.filter((s) => AGENT_ACTION.test(s.action) && s.id).map((s) => s.id));
}

function scriptChecks(s, { add, agents, privileged, onlyPr }) {
  const scripts = [];
  if (s.run) scripts.push(s.run);
  if (/^actions\/github-script$/i.test(s.action) && get(s.with, 'script')) scripts.push(get(s.with, 'script'));
  for (const node of scripts) {
    for (const l of node.lines || []) {
      const hit = strangerValue(l.text);
      if (hit) add('script-injection', l.n, `${hit} is pasted into the script.${onlyPr ? ' Pull requests from forks run without secrets, but branches pushed to this repository run with them.' : ''}`, privileged || !onlyPr ? 'critical' : 'high');
      const m = l.text.match(/\$\{\{\s*steps\.([\w-]+)\.outputs\.[\w-]+[^}]{0,80}\}\}/);
      if (m && agents.has(m[1])) add('agent-output-executed', l.n, `${m[0]} is the agent's own text.`);
    }
  }
}

function condition(node, line, add) {
  const v = text(node);
  if (!v || !v.includes('${{')) return;
  const outside = v.replace(EXPR, '');
  // `|` keeps the final line break, which is text outside the expression too.
  if (outside.length && (outside.trim() || (node.block && /\n$/.test(v)))) add('always-true-condition', line, `\`if: ${v.trim().replace(/\s+/g, ' ').slice(0, 90)}\` becomes a non-empty string.`);
  looseContains(v, line, add);
}

function looseContains(v, line, add) {
  const m = v.match(/contains\(\s*'([^']*\s[^']*)'\s*,\s*(github\.(?:ref|ref_name|head_ref|base_ref|actor|repository)[\w.]*)/);
  if (m) add('bypassable-contains', line, `\`${m[2]}\` only has to be part of '${m[1].slice(0, 60)}'.`);
}

function insecureCommands(env, add) {
  const v = get(env, 'ACTIONS_ALLOW_UNSECURE_COMMANDS');
  if (v && /^(?:true|1|yes)$/i.test(text(v))) add('insecure-commands', v.line, 'ACTIONS_ALLOW_UNSECURE_COMMANDS is on.');
}

function pinned(uses, line, add) {
  if (!uses.includes('@') || /^(?:\.\/|docker:\/\/)/.test(uses)) return;
  const [action, ref] = uses.split('@');
  if (/^[0-9a-f]{40}$/i.test(ref) || uses.includes('${{')) return;
  if (HIJACKED.test(action.split('/').slice(0, 2).join('/'))) add('hijacked-action', line, `\`${uses}\` follows a tag that was moved to malicious code once.`);
  else if (!/^(?:actions|github)\//i.test(action)) add('unpinned-action', line, `\`${uses}\` can change without you noticing.`);
}

function pins(steps, add) {
  for (const s of steps) if (s.uses) pinned(s.uses, s.usesLine, add);
}

function allSecrets(job, add) {
  for (const s of strings(job)) {
    for (const l of s.lines || [{ n: s.line, text: s.value }]) {
      if (/\$\{\{[^}]{0,400}(?:toJSON\(\s*secrets\s*\)|\bsecrets\s*\[\s*(?!['"]))/i.test(l.text)) add('all-secrets-exposed', l.n, 'The whole `secrets` context is read here.');
    }
  }
}

const RUNS_PROJECT_CODE = /\b(?:npm|pnpm|yarn|bun)\s+(?:ci|i|install|run|test|exec|build)\b|\bnpx\b|\bpip3?\s+install\s+(?:-e\s+)?(?:\.|-r)|\b(?:make|tox|pytest|cargo|go\s+(?:test|build|run|generate)|gradle|mvn|bundle|composer|poetry|uv\s+(?:run|sync))\b|(?:^|[\s;&|])\.{0,2}\/[\w./-]+|\b(?:bash|sh|node|python3?|ruby)\s+[\w./-]+\.\w+/m;

function forkCheckout(steps, { add, jobIf, on }) {
  let checkedOut = null;
  for (const s of steps) {
    const guard = `${jobIf} ${text(s.if)}`;
    if (SAME_REPO_GATE.test(guard)) continue;
    const run = text(s.run);
    if (/^actions\/checkout$/i.test(s.action)) {
      const ref = `${text(get(s.with, 'ref'))} ${text(get(s.with, 'repository'))}`;
      if (!PR_HEAD.test(ref)) continue;
      // From v7 on, checkout refuses fork code on these triggers unless it is told not to.
      const v = major(s.uses, s.comment);
      const allowed = /^true$/i.test(text(get(s.with, 'allow-unsafe-pr-checkout')));
      if (v >= 7 && !allowed && !on.has('issue_comment')) continue;
      checkedOut = { line: get(s.with, 'ref')?.line || s.usesLine || s.line, what: ref.trim() };
    } else {
      const l = (s.run?.lines || []).find((x) => /\bgh\s+pr\s+checkout\b|\bgit\s+(?:fetch|checkout|pull)\b[^\n]*(?:pull\/|refs\/pull|head_ref|HEAD_REF|HEAD_SHA)/.test(x.text));
      if (l) checkedOut = { line: l.n, what: l.text.trim() };
    }
    if (checkedOut && !checkedOut.done) {
      const later = steps.slice(steps.indexOf(s) + (checkedOut.line === s.line ? 0 : 1));
      const runs = RUNS_PROJECT_CODE.test(run.replace(/\bgh\s+pr\s+checkout[^\n]*/, '')) || later.some((x) => RUNS_PROJECT_CODE.test(text(x.run)) || x.uses.startsWith('./'));
      const gated = AUTHOR_GATE.test(guard) || steps.some((x) => AUTHOR_GATE.test(`${text(x.run)} ${text(get(x.with, 'script'))} ${x.uses}`)) || /label/i.test(guard);
      const trigger = PRIVILEGED.filter((t) => on.has(t)).join(', ');
      add('untrusted-checkout', checkedOut.line, `This ${trigger} job checks out \`${checkedOut.what.slice(0, 100)}\`${runs ? ' and then runs project code' : ''}.${gated ? ' A label or permission check limits who can start it, but new commits can arrive after the check.' : ''}`, gated ? 'medium' : runs ? 'critical' : 'high');
      checkedOut.done = true;
    }
  }
}

function envFiles(steps, { add, envs }) {
  for (const s of steps) {
    // Variables that hold outside text: set from the event in `env:`, or from a command or another such variable.
    const outside = new Set([...envs, s.env].flatMap((e) => entries(e)).filter((e) => strangerValue(text(e.value))).map((e) => e.key));
    const uses = (v) => [...v.matchAll(/\$\{?(\w+)/g)].some((m) => outside.has(m[1])) || !!strangerValue(v);
    for (const l of s.run?.lines || []) {
      const set = l.text.match(/^\s*(?:export\s+|local\s+)?(\w+)=(.*)$/);
      if (set) {
        if (uses(set[2]) || /\$\(\s*(?:cat|jq|curl|unzip|head|tail|<)/.test(set[2])) outside.add(set[1]);
        else outside.delete(set[1]);
      }
      const m = l.text.match(/^(.*?)>>?\s*"?\$\{?(GITHUB_ENV|GITHUB_PATH)\b/) || l.text.match(/^(.*?)\|\s*tee\s+(?:-a\s+)?"?\$\{?(GITHUB_ENV|GITHUB_PATH)\b/);
      // Fixed text and numbers are fine. A file or a value from outside may carry a line break.
      if (m && (uses(m[1]) || /\b(?:cat|jq|unzip)\b/.test(m[1]))) add('env-file-injection', l.n, `\`${l.text.trim().slice(0, 110)}\` writes data from outside to ${m[2]}.`);
    }
  }
}

function releaseChecks(steps, { add, isRelease, doc, job }) {
  const publish = steps.find((s) => PUBLISH_ACTION.test(s.action) || PUBLISH_CMD.test(text(s.run)) || (/^docker\/build-push-action$/i.test(s.action) && /^true$/i.test(text(get(s.with, 'push')))));
  if (!publish && !isRelease) return;
  const cacheMode = text(get(job, 'cache-mode')) || text(get(doc, 'cache-mode'));
  if (publish && cacheMode !== 'none') {
    for (const s of steps) {
      const cacheInput = text(get(s.with, 'cache'));
      const enabled = CACHE_ACTION.test(s.action)
        || (SETUP_WITH_CACHE.test(s.action) && cacheInput && !/^false$/i.test(cacheInput))
        || (/^actions\/setup-go$/i.test(s.action) && !/^false$/i.test(cacheInput) && (major(s.uses, s.comment) || 5) >= 4)
        || (/^astral-sh\/setup-uv$/i.test(s.action) && /^true$/i.test(text(get(s.with, 'enable-cache'))));
      if (enabled) {
        add('cache-in-release', s.usesLine || s.line, `\`${s.uses}\` restores a cache in the job that runs ${publish.uses ? `\`${publish.action}\`` : 'the publish command'}.`);
        break;
      }
    }
  }
  if (!publish) return;
  const oidc = /^write$/.test(text(get(job, 'permissions', 'id-token')) || text(get(doc, 'permissions', 'id-token')));
  for (const s of steps) {
    const envText = [...strings(s.env), ...strings(get(job, 'env'))].map((x) => x.value).join(' ');
    const npm = /\b(?:npm|pnpm|yarn|bun)\s+publish\b/.test(text(s.run)) && /secrets\.\w*(?:NPM|NODE_AUTH)\w*/i.test(envText);
    const pypi = /^pypa\/gh-action-pypi-publish$/i.test(s.action) && /secrets\./.test(text(get(s.with, 'password'))) && !/test\.?pypi/i.test(text(get(s.with, 'repository-url')));
    const twine = /\btwine\s+upload\b/.test(text(s.run)) && /secrets\.\w*(?:PYPI|TWINE)\w*/i.test(envText);
    const crates = /\bcargo\s+publish\b/.test(text(s.run)) && /secrets\.\w*(?:CARGO|CRATES)\w*/i.test(`${envText} ${text(s.run)}`);
    if (npm || pypi || twine || crates) add('long-lived-publish-token', s.usesLine || s.run?.line || s.line, `This step publishes to ${npm ? 'npm' : crates ? 'crates.io' : 'PyPI'} with a stored token${oidc ? ' although the job may use OIDC' : ''}.`);
  }
}

function artifactCredentials(steps, add) {
  const checkout = steps.find((s) => /^actions\/checkout$/i.test(s.action) && !/^false$/i.test(text(get(s.with, 'persist-credentials'))) && !text(get(s.with, 'path')));
  if (!checkout) return;
  const v = major(checkout.uses, checkout.comment);
  if (v !== null && v >= 6) return;
  const upload = steps.find((s) => /^actions\/upload-artifact$/i.test(s.action) && text(get(s.with, 'path')).split('\n').some((p) => /^(?:\.\/?|\*\*?(?:\/\*)?|\.\/\*\*?|\$\{\{\s*github\.workspace\s*\}\}\/?)$/.test(p.trim())));
  // upload-artifact leaves hidden files out from v4.4 on, so .git only travels when they are asked for.
  if (!upload) return;
  const uv = major(upload.uses, upload.comment);
  if (uv !== null && uv >= 4 && !/^true$/i.test(text(get(upload.with, 'include-hidden-files')))) return;
  add('credentials-in-artifact', upload.usesLine || upload.line, `\`${checkout.uses}\` keeps the token in .git/config and this step uploads \`${text(get(upload.with, 'path')).trim().slice(0, 40)}\`.`);
}

function agentChecks(steps, { add, guard, names, topEnv, jobEnv, perm, job }) {
  const secretsUsed = new Set();
  for (const s of strings(job)) for (const m of s.value.matchAll(/secrets\.(\w+)/g)) if (!/ANTHROPIC|CLAUDE|OPENAI|CODEX|GEMINI|GOOGLE_API|GITHUB_TOKEN/i.test(m[1])) secretsUsed.add(m[1]);
  const canWrite = text(perm) === 'write-all' || entries(perm).some((e) => text(e.value) === 'write' && /^(?:contents|actions|packages|pull-requests|id-token)$/.test(e.key));
  for (const s of steps) {
    const isAgent = AGENT_ACTION.test(s.action);
    const cli = !isAgent && s.run && AGENT_CLI.test(text(s.run));
    if (!isAgent && !cli) continue;
    const gate = AUTHOR_GATE.test(`${guard} ${text(s.if)}`);
    const openTo = ['allowed_non_write_users', 'allow-users', 'allowed_users'].map((k) => get(s.with, k)).find((n) => n && text(n).split(/[\s,]+/).includes('*'));
    if (openTo) add('agent-open-to-all', openTo.line, `Started by ${names}, with the user limit set to \`*\`.`);
    const config = isAgent ? [...strings(s.with)] : [s.run];
    if (!gate) {
      const loose = config.flatMap((n) => n.lines || []).find((l) => NO_LIMITS.test(l.text)) || (/^unsafe$/i.test(text(get(s.with, 'safety-strategy'))) ? { n: get(s.with, 'safety-strategy').line, text: 'safety-strategy: unsafe' } : null);
      if (loose) add('agent-no-guardrails', loose.n, `\`${loose.text.trim().slice(0, 90)}\` in a workflow started by ${names}.`, openTo || secretsUsed.size || canWrite ? 'high' : 'medium');
      const envNames = [topEnv, jobEnv, s.env].flatMap((e) => entries(e)).filter((e) => strangerValue(text(e.value))).map((e) => e.key);
      const promptNodes = isAgent ? ['prompt', 'direct_prompt', 'override_prompt', 'custom_instructions', 'system-prompt', 'claude_args'].map((k) => get(s.with, k)).filter(Boolean) : [s.run];
      const direct = promptNodes.flatMap((n) => n.lines || []).find((l) => strangerValue(l.text) || envNames.some((e) => new RegExp(`(?:\\$\\{?|env\\.)${e}\\b`).test(l.text)));
      if (direct) add('agent-untrusted-prompt', direct.n, `The prompt contains ${strangerValue(direct.text) || 'a variable filled from outside text'}.`, canWrite || secretsUsed.size ? 'high' : 'medium');
    }
  }
}

// ---------- Dependabot ----------
export const DEPENDABOT_CHECKS = {
  'dependabot-runs-code': { severity: 'high', cwe: 'CWE-829', title: 'Dependabot allowed to run code from dependencies', why: 'With `insecure-external-code-execution: allow`, a new version\'s build script runs inside the update job, next to your private registry credentials, before anyone reviews it.', fix: 'Remove the line or set it to `deny`.' },
  'dependabot-no-cooldown': { severity: 'low', cwe: 'CWE-1357', title: 'Dependency updates arrive the moment they are published', why: 'Most hijacked releases of 2026 were pulled within hours. Waiting a few days before updating skips nearly all of them. Security updates are not delayed.', fix: 'Add `cooldown: { default-days: 7 }` to each entry in dependabot.yml.' },
};

export const isDependabotFile = (path) => /(^|\/)\.github\/dependabot\.ya?ml$/i.test(path);

export function auditDependabot(source) {
  const doc = parseYaml(source);
  if (!doc || doc.k !== 'map') return null;
  const out = [];
  const waiting = [];
  for (const u of items(get(doc, 'updates'))) {
    const eco = text(get(u, 'package-ecosystem'));
    const exec = get(u, 'insecure-external-code-execution');
    if (text(exec) === 'allow') out.push({ check: 'dependabot-runs-code', line: exec.line, detail: `Set for \`${eco}\`.`, severity: 'high' });
    if (!get(u, 'cooldown') && eco) waiting.push({ eco, line: u.line });
  }
  if (waiting.length) out.push({ check: 'dependabot-no-cooldown', line: waiting[0].line, detail: `No cooldown for ${[...new Set(waiting.map((w) => w.eco))].join(', ')}.`, severity: 'low' });
  return out;
}
