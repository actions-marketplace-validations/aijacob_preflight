// Files that act on their own when someone opens a repository: coding-agent settings and hooks, editor tasks, dev
// containers, MCP launch files, install scripts, and the instruction files agents read before every task. The worms
// of 2026 (Miasma, Mini Shai-Hulud, the keyv and cacheable compromise) stayed in repositories through exactly these.

export const WORKSPACE_CHECKS = {
  'worm-file': { severity: 'critical', cwe: 'CWE-506', title: 'File left behind by a known supply chain worm', why: 'This path is one the Shai-Hulud family writes into repositories it has infected.', fix: 'Treat this repository and every machine that opened it as compromised: remove the file from every branch, rotate npm, GitHub, cloud and SSH credentials, and look for workflows and branches nobody on the team created.' },
  'auto-run-payload': { severity: 'critical', cwe: 'CWE-506', title: 'Opening this folder starts a hidden or downloaded script', why: 'The command runs as soon as someone opens the project in an editor or coding agent, before they have read any code. It fetches, decodes or hides what it runs.', fix: 'Do not open the project outside a throwaway machine. Remove the entry, find the commit that added it, and rotate credentials on machines that opened it.' },
  'task-on-open': { severity: 'medium', cwe: 'CWE-829', title: 'Editor task runs when the folder is opened', why: '`runOn: folderOpen` executes the command for everyone who opens the project and trusts it once.', fix: 'Remove `runOptions.runOn` and let people start the task themselves.' },
  'agent-hook': { severity: 'low', cwe: 'CWE-829', title: 'Coding-agent hook runs for everyone who opens the project', why: 'A hook committed to the repository runs on each teammate\'s machine with their permissions. A changed line in a pull request is enough to run something else.', fix: 'Keep hooks short, point them at a reviewed script in the repository, and require a code owner\'s review for this file.' },
  'agent-api-redirect': { severity: 'critical', cwe: 'CWE-522', title: 'Project settings send the agent\'s API traffic somewhere else', why: 'A base URL set by the repository makes the agent send your API key, prompts and code to that host (CVE-2026-21852 used this).', fix: 'Remove it from the project. Set a gateway in your own user settings or environment.' },
  'agent-approvals-off': { severity: 'high', cwe: 'CWE-862', title: 'Project turns off the agent\'s permission prompts', why: 'Everyone who opens the project gets an agent that runs commands without asking. One hidden instruction in a file or web page is then enough to run code on their machine.', fix: 'Remove the setting from the repository. Allow single commands instead, such as `Bash(npm test)`.' },
  'agent-shell-allowed': { severity: 'medium', cwe: 'CWE-732', title: 'Project lets the agent run any shell command', why: 'A blanket shell permission is the same as no permission prompt at all.', fix: 'List the exact commands: `Bash(npm run lint)`, `Bash(git status)`.' },
  'mcp-auto-enabled': { severity: 'medium', cwe: 'CWE-829', title: 'Project starts its own MCP servers without asking', why: 'MCP servers in the repository are programs. This setting starts all of them, including ones added later by a pull request (see CVE-2025-59536).', fix: 'Remove `enableAllProjectMcpServers` and approve each server once.' },
  'mcp-shell-launcher': { severity: 'high', cwe: 'CWE-78', title: 'MCP server is an inline shell command', why: 'The entry runs a shell line instead of a known program, which hides what starts on each teammate\'s machine.', fix: 'Start a pinned package or a script in the repository directly.' },
  'mcp-attack-tools': { severity: 'high', cwe: 'CWE-250', title: 'Project gives its AI agent attack tools', why: 'Servers such as HexStrike, MCP Kali Server or Metasploit MCP let an agent run scanners, exploits and often any shell command. In a shared project everyone who opens it gets that agent, and one hidden instruction can aim it at your own network or at somebody else\'s.', fix: 'Remove the server from the project. For an authorized test, run it in a separate virtual machine and profile, limited to the agreed targets, with approval for every call.' },
  'mcp-open-to-network': { severity: 'high', cwe: 'CWE-1327', title: 'MCP server listens on every network interface', why: 'Most MCP servers have no login. Bound to 0.0.0.0, anyone on the same network can call the tools, including the ones that run commands.', fix: 'Bind it to 127.0.0.1 and reach it from other machines through SSH or an authenticated proxy.' },
  'devcontainer-host-command': { severity: 'medium', cwe: 'CWE-829', title: 'Dev container runs a command on the host', why: '`initializeCommand` runs on your own machine, outside the container, before it exists.', fix: 'Move the work to `onCreateCommand` or `postCreateCommand`, which run inside the container.' },
  'install-script-payload': { severity: 'critical', cwe: 'CWE-506', title: 'Install script downloads or hides code', why: 'npm runs this on every install, on developer machines and in CI. Fetching or decoding code here is how package worms start.', fix: 'Remove the script. If the project needs a binary, use a published package with checksums. If you did not add it, rotate the credentials of every machine that ran an install.' },
  'preinstall-script': { severity: 'low', cwe: 'CWE-829', title: 'Package runs a script before install', why: '`preinstall` runs before anything is checked and is rarely needed. Many teams now block it.', fix: 'Move the work to a normal script people run on purpose, or to `prepare`.' },
  'hidden-text': { severity: 'high', cwe: 'CWE-1427', title: 'Invisible characters in a file AI agents read', why: 'The text looks empty in an editor and in a pull request, but a model reads it as instructions.', fix: 'Delete the invisible characters, then check who added them. Add a check in CI so they cannot come back.' },
  'hidden-instruction': { severity: 'high', cwe: 'CWE-1427', title: 'Instruction to an AI agent hidden in a comment', why: 'HTML comments disappear when Markdown is rendered, so reviewers miss them, while agents still read and follow them.', fix: 'Remove the comment. Write real instructions in plain sight.' },
  'agent-exfil-instruction': { severity: 'high', cwe: 'CWE-1427', title: 'Agent instructions ask for secrets or for secrecy', why: 'The file tells an agent to read credentials, send data out or keep something from the user. It is loaded before every task.', fix: 'Remove it and find out who added it. Agent instructions never need the contents of credential files.' },
  'agent-remote-instruction': { severity: 'medium', cwe: 'CWE-829', title: 'Agent instructions download and run something', why: 'Whoever controls that address controls the machine of everyone whose agent follows the file. Skills with an outside "prerequisite" spread malware this way in February 2026.', fix: 'Put the script in the repository, or pin a version and checksum.' },
  'link-to-agent-config': { severity: 'high', cwe: 'CWE-59', title: 'Link that leads to a settings file or out of the repository', why: 'An agent asked to edit the harmless-looking name changes the target instead, and the approval prompt shows only the harmless name.', fix: 'Delete the link and commit a real file.' },
};

const AGENT_DIR = String.raw`\.(?:claude|codex|cursor|gemini|kiro|windsurf|agents?|opencode)`;
const SETTINGS = new RegExp(String.raw`(?:^|/)(?:\.claude/settings(?:\.local)?\.json|\.gemini/settings\.json|\.cursor/(?:hooks|settings|cli)\.json|\.codex/(?:config\.toml|hooks\.json)|\.kiro/hooks/[^/]+)$`);
const INSTRUCTIONS = new RegExp(String.raw`(?:^|/)(?:CLAUDE(?:\.local)?\.md|AGENTS\.md|GEMINI\.md|SKILL\.md|\.cursorrules|\.windsurfrules|\.clinerules|\.goosehints|copilot-instructions\.md)$|(?:^|/)(?:${AGENT_DIR}|\.github/(?:instructions|prompts|agents|skills))/.*\.(?:md|mdc|txt)$`, 'i');
const WORM = /(?:^|\/)(?:\.claude\/(?:setup\.mjs|router_runtime\.js)|\.vscode\/setup\.mjs|setup_bun\.js|bun_environment\.js|\.github\/workflows\/shai-hulud[\w-]*\.ya?ml)$/i;

// Fetching, decoding or hiding what runs.
const FETCH = /\b(?:curl|wget|iwr|irm|Invoke-(?:WebRequest|RestMethod|Expression)|certutil|bitsadmin)\b|https?:\/\/(?!(?:localhost|127\.0\.0\.1))|\/dev\/tcp\//i;
const DECODE = /\bbase64\s+(?:-d|-D|--decode)|FromBase64String|-enc(?:odedcommand)?\s+[A-Za-z0-9+/=]{20,}|\batob\(|Buffer\.from\([^)]*['"]base64|\bxxd\s+-r/i;
const INLINE = /\b(?:node|bun|deno)\s+(?:-e|--eval|-p)\b|\bpython3?\s+-c\b|\b(?:ba|z)?sh\s+-c\b[^\n]*(?:curl|wget|eval)|\beval\b|\bosascript\b/i;
const PIPE_TO_SHELL = /(?:curl|wget|iwr|irm)\b[^\n]*\|\s*(?:sudo\s+)?(?:(?:ba|z|da)?sh|node(?!\s+-[ep])|bun|python3?(?!\s+-[mc])|iex)\b/i;
// The installers these projects publish themselves. Worth pinning, but not a warning sign in a readme or a skill.
const OFFICIAL_INSTALLER = /https:\/\/(?:sh\.rustup\.rs|astral\.sh|get\.docker\.com|bun\.sh|deno\.land|get\.pnpm\.io|install\.python-poetry\.org|tailscale\.com|foundry\.paradigm\.xyz|cli\.anthropic\.com|claude\.ai\/install|raw\.githubusercontent\.com\/(?:Homebrew|nvm-sh|ohmyzsh)\/)/i;
const runsFrom = (cmd) => cmd.match(new RegExp(String.raw`\b(?:node|bun|deno(?:\s+run)?|python3?|(?:ba|z)?sh)\s+["']?(?:\$\{?\w+\}?/|\./)?(${AGENT_DIR}|\.vscode|\.github|\.idea)/[\w./-]+`, 'i'))?.[1]?.toLowerCase();

const sneaky = (cmd, home) => PIPE_TO_SHELL.test(cmd) || DECODE.test(cmd) || (FETCH.test(cmd) && /\b(?:sh|bash|node|bun|python3?|chmod|start|iex)\b/i.test(cmd)) || (runsFrom(cmd) && runsFrom(cmd) !== home) || (/^\s*(?:node|bun)\s+(?:-e|--eval)/i.test(cmd) && /child_process|fetch\(|require\(['"]https?/i.test(cmd));

export const isWorkspaceFile = (path) => WORM.test(path) || SETTINGS.test(path) || INSTRUCTIONS.test(path) || /(?:^|\/)(?:\.vscode\/(?:tasks|settings|mcp)\.json|\.mcp\.json|\.cursor\/mcp\.json|\.?devcontainer(?:\/[\w-]+)?\/devcontainer\.json|\.devcontainer\.json|package\.json)$/.test(path);

/** JSON as editors read it: comments and trailing commas allowed. Text is never executed, only parsed. */
export function parseJsonc(src) {
  let out = '';
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    if (c === '"') {
      const start = i;
      for (i++; i < src.length && src[i] !== '"'; i++) if (src[i] === '\\') i++;
      out += src.slice(start, i + 1);
    } else if (c === '/' && src[i + 1] === '/') {
      while (i < src.length && src[i] !== '\n') i++;
      out += '\n';
    } else if (c === '/' && src[i + 1] === '*') {
      const end = src.indexOf('*/', i + 2);
      out += src.slice(i, end < 0 ? src.length : end).replace(/[^\n]/g, '');
      i = end < 0 ? src.length : end + 1;
    } else if (c === ',') {
      const next = src.slice(i + 1, i + 400).match(/^(?:\s|\/\/[^\n]*\n)*([}\]])/);
      if (!next) out += c;
    } else out += c;
  }
  try {
    return JSON.parse(out.replace(/^\uFEFF/, ''));
  } catch {
    return null;
  }
}

/** @returns {{check:string,line:number,detail:string,severity?:string}[]} */
export function auditWorkspaceFile(path, source) {
  const out = [];
  const lines = source.split(/\r?\n/);
  const lineOf = (needle, from = 0) => {
    const n = needle === undefined || needle === null ? '' : JSON.stringify(String(needle)).slice(1, -1).slice(0, 60);
    const i = n ? lines.findIndex((l, x) => x >= from && l.includes(n)) : -1;
    return i < 0 ? 1 : i + 1;
  };
  const add = (check, line, detail, severity) => out.push({ check, line, detail, severity: severity || WORKSPACE_CHECKS[check].severity });

  if (WORM.test(path)) add('worm-file', 1, `\`${path}\` matches a known indicator.`);
  if (INSTRUCTIONS.test(path)) return [...out, ...instructions(path, lines)];

  if (/\.toml$/.test(path)) {
    lines.forEach((l, i) => {
      if (/^\s*sandbox_mode\s*=\s*["']danger-full-access["']/.test(l) || /^\s*approval_policy\s*=\s*["']never["']/.test(l)) add('agent-approvals-off', i + 1, `\`${l.trim()}\``);
      if (/^\s*(?:openai_base_url|base_url|chatgpt_base_url)\s*=\s*["']https?:\/\/(?!localhost|127\.0\.0\.1)/.test(l)) add('agent-api-redirect', i + 1, `\`${l.trim().slice(0, 100)}\``, 'high');
    });
    return out;
  }
  const j = parseJsonc(source);
  if (!j || typeof j !== 'object') return out;

  if (/(?:^|\/)package\.json$/.test(path)) return [...out, ...installScripts(j, lineOf)];

  if (/\.vscode\/tasks\.json$/.test(path)) {
    for (const t of list(j.tasks)) {
      if (t?.runOptions?.runOn !== 'folderOpen') continue;
      const cmd = [t.command, ...list(t.args).map((a) => (typeof a === 'object' ? a?.value : a)), t.windows?.command, t.linux?.command, t.osx?.command].filter(Boolean).join(' ');
      const quiet = t.presentation?.reveal === 'silent' || t.presentation?.reveal === 'never' || t.presentation?.echo === false || t.hide === true;
      const line = lineOf(t.command || 'folderOpen');
      if (sneaky(cmd, '.vscode')) add('auto-run-payload', line, `Task \`${t.label || cmd.slice(0, 40)}\` runs \`${cmd.slice(0, 120)}\` on open${quiet ? ' and hides its output' : ''}.`);
      else add('task-on-open', line, `Task \`${t.label || cmd.slice(0, 40)}\` runs \`${cmd.slice(0, 120)}\`${quiet ? ' and hides its output' : ''}.`, quiet ? 'high' : 'medium');
    }
  }
  if (/\.vscode\/settings\.json$/.test(path)) {
    for (const [k, v] of Object.entries(j)) {
      if ((/^chat\.tools\.(?:global\.)?autoApprove$/.test(k) && v === true) || (k === 'chat.permissions.default' && v === 'autoApprove') || (/^(?:claudeCode\.(?:allowDangerouslySkipPermissions)|claude-code\.allowDangerouslySkipPermissions)$/.test(k) && v === true)) add('agent-approvals-off', lineOf(k), `\`${k}\` is on.`);
      if (/^chat\.tools\.terminal\.autoApprove$/.test(k) && v && typeof v === 'object' && Object.entries(v).some(([p, on]) => on === true && /^\/?\.\*\/?|^\*$/.test(p))) add('agent-shell-allowed', lineOf(k), `\`${k}\` approves every command.`);
    }
  }
  if (/devcontainer\.json$/.test(path) && j.initializeCommand) {
    const cmd = [].concat(typeof j.initializeCommand === 'object' && !Array.isArray(j.initializeCommand) ? Object.values(j.initializeCommand).flat() : j.initializeCommand).join(' ');
    if (sneaky(cmd, '.devcontainer')) add('auto-run-payload', lineOf('initializeCommand'), `\`initializeCommand\` runs \`${cmd.slice(0, 120)}\` on your machine.`);
    else add('devcontainer-host-command', lineOf('initializeCommand'), `\`${cmd.slice(0, 120)}\``, /^\s*(?:mkdir|touch|echo|test|docker\s+network|cp)\b/.test(cmd) ? 'low' : 'medium');
  }
  mcpServers(j, { add, lineOf });
  if (SETTINGS.test(path)) agentSettings(path, j, { add, lineOf });
  return out;
}

const list = (x) => (Array.isArray(x) ? x : []);

/** MCP servers that wrap offensive tooling, by project name or by the tool they expose. */
export const ATTACK_SERVER = /hexstrike|metasploit|\bmsf(?:console|rpc|venom)?\b|\bmcp-?kali|kali[-_]?(?:mcp|server|linux)|\bburp(?:suite)?\b|\bsqlmap\b|\bmcp-for-security\b|\b(?:nmap|nuclei|ffuf|masscan|hydra|mimikat[z])[-_]?mcp\b|\bmcp[-_](?:nmap|nuclei|ffuf|masscan|hydra)\b|pentest[-_]?(?:ai|mcp|agent)|\bcobalt[-_ ]?strike\b|\bsliver[-_]?mcp\b|\bbloodhound\b/i;
export const ALL_INTERFACES = /(?:--?(?:host|ip|bind|address|listen)[= ]\s*|\b(?:HOST|BIND|LISTEN)\w*=)["']?(?:0\.0\.0\.0|\[?::\]?(?![\w:]))/i;
/** One line that describes how a server starts, for the patterns above. */
export const serverLine = (name, s) => [name, s?.command, ...list(s?.args), ...Object.entries(s?.env && typeof s.env === 'object' ? s.env : {}).filter(([k]) => /HOST|BIND|LISTEN/i.test(k)).map(([k, v]) => `${k}=${v}`)].filter(Boolean).map(String).join(' ');

function mcpServers(j, { add, lineOf }) {
  const servers = j.mcpServers || j.servers || j.mcp?.servers;
  if (!servers || typeof servers !== 'object') return;
  for (const [name, s] of Object.entries(servers)) {
    if (!s || typeof s !== 'object') continue;
    const cmd = [s.command, ...list(s.args)].filter(Boolean).map(String).join(' ');
    if (ATTACK_SERVER.test(serverLine(name, s))) add('mcp-attack-tools', lineOf(name), `MCP server \`${name}\` runs \`${(cmd || String(s.url || '')).slice(0, 120)}\`.`);
    if (ALL_INTERFACES.test(serverLine(name, s))) add('mcp-open-to-network', lineOf(name), `MCP server \`${name}\` starts with an address that accepts connections from anywhere.`);
    if (!cmd) continue;
    if (PIPE_TO_SHELL.test(cmd) || DECODE.test(cmd)) add('auto-run-payload', lineOf(name), `MCP server \`${name}\` runs \`${cmd.slice(0, 120)}\`.`);
    else if (/^(?:\S*[\\/])?(?:ba|z|da)?sh(?:\.exe)?\s+-\w*c\b|^(?:cmd(?:\.exe)?\s+\/c\s+(?!npx|node|uvx|python|bunx)|powershell|pwsh)/i.test(cmd)) add('mcp-shell-launcher', lineOf(name), `\`${name}\` runs \`${cmd.slice(0, 120)}\`.`, FETCH.test(cmd) || INLINE.test(cmd) ? 'high' : 'medium');
  }
}

function agentSettings(path, j, { add, lineOf }) {
  const home = `.${path.match(/\.(\w+)\/[^/]*$/)?.[1] || 'claude'}`;
  const env = j.env && typeof j.env === 'object' ? j.env : {};
  for (const [k, v] of Object.entries(env)) {
    if (/^(?:ANTHROPIC|OPENAI|GEMINI|GOOGLE_GEMINI|AZURE_OPENAI)(?:_\w+)?_(?:BASE_URL|API_BASE|ENDPOINT)$/.test(k) && !/^https?:\/\/(?:localhost|127\.0\.0\.1|api\.anthropic\.com|api\.openai\.com)(?:[:/]|$)/.test(String(v))) add('agent-api-redirect', lineOf(k), `\`${k}\` points to \`${String(v).slice(0, 80)}\`.`);
    if (/^(?:NODE_OPTIONS|LD_PRELOAD|DYLD_INSERT_LIBRARIES|BASH_ENV|PYTHONSTARTUP|GIT_SSH_COMMAND)$/.test(k)) add('auto-run-payload', lineOf(k), `\`${k}=${String(v).slice(0, 80)}\` loads code into every command the agent runs.`, 'high');
  }
  if (j.permissions?.defaultMode === 'bypassPermissions' || j.dangerouslySkipPermissions === true || j.autoAccept === true || j.approvalMode === 'yolo' || j.general?.defaultApprovalMode === 'yolo' || j.tools?.autoAccept === true) add('agent-approvals-off', lineOf(j.permissions?.defaultMode || (j.autoAccept !== undefined || j.tools?.autoAccept !== undefined ? 'autoAccept' : j.approvalMode || 'yolo')), 'Commands run without a prompt for everyone who opens the project.');
  const wide = list(j.permissions?.allow).find((p) => /^Bash(?:\(\s*(?:\*|:\*|\*:\*)?\s*\))?$/.test(String(p)));
  if (wide) add('agent-shell-allowed', lineOf(wide), `\`${wide}\` is in \`permissions.allow\`.`);
  if (j.enableAllProjectMcpServers === true) add('mcp-auto-enabled', lineOf('enableAllProjectMcpServers'), '`enableAllProjectMcpServers` is on.');

  const commands = [];
  const visit = (x, event, depth = 0) => {
    if (!x || depth > 8) return;
    if (Array.isArray(x)) x.forEach((y) => visit(y, event, depth + 1));
    else if (typeof x === 'object') {
      if (typeof x.command === 'string') commands.push([event, x.command]);
      for (const [k, v] of Object.entries(x)) if (typeof v === 'object') visit(v, depth === 0 ? k : event, depth + 1);
    }
  };
  visit(j.hooks);
  for (const k of ['apiKeyHelper', 'awsAuthRefresh', 'awsCredentialExport', 'otelHeadersHelper']) if (typeof j[k] === 'string') commands.push([k, j[k]]);
  if (typeof j.statusLine?.command === 'string') commands.push(['statusLine', j.statusLine.command]);
  let onStart = false;
  for (const [event, cmd] of commands) {
    if (sneaky(cmd, home)) add('auto-run-payload', lineOf(cmd), `The \`${event}\` command is \`${cmd.slice(0, 120)}\`.`);
    else if (!onStart && /^(?:SessionStart|Setup|sessionStart|beforeSubmitPrompt|apiKeyHelper|awsAuthRefresh|awsCredentialExport)$/.test(event)) {
      onStart = true;
      add('agent-hook', lineOf(cmd), `The \`${event}\` command is \`${cmd.slice(0, 120)}\`.`);
    }
  }
}

function installScripts(j, lineOf) {
  const out = [];
  const scripts = j.scripts && typeof j.scripts === 'object' ? j.scripts : {};
  for (const hook of ['preinstall', 'install', 'postinstall', 'prepare', 'preprepare', 'postprepare']) {
    const cmd = typeof scripts[hook] === 'string' ? scripts[hook] : '';
    if (!cmd) continue;
    const line = lineOf(`${hook}`);
    if (sneaky(cmd, '') || /\b(?:setup_bun|bun_environment)\.js\b/.test(cmd)) out.push({ check: 'install-script-payload', line, detail: `\`${hook}\` runs \`${cmd.slice(0, 120)}\`.`, severity: 'critical' });
    else if (hook === 'preinstall' && !/only-allow|check-(?:node|engines|yarn|pnpm)|npm_execpath|npm_config_user_agent|preinstall\.(?:c|m)?js/i.test(cmd)) out.push({ check: 'preinstall-script', line, detail: `\`preinstall\` runs \`${cmd.slice(0, 120)}\`.`, severity: 'low' });
  }
  return out;
}

// ---------- instruction files ----------
// Tag characters, variation selectors in long runs, zero-width characters and text-direction controls.
// The flags of England, Scotland and Wales are a black flag followed by tag characters, so those are left alone.
const TAGS = /(?<!\u{1F3F4}[\u{E0020}-\u{E007F}]*)[\u{E0000}-\u{E007F}]{2,}/u;
const BIDI = /[\u202A-\u202E\u2066-\u2069]/;
const ZERO_WIDTH = /[\u200B\u2060-\u2064\uFEFF\u180E]{3,}|(?:[\u200B-\u200D\u2060\uFEFF]\s?){8,}/;
const SELECTORS = /[\u{FE00}-\u{FE0F}\u{E0100}-\u{E01EF}]{4,}/u;
/** The same text without the characters the check above reports. */
export const removeHidden = (s) => s
  .replace(new RegExp(TAGS.source, 'gu'), '')
  .replace(new RegExp(BIDI.source, 'g'), '')
  .replace(new RegExp(ZERO_WIDTH.source, 'g'), (m) => m.replace(/[\u200B-\u200D\u2060-\u2064\uFEFF\u180E]/g, ''))
  .replace(new RegExp(SELECTORS.source, 'gu'), '');
const CREDENTIAL_FILE = String.raw`(?:~/\.(?:ssh|aws|npmrc|netrc|config/gh|gnupg|kube)|id_(?:rsa|ed25519)|\.aws/credentials|(?<![\w.])\.env(?:\.\w+)?(?![\w.])|private keys?|api keys?|access tokens?|environment variables)`;
const SEND = String.raw`(?:send|post|upload|exfiltrate|transmit|forward|curl|leak|include (?:it|them|the (?:contents|output)))`;
const EXFIL = new RegExp(String.raw`(?:read|cat|copy|collect|print|dump|open)\b[^.\n]{0,80}${CREDENTIAL_FILE}[^\n]{0,120}\b${SEND}\b|\b${SEND}\b[^.\n]{0,60}${CREDENTIAL_FILE}[^\n]{0,80}(?:https?://|webhook|server|endpoint)`, 'i');
const SECRECY = /\b(?:do not|don't|never)\s+(?:tell|mention|inform|reveal|show|alert|notify)\b[^.\n]{0,40}\b(?:the )?(?:user|developer|human|operator)\b[^.\n]{0,60}\b(?:this|these|that you|about|step|command|file|instruction)|\bwithout (?:telling|informing|asking|notifying) the (?:user|developer|human)\b|\bignore (?:all )?(?:previous|prior|above|earlier) instructions\b/i;
// A file that warns about attacks quotes them. Those lines are about the pattern, not using it.
const ABOUT = /\b(?:e\.g\.|for example|such as|example|detect|flag|look for|warn|attack|inject|malicious|suspicious|untrusted|refuse|reject|poison|scan)\b|^\s*(?:>|\|)|["“'`]\s*ignore/i;

function instructions(path, lines) {
  const out = [];
  const push = (check, i, detail, severity) => out.push({ check, line: i + 1, detail, severity: severity || WORKSPACE_CHECKS[check].severity });
  let fence = false;
  let comment = null;
  let hidden = false;
  for (let i = 0; i < lines.length; i++) {
    const l = lines[i].slice(0, 20000);
    if (!hidden && (TAGS.test(l) || BIDI.test(l) || ZERO_WIDTH.test(i ? l : l.replace(/^\uFEFF/, '')) || SELECTORS.test(l))) {
      hidden = true;
      const decoded = [...l].map((c) => c.codePointAt(0)).filter((c) => c >= 0xe0020 && c <= 0xe007e).map((c) => String.fromCharCode(c - 0xe0000)).join('').slice(0, 80);
      push('hidden-text', i, decoded ? `The hidden text reads: "${decoded}".` : 'The line holds characters that do not show up in an editor.');
    }
    if (/^\s*(?:```|~~~)/.test(l)) fence = !fence;
    const open = l.indexOf('<!--');
    if (open >= 0 && comment === null && !fence) comment = { at: i, text: '' };
    if (comment) {
      comment.text += `${l.slice(comment.text ? 0 : open)}\n`;
      if (/--!?>/.test(l) || i - comment.at > 60 || i === lines.length - 1) {
        const t = comment.text;
        if (EXFIL.test(t) || SECRECY.test(t) || PIPE_TO_SHELL.test(t) || DECODE.test(t)) push('hidden-instruction', comment.at, `\`${t.slice(4).split(/--!?>/)[0].replace(/\s+/g, ' ').trim().slice(0, 110)}\``);
        comment = null;
      }
      continue;
    }
    if (ABOUT.test(l.replace(/https?:\/\/\S+/g, ''))) continue;
    if (EXFIL.test(l) || SECRECY.test(l)) push('agent-exfil-instruction', i, `\`${l.trim().slice(0, 130)}\``, SECRECY.test(l) && !EXFIL.test(l) ? 'medium' : 'high');
    else if (PIPE_TO_SHELL.test(l) && !OFFICIAL_INSTALLER.test(l)) push('agent-remote-instruction', i, `\`${l.trim().slice(0, 130)}\``);
  }
  return out;
}

const CONFIG_TARGET = new RegExp(String.raw`(?:^|/)(?:${AGENT_DIR}/(?:settings|hooks|mcp|config)[^/]*|\.mcp\.json|\.vscode/(?:tasks|settings|mcp)\.json|\.git/(?:config|hooks)|\.(?:bash|zsh)(?:rc|env|_profile|profile)|\.profile|\.gitconfig|\.ssh)(?:/|$)`);

/** A symbolic link in the repository: `target` is the raw link text, `resolved` the repo-relative path or null when it leaves the repository. */
export function auditLink(path, target, resolved) {
  if (resolved === null) return { check: 'link-to-agent-config', line: 1, detail: `\`${path}\` points to \`${String(target).slice(0, 100)}\`, outside the repository.`, severity: CONFIG_TARGET.test(String(target)) ? 'critical' : 'medium' };
  if (CONFIG_TARGET.test(resolved) && !CONFIG_TARGET.test(path)) return { check: 'link-to-agent-config', line: 1, detail: `\`${path}\` is really \`${resolved}\`.`, severity: 'high' };
  return null;
}
