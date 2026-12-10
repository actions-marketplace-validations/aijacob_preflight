// AI endpoints: denial-of-wallet, keys in the browser, prompt injection sinks.
import { defineRules, finding, matches } from './registry.mjs';
import { view } from '../context.mjs';
import { escapeRe } from '../util.mjs';
import { AUTH_SIGNAL, RATE_LIMIT_SIGNAL, middlewareProtects, routeUrl, authHelpers } from './auth.mjs';

export const AI_CALL = /\.chat\.completions\.create\s*\(|\.responses\.create\s*\(|\.completions\.create\s*\(|\.images\.(?:generate|edit)\s*\(|\.audio\.(?:speech|transcriptions)\.create\s*\(|\.messages\.(?:create|stream)\s*\(|\b(?:generateText|streamText|generateObject|streamObject|generateImage|experimental_generateImage|embedMany|streamUI)\s*\(|\.generateContent(?:Stream)?\s*\(|\.models\.generateContent|replicate\.run\s*\(|\.invoke\s*\(\s*\[|new\s+Chat(?:OpenAI|Anthropic|Groq|GoogleGenerativeAI)\s*\(|together\.chat|fal\.(?:run|subscribe)\s*\(|elevenlabs|textToSpeech/;

defineRules([
  { id: 'ai/browser-api-key', category: 'ai', severity: 'critical', title: 'AI provider called directly from the browser', why: 'The AI SDK runs in client code (`dangerouslyAllowBrowser` or a client component), so your API key is in the bundle. Anyone can copy it and spend your credits.', fix: 'Call the model from a server route or server action that checks the user and rate limits, and keep the key server-side only.', cwe: 'CWE-522' },
  { id: 'ai/no-rate-limit', category: 'ai', severity: 'high', title: 'AI endpoint without rate limiting', why: 'Each request to this endpoint costs you money. Without per-user/IP rate limiting (and here, without auth), a script can run up a four-figure bill overnight: denial of wallet.', fix: 'Require auth, then rate limit per user (e.g. `@upstash/ratelimit` sliding window) and cap usage per day or per plan. Also set a hard monthly budget in the provider dashboard.', cwe: 'CWE-770' },
  { id: 'ai/no-output-cap', category: 'ai', severity: 'low', confidence: 'medium', title: 'AI call without an output token cap', why: 'Without max tokens, one request can generate a very long (and expensive) response.', fix: 'Set `max_tokens` / `maxOutputTokens` to what the feature actually needs.', cwe: 'CWE-770' },
  { id: 'ai/model-from-client', category: 'ai', severity: 'medium', title: 'Model name chosen by the client', why: 'The client picks which model to run, so a user can switch your cheap model for the most expensive one.', fix: 'Map an allowed option (e.g. "fast" | "smart") to model ids on the server.', cwe: 'CWE-639' },
  { id: 'ai/prompt-injection-system', category: 'ai', severity: 'medium', confidence: 'medium', title: 'User input placed in the system prompt', why: 'Text from the request is interpolated into the system/developer prompt, which is where the model looks for its rules. Users can override your instructions, leak the prompt, or abuse tools.', fix: 'Keep the system prompt static. Pass user text only as a `user` message, delimit it, and never give the model tools or data the current user could not access directly.', cwe: 'CWE-1427' },
  { id: 'ai/llm-output-to-sink', category: 'ai', severity: 'high', confidence: 'medium', title: 'Model output used as code, HTML or a query', why: 'Text the model writes is passed to eval, a shell, raw HTML or a SQL string. Model output follows whatever instructions reach the model, including ones hidden in user messages, web pages or documents it reads, so this turns a prompt injection into code execution, stored XSS or SQL injection.', fix: 'Treat model output as untrusted user input. Never eval or execute it. Render it as text or sanitized Markdown (`DOMPurify.sanitize`), pass it to queries only as bound parameters, and validate structured output with a schema before acting on it.', cwe: 'CWE-94' },
  { id: 'ai/mcp-tool-shell', category: 'ai', severity: 'high', confidence: 'medium', title: 'MCP tool builds a shell command from its arguments', why: 'An MCP tool\'s arguments are chosen by the model, and the model follows instructions hidden in anything it reads (issues, web pages, files). A tool that puts its arguments into a shell command lets that text run commands on the machine hosting the server.', fix: 'Do not use a shell. Call `execFile`/`spawn` with a fixed program and an argument array (`shell: false`), allowlist the commands and arguments the tool may run, and validate every argument with a schema.', cwe: 'CWE-78' },
  { id: 'ai/llm-shell-access', category: 'ai', severity: 'high', confidence: 'low', title: 'AI feature can reach shell commands', why: 'This file calls an LLM and also runs shell commands. If model output (or a tool call it makes) reaches exec/spawn, a prompt injection becomes remote code execution.', fix: 'Never pass model output to a shell. If tools must run commands, use a strict allowlist of fixed commands and arguments, in a sandbox.', cwe: 'CWE-78' },
]);

export function checkAi(ctx) {
  const out = [];
  for (const f of ctx.files) {
    if (f.lang === 'py' && !f.isBuilt && !f.isNonProd) {
      const pv = view(f);
      if (pv) pyMcpChecks(f, pv, pv.code, out);
      continue;
    }
    if (f.lang !== 'js' || f.isBuilt || f.isNonProd) continue;
    const v = view(f);
    if (!v) continue;
    const code = v.code;

    for (const m of matches(code, /dangerouslyAllowBrowser\s*:\s*true/g)) out.push(finding('ai/browser-api-key', { file: f, index: m.index }));
    if (f.isClient) {
      for (const m of matches(code, /new\s+(?:OpenAI|Anthropic|Groq|Mistral|CohereClient|GoogleGenerativeAI|GoogleGenAI|Replicate|Together)\s*\(|\bcreate(?:OpenAI|Anthropic|Groq|Google|Mistral)\s*\(\s*\{[^}]{0,800}apiKey/g)) {
        out.push(finding('ai/browser-api-key', { file: f, index: m.index, message: 'An AI provider client is constructed in browser code, so its API key ships to every visitor.' }));
      }
      continue;
    }
    mcpChecks(f, v, code, out);
    const call = v.structural.match(AI_CALL); // an AI call inside a code-sample string is not this file's call
    if (!call) continue;
    outputSinkChecks(f, v, code, out);
    const endpoint = f.isRoute || f.isAction || f.isExpressLike;
    if (endpoint) {
      const url = f.isRoute ? routeUrl(f.path) : null;
      const wrapped = /export\s+const\s+(?:GET|POST|PUT|PATCH|DELETE)\s*=\s*\w*(?:auth|session|user|workspace|protect|secure|guard|require|team|org|permission|account)\w*\s*\(/i.test(code);
      const authed = AUTH_SIGNAL.test(code) || wrapped || authHelpers(ctx).calls(code) || (url && middlewareProtects(ctx, url).protects);
      const mwRate = (ctx.middleware || []).some((mw) => RATE_LIMIT_SIGNAL.test(view(mw)?.code || ''));
      if (!RATE_LIMIT_SIGNAL.test(code) && !mwRate) {
        out.push(finding('ai/no-rate-limit', {
          file: f,
          index: call.index,
          severity: authed ? 'medium' : 'high',
          message: authed
            ? `${url ? `\`${url}\`` : 'This endpoint'} calls an AI model with no rate limit. Any signed-up user can script it.`
            : `${url ? `\`${url}\`` : f.isAction ? 'This Server Action module' : 'This endpoint'} calls an AI model with no auth and no rate limit. Anyone on the internet can spend your API credits${f.isAction ? ' (exported Server Actions are public POST endpoints)' : ''}.`,
          matchKey: `ai:${f.path}`,
        }));
      }
    }
    if (!/max_tokens|maxTokens|maxOutputTokens|max_output_tokens|max_completion_tokens|maxCompletionTokens|maxRetries.{0,800}maxTokens/.test(code) && /\.chat\.completions\.create|\.responses\.create|generateText|streamText|generateContent/.test(code)) {
      out.push(finding('ai/no-output-cap', { file: f, index: call.index, matchKey: `cap:${f.path}` }));
    }
    for (const m of matches(code, /\bmodel\s*:\s*(?:body|req\.body|request\.body|input|data|params|payload|args)\??\.model\b|\bmodel\s*:\s*(?:searchParams|formData)\.get\(/g)) {
      // Generic names (`payload.model` in a background task) only mean the client inside a request handler.
      if (!/req\.body|request\.body|searchParams|formData/.test(m[0]) && !(f.isRoute || f.isAction || f.isExpressLike || /\.input\(|procedure/i.test(code))) continue;
      out.push(finding('ai/model-from-client', { file: f, index: m.index }));
    }
    const sys = /(?:role\s*:\s*['"](?:system|developer)['"]\s*,\s*content\s*:\s*`[^`]{0,800}\$\{\s*(?:body|req|request|input|params|query|searchParams|data|payload|args|messages?|prompt|userInput)\b|\bsystem\s*:\s*`[^`]{0,800}\$\{\s*(?:body|req|request|input|params|query|searchParams|data|payload|args|prompt|userInput)\b|\bsystem\s*:\s*(?:body|req\.body|input|data|payload|args)\??\.\w+|role\s*:\s*['"]system['"]\s*,\s*content\s*:\s*(?:body|req\.body|input|data|payload|args)\??\.\w+)/g;
    for (const m of matches(code, sys)) out.push(finding('ai/prompt-injection-system', { file: f, index: m.index }));
    const SHELL = /from\s+['"](?:node:)?child_process['"]|require\(\s*['"](?:node:)?child_process['"]\s*\)|from\s+['"](?:execa|zx|shelljs)['"]|Bun\.spawn|Bun\.\$|Deno\.Command/;
    if (SHELL.test(code) && /tools\s*:|tool\s*\(|function_call|tool_calls|tool_use/.test(code)) {
      const m = code.match(SHELL);
      out.push(finding('ai/llm-shell-access', { file: f, index: m ? m.index : 0, matchKey: `shell:${f.path}` }));
    }
  }
  return out;
}

// ---- model output reaching a dangerous sink ----
// Expressions that are the model's text, and variables assigned from them.
const LLM_TEXT = String.raw`(?:\.choices\s*\[\s*0\s*\]\s*\??\.\s*message\s*\??\.\s*content|\.choices\s*\[\s*0\s*\]\s*\??\.\s*text|\.output_text\b|\.content\s*\[\s*0\s*\]\s*\??\.\s*text|\.response\s*\.\s*text\s*\(\s*\)|\.generated_text\b)`;
const LLM_SINKS = [
  ['code', /\beval\s*\(|new\s+Function\s*\(|\bvm\.(?:runIn\w*|Script)\s*\(|new\s+vm\.Script\s*\(/g, 'is run as code'],
  ['shell', /\b(?:exec|execSync|spawn|spawnSync)\s*\(|\$\s*`|Bun\.\$\s*`/g, 'runs in a shell'],
  ['html', /dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:|\.(?:innerHTML|outerHTML)\s*=|\binsertAdjacentHTML\s*\(|document\.write\s*\(|\bv-html\s*=|\{@html\s/g, 'is inserted as raw HTML'],
  ['sql', /\$(?:queryRawUnsafe|executeRawUnsafe)\s*\(|\.(?:query|execute|raw|unsafe)\s*\(\s*(?:`[^`]*\$\{|[A-Za-z_$][\w$]*\s*[,)])/g, 'is built into a SQL string'],
];

function outputSinkChecks(f, v, code, out) {
  const vars = new Set();
  for (const m of matches(code, new RegExp(String.raw`(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]{0,60})?=\s*[^;\n]{0,200}?${LLM_TEXT}`, 'g'))) vars.add(m[1]);
  for (const m of matches(code, /(?:const|let|var)\s*\{([^}]{0,200})\}\s*=\s*await\s+(?:generateText|generateObject)\s*\(/g)) {
    for (const part of m[1].split(',')) {
      const [k, alias] = part.split(':').map((x) => x.trim());
      if (/^(?:text|object|content|reasoningText)$/.test(k)) vars.add(alias || k);
    }
  }
  // One level of propagation: `const html = marked(answer)` / `const cleaned = answer.trim()`.
  for (const name of [...vars]) {
    for (const m of matches(code, new RegExp(String.raw`(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*[^;\n]{0,120}(?<![\w$.])${escapeRe(name)}(?![\w$])[^;\n]{0,80}`, 'g'))) {
      if (/sanitize|DOMPurify|escape|xss|purify|parse\s*\(|safeParse|zod|schema|validate/i.test(m[0])) continue;
      vars.add(m[1]);
    }
  }
  const tainted = vars.size ? new RegExp(String.raw`(?<![\w$.])(?:${[...vars].map((n) => escapeRe(n)).join('|')})(?![\w$])|${LLM_TEXT}`) : new RegExp(LLM_TEXT);
  const seen = new Set();
  for (const [kind, rx, what] of LLM_SINKS) {
    for (const m of matches(code, rx)) {
      // Only the value that reaches the sink: the first argument, the assigned value or the __html value.
      // A bound query parameter (`query(sql, [answer])`) is safe, so it must not count.
      let start = m.index + m[0].length;
      if (kind === 'sql') start = code.indexOf('(', m.index) + 1;
      const span = firstExpr(code, start);
      if (!tainted.test(span)) continue;
      if (/sanitize|DOMPurify|purify|escapeHtml|xss\(/i.test(span)) continue;
      if (kind === 'shell' && !/child_process|execa|Bun\.\$|zx|shelljs/.test(code)) continue;
      if (kind === 'code' && /JSON\.parse/.test(span.slice(0, 40))) continue;
      const key = `${kind}:${v.pos(m.index).line}`;
      if (seen.has(key)) continue;
      seen.add(key);
      out.push(finding('ai/llm-output-to-sink', {
        file: f,
        index: m.index,
        severity: kind === 'html' ? 'high' : kind === 'sql' ? 'high' : 'critical',
        message: `Text written by the model ${what}. A prompt injection (in a user message or in content the model reads) controls this ${kind === 'html' ? 'HTML' : kind === 'sql' ? 'query' : kind === 'shell' ? 'command' : 'code'}.`,
        matchKey: `llmsink:${kind}:${code.slice(m.index, m.index + 60).replace(/\s+/g, ' ')}`,
        evidence: kind === 'shell' ? { supersedes: ['ai/llm-shell-access'] } : null,
      }));
    }
  }
}

/** The expression starting at `i`: up to a comma, closing bracket or semicolon at depth 0 (strings and templates skipped). */
function firstExpr(code, i) {
  let depth = 0;
  let q = null;
  const start = i;
  for (; i < code.length && i - start < 600; i++) {
    const c = code[i];
    if (q) {
      if (c === '\\') i++;
      else if (c === q) q = null;
      else if (q === '`' && c === '$' && code[i + 1] === '{') {
        // keep scanning inside the template; braces are balanced by the template itself
      }
      continue;
    }
    if (c === '"' || c === "'" || c === '`') q = c;
    else if (c === '(' || c === '[' || c === '{') depth++;
    else if (c === ')' || c === ']' || c === '}') {
      if (depth === 0) break;
      depth--;
    } else if ((c === ',' || c === ';') && depth === 0) break;
    else if (c === '\n' && depth === 0 && /\S/.test(code.slice(start, i)) && !/[=+(,:?&|]\s*$/.test(code.slice(start, i))) break;
  }
  return code.slice(start, i);
}

// ---- MCP servers whose tools shell out with their arguments ----
const MCP_SERVER = /@modelcontextprotocol\/sdk\/server|new\s+McpServer\s*\(|new\s+Server\s*\([^)]{0,200}capabilities|CallToolRequestSchema|\bFastMCP\s*\(|from\s+['"]fastmcp['"]|xmcp|mcp-handler|createMcpHandler/;

function mcpChecks(f, v, code, out) {
  if (!MCP_SERVER.test(code)) return;
  if (!/\b(?:server|mcp)\.(?:tool|registerTool)\s*\(|CallToolRequestSchema|addTool\s*\(|tools\s*:\s*\{/.test(code)) return;
  // A shell (exec, execSync, spawn with shell: true, zx/Bun $``) given a command built from values: `exec(\`git ${args.ref}\`)`.
  const rx = /\b(?:exec|execSync)\s*\(\s*(?:`[^`]{0,400}\$\{|[A-Za-z_$][\w$.]*\s*[+,)]|['"][^'"\n]{0,200}['"]\s*\+)|\b(?:spawn|spawnSync|execFile|execFileSync)\s*\([^)]{0,400}shell\s*:\s*true|(?:Bun\.)?\$\s*`[^`]{0,400}\$\{|\bexeca(?:Command|Sync)?\s*\(\s*`[^`]{0,400}\$\{/g;
  if (!/child_process|execa|from\s+['"]zx['"]|Bun\.\$|shelljs/.test(code)) return;
  for (const m of matches(code, rx)) {
    out.push(finding('ai/mcp-tool-shell', { file: f, index: m.index, matchKey: `mcpshell:${code.slice(m.index, m.index + 60).replace(/\s+/g, ' ')}`, evidence: { supersedes: ['ai/llm-shell-access'] } }));
  }
}

/** Python MCP servers: `@mcp.tool()` functions that call subprocess with shell=True or os.system. */
export function pyMcpChecks(f, v, code, out) {
  if (!/\bFastMCP\s*\(|from\s+mcp\.server|@\w+\.tool\s*\(/.test(code)) return;
  if (!/@\w+\.tool\s*\(|@\w+\.call_tool\s*\(/.test(code)) return;
  for (const m of matches(code, /\bsubprocess\.(?:run|call|check_call|check_output|Popen)\s*\([^)]{0,400}shell\s*=\s*True|\bos\.(?:system|popen)\s*\(\s*(?:f['"]|[A-Za-z_][\w.]*\s*[+%)]|['"][^'"\n]{0,200}['"]\s*[%+])/g)) {
    out.push(finding('ai/mcp-tool-shell', { file: f, index: m.index, matchKey: `mcpshell:${code.slice(m.index, m.index + 60).replace(/\s+/g, ' ')}` }));
  }
}

