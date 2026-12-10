// Injection sinks: SQL/NoSQL, command, eval, SSRF, path traversal, XSS,
// unsafe deserialization, open redirects. Light intra-file taint tracking.
import { defineRules, finding, matches } from './registry.mjs';
import { view } from '../context.mjs';
import { escapeRe } from '../util.mjs';

defineRules([
  { id: 'injection/sql', category: 'injection', severity: 'high', title: 'SQL built from strings', why: 'Values are concatenated or interpolated into a SQL string. A crafted input can read or delete your whole database (SQL injection).', fix: 'Use parameters: `db.query("select * from t where id = $1", [id])`, Prisma `$queryRaw` tagged templates, or the `sql` tag of your driver. Never `$queryRawUnsafe` with user input.', cwe: 'CWE-89' },
  { id: 'injection/nosql', category: 'injection', severity: 'high', confidence: 'medium', title: 'NoSQL query built from raw request data', why: 'Request objects go straight into a MongoDB query, so a caller can send operators like `{"$ne": null}` to bypass login checks or dump collections.', fix: 'Validate types with a schema (zod) and cast to strings (`String(req.body.email)`), or use express-mongo-sanitize. Never use `$where`.', cwe: 'CWE-943' },
  { id: 'injection/command', category: 'injection', severity: 'high', title: 'Shell command built from variables', why: 'A shell command is assembled from variables. If any part comes from a user (file name, URL, branch), they can run arbitrary commands on your server.', fix: 'Use `execFile`/`spawn` with an argument array and no shell (`spawn("convert", [input, output])`), and validate inputs against an allowlist.', cwe: 'CWE-78' },
  { id: 'injection/code-eval', category: 'injection', severity: 'medium', title: 'Dynamic code evaluation', why: '`eval` / `new Function` / `vm` execute strings as code. With any user influence this is remote code execution.', fix: 'Remove it. Parse data with JSON.parse, use a lookup table instead of generated code, or a real sandbox for untrusted code.', cwe: 'CWE-95' },
  { id: 'injection/ssrf', category: 'injection', severity: 'high', title: 'Server fetches a URL supplied by the user (SSRF)', why: 'The server requests a URL that comes from the request. Attackers can make it call internal services or cloud metadata endpoints (169.254.169.254) and steal credentials.', fix: 'Allowlist hosts, resolve and block private/link-local IP ranges, disable redirects, and never return raw responses to the caller.', cwe: 'CWE-918' },
  { id: 'injection/path-traversal', category: 'injection', severity: 'high', title: 'File path built from user input', why: 'A file path includes request data. `../../.env` style input can read or overwrite files outside the intended folder.', fix: 'Map ids to known files, or `path.basename()` the input, resolve it, and check the result `startsWith(allowedDir + path.sep)`.', cwe: 'CWE-22' },
  { id: 'injection/xss', category: 'injection', severity: 'medium', confidence: 'medium', title: 'Unsanitized HTML rendered', why: 'HTML from a variable is injected into the page without sanitizing. If that content ever includes user input (comments, profiles, AI output, markdown), scripts run in your users\' sessions.', fix: 'Render as text, or sanitize first: `DOMPurify.sanitize(html)` (isomorphic-dompurify on the server).', cwe: 'CWE-79' },
  { id: 'injection/deserialization', category: 'injection', severity: 'high', title: 'Unsafe deserialization', why: 'pickle / yaml.load / PHP unserialize / node-serialize can execute code while parsing. On untrusted input that is remote code execution.', fix: 'Use JSON, or `yaml.safe_load`. Never unpickle data from users or the network.', cwe: 'CWE-502' },
  { id: 'injection/open-redirect', category: 'injection', severity: 'medium', title: 'Redirect target taken from the request', why: 'Redirecting to a URL from the query string lets attackers craft links on your domain that bounce victims to phishing sites (and can leak OAuth codes).', fix: 'Only allow relative paths: check `next.startsWith("/") && !next.startsWith("//")`, or use an allowlist.', cwe: 'CWE-601' },
  { id: 'injection/regex-dos', category: 'injection', severity: 'medium', title: 'RegExp built from user input', why: 'A user-controlled pattern can be crafted to take seconds or minutes to evaluate, freezing your server (ReDoS), or simply match more than intended.', fix: 'Escape the input (`s.replace(/[.*+?^${}()|[\\]\\\\]/g, "\\\\$&")`) or avoid building regexes from input.', cwe: 'CWE-1333' },
  { id: 'injection/prototype-pollution', category: 'injection', severity: 'medium', confidence: 'medium', title: 'Deep merge of request data', why: 'Deep-merging request JSON into objects can set `__proto__` properties that affect every object in the process (prototype pollution), sometimes leading to auth bypass or RCE.', fix: 'Validate the body with a schema first, or merge into `Object.create(null)` and reject `__proto__`/`constructor` keys.', cwe: 'CWE-1321' },
]);

// Unambiguous request sources, plus generic names (params, body, query, input) that only mean
// "the request" inside a request handler, never as part of a longer member chain (update.params.length).
const REQ_EXPLICIT = String.raw`req\.(?:query|params|body|headers|cookies)|request\.(?:query|params|body|args|form|values|GET|POST|json)|searchParams\.get\([^)]{0,800}\)|formData\.get\([^)]{0,800}\)|\$_(?:GET|POST|REQUEST|COOKIE)|ctx\.(?:query|params|request\.body)|c\.req\.(?:query|param|json)\([^)]{0,800}\)|event\.(?:body|queryStringParameters|pathParameters)|(?:window\.)?location\.(?:search|hash)|new\s+URLSearchParams\([^)]{0,200}\)\.get\([^)]{0,200}\)`;
const REQ_GENERIC = String.raw`(?<![\w$.])(?:params|body|query|input)\??\.(?!length\b|push\b|map\b|join\b|forEach\b|slice\b|concat\b)\w+`;
let REQ_SOURCE = `(?:${REQ_EXPLICIT}|${REQ_GENERIC})`;

/** A file that handles requests: route handlers, server actions, Express-style routers, tRPC procedures, Lambdas. */
export function handlesRequests(f, code) {
  // Only real entry points: framework route files, Server Actions, Express-style routers, tRPC procedures
  // and Lambda handlers. A service or CLI that happens to take an argument named `query` is not one.
  if (f.lang !== 'js') {
    // Python and PHP: views, routes and controllers, or anything that reads the request object.
    return /(^|\/)(views?|api|routes?|endpoints?|handlers?|controllers?|resources?)(\/|\.py$|\.php$)/i.test(f.path) || /\brequest\.(?:GET|POST|args|form|json|data|query_params|body|values)\b|\$_(?:GET|POST|REQUEST|COOKIE)|\$request->|@app\.(?:route|get|post|put|delete)|@router\.|APIRouter\(|def\s+\w+\(\s*(?:self\s*,\s*)?request\b/.test(code);
  }
  return f.isRoute || f.isAction || f.isExpressLike || /[Pp]rocedure\s*\.(?:input|query|mutation)\(|\.input\(\s*z\.|export\s+(?:const|async\s+function|function)\s+handler\b[^\n]{0,120}\bevent\b/.test(code);
}

/** The value is checked against a fixed list before use (`if (!ALLOWED_FILES.has(file)) return notFound()`). */
function allowlisted(code, args) {
  const names = (args.match(/[A-Za-z_$][\w$]*/g) || []).filter((n) => !/^(path|join|resolve|process|cwd|__dirname|utf-?8|const|await)$/.test(n));
  return names.some((n) => new RegExp(String.raw`\b\w*(?:ALLOWED|allowed|Allowed|VALID|valid|Valid|whitelist|allowlist|known|Known|KNOWN|SUPPORTED|supported)\w*\.(?:has|includes)\(\s*${escapeRe(n)}\s*\)`).test(code));
}

export function taintPattern(code, requestFile = true) {
  REQ_SOURCE = requestFile ? `(?:${REQ_EXPLICIT}|${REQ_GENERIC})` : `(?:${REQ_EXPLICIT})`;
  const names = new Set();
  const assign = new RegExp(String.raw`(?:const|let|var)\s+(\w+)\s*(?::\s*[\w<>\[\]| ]+)?=\s*[^;\n]{0,300}?${REQ_SOURCE}`, 'g');
  for (const m of code.matchAll(assign)) {
    // A value passed through a resolver/validator (`resolvePlatformApiUrl(strategy, request.path)`) is no longer raw input.
    const rhs = m[0].slice(m[0].indexOf('=') + 1);
    if (/^\s*(?:await\s+)?(?:this\.)?\w*(?:resolve|build|safe|validate|sanitize|normali[sz]e|allowed|assert|whitelist|allowlist)\w*\s*\(/i.test(rhs)) continue;
    names.add(m[1]);
  }
  // Destructuring from a bare `body`/`query`/`params`/`input` only means the request inside a request handler.
  const destr = requestFile
    ? /(?:const|let|var)\s*\{([^}]{0,800})\}\s*=\s*(?:await\s+)?(?:req\.(?:query|params|body)|request\.(?:json|formData)\(\)|req\.json\(\)|body|query|params|searchParams|input|event\.queryStringParameters)\b/g
    : /(?:const|let|var)\s*\{([^}]{0,800})\}\s*=\s*(?:await\s+)?(?:req\.(?:query|params|body)|request\.(?:json|formData)\(\)|req\.json\(\)|event\.queryStringParameters)\b/g;
  for (const m of code.matchAll(destr)) for (const p of m[1].split(',')) {
    const n = p.split(':').pop().split('=')[0].trim();
    if (/^\w+$/.test(n)) names.add(n);
  }
  // NestJS: @Body() dto, @Query('q') q, @Param('id') id
  for (const m of code.matchAll(/@(?:Body|Query|Param|Headers)\([^)]{0,200}\)\s+(\w+)/g)) names.add(m[1]);
  // Python / Flask
  for (const m of code.matchAll(/(\w+)\s*=\s*request\.(?:args|form|values|json|get_json\(\)|GET|POST|data|query_params)(?:\.get\(|\[)/g)) names.add(m[1]);
  const vars = [...names].filter((n) => !['req', 'res', 'request', 'response', 'body', 'data'].includes(n));
  return new RegExp(`(?:${REQ_SOURCE}${vars.length ? `|\\b(?:${vars.join('|')})\\b` : ''})`);
}

const SQL_KW = '(?:SELECT|INSERT|UPDATE|DELETE|WITH|REPLACE|MERGE|CREATE|DROP|ALTER|TRUNCATE)';

export function checkInjection(ctx) {
  const out = [];
  for (const f of ctx.files) {
    if (f.isBuilt || f.isNonProd) continue;
    if (!['js', 'py', 'php'].includes(f.lang)) continue;
    const v = view(f);
    if (!v) continue;
    const code = v.code;
    const T = taintPattern(code, handlesRequests(f, code));
    const cliFile = /(^|\/)(cli|bin|commands?|scripts?|tools?|eslint-rules|build-scripts|management\/commands)\//.test(f.path) || /^#!\/usr\/bin\/env/.test(v.raw.slice(0, 40));
    // Code run on strings: critical with request data; in CLIs and build tooling the "user" is the developer.
    const evalSev = (a) => (tainted(a) ? 'critical' : 'low');
    const tooling = /(^|\/)(?:vite|webpack|rollup|esbuild|tsup|babel|postcss|tailwind|eslint|prettier|codegen|jest|vitest|playwright)[\w.-]*\.[cm]?[jt]s$|(^|\/)vite-[\w-]+\.[cm]?[jt]s$/.test(f.path);
    // Names inside plain string literals ("schema-6.0.zed") are text, not variables.
    const tainted = (s) => T.test(String(s).replace(/'(?:\\.|[^'\\\n])*'|"(?:\\.|[^"\\\n])*"/g, '""'));
    const server = f.lang !== 'js' || f.isServer || f.isRoute || f.isAction || f.isServerComponent || !f.isClient;
    // The line around a match. On a huge minified line only the nearby part matters, and testing
    // the whole line once per match would take quadratic time.
    const lineAt = (i) => v.near(i).text;

    // SQL built from values that do not come from the request: one review note per file, not one finding per line.
    const untaintedSql = [];
    if (f.lang === 'js') {
      if (server) {
        // SQL
        for (const m of matches(code, new RegExp(String.raw`\.(?:query|execute|exec|raw|unsafe|all|get|run|prepare|\$queryRawUnsafe|\$executeRawUnsafe)\s*\(\s*` + '`' + String.raw`\s*${SQL_KW}\b[^` + '`' + String.raw`]{0,800}\$\{([^}]{0,800})\}`, 'gi'))) {
          const t = tainted(m[1]);
          if (!t) {
            untaintedSql.push(m.index);
            continue;
          }
          out.push(finding('injection/sql', { file: f, index: m.index, severity: 'critical', confidence: 'high', message: 'Request data is interpolated directly into a SQL string.' }));
        }
        for (const m of matches(code, /\$(?:queryRawUnsafe|executeRawUnsafe)\s*\(([^;]{0,500})/g)) {
          if (/^\s*`[^`$]{0,800}`\s*\)/.test(m[1]) || /^\s*['"][^'"]{0,800}['"]\s*\)/.test(m[1])) continue;
          if (!tainted(m[1])) {
            untaintedSql.push(m.index);
            continue;
          }
          out.push(finding('injection/sql', { file: f, index: m.index, severity: 'critical', confidence: 'high', message: 'Prisma `$queryRawUnsafe`/`$executeRawUnsafe` with request data.' }));
        }
        for (const m of matches(code, new RegExp(String.raw`(['"\x60])\s*${SQL_KW}\b[^'"\x60\n]{0,800}\1\s*\+\s*[\w(]`, 'g'))) {
          const line = lineAt(m.index);
          // Concatenating only placeholders ('?', '??', '$1') built from a list is the parameterized pattern.
          const rest = line.slice(line.indexOf(m[0].slice(-3)) + 1);
          if (/^\s*[\w.]+\.map\(\s*\(?[^)]{0,40}\)?\s*=>\s*['"`](?:\?\??|\$\{?[^'"`]{0,20}\}?|\$\d+)['"`]\s*\)\s*\.join\(/.test(rest) || /^\s*(?:placeholders?|marks|qs|bindings|params?Placeholders?)\b/i.test(rest)) continue;
          if (!tainted(line)) {
            untaintedSql.push(m.index);
            continue;
          }
          out.push(finding('injection/sql', { file: f, index: m.index, severity: 'critical', confidence: 'high', message: 'Request data is concatenated into a SQL string.' }));
        }
        for (const m of matches(code, /\.(?:raw|whereRaw|orderByRaw|havingRaw|literal)\s*\(\s*`[^`]{0,800}\$\{([^}]{0,800})\}/g)) {
          if (!tainted(m[1])) {
            untaintedSql.push(m.index);
            continue;
          }
          out.push(finding('injection/sql', { file: f, index: m.index, severity: 'critical', message: 'A raw query fragment is built from request data.' }));
        }
        // NoSQL
        for (const m of matches(code, /\.(?:find|findOne|findOneAndUpdate|findOneAndDelete|updateOne|updateMany|deleteOne|deleteMany|countDocuments|where)\s*\(\s*(req\.body|req\.query|request\.body|body|query)\s*[,)]/g)) {
          // A local `query` object built by the code is not request data.
          if (!/^req|^request/.test(m[1]) && !tainted(m[1])) continue;
          out.push(finding('injection/nosql', { file: f, index: m.index }));
        }
        for (const m of matches(code, /['"]?\$where['"]?\s*:/g)) out.push(finding('injection/nosql', { file: f, index: m.index, message: '`$where` runs JavaScript inside MongoDB.' }));
        if (!/mongo-sanitize|mongoSanitize|sanitizeFilter|zod|\.parse\(/.test(code)) {
          for (const m of matches(code, /\.findOne\s*\(\s*\{[^}]{0,800}:\s*req\.body\.\w+\b(?!\s*\.\s*(?:toString|toLowerCase|toUpperCase|trim)\(\))/g)) {
            if (/\$eq\s*:\s*req\.body|String\(\s*req\.body|sanitize|mongo-sanitize|express-mongo-sanitize/.test(code.slice(m.index, m.index + 300)) || /mongoSanitize|express-mongo-sanitize|sanitizeFilter|strictQuery|sanitize-filter/.test(code)) continue; // $eq / String() make an object harmless
            out.push(finding('injection/nosql', { file: f, index: m.index, severity: 'medium', message: 'Login-style query takes values straight from req.body; an object like {"$ne": null} matches any user.' }));
          }
        }
        // Command
        // `regex.exec(text)` is RegExp#exec, not a shell: method calls on other objects never count.
        // A package with a `bin` entry is a command-line tool: its "input" is the developer running it.
        const binPkg = !f.isRoute && ctx.packages.some((p) => p.json.bin && !p.json.dependencies?.next && (p.dir === '' ? false : f.path.startsWith(`${p.dir}/`)));
        const cliCode = binPkg || /(^|\/)(cli|bin|commands?|scripts?|tools?)\//.test(f.path) || /#!\/usr\/bin\/env node/.test(v.raw.slice(0, 40)) || /['"](?:commander|yargs|cac|clipanion|meow|@oclif\/core|@clack\/prompts|inquirer|prompts)['"]/.test(code);
        // Called bare (exec(...)) or on a process module (child_process.exec, cp.execSync), never on another object.
        const CALLER = String.raw`(?:(?<![\w$.])|(?<=(?:child_process|childProcess|cp|shell|proc)\.))`;
        for (const m of matches(code, new RegExp(CALLER + String.raw`(?:exec|execSync|spawn|spawnSync|execFile|execFileSync|execa|execaSync|execaCommand)\s*\(\s*` + '`' + String.raw`[^` + '`' + String.raw`]{0,800}\$\{([^}]{0,800})\}`, 'g'))) {
          if (tainted(m[1])) {
            out.push(finding('injection/command', { file: f, index: m.index, severity: 'critical' }));
            continue;
          }
          // Interpolating only a process id, port or number is not injectable.
          const exprs = [...m[0].matchAll(/\$\{([^}]{0,200})\}/g)].map((x) => x[1].trim());
          if (exprs.every((e) => /(?:^|\.)(?:pid|port|ppid)$|^Number\(|^\d+$|^parseInt\(|^String\(\s*\w+\.pid\s*\)$/.test(e))) continue;
          // Not from the request: risky only if a value can carry shell syntax. A CLI on the user's own machine is lower stakes still.
          out.push(finding('injection/command', { file: f, index: m.index, severity: cliCode ? 'low' : 'medium', confidence: 'low', message: `A shell command is built with interpolated values (${exprs.slice(0, 3).map((e) => `\`${e}\``).join(', ')}). None come from the request here; pass arguments as an array (execFile/spawn) so a value with spaces or shell characters can never change the command.` }));
        }
        for (const m of matches(code, /(?:(?<![\w$.])|(?<=(?:child_process|childProcess|cp|shell|proc)\.))(?:exec|execSync)\s*\(\s*(?:['"][^'"]{0,800}['"]\s*\+|\w+\s*\+)/g)) out.push(finding('injection/command', { file: f, index: m.index, severity: tainted(lineAt(m.index)) ? 'critical' : 'high' }));
        for (const m of matches(code, /(?:(?<![\w$.])|(?<=(?:child_process|childProcess|cp|shell|proc)\.))exec(?:Sync)?\s*\(\s*([A-Za-z_]\w*)\s*[,)]/g)) {
          if (tainted(m[1])) out.push(finding('injection/command', { file: f, index: m.index, severity: 'critical', message: `\`${m[1]}\` comes from the request and is executed as a shell command.` }));
        }
        // SSRF
        // The global fetch and known HTTP clients only: `dataFetcher.fetch()` or `redis.client.fetch()` is not an HTTP request.
        for (const m of matches(code, /(?:(?<![\w$.])|(?<=\b(?:window|globalThis|self)\.))(?:fetch|axios(?:\.(?:get|post|put|patch|delete|head|request))?|got(?:\.\w+)?|ky(?:\.\w+)?|needle|superagent\.(?:get|post)|https?\.(?:get|request)|undici\.request|\$fetch|ofetch)\s*\(\s*([^,)\n]+)/g)) {
          const arg = m[1];
          if (/^\s*['"`]/.test(arg) && !/\$\{/.test(arg)) continue;
          if (!tainted(arg)) continue;
          if (/^\s*`https?:\/\/[^$`]{1,800}\//.test(arg)) continue; // fixed host, user only controls the path
          if (/^\s*[`'"]\//.test(arg) && !/^\s*[`'"]\/\//.test(arg)) continue; // relative URL: always your own origin
          if (/^\s*`\$\{\s*[\w.]*(?:base|api|host|origin|endpoint|server|url)\w*\s*\}/i.test(arg) && !/^\s*`\$\{\s*(?:req|request|body|query|params|input)\b/.test(arg)) continue; // configured host on an object (context.apiUrl)
          if (/^\s*`\$\{\s*(?:process\.env\.\w+|import\.meta\.env\.\w+|[A-Z][A-Z0-9_]{2,}|\w*(?:base|api|host|origin|endpoint)\w*)\s*\}\//i.test(arg)) continue; // configured host
          if (tooling) continue; // dev-server and build tooling, not the app
          // Browser code inside a route module (it reads `location`/`window`): the user's own browser makes this request.
          if (/\b(?:location\.(?:search|href|pathname)|window\.|document\.)/.test(code.slice(Math.max(0, m.index - 600), m.index))) continue;
          // The host is checked first (`target.origin !== new URL(SLACK).origin`, an allowlist of hosts).
          const base = (arg.match(/^\s*([A-Za-z_$][\w$]*)/) || [])[1];
          if (base && new RegExp(String.raw`\b${escapeRe(base)}\??\.(?:origin|host|hostname)\s*[!=]==?|(?:ALLOWED|allowed|Allowed|trusted|TRUSTED)\w*(?:Hosts?|Origins?|Domains?|Urls?)\w*\.(?:has|includes|some)\(`).test(code)) continue;
          out.push(finding('injection/ssrf', { file: f, index: m.index }));
        }
        // Path traversal
        // File APIs (fs.readFile, readFileSync, ...) and the framework's res.sendFile / res.download, never a declaration.
        for (const m of matches(code, /(?<!function\s{1,8})(?<![\w$])(?:(?:[\w$]+\.)?(?:readFile|readFileSync|createReadStream|createWriteStream|writeFile|writeFileSync|appendFile|appendFileSync|unlink|unlinkSync|readdir|readdirSync|rm|rmSync|stat|statSync|copyFile|rename)|(?:res|reply|response|ctx|c)\.(?:sendFile|download))\s*\(([^\n]*)/g)) {
          if (!tainted(m[1])) continue;
          if (allowlisted(code, m[1])) continue;
          const guarded = /path\.basename\(|\.startsWith\(\s*(?:base|root|allowed|dir|uploadDir|publicDir|safe)/i.test(code);
          out.push(finding('injection/path-traversal', { file: f, index: m.index, severity: guarded ? 'medium' : 'high', confidence: guarded ? 'low' : 'high' }));
        }
        for (const m of matches(code, /path\.(?:join|resolve)\s*\(([^\n]*)/g)) {
          if (!tainted(m[1])) continue;
          if (/\b(?:readFile|readFileSync|createReadStream|createWriteStream|writeFile|writeFileSync|unlink|unlinkSync|readdir|readdirSync)\s*\(|\b(?:res|reply|response|ctx|c)\.(?:sendFile|download)\s*\(/.test(lineAt(m.index))) continue; // reported above
          if (/path\.basename\(|\.startsWith\(/.test(code) || allowlisted(code, m[1])) continue;
          if (!/readFile|createReadStream|sendFile|writeFile|unlink|readdir|import\(|require\(/.test(code)) continue;
          out.push(finding('injection/path-traversal', { file: f, index: m.index, confidence: 'medium' }));
        }
        // Regex DoS
        for (const m of matches(code, /new\s+RegExp\s*\(\s*([^,)\n]+)/g)) if (tainted(m[1]) && !/escape/i.test(m[1])) out.push(finding('injection/regex-dos', { file: f, index: m.index }));
        // Prototype pollution
        for (const m of matches(code, /\b(?:_\.merge|merge|deepmerge|deepMerge|mergeDeep|defaultsDeep|_\.defaultsDeep|\$\.extend\(\s*true)\s*\(\s*[^,]{0,800},\s*(?:req\.body|request\.body|body|req\.query|await\s+req\.json\(\))/g)) out.push(finding('injection/prototype-pollution', { file: f, index: m.index }));
        for (const m of matches(code, /require\(\s*['"]node-serialize['"]\s*\)|from\s+['"]node-serialize['"]/g)) out.push(finding('injection/deserialization', { file: f, index: m.index, severity: 'critical', message: 'node-serialize evaluates functions during unserialize (known RCE).' }));
      }
      // eval: anywhere (client eval of server data is still XSS)
      for (const m of matches(code, /(?<![.\w$])eval\s*\(\s*(?!['"`][^'"`$]{0,800}['"`]\s*\))([^)\n]*)/g)) {
        out.push(finding('injection/code-eval', { file: f, index: m.index, severity: evalSev(m[1]) }));
      }
      for (const m of matches(code, /new\s+Function\s*\(([^)\n]{0,800})\)/g)) {
        // Only string literals (`new Function('specifier', 'return import(specifier)')`): fixed code, nothing injected.
        if (/^\(\s*(?:(?:'[^'\n]*'|"[^"\n]*"|`[^`$]*`)\s*(?:,\s*)?)*\)/.test(code.slice(m.index + m[0].indexOf('('), m.index + m[0].indexOf('(') + 900))) continue;
        if (/^\s*(?:['"`][^'"`$]{0,800}['"`]\s*(?:,\s*)?)*$/.test(m[1])) continue;
        out.push(finding('injection/code-eval', { file: f, index: m.index, severity: evalSev(m[1]) }));
      }
      for (const m of matches(code, /\bvm\.(?:runInNewContext|runInThisContext|runInContext|compileFunction)\s*\(([^\n]{0,300})/g)) out.push(finding('injection/code-eval', { file: f, index: m.index, severity: evalSev(m[1]) }));
      // XSS
      // HTML sinks. Request or URL data reaching one is a real XSS; HTML whose source this file cannot see is a
      // review note (one per file), because most of it is the app's own markup, icons or server-rendered content.
      const xssReview = [];
      const sink = (m, expr, label) => {
        const e = expr.trim().replace(/,$/, '');
        if (/^(['"])[^'"]{0,800}\1$/.test(e) || /^`[^$`]{0,800}`$/.test(e) || /^['"`]{2}$/.test(e)) return; // static markup
        if (/^[A-Z][A-Z0-9_]*$/.test(e)) return; // module-level constant (theme/analytics scripts)
        if (/JSON\.stringify|sanitiz|DOMPurify|purify|xss\(|escape|serialize\(|jsonLd|structuredData|schema|safe/i.test(e)) return; // sanitized, escaped or "safe" by name
        if (/^[\w$.]+\.(?:innerHTML|outerHTML)$/.test(e)) return; // copying markup that is already in the page
        if (/^`\s*<style[\s>]/.test(e) || /^[\w$.]*(?:Icon|Svg|SVG|Css|CSS|Styles?|Spinner|Loader|Placeholder)$/.test(e)) return; // icons and styles
        if (/^(?:[\w$.]+\.)?(?:length|size|count|lineCount\(\)|toFixed\([^)]*\)|toLocaleString\([^)]*\))$|^(?:Number|String|parseInt|parseFloat|Math\.\w+|\w*[Cc]ount)\(/.test(e)) return; // numbers
        if (tainted(e) || /\blocation\.(?:search|hash|href)|URLSearchParams|searchParams\.get|document\.cookie|\bevent\.data\b|\be\.data\b/.test(e)) {
          out.push(finding('injection/xss', { file: f, index: m.index, severity: 'high', confidence: 'high', message: `${label} renders \`${e.slice(0, 60)}\`, which comes from the request or the URL, without sanitizing. That is cross-site scripting.` }));
          return;
        }
        xssReview.push({ index: m.index, expr: e.slice(0, 50) });
      };
      for (const m of matches(code, /dangerouslySetInnerHTML\s*=\s*\{\{\s*__html\s*:\s*([^}]{1,800})\}\}/g)) sink(m, m[1], '`dangerouslySetInnerHTML`');
      for (const m of matches(code, /\bv-html\s*=\s*["']([^"']{1,800})["']/g)) sink(m, m[1], '`v-html`');
      for (const m of matches(code, /\{@html\s+([^}]{1,800})\}/g)) sink(m, m[1], '`{@html}`');
      for (const m of matches(code, /\.(?:innerHTML|outerHTML)\s*\+?=\s*([^;\n]+)/g)) sink(m, m[1], '`innerHTML`');
      for (const m of matches(code, /insertAdjacentHTML\s*\(\s*['"][^'"]{1,800}['"]\s*,\s*([^)\n]+)/g)) sink(m, m[1], '`insertAdjacentHTML`');
      if (xssReview.length) {
        out.push(finding('injection/xss', {
          file: f,
          index: xssReview[0].index,
          severity: 'low',
          confidence: 'low',
          message: `${xssReview.length} place${xssReview.length > 1 ? 's' : ''} in this file render${xssReview.length > 1 ? '' : 's'} HTML from a variable (${xssReview.slice(0, 2).map((x) => `\`${x.expr}\``).join(', ')}${xssReview.length > 2 ? ', ...' : ''}). The source is not visible here: fine for your own markup, but sanitize with DOMPurify anything that can contain user content (comments, profiles, AI output, markdown).`,
          matchKey: `xss-review:${f.path}`,
        }));
      }
      // Open redirect
      const guardedRedirect = /startsWith\(\s*['"]\/['"]\s*\)|isSafeRedirect|safeRedirect|allowedRedirect|isRelative|new URL\([^)]{0,800}\)\.origin\s*===?/.test(code);
      if (!guardedRedirect) {
        for (const m of matches(code, /\b(?:redirect|permanentRedirect|NextResponse\.redirect|Response\.redirect|res\.redirect|reply\.redirect|router\.(?:push|replace)|location\.(?:assign|replace))\s*\(\s*(?:new\s+URL\(\s*)?([^,)\n]{1,800})|window\.location(?:\.href)?\s*=\s*([^;\n]+)/g)) {
          const arg = (m[1] || m[2] || '').trim().replace(/[;!]+$/, '');
          // Only a bare value (variable, member, or getter call) can be an attacker-chosen destination.
          if (!arg || !/^(?:[\w$.?]+|searchParams\.get\([^)]{0,800}\)|\w+\.get\([^)]{0,800}\))!?$/.test(arg)) continue;
          if (tainted(arg) && /next|redirect|return|callback|url|to|dest|target|continue|back|goto/i.test(arg)) out.push(finding('injection/open-redirect', { file: f, index: m.index }));
        }
      }
    }

    if (f.lang === 'py') {
      // f-strings and %/format/+ in execute() and raw(): critical only when the interpolated values are request data.
      const SQLPY = new RegExp(String.raw`\.(?:execute(?:many)?|raw|extra)\(\s*(?:f(?:"""|'''|["'])|(?:"""|'''|["'])[^"'\n]*${SQL_KW}[^"'\n]{0,800}["']\s*(?:%|\.format\(|\+))`, 'gi');
      for (const m of matches(code, SQLPY)) {
        const chunk = code.slice(m.index, m.index + 900);
        const isF = /\(\s*f/.test(m[0]);
        const values = isF ? [...chunk.matchAll(/\{([^{}]{1,200})\}/g)].map((x) => x[1]).join(' ') : chunk.split('\n').slice(0, 4).join(' ');
        if (isF && !values) continue; // an f-string with no placeholders
        if (tainted(values) || /request\.(?:GET|POST|args|form|json|data|query_params)/.test(values)) {
          out.push(finding('injection/sql', { file: f, index: m.index, severity: 'critical', confidence: 'high', message: 'Request data is interpolated into a SQL string.' }));
        } else untaintedSql.push(m.index);
      }
    }
    if (untaintedSql.length && !/(^|\/)(migrations?|migration-scripts|seeders?|seeds?|fixtures?)\//i.test(f.path)) {
      out.push(finding('injection/sql', {
        file: f,
        index: untaintedSql[0],
        severity: 'low',
        confidence: 'low',
        message: `${untaintedSql.length} SQL string${untaintedSql.length > 1 ? 's are' : ' is'} built with interpolation or concatenation in this file. None of the values come from the request here, so this is only a review note: keep it that way, and use parameters for anything a user can influence.`,
        matchKey: `sql-review:${f.path}`,
      }));
    }
    if (f.lang === 'py') {
      for (const m of matches(code, /os\.(?:system|popen)\(\s*(?:f["']|[^)\n]{0,300}(?:\+|%|\.format\())/g)) out.push(finding('injection/command', { file: f, index: m.index, severity: tainted(lineAt(m.index)) ? 'critical' : 'high' }));
      for (const m of matches(code, /subprocess\.\w+\([^)]{0,800}shell\s*=\s*True/g)) out.push(finding('injection/command', { file: f, index: m.index, severity: tainted(lineAt(m.index)) ? 'critical' : 'high' }));
      for (const m of matches(code, /(?<![.\w])(?<!def\s{1,8})(?:eval|exec)\s*\(\s*(?!['"][^'"]{0,800}['"]\s*\))([^)\n]*)/g)) out.push(finding('injection/code-eval', { file: f, index: m.index, severity: tainted(m[1]) || /request\./.test(m[1]) ? 'critical' : 'low' }));
      for (const m of matches(code, /pickle\.loads?\(|cPickle\.loads?\(|marshal\.loads\(|yaml\.unsafe_load\(|yaml\.load\((?![^)]{0,300}SafeLoader)/g)) out.push(finding('injection/deserialization', { file: f, index: m.index, severity: tainted(lineAt(m.index)) ? 'critical' : /sys\.stdin|open\(|\.read\(\)|cache|\.pkl|\.pickle/.test(lineAt(m.index)) ? 'low' : 'high', message: tainted(lineAt(m.index)) ? undefined : /sys\.stdin|open\(|\.read\(\)|cache|\.pkl|\.pickle/.test(lineAt(m.index)) ? 'Data is unpickled from a local file or pipe. Safe only while nothing outside this app can write to it.' : undefined }));
      for (const m of matches(code, /requests\.(?:get|post|put|head|request)\(\s*([^,)\n]{1,800})|urlopen\(\s*([^,)\n]+)/g)) if (tainted(m[1] || m[2]) || /request\.(?:args|form|json|values)/.test(m[1] || m[2])) out.push(finding('injection/ssrf', { file: f, index: m.index }));
      for (const m of matches(code, /(?:open|send_file|send_from_directory|FileResponse)\(\s*([^)\n]+)/g)) if (/request\.(?:args|form|values|json|GET|POST)/.test(m[1]) || (tainted(m[1]) && !/secure_filename/.test(code))) out.push(finding('injection/path-traversal', { file: f, index: m.index }));
      for (const m of matches(code, /redirect\(\s*request\.(?:args|GET|form)/g)) out.push(finding('injection/open-redirect', { file: f, index: m.index }));
      // mark_safe / Markup: request data is XSS; escaped, translated or fixed markup is fine; anything else is a per-file review note.
      const pyReview = [];
      for (const m of matches(code, /(?:mark_safe|Markup)\(\s*([^\n]{0,300})/g)) {
        const arg = m[1];
        if (/^(?:_\(|gettext\(|format_html|escape\(|conditional_escape|bleach\.clean|nh3\.clean|['"][^'"{}]*['"]\s*\))/.test(arg)) continue;
        if (/request\.(?:GET|POST|args|form|json|data|query_params)/.test(arg) || tainted(arg)) out.push(finding('injection/xss', { file: f, index: m.index, severity: 'high', confidence: 'high', message: 'Request data is marked safe and rendered as HTML without escaping. That is cross-site scripting.' }));
        else pyReview.push(m.index);
      }
      if (pyReview.length) out.push(finding('injection/xss', { file: f, index: pyReview[0], severity: 'low', confidence: 'low', message: `${pyReview.length} \`mark_safe\`/\`Markup\` call${pyReview.length > 1 ? 's' : ''} in this file mark HTML built from variables as safe. Fine for your own markup; wrap any user-supplied value in \`escape()\` or use \`format_html()\`.`, matchKey: `xss-review:${f.path}` }));
    }

    if (f.lang === 'php') {
      const SG = String.raw`\$_(?:GET|POST|REQUEST|COOKIE)`;
      for (const m of matches(code, new RegExp(String.raw`(?:mysqli_query|mysql_query|pg_query|->query|->exec|->prepare)\s*\([^;]{0,300}${SG}`, 'g'))) out.push(finding('injection/sql', { file: f, index: m.index, severity: 'critical' }));
      if (!/\.blade\.php$/.test(f.path)) {
        // The SQL string must be the query argument itself; Blade views are templates, not queries.
        for (const m of matches(code, new RegExp(String.raw`(?:mysqli_query\(\s*\$\w+\s*,|mysql_query\(|pg_query\((?:\s*\$\w+\s*,)?|->query\(|->exec\(|DB::(?:select|statement|unprepared)\()\s*"[^"]{0,300}\b${SQL_KW}\b[^"]{0,300}\$\w+`, 'g'))) {
          if (tainted(lineAt(m.index))) out.push(finding('injection/sql', { file: f, index: m.index, severity: 'critical', message: 'Request data is interpolated into a SQL string.' }));
          else out.push(finding('injection/sql', { file: f, index: m.index, severity: 'low', confidence: 'low', message: 'A SQL string is built with a PHP variable that does not come from the request here. Keep it that way, and prefer bound parameters.' }));
        }
      }
      for (const m of matches(code, new RegExp(String.raw`\b(?:system|exec|shell_exec|passthru|popen|proc_open)\s*\([^;]{0,300}${SG}`, 'g'))) out.push(finding('injection/command', { file: f, index: m.index, severity: 'critical' }));
      for (const m of matches(code, new RegExp(String.raw`\beval\s*\(\s*(?:${SG}|\$\w+)`, 'g'))) out.push(finding('injection/code-eval', { file: f, index: m.index, severity: new RegExp(SG).test(m[0]) ? 'critical' : 'high' }));
      for (const m of matches(code, new RegExp(String.raw`\b(?:include|require)(?:_once)?\s*\(?\s*[^;]{0,300}${SG}`, 'g'))) out.push(finding('injection/path-traversal', { file: f, index: m.index, severity: 'critical', message: 'A PHP include path comes from the request (local/remote file inclusion).' }));
      for (const m of matches(code, new RegExp(String.raw`\b(?:file_get_contents|fopen|readfile|file)\s*\(\s*${SG}`, 'g'))) out.push(finding('injection/path-traversal', { file: f, index: m.index }));
      for (const m of matches(code, new RegExp(String.raw`\bunserialize\s*\(\s*[^;]{0,300}${SG}`, 'g'))) out.push(finding('injection/deserialization', { file: f, index: m.index, severity: 'critical' }));
      for (const m of matches(code, new RegExp(String.raw`(?:\becho|\bprint|<\?=)\s*${SG}`, 'g'))) out.push(finding('injection/xss', { file: f, index: m.index, severity: 'high', message: 'Request data is echoed into the page without htmlspecialchars().' }));
      for (const m of matches(code, new RegExp(String.raw`header\s*\(\s*["']Location:\s*["']?\s*\.\s*${SG}`, 'g'))) out.push(finding('injection/open-redirect', { file: f, index: m.index }));
    }
  }
  return out;
}
