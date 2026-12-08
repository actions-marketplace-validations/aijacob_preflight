// Injection sinks: SQL/NoSQL, command, eval, SSRF, path traversal, XSS,
// unsafe deserialization, open redirects. Light intra-file taint tracking.
import { defineRules, finding, matches } from './registry.mjs';
import { view } from '../context.mjs';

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

const REQ_SOURCE = String.raw`(?:req\.(?:query|params|body|headers|cookies)|request\.(?:query|params|body|args|form|values|GET|POST|json)|searchParams\.get\([^)]{0,800}\)|\bparams\??\.\w+|\bbody\??\.\w+|formData\.get\([^)]{0,800}\)|\bquery\??\.\w+|\$_(?:GET|POST|REQUEST|COOKIE)|\binput\??\.\w+|ctx\.(?:query|params|request\.body)|c\.req\.(?:query|param|json)\([^)]{0,800}\)|event\.(?:body|queryStringParameters|pathParameters))`;

function taintPattern(code) {
  const names = new Set();
  const assign = new RegExp(String.raw`(?:const|let|var)\s+(\w+)\s*(?::\s*[\w<>\[\]| ]+)?=\s*[^;\n]{0,300}?${REQ_SOURCE}`, 'g');
  for (const m of code.matchAll(assign)) names.add(m[1]);
  const destr = /(?:const|let|var)\s*\{([^}]{0,800})\}\s*=\s*(?:await\s+)?(?:req\.(?:query|params|body)|request\.(?:json|formData)\(\)|req\.json\(\)|body|query|params|searchParams|input|event\.queryStringParameters)\b/g;
  for (const m of code.matchAll(destr)) for (const p of m[1].split(',')) {
    const n = p.split(':').pop().split('=')[0].trim();
    if (/^\w+$/.test(n)) names.add(n);
  }
  // Python / Flask
  for (const m of code.matchAll(/(\w+)\s*=\s*request\.(?:args|form|values|json|get_json\(\))(?:\.get\(|\[)/g)) names.add(m[1]);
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
    const T = taintPattern(code);
    const tainted = (s) => T.test(s);
    const server = f.lang !== 'js' || f.isServer || f.isRoute || f.isAction || f.isServerComponent || !f.isClient;
    // The line around a match. On a huge minified line only the nearby part matters, and testing
    // the whole line once per match would take quadratic time.
    const lineAt = (i) => v.near(i).text;

    if (f.lang === 'js') {
      if (server) {
        // SQL
        for (const m of matches(code, new RegExp(String.raw`\.(?:query|execute|exec|raw|unsafe|all|get|run|prepare|\$queryRawUnsafe|\$executeRawUnsafe)\s*\(\s*` + '`' + String.raw`\s*${SQL_KW}\b[^` + '`' + String.raw`]{0,800}\$\{([^}]{0,800})\}`, 'gi'))) {
          const t = tainted(m[1]);
          const paramsToo = /`\s*,\s*\[/.test(code.slice(m.index, m.index + 2000));
          out.push(finding('injection/sql', { file: f, index: m.index, severity: t ? 'critical' : 'medium', confidence: t ? 'high' : paramsToo ? 'low' : 'medium', message: t ? 'Request data is interpolated directly into a SQL string.' : 'A SQL string is built with template interpolation. Safe only if every interpolated value is a constant you control; use parameters for anything else.' }));
        }
        for (const m of matches(code, /\$(?:queryRawUnsafe|executeRawUnsafe)\s*\(([^;]{0,500})/g)) {
          if (/^\s*`[^`$]{0,800}`\s*\)/.test(m[1]) || /^\s*['"][^'"]{0,800}['"]\s*\)/.test(m[1])) continue;
          out.push(finding('injection/sql', { file: f, index: m.index, severity: tainted(m[1]) ? 'critical' : 'medium', confidence: tainted(m[1]) ? 'high' : 'medium', message: 'Prisma `$queryRawUnsafe`/`$executeRawUnsafe` with a dynamic string.' }));
        }
        for (const m of matches(code, new RegExp(String.raw`(['"\x60])\s*${SQL_KW}\b[^'"\x60\n]{0,800}\1\s*\+\s*[\w(]`, 'g'))) {
          out.push(finding('injection/sql', { file: f, index: m.index, severity: tainted(lineAt(m.index)) ? 'critical' : 'high' }));
        }
        for (const m of matches(code, /\.(?:raw|whereRaw|orderByRaw|havingRaw|literal)\s*\(\s*`[^`]{0,800}\$\{([^}]{0,800})\}/g)) {
          out.push(finding('injection/sql', { file: f, index: m.index, severity: tainted(m[1]) ? 'critical' : 'medium', message: 'A raw query fragment is built with template interpolation.' }));
        }
        // NoSQL
        for (const m of matches(code, /\.(?:find|findOne|findOneAndUpdate|findOneAndDelete|updateOne|updateMany|deleteOne|deleteMany|countDocuments|where)\s*\(\s*(?:req\.body|req\.query|request\.body|body|query)\s*[,)]/g)) out.push(finding('injection/nosql', { file: f, index: m.index }));
        for (const m of matches(code, /['"]?\$where['"]?\s*:/g)) out.push(finding('injection/nosql', { file: f, index: m.index, message: '`$where` runs JavaScript inside MongoDB.' }));
        if (!/mongo-sanitize|mongoSanitize|sanitizeFilter|zod|\.parse\(/.test(code)) {
          for (const m of matches(code, /\.findOne\s*\(\s*\{[^}]{0,800}:\s*req\.body\.\w+/g)) out.push(finding('injection/nosql', { file: f, index: m.index, severity: 'medium', message: 'Login-style query takes values straight from req.body; an object like {"$ne": null} matches any user.' }));
        }
        // Command
        for (const m of matches(code, /\b(?:exec|execSync|spawn|spawnSync|execFile|execFileSync|execa|execaSync|execaCommand)\s*\(\s*`[^`]{0,800}\$\{([^}]{0,800})\}/g)) {
          out.push(finding('injection/command', { file: f, index: m.index, severity: tainted(m[1]) ? 'critical' : 'high' }));
        }
        for (const m of matches(code, /\b(?:exec|execSync)\s*\(\s*(?:['"][^'"]{0,800}['"]\s*\+|\w+\s*\+)/g)) out.push(finding('injection/command', { file: f, index: m.index, severity: tainted(lineAt(m.index)) ? 'critical' : 'high' }));
        for (const m of matches(code, /\bexec(?:Sync)?\s*\(\s*([A-Za-z_]\w*)\s*[,)]/g)) {
          if (tainted(m[1])) out.push(finding('injection/command', { file: f, index: m.index, severity: 'critical', message: `\`${m[1]}\` comes from the request and is executed as a shell command.` }));
        }
        // SSRF
        for (const m of matches(code, /\b(?:fetch|axios(?:\.(?:get|post|put|patch|delete|head|request))?|got(?:\.\w+)?|ky(?:\.\w+)?|needle|superagent\.(?:get|post)|https?\.(?:get|request)|undici\.request|\$fetch|ofetch)\s*\(\s*([^,)\n]+)/g)) {
          const arg = m[1];
          if (/^\s*['"`]/.test(arg) && !/\$\{/.test(arg)) continue;
          if (!tainted(arg)) continue;
          if (/^\s*`https?:\/\/[^$`]{1,800}\//.test(arg)) continue; // fixed host, user only controls the path
          if (/^\s*`\$\{\s*(?:process\.env\.\w+|import\.meta\.env\.\w+|[A-Z][A-Z0-9_]{2,}|\w*(?:base|api|host|origin|endpoint)\w*)\s*\}\//i.test(arg)) continue; // configured host
          out.push(finding('injection/ssrf', { file: f, index: m.index }));
        }
        // Path traversal
        // File APIs (fs.readFile, readFileSync, ...) and the framework's res.sendFile / res.download, never a declaration.
        for (const m of matches(code, /(?<!function\s{1,8})(?<![\w$])(?:(?:[\w$]+\.)?(?:readFile|readFileSync|createReadStream|createWriteStream|writeFile|writeFileSync|appendFile|appendFileSync|unlink|unlinkSync|readdir|readdirSync|rm|rmSync|stat|statSync|copyFile|rename)|(?:res|reply|response|ctx|c)\.(?:sendFile|download))\s*\(([^\n]*)/g)) {
          if (!tainted(m[1])) continue;
          const guarded = /path\.basename\(|\.startsWith\(\s*(?:base|root|allowed|dir|uploadDir|publicDir|safe)/i.test(code);
          out.push(finding('injection/path-traversal', { file: f, index: m.index, severity: guarded ? 'medium' : 'high', confidence: guarded ? 'low' : 'high' }));
        }
        for (const m of matches(code, /path\.(?:join|resolve)\s*\(([^\n]*)/g)) {
          if (!tainted(m[1])) continue;
          if (/\b(?:readFile|readFileSync|createReadStream|createWriteStream|writeFile|writeFileSync|unlink|unlinkSync|readdir|readdirSync)\s*\(|\b(?:res|reply|response|ctx|c)\.(?:sendFile|download)\s*\(/.test(lineAt(m.index))) continue; // reported above
          if (/path\.basename\(|\.startsWith\(/.test(code)) continue;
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
        out.push(finding('injection/code-eval', { file: f, index: m.index, severity: tainted(m[1]) ? 'critical' : 'medium' }));
      }
      for (const m of matches(code, /new\s+Function\s*\(([^)\n]{0,800})\)/g)) {
        if (/^\s*(?:['"`][^'"`$]{0,800}['"`]\s*,?\s*)*$/.test(m[1])) continue;
        out.push(finding('injection/code-eval', { file: f, index: m.index, severity: tainted(m[1]) ? 'critical' : 'medium' }));
      }
      for (const m of matches(code, /\bvm\.(?:runInNewContext|runInThisContext|runInContext|compileFunction)\s*\(/g)) out.push(finding('injection/code-eval', { file: f, index: m.index }));
      // XSS
      for (const m of matches(code, /dangerouslySetInnerHTML\s*=\s*\{\{\s*__html\s*:\s*([^}]{1,800})\}\}/g)) {
        const expr = m[1].trim();
        if (/^['"`][^$]{0,800}['"`],?$/.test(expr)) continue;
        if (/^[A-Z][A-Z0-9_]*,?$/.test(expr)) continue; // module-level constant (theme/analytics scripts)
        if (/JSON\.stringify|sanitize|DOMPurify|purify|xss\(|escape|sanitizeHtml|serialize\(|jsonLd|structuredData|schema/i.test(expr)) continue;
        const trustedish = /highlight|shiki|prism|svg|icon|qr|mermaid|katex|latex|code/i.test(expr);
        out.push(finding('injection/xss', { file: f, index: m.index, severity: trustedish ? 'low' : undefined, confidence: trustedish ? 'low' : undefined, message: `\`dangerouslySetInnerHTML\` renders \`${expr.replace(/,$/, '').slice(0, 60)}\` without sanitizing.${trustedish ? ' (Looks like generated markup such as syntax highlighting or SVG: fine if its input is trusted.)' : ''}` }));
      }
      for (const m of matches(code, /\bv-html\s*=\s*["']([^"']{1,800})["']/g)) if (!/sanitize|purify/i.test(m[1])) out.push(finding('injection/xss', { file: f, index: m.index }));
      for (const m of matches(code, /\{@html\s+([^}]{1,800})\}/g)) if (!/sanitize|purify/i.test(m[1])) out.push(finding('injection/xss', { file: f, index: m.index }));
      for (const m of matches(code, /\.(?:innerHTML|outerHTML)\s*\+?=\s*([^;\n]+)/g)) {
        const rhs = m[1].trim();
        if (/^(['"])[^'"]{0,800}\1$/.test(rhs) || /^`[^$`]{0,800}`$/.test(rhs) || /sanitize|DOMPurify|purify|escapeHtml|escape\(/i.test(rhs)) continue;
        out.push(finding('injection/xss', { file: f, index: m.index }));
      }
      for (const m of matches(code, /insertAdjacentHTML\s*\(\s*['"][^'"]{1,800}['"]\s*,\s*([^)\n]+)/g)) if (!/^(['"])[^'"]{0,800}\1$/.test(m[1].trim()) && !/sanitize|purify/i.test(m[1])) out.push(finding('injection/xss', { file: f, index: m.index }));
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
      for (const m of matches(code, new RegExp(String.raw`\.execute(?:many)?\(\s*(?:f["']|["'][^"'\n]*${SQL_KW}[^"'\n]{0,800}["']\s*(?:%|\.format\(|\+))`, 'gi'))) out.push(finding('injection/sql', { file: f, index: m.index, severity: tainted(lineAt(m.index)) ? 'critical' : 'high' }));
      for (const m of matches(code, /\.(?:raw|extra)\(\s*f["']/g)) out.push(finding('injection/sql', { file: f, index: m.index }));
      for (const m of matches(code, /os\.(?:system|popen)\(\s*(?:f["']|[^)\n]{0,300}(?:\+|%|\.format\())/g)) out.push(finding('injection/command', { file: f, index: m.index, severity: tainted(lineAt(m.index)) ? 'critical' : 'high' }));
      for (const m of matches(code, /subprocess\.\w+\([^)]{0,800}shell\s*=\s*True/g)) out.push(finding('injection/command', { file: f, index: m.index, severity: tainted(lineAt(m.index)) ? 'critical' : 'high' }));
      for (const m of matches(code, /(?<![.\w])(?:eval|exec)\s*\(\s*(?!['"][^'"]{0,800}['"]\s*\))([^)\n]*)/g)) out.push(finding('injection/code-eval', { file: f, index: m.index, severity: tainted(m[1]) || /request\./.test(m[1]) ? 'critical' : 'medium' }));
      for (const m of matches(code, /pickle\.loads?\(|cPickle\.loads?\(|marshal\.loads\(|yaml\.unsafe_load\(|yaml\.load\((?![^)]{0,300}SafeLoader)/g)) out.push(finding('injection/deserialization', { file: f, index: m.index, severity: tainted(lineAt(m.index)) ? 'critical' : 'high' }));
      for (const m of matches(code, /requests\.(?:get|post|put|head|request)\(\s*([^,)\n]{1,800})|urlopen\(\s*([^,)\n]+)/g)) if (tainted(m[1] || m[2]) || /request\.(?:args|form|json|values)/.test(m[1] || m[2])) out.push(finding('injection/ssrf', { file: f, index: m.index }));
      for (const m of matches(code, /(?:open|send_file|send_from_directory|FileResponse)\(\s*([^)\n]+)/g)) if (/request\.(?:args|form|values|json|GET|POST)/.test(m[1]) || (tainted(m[1]) && !/secure_filename/.test(code))) out.push(finding('injection/path-traversal', { file: f, index: m.index }));
      for (const m of matches(code, /redirect\(\s*request\.(?:args|GET|form)/g)) out.push(finding('injection/open-redirect', { file: f, index: m.index }));
      for (const m of matches(code, /mark_safe\(\s*(?!['"])|Markup\(\s*f["']/g)) out.push(finding('injection/xss', { file: f, index: m.index }));
    }

    if (f.lang === 'php') {
      const SG = String.raw`\$_(?:GET|POST|REQUEST|COOKIE)`;
      for (const m of matches(code, new RegExp(String.raw`(?:mysqli_query|mysql_query|pg_query|->query|->exec|->prepare)\s*\([^;]{0,300}${SG}`, 'g'))) out.push(finding('injection/sql', { file: f, index: m.index, severity: 'critical' }));
      for (const m of matches(code, new RegExp(String.raw`(?:mysqli_query|mysql_query|pg_query|->query|->exec)\s*\([^;]{0,300}"[^"]{0,300}${SQL_KW}[^"]{0,300}\$\w+`, 'gi'))) out.push(finding('injection/sql', { file: f, index: m.index }));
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
