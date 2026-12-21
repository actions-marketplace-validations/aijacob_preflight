// Trust, identity and race checks learned from a full security review of a production support desk:
// identity taken from headers nobody authenticates, filters that only look like filters, and numbers
// or tokens that two requests can share.
import { defineRules, finding, matches } from './registry.mjs';
import { view } from '../context.mjs';

defineRules([
  { id: 'web/svg-exact-type-check', category: 'web', severity: 'medium', confidence: 'medium', title: 'Inline display decided by comparing the content type as an exact string', why: 'Uploads are shown inline unless their type is exactly `image/svg+xml`. A client-supplied type such as `image/svg+xml; charset=utf-8` or `IMAGE/SVG+XML` fails the comparison, so the SVG (which can carry script) is served inline from your origin.', fix: 'Parse the type first (`mime.ParseMediaType`, `content-type` package, `cgi.parse_header`), lowercase it, and allow inline display only for an explicit list of safe types (png, jpeg, gif, webp, pdf, audio, video). Serve everything else as `application/octet-stream` with `Content-Disposition: attachment`.', cwe: 'CWE-79' },
  { id: 'injection/regex-html-sanitizer', category: 'injection', severity: 'medium', confidence: 'medium', title: 'HTML cleaned with regular expressions', why: 'Regex sanitizers miss split tags (`<scr<script></script>ipt>`), entity-encoded schemes (`jav&#x61;script:`), slash-separated attributes (`<img/src=x/onerror=...>`) and SVG or MathML content, so stored HTML can still run script wherever it is rendered.', fix: 'Use a parser-based allowlist: DOMPurify or sanitize-html (JS), bleach or nh3 (Python), HTML Purifier (PHP), bluemonday or a golang.org/x/net/html tokenizer (Go). Allow known tags and attributes, and only http(s), mailto and tel links.', cwe: 'CWE-79' },
  { id: 'injection/like-wildcards', category: 'injection', severity: 'low', confidence: 'medium', title: 'Search pattern built without escaping % and _', why: 'The search text goes into a LIKE pattern as is. A search for `%` or `_` matches every row, which turns a narrow lookup into a full listing and a slow full-table scan.', fix: 'Escape `\\`, `%` and `_` in the input and add `ESCAPE \'\\\'` to the query, e.g. `q.replace(/[\\\\%_]/g, "\\\\$&")`.', cwe: 'CWE-155' },
  { id: 'ready/max-plus-one-number', category: 'ready', severity: 'medium', confidence: 'medium', title: 'Next number taken from MAX()+1', why: 'Two requests at the same moment read the same MAX and try to insert the same number. One insert fails (a lost message or order) or, without a unique index, both records share the number. Bursty traffic such as webhooks hits this quickly on Postgres.', fix: 'Use a sequence or identity column, or a counter row updated in the same transaction (`UPDATE counters SET n = n + 1 WHERE name = ? RETURNING n`), which locks the row until commit.', cwe: 'CWE-362' },
  { id: 'auth/reply-to-identity', category: 'auth', severity: 'medium', confidence: 'medium', title: 'Sender identity taken from the Reply-To header', why: 'SPF, DKIM and DMARC authenticate the sending domain, not Reply-To. A message from the attacker\'s own domain with `Reply-To: victim@company.com` passes every check and is filed as the victim, and can join their existing thread.', fix: 'Identify the sender by the authenticated From address. If a contact form relays mail with Reply-To, record the relay address, label the message as unverified and never let it join an existing conversation.', cwe: 'CWE-290' },
  { id: 'auth/client-ip-first-forwarded', category: 'auth', severity: 'medium', confidence: 'medium', title: 'Client IP taken from the first X-Forwarded-For entry', why: 'The client writes the leftmost X-Forwarded-For value. Rate limits, lockouts and audit logs keyed on it can be dodged or poisoned by sending the header yourself.', fix: 'Trust only the entries your own proxies add: walk the list from the right and take the first address that is not one of your proxies, or use the platform\'s verified header (Cloudflare `CF-Connecting-IP`, Express `trust proxy` set to your hop count).', cwe: 'CWE-348' },
  { id: 'web/message-from-url', category: 'web', severity: 'low', confidence: 'medium', title: 'Page shows a message taken from its own URL', why: 'An error or notice is read from the query string and shown on the page. Anyone can send a link to your real sign-in page that says "Your account is locked, call +1-555-0100", which makes phishing far more convincing. Forwarding an identity provider\'s `error_description` does the same.', fix: 'Pass a short code (`?error=expired`) and map it to fixed text in the app, or keep the message in a short-lived cookie only your server sets.', cwe: 'CWE-451' },
  { id: 'web/token-in-request-url', category: 'web', severity: 'low', confidence: 'medium', title: 'Bot token placed in request URLs', why: 'Telegram puts the bot token in the URL path. Network errors in most HTTP clients (Go\'s url.Error, Python requests exceptions, Node fetch failures) print the full URL, so the token ends up in logs, job errors and error messages shown to staff. Whoever has it controls the bot.', fix: 'Strip the URL from errors before logging or storing them (unwrap Go\'s `*url.Error`, log only the cause), and never show raw transport errors in the UI.', cwe: 'CWE-532' },
  { id: 'ai/tool-edits-identity', category: 'ai', severity: 'medium', confidence: 'low', title: 'AI tool lets the chat user change their email or phone', why: 'The model can save contact details the person in the chat typed. If that overwrites an existing email or phone, a customer can point their record at someone else\'s address, capture that person\'s future mail and feed it to lookups such as order status.', fix: 'Let the tool fill only empty fields, or save what the user typed as an unverified note an agent confirms. Changes to how a person is reached should need a verified channel or a staff member.', cwe: 'CWE-639' },
  { id: 'auth/token-redeemed-two-steps', category: 'auth', severity: 'medium', confidence: 'low', title: 'One-time token looked up and deleted in separate steps', why: 'The token is read, then deleted without checking that the delete removed a row. Two requests racing with the same magic link or invite both pass the lookup and both get a session.', fix: 'Redeem by deleting (or updating `used_at`) with the token in the WHERE clause and check the affected row count, or use `DELETE ... RETURNING`; continue only when exactly one row changed.', cwe: 'CWE-367' },
]);

// Languages these checks read. Go is listed by extension because preflight treats .go as text.
const codeFile = (f) => !f.isBuilt && !f.isNonProd && !f.isLockfile && (['js', 'py', 'php', 'html'].includes(f.lang) || f.ext === '.go' || f.ext === '.rb' || f.ext === '.java' || f.ext === '.cs');

const SVG_EXACT = /(?:[!=]==?\s*["'`]image\/svg\+xml["'`]|["'`]image\/svg\+xml["'`]\s*[!=]==?)/g;
const PARSED_TYPE = /ParseMediaType|parse_header|contentType\.parse|content-type['"]\)\.parse|\.split\(\s*["'];["']\s*\)\[0\]|mimetypes\.guess_type|file-type|fileTypeFromBuffer|DetectContentType|finfo_file/;
const REGEX_SANITIZER = /(?:MustCompile|regexp\.Compile|re\.compile|new RegExp|preg_replace|re\.sub|\.gsub|\.replace(?:All)?\s*\(\s*\/)[^\n]{0,60}(?:<\s*\(?\??(?:[a-z]*:)?\)?\s*\(?script|on\[a-z\]|on\\w|\\son[a-z[]|javascript:)/gi;
const REAL_SANITIZER = /DOMPurify|sanitize-html|sanitizeHtml\s*\(|isomorphic-dompurify|bleach\.clean|\bnh3\b|HTMLPurifier|bluemonday|html\.NewTokenizer|xss\(\s*|\bxss\b['"]/;
const LIKE_BUILD = /(?:["'`]%["'`]\s*\+\s*[\w.()[\]]+\s*\+\s*["'`]%["'`]|`%\$\{[^}]+\}%`|f["']%\{[^}]+\}%["']|["']%["']\s*\.\s*\$\w+\s*\.\s*["']%["'])/g;
const LIKE_ESCAPED = /ESCAPE\s*['"]|escapeLike|escape_like|likeEscape|LikeEscape|\.replace\([^)]*[%_]/i;
const MAX_PLUS_ONE = /(?:COALESCE\s*\(\s*)?MAX\s*\(\s*[\w.]+\s*\)\s*(?:,\s*\d+\s*\))?\s*\+\s*1\b/gi;
const REPLY_TO_READ = /(?:\.get|\.Get|AddressList|get_all|getHeader|getAll|headers?\s*\[)\s*\(?\s*["']reply-to["']/gi;
const XFF_FIRST = /(?:\.split\(\s*["'],\s*["']\s*\)\s*\[\s*0\s*\]|Split\([^)]*["'],["']\)\[0\]|explode\(\s*["'],["']\s*,[^)]*\)\[0\])/g;
const URL_MESSAGE = /(?:textContent|innerText|innerHTML)\s*=\s*[^;\n]*(?:searchParams|URLSearchParams\([^)]*\)|params|query)\.get\(\s*["'][^"']*(?:err|msg|message|notice|alert|reason)[^"']*["']\s*\)/gi;
const IDP_ERROR_FORWARD = /error_description[^\n]{0,160}(?:redirect|Redirect|Location|render)|(?:redirect|Redirect|Location)[^\n]{0,160}error_description/g;
const BOT_URL = /api\.telegram\.org\/(?:file\/)?bot["'`]?\s*(?:\+|\$\{|%s|\{|\.)/g;
const IDENTITY_TOOL = /["']?(?:name|Name)["']?\s*[:=]\s*["'](?:save|update|set|change|edit)_?(?:contact|customer|user|profile|account)(?:_details|_info)?["']/g;
const TOKEN_LOOKUP = /SELECT[^\n;]{0,200}FROM\s+\w*(?:token|code|otp|link|nonce|invite)s?\b[^\n;]{0,200}WHERE/i;
const TOKEN_DELETE = /DELETE\s+FROM\s+(\w*(?:token|code|otp|link|nonce|invite)s?)\b[^\n;]{0,200}WHERE[^\n;]{0,120}(?:id|token|code|hash)\s*=\s*(?:\?|\$\d|:\w+|%s)/gi;
const FILL_ONLY = /(?:cur|current|existing|stored|saved|old|prev)\w*\.(?:email|phone)\s*!==?\s*(?:""|''|``)|(?:cur|current|existing|stored|saved|old|prev)\w*\.(?:email|phone)\s+is\s+not\s+None|already has/i;
const FUNC_START = /\n\s*(?:func\s|function\s|def\s|async\s+function|export\s+(?:async\s+)?function|public\s+function|private\s+function)/;
const ROWS_CHECKED = /RowsAffected|rowCount|rowcount|affectedRows|\.changes\b|RETURNING|numDeleted|deletedCount|count\s*[!=]==?\s*1/;

const near = (code, index, re, before = 400, after = 400) => re.test(code.slice(Math.max(0, index - before), index + after));

export function checkTrust(ctx) {
  const out = [];
  for (const f of ctx.files) {
    if (!codeFile(f)) continue;
    const v = view(f);
    if (!v) continue;
    const code = v.code;

    for (const m of matches(code, SVG_EXACT)) {
      if (near(code, m.index, PARSED_TYPE, 600, 200)) continue;
      out.push(finding('web/svg-exact-type-check', { file: f, index: m.index }));
    }
    if (!REAL_SANITIZER.test(code)) {
      for (const m of matches(code, REGEX_SANITIZER)) {
        out.push(finding('injection/regex-html-sanitizer', { file: f, index: m.index, matchKey: `regex-sanitizer:${f.path}` }));
        break; // one per file is enough to start the conversation
      }
    }
    if (/\bLIKE\b|ILIKE|\.like\(|\.ilike\(|Like\(|icontains/i.test(code)) {
      for (const m of matches(code, LIKE_BUILD)) {
        if (near(code, m.index, LIKE_ESCAPED, 200, 300)) continue;
        out.push(finding('injection/like-wildcards', { file: f, index: m.index }));
      }
    }
    for (const m of matches(code, MAX_PLUS_ONE)) {
      if (/^\s*(?:\/\/|#|--|\*|\/\*)/.test(code.slice(code.lastIndexOf('\n', m.index) + 1, m.index))) continue;
      out.push(finding('ready/max-plus-one-number', { file: f, index: m.index }));
    }
    for (const m of matches(code, REPLY_TO_READ)) {
      const lineText = code.slice(code.lastIndexOf('\n', m.index) + 1, code.indexOf('\n', m.index) === -1 ? undefined : code.indexOf('\n', m.index));
      if (/\.(?:set|Set|add|Add|append)\s*\(|setHeader/.test(lineText)) continue;
      if (near(code, m.index, /unverified/i, 200, 3500)) continue; // already labelled and kept apart
      out.push(finding('auth/reply-to-identity', { file: f, index: m.index }));
    }
    for (const m of matches(code, XFF_FIRST)) {
      if (!near(code, m.index, /x-forwarded-for|forwarded-for|X_FORWARDED_FOR/i, 300, 100)) continue;
      out.push(finding('auth/client-ip-first-forwarded', { file: f, index: m.index }));
    }
    for (const re of [URL_MESSAGE, IDP_ERROR_FORWARD]) {
      for (const m of matches(code, re)) out.push(finding('web/message-from-url', { file: f, index: m.index }));
    }
    // Errors already cleaned of the URL (Go's url.Error unwrapped, or the token scrubbed) are fine.
    if (!/url\.Error|\.Err\b|redactToken|scrubToken|\.replace\([^)\n]*[Tt]oken/.test(code)) {
      for (const m of matches(code, BOT_URL)) {
        out.push(finding('web/token-in-request-url', { file: f, index: m.index, matchKey: `bot-url:${f.path}` }));
        break;
      }
    }
    for (const m of matches(code, IDENTITY_TOOL)) {
      if (!near(code, m.index, /email|phone/i, 0, 800)) continue;
      // A fill-only tool compares against the stored value before writing.
      if (near(code, m.index, FILL_ONLY, 0, 1500)) continue;
      out.push(finding('ai/tool-edits-identity', { file: f, index: m.index }));
    }
    if (TOKEN_LOOKUP.test(code)) {
      for (const m of matches(code, TOKEN_DELETE)) {
        if (near(code, m.index, ROWS_CHECKED, 50, 400)) continue;
        // The lookup must come shortly before, in the same function: a logout elsewhere is not a redemption.
        const before = code.slice(Math.max(0, m.index - 700), m.index);
        const at = before.search(TOKEN_LOOKUP);
        if (at === -1 || FUNC_START.test(before.slice(at))) continue;
        out.push(finding('auth/token-redeemed-two-steps', { file: f, index: m.index }));
      }
    }
  }
  return out;
}
