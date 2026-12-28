# Secure coding

Write-time patterns, not an audit. The rest of preflight scans an app that
already exists and tells you what to fix; this file is the companion for the
other direction: getting it right while you type, so the scanner finds nothing
later. Use it when writing new code, reviewing a diff before it merges, or
hardening a surface by hand.

Where a fix needs a full recipe, this file points at `fix-playbooks.md`. Where a
framework already handles something, `framework-defaults.md` says so before you
add a control that is already there. For leaked keys, `secret-rotation.md` has
the revoke links.

## How to review a diff or a file

1. **Map the trust boundary.** Every place untrusted input enters: request
   params, bodies, headers, cookies, uploaded files, webhooks, LLM output,
   third-party API responses, env read at deploy. Everything crossing that line
   is suspect.
2. **Trace each input to its sink.** DB query, shell, filesystem path, template,
   deserializer, HTTP client, DOM, another service. Untrusted input reaching a
   sink unescaped is where most real bugs are.
3. **Check who is allowed.** For every sensitive action and object, confirm
   authn and authz are enforced server-side. This is the part static analysis
   misses most.
4. **Scan for secrets and risky config.** Hardcoded keys, permissive CORS or
   IAM, missing transport security.
5. **Rank by blast radius.** An auth bypass outranks a missing header. Do not
   pad the list, and do not bury a real bypass under style nits.

For each issue: name the risky line, say what an attacker gets in one sentence,
give the corrected code. If a surface is clean, say so in a line rather than
inventing a finding.

## 1. Input into a sink

**SQL / query injection.** Parameterised queries or prepared statements, always.
Never concatenate or interpolate input into query text. ORM bound params are
fine; `.raw()` with interpolation is not. Identifiers (table and column names)
cannot be parameterised, so allow-list them.

```js
db.query(`SELECT * FROM users WHERE id = ${req.params.id}`)      // risky
db.query('SELECT * FROM users WHERE id = $1', [req.params.id])   // safe
```
```php
$db->query("SELECT * FROM users WHERE id = {$_GET['id']}");      // risky
$stmt = $db->prepare('SELECT * FROM users WHERE id = ?');        // safe
$stmt->execute([$_GET['id']]);
```

**Command injection.** Do not shell out with input. If unavoidable, pass an
argument array to `execFile` / `spawn` / `subprocess.run([...])` with no shell,
never a built string to `exec` / `system` / `shell=True`.

**Path traversal.** Resolve the final path and confirm it stays under the base
dir (`path.resolve(base, name)`, then check it starts with `base + sep`). Reject
`..`, absolute paths, null bytes. Prefer an allow-list of known names.

**XSS.** Output-encode per context (HTML body, attribute, JS, URL), not just
"sanitise". Let the framework auto-escape; avoid `dangerouslySetInnerHTML`,
`innerHTML`, `v-html`, and PHP `echo` of raw input. Ship a Content-Security-Policy
as defence in depth. For WordPress and Elementor custom blocks: `esc_html`,
`esc_attr`, `esc_url`, `wp_kses` on output; `sanitize_*` on input.

**SSTI.** User input is template data, never template source. Never build a
template string from input (Jinja, Twig, Handlebars, Blade).

**SSRF.** Do not let user URLs drive server-side fetches without a host and
scheme allow-list. Block private and link-local ranges (`169.254.169.254`,
`127.0.0.0/8`, `10/8`, `172.16/12`, `192.168/16`, `::1`) and re-check after every
redirect.

**Insecure deserialization.** Never deserialize untrusted data with a format
that can build arbitrary types: Python `pickle`, PHP `unserialize`, Java native,
unsafe YAML (`yaml.load` without `SafeLoader`), .NET `BinaryFormatter`. Use JSON
with explicit schema validation.

**File upload.** Validate type by content (magic bytes), not extension or client
MIME. Store outside the web root, rename to a server-generated name, never serve
the upload dir as executable, cap size, strip metadata where it matters.

Full recipes: `fix-playbooks.md` section 9 (injection) and section 13 (uploads).

## 2. Authentication and sessions

**JWT.** Pin the algorithm server-side; reject `alg: none`; never trust the alg
from the token header. Verify, do not just decode. Validate `exp`, `iss`, `aud`.
Short access-token lifetimes; a revocation path for refresh tokens.

**OAuth / OIDC.** Exact-match `redirect_uri` against a registered allow-list; no
wildcards, no prefix matching. Always `state` (CSRF) and PKCE for public clients.
Validate `nonce`. Keep tokens out of URLs and logs.

**Passwords and sessions.** Hash with argon2, bcrypt or scrypt; never fast
hashes or home-rolled crypto. Session cookies: `HttpOnly`, `Secure`,
`SameSite=Lax` or `Strict`; invalidate server-side on logout; rotate the session
ID on login and privilege change. Rate-limit and lock credential endpoints;
generic failure messages that do not reveal which field was wrong.

Full recipes: `fix-playbooks.md` section 6 (tokens, sessions, cookies,
passwords) and section 13 (login hardening).

## 3. Authorization, the part scanners miss

- **Ownership check on every object access (IDOR / BOLA).** `GET /orders/123`
  must verify order 123 belongs to the caller. Logged in is not allowed.
- **Function-level authz (BFLA).** Gate every privileged action server-side; a
  hidden UI button is not access control.
- **Mass assignment.** Bind request bodies to an explicit field allow-list.
  Never spread `req.body` or `$request->all()` into a model. `role`, `isAdmin`,
  `balance`, `userId` must never be client-settable.
- Enforce authz in one layer (middleware, policy, guard), not re-implemented per
  handler.

Full recipes: `fix-playbooks.md` section 4 (route and admin auth) and section 5
(identity, mass assignment, IDOR). `framework-defaults.md` says which frameworks
strip unknown fields for you.

## 4. CSRF and CORS

**CSRF.** State-changing requests need a defence: SameSite cookies plus a
per-session CSRF token (double-submit or synchroniser), or an auth scheme the
browser does not send automatically (a bearer header). Pure cookie auth with no
token on a POST that changes state is the classic hole. Check
`framework-defaults.md` first: some frameworks already cover this.

**CORS.** Reflect an explicit origin allow-list; never echo the request `Origin`
back blindly, and never pair `Access-Control-Allow-Origin: *` with
`Allow-Credentials: true`. Scope allowed methods and headers tightly.

## 5. Secrets and supply chain

- No secrets in source, ever. Env vars or a secrets manager; `.gitignore` the
  patterns; a pre-commit secret scan. If a key was ever committed, rotate it:
  git history keeps it. See `secret-rotation.md`.
- Pin dependencies and commit the lockfile. Vet new deps; watch for typosquats
  and hallucinated package names before install.
- Run the project's audit (`npm audit`, `pip-audit`, `osv-scanner`) in CI and
  act on highs. Verify integrity of anything fetched at build time.

Full recipes: `fix-playbooks.md` section 1 (secrets) and section 11
(dependencies).

## 6. Transport and infrastructure

- HTTPS everywhere; HSTS; TLS 1.2 or higher with modern ciphers; no mixed
  content.
- Least-privilege IAM: no wildcard `*` actions or resources; scope roles to the
  job. Lock cloud metadata (IMDSv2, hop limit) so an SSRF cannot harvest creds.
- Security headers: CSP, `X-Content-Type-Options: nosniff`, `Referrer-Policy`,
  `frame-ancestors` or `X-Frame-Options`.
- Rate-limit and size-limit public endpoints. Fail closed, not open.

Full recipes: `fix-playbooks.md` section 10 (web hardening and headers).

## 7. Mobile and game clients

- The client is untrusted. Never trust client-sent scores, prices, currency,
  inventory, or IAP receipts; validate every one server-side (receipt validation
  against the store, authoritative server state for anything that matters).
- No secrets, API keys, or signing keys shipped in the app binary or game build;
  they are extractable. Proxy privileged calls through your backend.
- TLS with cert validation on; do not disable it for convenience. Store tokens
  in the OS keystore or keychain, not plaintext prefs.

## 8. AI-app input and output handling

For apps that call an LLM, treat the model boundary like any other trust
boundary.

- **Prompt injection is an input problem.** Data pulled into a prompt (user
  text, retrieved docs, tool output, web content) can carry instructions. Keep
  untrusted content clearly separated from system instructions and never let
  model output alone authorise a privileged action.
- **Model output is untrusted input to the next sink.** If the LLM's output
  reaches a shell, DB, `eval`, browser, or file write, it needs the same
  escaping and allow-listing as any user input. Do not pipe generated code or
  commands straight into execution.
- Scope tool and function-calling permissions tightly; apply the same authz
  checks to an agent action as to a direct user action. Rate-limit and cap spend.

Full recipes: `fix-playbooks.md` section 8 (AI endpoints).

## Severity, when you report

```
CRITICAL  auth bypass, RCE, injection reaching a sink, secret exposed live
HIGH      broken object or function authz, SSRF, deserialization, weak crypto
MEDIUM    missing hardening: headers, CORS, rate limits, weak config
LOW       defence-in-depth suggestions
```

Rank by real blast radius, not by how many items the list has. When a fix has a
tradeoff (perf, UX, a breaking change), name it so the person can decide.
