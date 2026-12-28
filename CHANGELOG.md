# Changelog

## Unreleased

Added
- **Workflow audit.** GitHub Actions files are now parsed instead of matched line by line, so conditions, triggers, permissions and steps are judged together: 20 new `ci/*` rules, among them actions whose tags were hijacked before, cache poisoning into release jobs, untrusted writes to `GITHUB_ENV`, tokens in artifacts, bot checks anyone can pass, and AI agents in workflows that take orders from strangers.
- **Agent and editor files.** A new `workspace/*` area with 19 rules for what runs when someone opens the folder: Shai-Hulud worm files, hooks, editor tasks, dev containers, redirected agent traffic, prompts switched off, MCP servers with attack tools or open to the network, invisible text, hidden comments, links to settings files, and install scripts that download code.
- `deps/fresh-release`: a locked version published in the last three days. Known flaws on CISA's Known Exploited Vulnerabilities list are marked and listed first.
- 18 more secret providers, 78 in all.
- `--fix` deletes invisible characters from the files AI agents read, and adds a cooldown to Dependabot.
- 282 rules in total. Checked on about 38 public repositories.
- `references/secure-coding.md`: a write-time secure-coding companion to the audit. Covers input-into-sink (SQLi, XSS, SSRF, SSTI, deserialization, path traversal, uploads), auth and sessions, authorization (IDOR/BOLA, BFLA, mass assignment), CSRF and CORS, secrets and supply chain, transport and infra, mobile and game clients, and AI-app input/output handling, each cross-linked to the matching `fix-playbooks.md` recipe and `framework-defaults.md` note. Reached from a new row in the skill's mode table for writing new code or reviewing a diff before merge.

## 1.3.0 (2026-12-21)

Trust, identity and race checks, drawn from a full security review of a production support desk. Run against that codebase before its fixes, the new rules point at the lines behind 10 of the confirmed bugs; after the fixes they report nothing.

New rules (224 in total)
- `auth/reply-to-identity`: the sender of an email taken from Reply-To, which nothing authenticates.
- `auth/client-ip-first-forwarded`: the client IP taken from the leftmost X-Forwarded-For entry, which the client writes.
- `auth/token-redeemed-two-steps`: a magic link, invite or code looked up and then deleted without checking that the delete removed a row, so two racing requests both sign in.
- `ai/tool-edits-identity`: an AI tool that lets the person chatting overwrite their email or phone (fill-only tools are recognised).
- `web/svg-exact-type-check`: inline display decided by comparing the content type with `image/svg+xml` as an exact string, which `image/svg+xml; charset=utf-8` slips past.
- `injection/regex-html-sanitizer`: HTML cleaned with regular expressions instead of a parser-based allowlist.
- `injection/like-wildcards`: search text put into a LIKE pattern without escaping `%` and `_`.
- `web/message-from-url`: a page that shows error text taken from its own URL, or forwards an identity provider's `error_description`.
- `web/token-in-request-url`: Telegram bot tokens in request URLs that transport errors print (cleaned errors are recognised).
- `ready/max-plus-one-number`: the next number taken from `MAX(...)+1`.
- The checks also read Go, Ruby, Java and C# files.

Deep review
- New `identity-trust` attack class, applied to inbound channels, chat widgets, portals, mail, messaging webhooks and SSO code.
- The access-control, business-logic, sessions-tokens and availability classes now name macros and AI tools that act as "system", side views such as mentions, settings that only hide a feature, delegated admin that reaches SSO, check-then-insert races, jobs without a lease, cursors that skip failures, poison input, sockets that keep old permissions and maps keyed by attacker input.
- Three new cross-unit passes: indirect actions, identity and channels, and concurrency and poison input.
- `attack-classes.md` gains an identity and channel trust section and questions in six others.

## 1.2.0 (2026-12-10)

Logic bugs, not just patterns. preflight now drafts a threat model, plans a deep review for AI reviewer agents with an independent second check, finds the one route that skips the check its siblings make, and checks every lockfile in the repo against OSV.dev with a note on whether your code actually imports each vulnerable package.

Threat model and deep review
- `preflight threat-model [path] -o THREAT-MODEL.md`: who can call the app (visitors, users, members, admins, webhook senders, cron, the AI model, CI), what is worth stealing (tables with their owner columns from Prisma, Drizzle, SQL migrations, Django, SQLAlchemy, SQLModel and Mongoose; secret names grouped by provider; money, AI spend, uploads), the rules that must hold, and a table of every entry point with its auth status. `--format json` gives the inventory to other tools. It never overwrites an existing file without `--force`.
- Entry points are recognised in Next.js route handlers and pages API routes, Server Actions, Supabase and Netlify functions, Express-style routers, NestJS controllers (method, controller and global guards, `@Public()`), tRPC procedures, and FastAPI and Flask routes (router prefixes, router-level dependencies, routers mounted only in local development).
- `preflight review plan`: splits the code into small units, riskiest first (entry points, auth, payments, AI, data access, files with scanner findings), and writes a self-contained brief per unit: files, entry points, known findings, attack classes to focus on, reviewing rules and the exact JSON to write. `--max-units` (default 40), `--unit-size`, `--stale-only`, `--since <ref>`, `--include-tests`.
- `preflight review merge`: validates reviewer output (bad fields are listed, never silently dropped), merges duplicates, gives each finding a stable id, applies second-check verdicts (confirmed, needs validation with the missing fact, rejected with the control that stops it) and writes `REVIEW.md`, `review.json` and `review.sarif`. `--fail-on` gates CI on confirmed findings.
- `preflight review status`: units done and pending, and every file changed since its last review. A ledger stores the hash of each reviewed file, so the next round reviews only what changed.
- Entry points are also recognised for Django (urls.py with includes, function views, class views and their project base classes, `LoginRequiredMiddleware`) and Django REST framework (viewsets, `permission_classes`, `DEFAULT_PERMISSION_CLASSES`), Laravel (route groups, route files mounted in providers or bootstrap, Kernel middleware groups, controller middleware, resources), Rails (controllers, `before_action` and `skip_before_action` with `only`/`except` through the controller hierarchy) and Go (gin, echo and fiber groups, chi `Route`/`Group`/`With`, net/http method patterns). Handlers whose protection lives in code preflight cannot read are marked unknown and never reported as outliers.
- Second checks can carry a proof: the request (or test) that reproduced the attack on a local run and what it returned. `REVIEW.md` marks proven findings.
- `preflight init --review` writes a pull request workflow: plan the changed files, a reviewer pass and an independent checker pass with Claude Code GitHub Actions, then `REVIEW.md` in the job summary, SARIF in code scanning and a failing check on confirmed high findings. Actions are pinned to commit SHAs. The `aijacob/preflight/review` action does the plan and merge steps.
- The skill runs the whole loop: agrees the number of agents with you, drafts the threat model with you, one read-only reviewer per unit, an independent second check per finding, cross-unit passes (entry points, session and token lifecycle, tenant isolation, chains, variants), then fixes and verifies what is confirmed. New references: `deep-review.md`, `attack-classes.md` and `framework-defaults.md`.

New rules (214 in total)
- `auth/route-outlier`: a handler with no auth check when its sibling handlers (same API resource, router, controller or tRPC router) all check the caller. Sign-in flows, links in emails, integrations and rate-limited public forms are recognised as public on purpose, and only clearly named auth evidence counts for the siblings.
- `auth/route-role-outlier`: an admin handler that checks login but not the role its siblings check (routes for the caller's own account excepted).
- `auth/jwt-no-expiry`: `jsonwebtoken`, jose `SignJWT`, PyJWT and NestJS `JwtModule` tokens with no expiry. Options passed in by the caller and custom age claims (`createdAt`, `iat`) are respected.
- `auth/session-not-regenerated`: express-session and PHP logins that keep the old session id (session fixation).
- `ai/llm-output-to-sink`: model output passed to `eval`, a shell, raw HTML or a SQL string. Bound query parameters and sanitized HTML are fine.
- `ai/mcp-tool-shell`: MCP servers (TypeScript and Python) whose tools build shell commands from their arguments.
- `web/unbounded-page-size`: a row limit read straight from the request into a database query with no maximum (JS and FastAPI).
- `auth/public-form-no-bot-check`: sign-up, contact and waitlist endpoints open to anyone in a project with no CAPTCHA or bot check anywhere (one low finding per project).
- `ready/admin-actions-not-logged`: admin endpoints that change data in a project with no audit log (one low finding per project).

Dependencies
- `--deps` now queries OSV.dev for every lockfile: package-lock, npm-shrinkwrap, pnpm (v5 to v9), yarn (classic and berry), bun.lock, requirements files (including `requirements/*.txt` and pip-compile `# via` markers), poetry.lock, uv.lock, pdm.lock, Pipfile.lock, Cargo.lock, go.mod, Gemfile.lock and composer.lock. One finding per vulnerable package with every advisory id, the lowest fixed version and the command to upgrade.
- Reachability: a package your code imports keeps its severity and lists the files; one only pulled in by other packages drops a level and says how to force the fix; development-only packages are low. Severity comes from the GitHub-reviewed rating, then the CVSS v3 vector; RustSec "unmaintained" notices are low.
- When OSV cannot be reached, preflight falls back to npm, pnpm or yarn audit as before, and says so. Unpinned Python requirements are reported as not checkable.

Fixes
- `pyproject.toml` dependency lists containing extras (`"fastapi[standard]>=0.114"`) were cut at the first `]`, so most Python dependencies were missed. Dependency groups are read too.
- `go.mod` is read.

## 1.1.3 (2026-12-09)

- `preflight init --ci` pins the GitHub Action to this release's commit SHA (`aijacob/preflight@<sha> # v1.1.3`), the way preflight's own `ci/unpinned-action` rule asks, and falls back to the exact version tag when GitHub cannot be reached. It used to write `@v1`, which still pointed at 1.0.0, so new workflows ran the first release.
- The README's Action example uses an exact version.

## 1.1.2 (2026-12-09)

A false-positive sweep. preflight was run against 31 real open-source apps (cal.com, dub, Ghost, Supabase, Medusa, Twenty, Outline, Immich, Formbricks, NetBox, Saleor, trigger.dev, Novu and others), and every critical, high and medium finding was checked by hand. Across the corpus, critical and high findings went from 446 (1.1.1) to 27, and every one of the 27 was confirmed real; medium findings went from 1,158 to 86. 15 new regression tests keep the code shapes that caused the false positives.

Secrets
- Identifiers are no longer read as secrets: enum values and flag names (`'authemailnotificationpasswordchanged'`, `'McpElicitURLMode'`), routes and metric names (`'developers/apis/new'`), CSS variables, dotted class paths, migration checksums, UUID constants (passkey AAGUIDs, permission ids), model names, translation files (including PHP), sample payload files and values explained as "not a secret" on the line above. `gitleaks:allow`, `pragma: allowlist secret` and `NOSONAR` on the line are honoured.
- Public by design: Supabase publishable keys, PostHog `phc_` keys, Segment and other analytics write keys, and the local `supabase-demo` JWTs. Base64 that decodes to readable text ("This is an example...") is a placeholder.
- A placeholder fallback (`process.env.JWT_SECRET || "dev-secret-change-me"`) is still reported: it is the real secret whenever the variable is missing. Well-known defaults such as `"postgres"` are medium.
- Keys in test files drop two levels; test TLS keys and test connection strings are low. An AWS access key ID without its secret is medium.
- Connection strings: documentation placeholders (`db.YOUR_PROJECT_REF.supabase.co`, `*.example`, `myhost`) are skipped; cluster-internal hosts with a default password are medium.

Env files
- `.env.test`, `.env.ci` and `.env.e2e*` are test configuration; `.env.development`, `.env.agent` and similar are development configuration. Both are low unless they hold a real provider key, which stays critical. `encrypted:` values (dotenvx) and obvious fakes are not secrets. An env file with no secrets is a low hygiene note. `.gitignore` is checked for the env files your stack actually uses.

Injection
- SQL built from internal values (table names, settings, counts) in JS, Python and PHP is one low review note per file; request data is still critical. Python taint only applies in views and request handlers, and destructuring from a bare `input`/`body` only counts inside request handlers. Names inside string literals are not variables.
- XSS: request or URL data reaching `innerHTML`, `dangerouslySetInnerHTML`, `v-html`, `{@html}` or `mark_safe` is high; HTML whose source is not visible is one low review note per file. Icons, styles, numbers, sanitized or "safe" values and markup copied from the page are fine.
- SSRF only counts the global `fetch` and real HTTP clients (not `dataFetcher.fetch()`), and skips browser code, dev tooling, resolver functions and URLs whose host is checked first. Path traversal skips names checked against an allowlist.
- `eval`/`new Function`/`vm` on values that are not request data is low; literal-only `new Function(...)` is skipped. Unpickling from a local pipe or file is low.

Auth and web
- Route handlers re-exported from another module (`export { POST } from "@/modules/..."`), handlers that pass the request to an imported function, proxies and token-addressed links (`where: { oneTimePassword: token }`) are judged by the real handler. Helpers built on auth helpers (`errorAccess()` calling `parseRequest()`) count as auth. Admin areas that only render client components are a medium "check the APIs" note.
- Cookies: names are split into words (`SIDEBAR_COOKIE_NAME` is not `sid`); CSRF tokens, "is logged in" flags and analytics ids are meant to be readable; Koa's `ctx.cookies.set` defaults to HttpOnly. `secure: false` only counts on cookies the app sets.
- CORS credentials must be in the same options object; `origin: true` after an origin check, and development-only branches, are not reported as high.
- TLS: loopback-only agents are skipped; certificate checks turned off only when the operator opts in (an SSL mode or "insecure" setting) are medium; dev compose files and codegen scripts are low.
- `Math.random()` is judged by what it is stored in or the function that returns it (`resetAtUnixEpoch` and React keys are fine). OIDC `id_token` decoding in an OAuth callback is low. Email account linking for providers that verify emails is low. `$eq` queries are not NoSQL injection. The HIBP API's SHA-1 prefix is not a password hash. Stack traces only count in HTTP responses. CLI output is not a log.

Database and infra
- Supabase: `RETURNS "trigger"` (quoted) is recognised, RPCs revoked from anon are skipped, insert-only policies and RPCs are medium (high on tables that sound private), and example, seed and local dev SQL is low.
- Docker: env files are checked against the Dockerfile's own build context and `.dockerignore` (including `*` allowlists and `.*`); localhost connection strings with throwaway credentials in `ENV` are skipped. Helm templates are not secrets files; `products.sql` is not a dump.
- Served folders must be real web roots (`public/` or `static/` next to a manifest, or a `www/` with an index page).

Robustness
- Very large repositories keep the files that matter when the 30,000-file cap is hit (manifests, lockfiles and config first); unused-package checks are skipped and checklist item 22 is "partial" when not every file was read.
- One pattern repeated hundreds of times in a single file is listed 25 times with a count of the rest.
- Files over 1.5 MB that were not scanned, and `package.json` files that are not valid JSON, are named in the notes.
- Writing a report to a path that cannot be created fails with a one-line error instead of hanging; passing a file instead of a folder is a clear error.
- Generated folders, component registries, scaffold templates and `.claude/`/`.cursor/` folders are treated as non-production code.

## 1.1.1 (2026-12-08)

Fixes from a real-world report: 13 false positives, one false negative and a misleading re-scan summary on a TypeScript pnpm workspace.

- `secrets/database-url`: a connection string whose host is filled in at runtime (`${host}`, `{host}`, `%s`) is no longer reported as a remote database. It is medium with low confidence, or low when it belongs to a throwaway test container or the password equals the user name.
- Helper files named `testing.ts`, `test-utils.ts`, `test-helpers.ts`, `test-setup.ts`, `global-setup.ts` and `conftest.py` are treated as test files.
- `--history`: a secret that is still in the current code is reported once, on its current-code finding, with the commit as evidence. Only secrets that were removed but remain in history get their own `git/secret-in-history` finding. Checklist item 24 still fails while such a secret exists.
- `injection/path-traversal`: `sendFile` and `download` only count on a framework response object (`res.sendFile`, `reply.sendFile`), never on a local helper or its declaration.
- `auth/mass-assignment`: `data: body` only counts inside an ORM write call, and never for raw-body routes where `req.body` is a Buffer.
- `auth/insecure-cookie` and `auth/csrf-missing`: a method called `session()` on an API client is no longer read as express-session.
- `--deps` on Windows: npm, pnpm and yarn are started through a shell so their `.cmd` shims resolve (the arguments are fixed). When the audit cannot run, checklist item 21 is "not run", never "pass".
- `--compare`: findings suppressed or baselined since the last scan are listed as "suppressed, not fixed" and are no longer counted as fixes. The score line says how many were suppressed.
- `infra/dockerfile-root` points at the final `FROM` line and names its image, and explains that a `USER` in an earlier stage does not carry over. Unprivileged images (`*-unprivileged`, rootless) are recognised.

## 1.1.0 (2026-12-08)

The 27-point pre-launch checklist.

- Every scan now grades the app on 27 checks (authentication, API keys, database, HTTPS, password hashing, server-side validation, XSS, logging, admin routes, parameterized queries, env variables, rate limiting, CORS, headers, cookies, CSRF, reset links, uploads, prices, debug mode, dependency updates, unused packages, exposed files, git history, key rotation, full review, test and report). Each item gets a verdict with evidence, in the terminal, JSON, Markdown and HTML reports. `--no-checklist` hides it in the terminal.
- `--compare <report.json>`: diff against an earlier scan and list what was fixed, what is still open and what is new.
- 16 new rules: `web/https-not-enforced`, `web/no-input-validation`, `web/upload-no-type-check`, `web/debug-error-handler`, `auth/weak-password-policy`, `auth/no-login-lockout`, `auth/csrf-missing`, `auth/reset-token-no-expiry`, `auth/reset-token-long-lived`, `auth/reset-token-reusable`, `ready/auth-failures-not-logged`, `ready/no-security-logging`, `deps/unused-dependency`, `deps/deprecated-package`, `deps/outdated-major`, `exposure/public-sensitive-file`.
- Stronger existing rules: cookies set without options, `sameSite: "none"` and express-session defaults; bcrypt cost below 10; CSRF switched off in Laravel, Rails, Spring and Flask; uploads in Next.js route handlers, PHP and Flask; Strict-Transport-Security for self-hosted servers; `require("helmet")()` recognised.
- The skill now works through the checklist one item at a time, tests every fix with the new verify playbook (`references/verify-playbook.md`), re-scans with `--compare`, and reports what is fixed, open and verified. Fix playbooks gained a section on validation, lockout, logging, CSRF, reset links, uploads and HTTPS.
- 205 rules (was 189).

## 1.0.1 (2026-12-08)

- Shorter `action.yml` description so the Action can be listed on GitHub Marketplace. No changes to scanning.

## 1.0.0 (2026-12-08)

First release.

- Claude skill with standard and Fort Knox audit workflows, fix playbooks, secret rotation table and a manual Fort Knox review checklist.
- Zero-dependency CLI: 189 rules across secrets (60 providers), client exposure, Supabase RLS, Firebase rules, auth and access control, payments and webhooks, AI cost abuse, injection, web hardening, supply chain, infrastructure, CI/CD, repository hygiene and ship readiness.
- Ship score (0-100) and grade, SVG badge, and outputs for terminal, JSON, SARIF 2.1.0, Markdown and HTML.
- `--fort-knox`: git history secret scan, live dependency audit, registry checks for nonexistent and brand-new packages.
- `probe`: live checks of a deployed site (headers, secrets in bundles, source maps, exposed files, Supabase and Firebase data exposure).
- Guard hook for Claude Code that blocks writing or committing live secrets.
- `--staged`, `--diff`, baselines, inline suppressions, config file, `--fix` for env file hygiene.
- GitHub Action, git pre-commit hook installer and pre-commit framework hook.
- Offline advisory snapshot for Next.js through the November 2026 security release.
