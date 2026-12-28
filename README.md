<div align="center">

<img src=".claude-plugin/icon.png" width="96" alt="preflight logo">

# preflight

**Your vibe-coded app is leaking. Find out before launch, not after.**

A security audit for apps built with Claude, Cursor, Lovable, Bolt and friends.
One command finds the leaked keys, open databases and unprotected endpoints that AI coding tools leave behind, checks your app against a 27-point pre-launch checklist, fixes it with you, tests every fix and gives your app a ship score.

[![MIT license](https://img.shields.io/badge/license-MIT-2ea44f)](LICENSE)
[![Node 18+](https://img.shields.io/badge/node-%3E%3D18-339933)](package.json)
[![Zero dependencies](https://img.shields.io/badge/dependencies-0-1f6feb)](package.json)
[![Claude skill](https://img.shields.io/badge/Claude-skill%20%2B%20plugin-d97757)](skills/preflight/SKILL.md)
[![preflight](https://img.shields.io/badge/preflight-100%2F100%20A-2ea44f)](#ship-score-and-badge)

</div>

```text
$ npx github:aijacob/preflight

 preflight 1.3.0  ·  my-saas
 Next.js 15.1.2 · Supabase · Stripe · OpenAI  ·  27 files  ·  0.1s  ·  282 rules

  CRITICAL   Supabase table without Row Level Security  database/rls-disabled
   supabase/migrations/20250101000000_init.sql:1
   Table `profiles` is in the public schema without Row Level Security.
   Anyone with your anon key can read and modify every row.

  CRITICAL   Secret in a browser-exposed env variable  exposure/public-env-secret
   .env.local:3
   `NEXT_PUBLIC_OPENAI_API_KEY` holds OpenAI API key, and the NEXT_PUBLIC_ prefix
   bundles it into client JavaScript (value sk-proj-BRIs…Qv (100 chars)).

  CRITICAL   Stripe webhook without signature verification  payments/stripe-webhook-unverified
   src/app/api/webhooks/stripe/route.ts:1
   Anyone can POST a fake `checkout.session.completed` and get your product for free.

 HIGH  AI endpoint without rate limiting  ai/no-rate-limit
   src/app/api/chat/route.ts:7
   `/api/chat` calls an AI model with no auth and no rate limit.
   Anyone on the internet can spend your API credits.
 ...
 27-point checklist  3 pass · 16 to fix · 3 minor · 2 to check · 3 n/a
  ✗  1  Authentication            8 findings: auth/public-endpoint, auth/unprotected-mutation, auth/client-supplied-identity +4
  ✗  2  Hide API keys             12 findings: secrets/stripe-live-secret, secrets/database-url, secrets/openai-key +7
  ✗  3  Lock the database         6 findings: database/security-definer-function, database/definer-rpc-writes, database/rls-disabled +3
  ✓  4  Enforce HTTPS             No findings.
  ...
  ⚑ 25  Revoke leaked keys        11 leaked secret finding(s): revoke and rotate each key at its provider. Removing it from code is not enough.
  ...
 ────────────────────────────────────────────────────────────────
 Ship score  0/100  F     17 critical   17 high  18 medium  9 low
 Do not ship. Fix the critical findings first: they are exploitable today.
```

Try it on a deliberately broken sample app (every credential in it is a random fake):

```bash
npx github:aijacob/preflight demo
```

## Why

AI tools write working apps fast. They also write the same security mistakes over and over: the Supabase table with RLS off, the `NEXT_PUBLIC_` OpenAI key, the webhook that trusts any JSON, the server action anyone can call, the chat endpoint with no rate limit that turns into a four-figure bill overnight. Generic scanners miss most of these because they are not about bad code. They are about a modern stack wired together slightly wrong.

preflight knows that stack. It reads your migrations, your Firebase rules, your route handlers and Server Actions, your env files and your git history, the way an attacker would.

## Install

### As a Claude Code plugin (skill + secret guard)

```text
/plugin marketplace add aijacob/preflight
/plugin install preflight@preflight
```

Then ask Claude: **"run preflight on this app"**, **"do a Fort Knox security audit"**, or simply:

> Claude, I don't want hackers in my app, so do all of this. Go through this checklist one item at a time. Then test every fix, and give me a report of what you fixed, what's still open, and what you verified.

Claude runs the scanner, goes through the 27-point checklist one item at a time, verifies each finding in your code, fixes it, tests the fix (with curl against your local app where it can), re-scans to confirm, and reports what is **fixed**, what is still **open** (like keys only you can revoke) and what was **verified**.

The plugin also installs the **preflight guard**, a hook that stops Claude from:

- writing a live API key into a source file,
- putting a secret in a `NEXT_PUBLIC_` / `VITE_` variable,
- staging a `.env` file, or committing credentials.

### As a skill only

Copy `skills/preflight` into `~/.claude/skills/` (or your project's `.claude/skills/`), or use any Agent Skills installer:

```bash
npx skills add aijacob/preflight
```

### As a CLI (no AI needed)

```bash
npx github:aijacob/preflight            # scan the current folder
npx github:aijacob/preflight ./my-app   # scan another folder
```

Node 18.17+. Zero dependencies. Runs entirely on your machine; it only touches the network when you ask for live checks.

## The 27-point checklist

Every scan grades your app on the checklist below. Each item gets a verdict: pass (with the evidence found, such as the validation or rate-limit library), fix, minor, not applicable, not run, manual check, or act now (leaked keys).

| # | Check | What "done" means |
|---|---|---|
| 1 | Authentication | Server-issued sessions, a password policy, lockout after 5 failed tries, an auth check on every endpoint that changes data |
| 2 | Hide API keys | Keys only on the server, never in browser code, bundles, logs or the repo |
| 3 | Lock the database | Owner-only rows (RLS / Firebase rules); anyone else gets access denied |
| 4 | Enforce HTTPS | HTTP redirects to HTTPS, HSTS on, TLS verification never disabled |
| 5 | Hash passwords | Argon2id (or bcrypt cost 12+), never plain text or a fast hash |
| 6 | Server-side validation | Every input checked on the server: types, ranges (quantity 1 to 10, reject -3), lengths |
| 7 | Block XSS | User content escaped so it shows as text and never runs |
| 8 | Log suspicious activity | Failed logins logged, spikes alert someone |
| 9 | Lock admin routes | Admin pages and APIs check the role on the server |
| 10 | Parameterized queries | Input is data, never code: no string-built SQL, shell commands or eval |
| 11 | Env variables | Secrets in server-side env vars, never `NEXT_PUBLIC_`, committed `.env` files or hardcoded fallbacks |
| 12 | Rate limiting | Repeated requests capped with HTTP 429: logins, sign-ups, AI calls, forms |
| 13 | Restrict CORS | Only your own domains |
| 14 | Security headers | Content-Security-Policy, Strict-Transport-Security, frame protection, nosniff |
| 15 | Secure cookies | HttpOnly, Secure, SameSite=Lax |
| 16 | CSRF protection | A token on every state-changing form (no token, 403), or SameSite plus an Origin check |
| 17 | Expiring reset links | About 15 minutes, single use, then dead |
| 18 | Upload limits | Only the types you allow (e.g. JPG/PNG, max 5 MB); invoice.php is rejected |
| 19 | Verify prices | Prices come from your database or the payment provider, never the browser |
| 20 | Debug mode off | A generic error page in production, no stack traces or source maps |
| 21 | Update dependencies | No known vulnerabilities (OSV.dev / npm audit: 0), nothing deprecated or far behind |
| 22 | Remove unused packages | Nothing installed that the code never imports |
| 23 | Exposed files | `/.env`, `/.git/config`, `/backup.sql` and `.map` files never served |
| 24 | Scan Git history | Every past commit checked for secrets |
| 25 | Revoke leaked keys | Every leaked key revoked and replaced (deleting it from code does not un-leak it) |
| 26 | Full security review | The manual review of what static analysis cannot see |
| 27 | Test + report | Every fix tested and re-scanned, then reported as fixed, open and verified |

Run it again after fixing to see exactly what changed:

```bash
npx github:aijacob/preflight --json before.json
# ...fix things...
npx github:aijacob/preflight --compare before.json
```

```text
 Since the last scan (score 0 → 0)  4 fixed · 57 still open · 0 new
  ✓ Supabase table without Row Level Security  supabase/migrations/20250101000000_init.sql:1
  ✓ Secret in a browser-exposed env variable  .env.local:3
  ✓ OpenAI API key in source  .env.local:3
  ✓ Live Stripe (or Clerk) secret key in source  src/lib/stripe.ts:3
```

The skill pairs this with a [verify playbook](skills/preflight/references/verify-playbook.md): a concrete test for each item (a curl that must return 401, 429 after 130 requests, 400 for `quantity: -3`, 403 without a CSRF token, a reset link that fails the second time, an `invoice.php` upload that is rejected).

## What it checks

282 rules across 15 areas, tuned against real open-source apps to keep noise low.

| Area | Examples |
|---|---|
| **Secrets** (78 providers) | Stripe, OpenAI, Anthropic, AWS, GitHub, Supabase `service_role` and `sb_secret_`, SendGrid, Slack, Twilio, database URLs with passwords, private keys, hardcoded fallbacks like `process.env.JWT_SECRET \|\| "dev"` |
| **Client exposure** | Secrets in `NEXT_PUBLIC_` / `VITE_` / `EXPO_PUBLIC_` vars, `process.env` inlined into bundles, admin clients imported by client components, committed or un-ignored `.env` files, env files, dumps, backups and keys inside `public/` or `static/` |
| **Database access** | Supabase tables without RLS, policies that are `true` or never check the user, "any logged-in user" policies, `user_metadata` in policies, SECURITY DEFINER RPCs, views that bypass RLS, public buckets, Firebase test mode and open rules |
| **Auth & access control** | Mutating routes and Server Actions with no auth, `userId`/`role` taken from the request body, mass assignment, IDOR, unprotected admin areas, `jwt.decode` for auth, `alg: none`, weak/hardcoded signing secrets, plaintext passwords and weak hashes, sign-ups with no password policy, logins with no lockout, reset links that never expire or work twice, cookies without HttpOnly/Secure/SameSite, missing or disabled CSRF protection, `Math.random()` tokens, `getSession()` trusted on the server, JWTs that never expire, sessions kept across login, and **peer outliers**: the one route that skips the auth or admin-role check its sibling routes all make |
| **Payments & webhooks** | Stripe webhooks without `constructEvent`, signature checked against re-serialized JSON, unverified Clerk/Svix/GitHub/Shopify webhooks, prices taken from the client, fulfilment on the success page |
| **AI cost & abuse** | API keys in the browser, AI endpoints with no auth or rate limit (denial of wallet), client-chosen models, user input in system prompts, model output run as code, raw HTML or SQL, MCP tools that build shell commands from their arguments |
| **Injection** | SQL/NoSQL injection, command injection, SSRF, path traversal, `eval`, XSS (`dangerouslySetInnerHTML`, `v-html`, `innerHTML`), open redirects, unsafe deserialization, prototype pollution. JS/TS, Python and PHP |
| **Web hardening** | HTTPS not enforced, CORS `*` with credentials, missing CSP/HSTS/clickjacking protection, request data saved without server-side validation, uploads with no type or size checks, public source maps, debug mode and dev error pages, disabled TLS verification, open image proxies, Server Actions accepting any origin, page sizes taken from the request with no maximum |
| **Supply chain** | Vulnerable Next.js versions (including CVE-2025-29927 and React2Shell CVE-2025-55182, through the November 2026 release), vulnerable `react-server-dom-*` and `sharp`, live [OSV.dev](https://osv.dev) lookups for every lockfile (npm, pnpm, yarn, bun, PyPI, Go, crates.io, RubyGems, Packagist) with a note on whether your code actually imports each vulnerable package, packages that do not exist on the registry (AI hallucinations), typosquats, deprecated and far-outdated packages, unused dependencies, unpinned versions, missing lockfiles, and versions published in the last three days. Flaws on CISA's list of the ones attackers use come first |
| **Infrastructure** | Secrets baked into Docker images, `.env` copied into images, root containers, databases published on `0.0.0.0`, default passwords in compose files |
| **CI/CD** | `pull_request_target` pwn requests, `${{ github.event.* }}` script injection, privileged writes to `GITHUB_ENV`, actions whose tags were hijacked before (tj-actions, reviewdog, Trivy), shared caches in release jobs, tokens left in artifacts, bot checks anyone can pass, self-hosted runners open to pull requests, `write-all` tokens, and AI agents in workflows that take orders from strangers |
| **Agent & editor files** | What runs when someone opens the folder: files the Shai-Hulud worms leave behind, hooks, editor tasks and dev containers that start hidden scripts, settings that send your agent's traffic elsewhere or switch its prompts off, MCP servers with attack tools or open to the whole network, invisible text and hidden comments in `CLAUDE.md`, `AGENTS.md`, rules and skills, links that lead to settings files, install scripts that download code |
| **Repository hygiene** | Committed SSH keys, keystores, Terraform state, `.npmrc` tokens, database dumps, and secrets buried in git history |
| **Ship readiness** | Debug/seed endpoints, routes that return `process.env`, secrets in logs, failed logins that are never logged, no error monitoring, hardcoded localhost URLs, ignored build errors, security TODOs |
| **Live site** (`probe`) | Missing headers, secrets in production JavaScript, public source maps, exposed `/.env` and `/.git/`, Supabase tables readable with your anon key, world-readable Firebase |

Full catalog: [docs/rules.md](docs/rules.md), or `preflight rules` and `preflight explain <rule-id>`.

Writing new code or reviewing a diff before it merges? The [secure-coding companion](skills/preflight/references/secure-coding.md) is the write-time side of the same ground: the secure pattern for each class above, with risky/safe pairs, so the scanner finds nothing later.

## Threat model and deep review

Patterns catch the common mistakes. The bugs that sink companies are often logic: the one route that forgot an ownership check, a refund that can be issued twice. preflight 1.2 adds the plumbing for an AI-driven review on top of the scanner.

```bash
npx github:aijacob/preflight threat-model . -o THREAT-MODEL.md   # principals, assets, rules, every entry point
npx github:aijacob/preflight review plan . --max-units 20          # riskiest code first, one brief per unit
# ...one read-only reviewer agent per unit writes .preflight/review/findings/<unit>.json...
npx github:aijacob/preflight review merge .                        # validate, de-duplicate, REVIEW.md + SARIF
npx github:aijacob/preflight review status .                       # what is reviewed, pending, or changed since
```

- **Threat model draft.** Who can call the app (visitors, users, admins, webhook senders, cron, the AI model), what is worth stealing (tables with their owner columns, secrets by name, money, AI spend), the rules that must hold, and a table of every entry point with its auth status: Next.js routes, Server Actions, API routes, Express, NestJS, tRPC, FastAPI, Flask, Django and Django REST framework, Laravel, Rails, and Go (gin, echo, fiber, chi, net/http).
- **Review units.** The code is split into small units, riskiest first (entry points, auth, payments, AI, data access, files with scanner findings), each with a self-contained brief: files, entry points, known findings, attack classes to focus on, reviewing rules and the exact output format.
- **Independent second check.** Every finding gets a stable id; a separate agent that never saw the review confirms it, rejects it with the control that stops it, or names the one fact that would make it real. Only confirmed findings are reported as findings.
- **Cross-unit passes.** Entry-point comparison, session and token lifecycle, tenant isolation, chains of small issues and variants of every confirmed bug, described in [references/deep-review.md](skills/preflight/references/deep-review.md).
- **Proof on a local run.** For critical and high findings, the skill can prove the attack with one request against your local app and two test accounts (never production), and `REVIEW.md` marks the finding as proven.
- **Framework-aware.** Reviewers get a [framework defaults guide](skills/preflight/references/framework-defaults.md): what Next.js, Express, NestJS, Django, DRF, Laravel, Rails, Go, Supabase and Firebase protect on their own, and the switches that turn it off.
- **Incremental.** A ledger records the hash of every reviewed file, so `review plan --stale-only` (or `--since origin/main`) re-reviews only what changed.
- **On every pull request.** `preflight init --review` adds a workflow that plans a review of the files the pull request changes, runs reviewer and checker passes with [Claude Code GitHub Actions](https://github.com/anthropics/claude-code-action), puts `REVIEW.md` in the job summary, uploads SARIF to code scanning and fails on confirmed high findings. Add an `ANTHROPIC_API_KEY` repository secret.

With the Claude skill, ask for **"a deep security review"**: Claude drafts the threat model with you, agrees how many reviewer agents to run, then runs the whole loop and fixes what is confirmed.

## Fort Knox mode

```bash
npx github:aijacob/preflight --fort-knox --html report.html --badge preflight-badge.svg
```

Everything above, plus:

- **Full git history scan.** A key you deleted last month is still in every clone.
- **Live dependency audit** against OSV.dev for every lockfile in the repo, falling back to your package manager's audit when OSV cannot be reached. A vulnerable package your code imports keeps its severity; one only pulled in by other packages, or only used in development, is ranked lower and says so.
- **Registry verification**: every dependency must exist on npm/PyPI and not be days old, which catches AI-hallucinated package names before an attacker registers them. It also flags deprecated packages and ones two or more major versions behind.
- Fails on **medium** and above.

With the Claude skill, Fort Knox also walks through a [manual review checklist](skills/preflight/references/fort-knox-review.md): the authorization matrix for every endpoint, tenant isolation, session settings, abuse limits, secrets inventory, backups and incident response. A project is only certified "Fort Knox" when the scan is clean and every checklist item is verified or explicitly accepted.

## Live probe

```bash
npx github:aijacob/preflight probe https://your-app.com            # passive
npx github:aijacob/preflight probe https://your-app.com --owner    # you own it: go deeper
```

**Passive** checks only what any browser downloads: security headers, cookies, CORS, and every same-site JavaScript bundle (including all Next.js route chunks) for leaked secrets and public source maps.

**`--owner`** is for sites you own or are authorized to test. It also checks for exposed files (`/.env`, `/.git/config`, database dumps) with a soft-404 baseline so SPA catch-alls do not cause false alarms, tests whether your Supabase tables return rows to the public anon key found in your bundle, and whether Firebase Realtime Database or Storage is world-readable. It is strictly read-only, requests at most one row, and never stores or prints row data, only table and column names.

## Ship score and badge

Every scan ends with a score from 0 to 100 and a grade. Any critical finding caps the score at 39; any high finding caps it at 79. Low-confidence findings count less. The formula is in [`score.mjs`](skills/preflight/scripts/lib/score.mjs), so the number is explainable.

```bash
npx github:aijacob/preflight --badge preflight-badge.svg
```

prints a Markdown badge for your README. Show the world you checked.

## In CI and before every commit

**GitHub Action** (uploads results to code scanning and writes a job summary):

```yaml
permissions:
  contents: read
  security-events: write
jobs:
  preflight:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: aijacob/preflight@v1.3.0   # `preflight init --ci` pins the release's commit SHA for you
        with:
          fail-on: high        # critical | high | medium | low | none
          # fort-knox: 'true'
```

**Git pre-commit hook** (scans exactly what is staged, from the index):

```bash
npx github:aijacob/preflight init --hook
```

**[pre-commit](https://pre-commit.com) framework:**

```yaml
repos:
  - repo: https://github.com/aijacob/preflight
    rev: v1.3.0
    hooks:
      - id: preflight
```

**Only what changed in a PR:** `preflight --diff origin/main`.

## Config, suppressions and baselines

`.preflightrc.json` (or a `"preflight"` key in package.json):

```json
{
  "ignore": ["legacy/**", "**/*.generated.ts"],
  "failOn": "high",
  "rules": {
    "web/*": "low",
    "ready/localhost-url": "off"
  },
  "baseline": ".preflight-baseline.json"
}
```

Suppress a verified false positive on its line, with a reason:

```ts
dangerouslySetInnerHTML={{ __html: trustedSvg }} // preflight-ignore injection/xss -- generated from our own icon set
```

```sql
-- preflight-ignore-next-line database/policy-public-read -- product catalog is public on purpose
create policy "Public products" on public.products for select using (true);
```

Adopting preflight on a big codebase? Accept today's findings and fail only on new ones:

```bash
preflight --update-baseline          # writes .preflight-baseline.json
preflight --baseline .preflight-baseline.json
```

Suppressed and baselined findings are counted in every report, so nothing disappears silently.

## Outputs

| Flag | Output |
|---|---|
| (default) | Colored terminal report |
| `--format json` / `--json file` | Machine-readable results |
| `--sarif file` | SARIF 2.1.0 for GitHub code scanning and other tools |
| `--md file` | Markdown (PR comments, job summaries) |
| `--html file` | Single-file HTML report to share with your team or client |
| `--badge file.svg` | Score badge |
| `threat-model -o THREAT-MODEL.md` | Threat model draft (`--format json` for the entry-point inventory) |
| `review merge` | `REVIEW.md`, `review.json` and `review.sarif` from a deep review |
| `--quiet` | One-line summary |

Exit codes: `0` passed, `1` findings at or above `--fail-on` (default `high`), `2` usage or runtime error.

`preflight --fix` applies only safe, mechanical fixes: adds env patterns to `.gitignore`, untracks committed `.env` files (they stay on disk), creates `.env.example` from your real env file with the values removed, deletes invisible characters from the files AI agents read, and adds a 7-day cooldown to Dependabot. It never edits application code. That is the skill's job, with you in the loop.

## Privacy and safety

- Runs locally. No telemetry. Network only for `--deps` (package names and versions are sent to OSV.dev, and CISA's list of exploited flaws is downloaded), `--verify-deps`, `--fort-knox` and `probe`.
- Secrets are masked in every output format (terminal, JSON, SARIF, Markdown, HTML). Tests assert that no raw secret ever appears in a report.
- The scanner never modifies your code unless you pass `--fix`, and even then only the files listed above.
- `probe --owner` is read-only and limited to one row per table. Only use it on systems you own or are authorized to test.
- Symlinks are never followed, so a repository cannot pull a file from elsewhere on your machine (such as `~/.aws/credentials`) into a report.
- Hostile input cannot stall a scan or a CI job: files over 1.5 MB are skipped, and scan time grows linearly with file size (tested with 1.4 MB crafted files in every language preflight reads).

## Accuracy

preflight is pattern-based static analysis with light data-flow tracking, plus optional live checks. Every finding has a **confidence** (high, medium, low) and low-confidence findings weigh less in the score. Provider secret patterns are prefix-anchored and checked for entropy and placeholders, and every test run generates 1,500 random fake keys to make sure none slip through. Rules were tuned against 31 real open-source projects built with Next.js, Remix, Supabase, Firebase, Express, NestJS, Koa, FastAPI, Django and Laravel (cal.com, Supabase, Ghost, Medusa, Twenty, Outline, Immich, NetBox, Saleor and more), with every critical and high finding checked by hand.

It is not a penetration test. It catches the common, high-impact mistakes fast; business-logic flaws and complex authorization need review by people or agents, which is what the deep review and the Fort Knox checklist are for. For apps handling money or health data, a professional review is worth it too.

The offline advisory data for Next.js is a snapshot (reviewed 2026-12-08). Next.js publishes scheduled monthly security releases, so use `--deps` (or `--fort-knox`) for live vulnerability data.

## Development

```bash
npm test            # 50+ tests, no dependencies
npm run selfscan    # preflight scans itself
npm run docs        # regenerate docs/rules.md and the rotation table
```

Rules live in [`skills/preflight/scripts/lib/rules/`](skills/preflight/scripts/lib/rules). Each rule has an id, severity, confidence, explanation and fix. See [CONTRIBUTING.md](CONTRIBUTING.md) to add one.

## License

MIT © 2026 [Athul Iyju Jacob](https://athuliyjujacob.com)
