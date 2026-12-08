---
name: preflight
description: Pre-launch security audit for AI-built and vibe-coded apps. Finds leaked API keys, Supabase tables without RLS, open Firebase rules, unprotected API routes and server actions, unverified Stripe webhooks, AI endpoints anyone can drain, injection bugs, vulnerable Next.js versions and risky CI, then fixes them and scores the app 0-100. Use when the user asks to check, audit, secure or harden an app, asks "is my app safe to launch", mentions leaked keys, RLS, Firebase rules or a security review, or asks for a Fort Knox audit.
---

# preflight

A security audit that runs before you ship. The bundled scanner (`scripts/preflight.mjs`, Node 18+, zero dependencies, runs fully offline unless asked) finds the mistakes AI coding tools make most, and this file tells you how to verify, fix and report them.

Paths below are relative to this skill's folder. Run the scanner with `node <skill-dir>/scripts/preflight.mjs`, where `<skill-dir>` is the directory that contains this SKILL.md.

## Pick the mode

| The user wants | Run |
|---|---|
| A normal pre-launch check (default) | `preflight [project]` |
| "Fort Knox", the deepest audit, before a big launch or after a scare | Fort Knox audit (below) |
| A check before committing | `preflight --staged` |
| A check of a PR or branch | `preflight --diff origin/main` |
| A check of the live site | `preflight probe https://their-site.com` (add `--owner` only when they own it) |

## Standard audit

1. **Scan.** Run once for the user and once for you:
   ```bash
   node <skill-dir>/scripts/preflight.mjs <project> --json /tmp/preflight.json --fail-on none
   ```
   The pretty output is what the user sees. Read `/tmp/preflight.json` for exact rule ids, files, lines and fingerprints. Secrets are always masked in every output; never try to recover the full value.

2. **Verify before you trust.** Every finding has a `confidence`. For each high/critical finding, open the file and confirm it is real:
   - `high` confidence: almost always real. Confirm and fix.
   - `medium`/`low`: read the surrounding code, the middleware, the layout, the helper it calls. Auth often lives in a wrapper (`withAuth(...)`), a layout, or middleware the scanner could not connect.
   - If a finding is a genuine false positive, suppress it on that line with a reason: `// preflight-ignore <rule-id> -- <why it is safe>` (use `#` or `--` comments in Python/SQL). Never suppress something you have not verified, and never change code just to make a finding disappear without fixing the risk.

3. **Fix in this order.** Exploitable-today issues first. Use `references/fix-playbooks.md` for the exact recipe per rule.
   1. Secrets (`secrets/*`, `exposure/*`, `git/*`): move to server-only env vars, untrack env files (`preflight --fix` does the mechanical part), then tell the user which keys to **rotate**, with the dashboard link from `references/secret-rotation.md`. Removing a key from code does not un-leak it. You cannot rotate keys for them: say so plainly.
   2. Database access (`database/*`): enable RLS, rewrite policies to compare against `(select auth.uid())`, fix Firebase rules. Write a new migration; never edit applied migrations.
   3. Auth (`auth/*`): add a server-side user check to every mutating route and every exported Server Action, derive identity from the session, protect admin areas with a role check.
   4. Payments (`payments/*`): verify webhook signatures over the raw body, look up prices server-side.
   5. AI (`ai/*`): auth + per-user rate limit + output caps on every model call.
   6. Everything else (injection, web, deps, infra, CI, readiness).
   Keep each fix minimal and in the project's existing style. Do not refactor unrelated code.

4. **Re-scan** with the same command and show the before/after score. Repeat until there are no critical or high findings, or explain clearly why one remains.

5. **Report** (see "Reporting" below).

## Fort Knox audit

For "Fort Knox", "full audit", "deepest check", or anything about to handle real money, health or personal data:

1. Run everything the scanner can do:
   ```bash
   node <skill-dir>/scripts/preflight.mjs <project> --fort-knox --json /tmp/preflight.json --html preflight-report.html --badge preflight-badge.svg
   ```
   `--fort-knox` adds the full git history secret scan, a live dependency audit (`npm/pnpm/yarn audit`) and registry checks for nonexistent or brand-new packages (slopsquatting). It fails on medium and above. These steps need network access; if they fail, say which ones and continue.
2. If the user has a deployed URL **and confirms they own it or are authorized to test it**, run `preflight probe <url> --owner`. It checks security headers, secrets in the shipped JavaScript, public source maps, exposed files (`/.env`, `/.git/`), Supabase tables readable with the public anon key and open Firebase databases. It is read-only and never prints row data. Without that confirmation, run it without `--owner` (passive: only what a browser downloads anyway).
3. Work through `references/fort-knox-review.md`, the manual checklist for what static analysis cannot see: the authorization matrix for every endpoint, ownership checks per table, session and token settings, tenant isolation, abuse and cost limits, secrets inventory, backups and monitoring. Record evidence (file and line) for every item.
4. Fix, re-scan, re-probe, then report. Only call the result "Fort Knox" when the scanner reports `fortKnoxCertified: true` (a `--fort-knox` run with no critical, high or medium findings and a score of 95+) **and** every checklist item is either verified or explicitly accepted by the user.

## Reporting

Write for a founder, not a security engineer. Lead with the score and what it means, then:

- **Fix now** (critical/high): one line each, in plain words: what an attacker could do, where, and whether you fixed it.
- **Rotate these keys** (if any leaked): provider, where it leaked, and the rotation link. Be explicit that this is on them.
- **What changed**: files you edited and why, briefly.
- **Still open**: anything you could not fix or verify, and the medium/low items worth doing next.
- Offer the HTML report (`--html`) and the README badge (`--badge`, or the Markdown line the CLI prints).

Never paste a secret value into chat, a commit message, a report or an issue, even partially beyond the masked form.

## Useful commands

```bash
preflight rules                  # every rule with id and severity
preflight explain <rule-id>      # why it matters and how to fix
preflight --fix                  # gitignore env files, untrack committed .env, create .env.example
preflight --baseline .preflight-baseline.json --update-baseline   # accept current findings, fail only on new ones
preflight init --ci --hook       # GitHub Action + git pre-commit hook
preflight --sarif out.sarif      # for GitHub code scanning
```

Config lives in `.preflightrc.json` (`ignore` globs, `rules` overrides such as `"web/*": "off"` or `"ready/localhost-url": "info"`, `failOn`, `baseline`).

## Limits to state honestly

preflight is pattern-based static analysis plus optional live checks. It catches the common, high-impact mistakes quickly; it is not a penetration test and cannot prove an app is secure. Business-logic flaws, complex authorization, and infrastructure outside the repo need the Fort Knox checklist and, for high-stakes apps, a professional review.
