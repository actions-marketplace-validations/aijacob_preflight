# Changelog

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
