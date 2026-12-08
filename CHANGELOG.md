# Changelog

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
