# Fort Knox review

The manual half of a Fort Knox audit: what static analysis cannot prove. Work through every section, record evidence (file:line, command output, dashboard screenshot described in words), and mark each item **verified**, **fixed**, **accepted by the user** (with their reason) or **not applicable**. Do not mark anything verified without evidence.

Run the automated part first: `preflight --fort-knox` and, for a deployed site the user owns, `preflight probe <url> --owner`.

## 1. Map the attack surface

- [ ] List every entry point: route handlers, Server Actions (every export of a `'use server'` file), pages API routes, edge/serverless functions, tRPC/GraphQL procedures, webhooks, cron endpoints, Supabase RPC functions, Firebase callable functions, background job handlers.
- [ ] For each: method, path, who should be able to call it (anyone / signed-in user / owner of a resource / admin / a specific third party), and how that is enforced. Build this as a table: **the authorization matrix**. Every row needs a concrete enforcement point in code.
- [ ] Anything reachable that nobody can explain (old test routes, debug pages, unused actions) gets deleted.

## 2. Authentication

- [ ] Identity always comes from a verified session or token on the server, never from request bodies, query strings or headers the client controls.
- [ ] Middleware is not the only protection for any route (CVE-2025-29927 class bypasses). Each handler checks for itself.
- [ ] Session lifetime, refresh and revocation are sane: sign-out invalidates server sessions; password change and "log out everywhere" revoke tokens.
- [ ] Email verification is required before granting access to anything sensitive. Open sign-up is intentional.
- [ ] OAuth: redirect URIs are exact matches in every provider console; `state`/PKCE handled by the library; account linking does not trust unverified emails.
- [ ] Password reset and magic links: single use, short expiry, rate limited, do not reveal whether an email exists.
- [ ] Brute force: login, OTP, reset and signup are rate limited per IP and per account; a bot check guards signup.
- [ ] MFA is available (and enforced for admins) if the app holds money, health or business data.

## 3. Authorization

- [ ] Every read and write by id is scoped to the caller (owner, team, tenant). Try it mentally for each row of the matrix: "if I change this id to someone else's, what happens?"
- [ ] Multi-tenant apps: every query filters by tenant, including list endpoints, search, exports, counts and analytics.
- [ ] Admin checks use a role users cannot set (server-side metadata or a roles table) and are enforced in admin routes and actions, not only pages.
- [ ] Mass assignment: every create/update whitelists fields; users cannot set role, plan, credits, price, ownerId, verified flags.
- [ ] File access: private files are served via signed URLs or an authorized route, never guessable public paths.

## 4. Data layer

**Supabase**
- [ ] RLS enabled on every table in every exposed schema (check the dashboard's Security Advisor too, not only migrations: tables created in the UI are invisible to the scanner).
- [ ] Each policy reviewed per command (select/insert/update/delete): who, which rows, and `with check` for writes.
- [ ] No policy trusts `user_metadata`.
- [ ] Views are `security_invoker`; materialized views and SECURITY DEFINER functions live outside exposed schemas or are revoked from `anon`/`public`.
- [ ] Storage buckets: user content private; policies scoped to the user's folder.
- [ ] The secret/service_role key is used only in server-only modules; it never appears in client bundles (confirm with `preflight probe`).
- [ ] Network restrictions / SSL enforcement enabled for direct database connections if available on the plan.

**Firebase**
- [ ] Firestore, Storage and Realtime Database rules reviewed per collection/path; no test mode; writes validate fields (`request.resource.data`).
- [ ] App Check enabled for production if abuse is a concern.
- [ ] API key restricted in Google Cloud console (referrers and API list).

**Other databases**
- [ ] The app connects with a least-privilege user, not the owner/superuser.
- [ ] Database is not reachable from the public internet, or is restricted to known IPs, with TLS.

## 5. Secrets

- [ ] Inventory every secret (name, provider, where it is stored, who can read it, last rotation).
- [ ] Every secret that preflight found in code, history, bundles or CI logs has been **rotated** (confirm with the user; you cannot see their dashboards).
- [ ] Production secrets differ from development secrets.
- [ ] Hosting env vars are scoped (production vs preview) and preview deployments do not get production secrets unless required.
- [ ] Provider-side limits: spending caps on AI/API providers, restricted scopes on tokens, IP allowlists where supported.

## 6. Payments and money

- [ ] All webhooks verify signatures over the raw body and are idempotent (store processed event ids).
- [ ] Prices, discounts, quantities and currency are decided server-side.
- [ ] Entitlements (pro plan, credits) are granted only from verified webhook events and revoked on refund/cancellation/failed payment events.
- [ ] Test-mode keys are not used in production and live keys are not used in development.

## 7. Abuse and cost (denial of wallet)

- [ ] Every endpoint that costs money (AI, email, SMS, image generation, third-party APIs) requires auth, has per-user and global rate limits, and has a usage cap per plan.
- [ ] Uploads have size and type limits; storage has quotas.
- [ ] Signup is protected against mass account creation (bot check, email verification) if free tiers include paid resources.
- [ ] Provider dashboards have budget alerts and hard limits.

## 8. Input and output handling

- [ ] All request bodies validated with a schema (zod/valibot/pydantic) at the edge of each handler.
- [ ] No string-built SQL/commands/paths with user input; no `eval`.
- [ ] User and AI-generated content rendered as text or sanitized HTML.
- [ ] Outbound requests to user-supplied URLs are allowlisted and block internal IP ranges.
- [ ] Error responses do not leak stack traces, SQL or internal ids.

## 9. LLM features

- [ ] System prompts are static; user input arrives only as user messages.
- [ ] Tools/functions the model can call have the permissions of the current user only, with server-side authorization on each tool call.
- [ ] The model never sees secrets, other users' data, or raw database access it should not have.
- [ ] Output that triggers actions (emails, payments, deletions) requires confirmation or strict validation.

## 10. Platform, headers and deployment

- [ ] HTTPS everywhere with HSTS; HTTP redirects to HTTPS.
- [ ] CSP, frame-ancestors, nosniff, Referrer-Policy present on the live site (confirm with `preflight probe`).
- [ ] No source maps, `.env`, `.git` or backup files publicly served.
- [ ] Preview/staging deployments are protected (password or SSO) if they use real data.
- [ ] Custom domains: no dangling DNS records pointing at deleted services (subdomain takeover).
- [ ] Email domain has SPF, DKIM and DMARC so attackers cannot spoof your transactional email.

## 11. Supply chain and CI

- [ ] `preflight --deps` clean or every remaining advisory assessed.
- [ ] Every dependency is real, intended and maintained (`--verify-deps`).
- [ ] Lockfile committed, CI uses `npm ci`.
- [ ] GitHub Actions: least-privilege `permissions`, third-party actions pinned to SHAs, no `pull_request_target` checkouts of PR code, secrets not exposed to forks.
- [ ] Branch protection on main; required reviews for workflows and auth code.
- [ ] Dependabot/Renovate enabled for security updates.

## 12. Operations

- [ ] Logs capture auth failures, permission denials, webhook failures and rate-limit hits, without logging secrets or personal data.
- [ ] Alerts exist for spikes in errors, 401/403s, spend and signups.
- [ ] Database backups are automatic, tested by an actual restore, and point-in-time recovery is on for production data.
- [ ] There is a written plan for a leaked key (who rotates what, where) and for a data breach (who to notify, legal deadlines for the user's region).
- [ ] Privacy basics: data the app stores is listed; deletion requests can be honored.

## Sign-off

Summarize for the user:

- Score from `preflight --fort-knox` and whether it is `fortKnoxCertified`.
- Live probe result (or why it was not run).
- Checklist totals: verified / fixed / accepted / not applicable, with every accepted risk and the user's reason.
- Keys they must rotate, and anything that needs a professional penetration test (payments at scale, health data, regulated industries).
