# Attack classes

Questions to ask of the code, by class. The deep review briefs name the classes that fit each unit; use the full list for a manual review or a cross-unit pass. Each question is a place where real apps break; a "no" with evidence is a finding.

## Access control

- Does every handler that reads or changes data check who is calling, in the handler or in something that provably runs before it?
- Is every record loaded by id also scoped to the caller (owner, team, tenant) in the same query, not checked afterwards in code that can be skipped?
- Do bulk, batch, export, import, search, count and "related records" endpoints apply the same per-record check as the single-record endpoint?
- Is there a second path to the same change (another route, a Server Action, a tRPC procedure, a webhook, a background job) with a weaker check?
- Can a field in the request (role, ownerId, teamId, isAdmin, plan, status) override what the permission check decided?
- Do admin actions check the role on the server in every handler, and is the role stored where users cannot change it?
- Do macros, bulk actions, automations, scheduled jobs and AI tools run as the user who triggered them? An internal call made with no user or as "system" from a request path skips every permission and visibility check.
- Do side views (history panels, @mentions and other notifications, previews, webhooks) show only records the viewer could open directly?
- Can a delegated permission reach full control: configuring SSO or an identity provider, choosing a default role above the editor's own, editing one's own role or teams, or minting API keys with an API key?
- Is a feature switched off in settings also refused by its API, not only hidden in the UI?

## Business logic

- Can a multi-step flow be skipped, reordered or replayed (pay, then cancel, then fulfil; verify email, then change email)?
- Can two concurrent requests both pass a check-then-act (double spend, double redeem, two accepts of one invite, overselling stock)?
- Are dedupe, find-or-create and numbering race-free (a unique key with insert-on-conflict, a sequence or counter row) rather than a SELECT before the insert or MAX()+1? Webhook providers retry concurrently.
- Do background jobs carry a lease so a crash or timeout can't leave them "running" forever, and do poll cursors only move past items that were stored?
- Can one malformed input (a NUL byte, invalid UTF-8, an unknown charset) fail storage on every retry and block a queue or mailbox for good?
- Are negative, zero, huge, fractional or non-numeric quantities and prices rejected on the server?
- Are plan limits, credits and feature gates read from the server at the moment of use, with one atomic check for counted limits?
- What happens when a config value, a feature flag or a third-party service is missing: does the code fail closed?

## Sessions and tokens

- Do sessions, JWTs, API keys, invites, magic links and reset links all expire, and are reset links single-use?
- Does login start a new session, and do logout, password change and "sign out everywhere" revoke existing sessions and refresh tokens?
- When a member is removed or a role is lowered, does access end immediately, including for long-lived tokens and open WebSocket connections?
- Are tokens compared in constant time, generated with a cryptographic random source and stored hashed when they act like passwords?
- Is a one-time token (magic link, invite, reset) redeemed atomically, by a conditional delete or update whose affected-row count is checked?
- Does changing a user's email or phone need broad access and end the magic-link, portal and reset sessions tied to the old address?
- Does OAuth check `state`, use exact redirect URIs and avoid linking accounts by unverified email?

## Identity and channel trust

- Are accounts and contacts linked only on identity the channel verified? Not an email typed into a chat widget, not an email sent next to an HMAC-signed user id but outside the signature, not a Reply-To header, not someone else's shared contact card, and not fields a chatbot user can set through an AI tool.
- Are relayed messages (a no-reply sender with Reply-To) labelled as unverified and kept out of existing threads?
- Is the client IP taken from the hops your own proxies add (right side of X-Forwarded-For), not the leftmost entry the client writes?
- Are secrets kept out of request URLs that error messages print (Telegram puts the bot token in the path)?

## Data isolation and lifecycle

- Does every query in a multi-tenant app filter by tenant, including list endpoints, search indexes, analytics, caches and background jobs that run without a request?
- Are cache keys, file paths and object storage keys scoped so one tenant cannot read another's entry by guessing?
- Does deleting a user, team or record remove it everywhere it was copied (search, caches, exports, backups policy, third-party tools)?
- Do exports and restores respect the permissions of the person who runs them?

## Injection

- Does input reach SQL, NoSQL operators, shell commands, eval, template engines, file paths, URLs fetched by the server, redirects, response headers or deserializers?
- Is data that was stored safely later read back and used in a dangerous place by different code (second-order injection)?
- Are keys and field names from the request (sort fields, filter operators, JSON paths) trusted?
- Can a URL the server fetches reach internal addresses (127.0.0.1, 169.254.169.254, the database host), including through redirects and DNS tricks?

## Client side

- Does user content reach `dangerouslySetInnerHTML`, `innerHTML`, `v-html`, `{@html}` or Markdown rendered as HTML without sanitizing?
- Are session tokens kept out of localStorage and sessionStorage?
- Is HTML sanitized with a parser-based allowlist, not regular expressions?
- Are user-supplied links and image URLs limited to http(s), so `javascript:` never becomes a clickable link?
- Does any page show text taken from its own URL (`?error=`, `?message=`, an identity provider's `error_description`) where an attacker could write instructions?
- Do `postMessage` listeners check the sender's origin, and do redirects after login only go to your own paths?
- Does any secret, privileged client or admin-only data reach the browser bundle?

## AI, LLM and agents

- Can text from a user, a web page, an email, a document or a database row steer the model into ignoring its rules (prompt injection), and what can the model do when it is steered?
- Is every tool the model can call limited to what the current user is allowed to do, with the user's identity checked inside the tool, not taken from the model?
- Is model output ever executed, inserted as raw HTML, used to build a query or a shell command, or used to pick a URL to fetch?
- For MCP servers: are tool arguments validated, are shell and file tools restricted to an allowlist, and is the server authenticated when it is reachable over HTTP?
- Are AI endpoints authenticated, rate limited per user and capped in tokens and spend?

## Files and uploads

- Are type (by content, not only extension) and size checked on the server before storing?
- Are uploads stored outside anything the web server executes, and served with a safe content type?
- Is the content type parsed (parameters and case) before deciding what renders inline? `image/svg+xml; charset=utf-8` fails an exact comparison with `image/svg+xml`.
- Are private files only reachable through signed, expiring URLs or an authorized route?
- Do archive extraction and file names avoid path traversal (`../`, absolute paths, symlinks)?

## Payments

- Do prices, discounts and totals come from the server or the payment provider, never from the request?
- Are webhooks verified with the provider's signature and processed once (idempotent by event id)?
- Is an order fulfilled only from a verified webhook or a server-side lookup, never from the success page?
- Can refunds, credits, coupons and trials be repeated or stacked?

## Availability and cost

- Can a request ask for unlimited rows, unlimited file size, unlimited AI tokens or unlimited retries?
- Is there a regular expression built from input, or a known catastrophic pattern applied to long input?
- Are expensive endpoints (AI, email, SMS, exports, image processing) rate limited per user and per IP?
- Are in-memory maps keyed by attacker input (rate limiters, caches, per-email counters) bounded or pruned?
- Do search endpoints escape `%` and `_` before building a LIKE pattern?

## Secrets and cryptography

- Are keys and passwords kept out of the code, the client bundle, logs, error messages, URLs and CI output?
- Is randomness for tokens cryptographically secure, and is comparison of secrets constant-time?
- Does encryption use an authenticated mode with a fresh nonce, and does a crypto failure stop the request instead of continuing unencrypted?

## Infrastructure, CI and supply chain

- Do CI workflows avoid running untrusted pull request code with secrets (`pull_request_target`), pin third-party actions to a commit and keep token permissions minimal?
- Do containers run as a non-root user without secrets baked into image layers?
- Are dependency versions locked, and are known-vulnerable packages that the code actually imports upgraded first?
- Are debug modes, admin consoles and database ports closed in production?
