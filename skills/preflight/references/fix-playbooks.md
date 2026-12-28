# Fix playbooks

Recipes for every preflight rule family. Adapt names and imports to the project; keep fixes minimal. After fixing, re-run preflight.

## Contents

1. Secrets and env files
2. Supabase (RLS, policies, functions, views, storage)
3. Firebase Security Rules
4. Authentication on routes, Server Actions and admin areas
5. Identity, mass assignment and IDOR
6. Tokens, sessions, cookies and passwords
7. Payments and webhooks
8. AI endpoints
9. Injection
10. Web hardening and headers
11. Dependencies
12. Docker, compose and CI
13. Validation, login hardening, CSRF, reset links, uploads and logging

---

## 1. Secrets and env files

Rules: `secrets/*`, `exposure/*`, `git/sensitive-file`, `git/secret-in-history`.

**Move the value server-side.**

```ts
// before: src/lib/stripe.ts
export const stripe = new Stripe('sk_live_...');

// after
import 'server-only';
import Stripe from 'stripe';
const key = process.env.STRIPE_SECRET_KEY;
if (!key) throw new Error('STRIPE_SECRET_KEY is not set');
export const stripe = new Stripe(key);
```

- Put real values in `.env.local` (gitignored) and in the hosting provider's environment settings.
- `import 'server-only'` (npm package `server-only`) makes the build fail if a client component imports the module.
- Never use a public prefix (`NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`, `EXPO_PUBLIC_`, `PUBLIC_`) for a secret. If the browser needs data that requires a secret, add a route handler or server action that checks the user and calls the provider.
- Remove hardcoded fallbacks: `process.env.JWT_SECRET || 'dev'` becomes a startup check that throws.

**Untrack env files** (`preflight --fix` does this):

```bash
git rm --cached .env .env.local
printf '.env\n.env.*\n!.env.example\n' >> .gitignore
git commit -m "Stop tracking env files"
```

**Rotate.** Anything that was committed, pushed, deployed in a bundle, or printed in CI logs is leaked. Rotation is the only real fix; links per provider are in `secret-rotation.md`. Rewriting history (`git filter-repo --path .env --invert-paths`, then force-push) is optional cleanup after rotation, not a substitute.

**Bundler configs.** Replace `define: { 'process.env': process.env }` with explicit, non-secret values only.

**Docker.** Never `ENV API_KEY=...`. Pass secrets at runtime (`docker run -e`) or use BuildKit secrets (`RUN --mount=type=secret,id=npm_token ...`). Add `.dockerignore` with `.env*`, `.git`, `node_modules`.

## 2. Supabase

Rules: `database/rls-disabled`, `database/policy-*`, `database/security-definer-*`, `database/definer-rpc-writes`, `database/public-bucket`.

Always write a **new migration**; never edit one that has been applied.

**Enable RLS and add owner policies:**

```sql
alter table public.todos enable row level security;

create policy "Owners can read" on public.todos
  for select to authenticated using ((select auth.uid()) = user_id);
create policy "Owners can insert" on public.todos
  for insert to authenticated with check ((select auth.uid()) = user_id);
create policy "Owners can update" on public.todos
  for update to authenticated
  using ((select auth.uid()) = user_id) with check ((select auth.uid()) = user_id);
create policy "Owners can delete" on public.todos
  for delete to authenticated using ((select auth.uid()) = user_id);
```

- `(select auth.uid())` instead of `auth.uid()` lets Postgres cache the value per statement (faster on big tables).
- A table with RLS enabled and no policies is closed to clients. That is the right default for tables only the server touches with the secret key.
- Public content: `for select to anon, authenticated using (is_published = true)`. Writes stay owner-only.
- Team data: check membership with a SECURITY DEFINER helper in a private schema, e.g. `using ((select private.is_team_member(team_id)))`.
- Roles: use `app_metadata` (only the server can set it), never `user_metadata`:
  `using (((select auth.jwt()) -> 'app_metadata' ->> 'role') = 'admin')`.

**SECURITY DEFINER functions:**

```sql
create or replace function public.grant_pro(target uuid)
returns void
language plpgsql
security definer
set search_path = ''
as $$
begin
  if (select auth.uid()) is null then
    raise exception 'not authenticated';
  end if;
  update public.profiles set is_pro = true where id = target and id = (select auth.uid());
end;
$$;
revoke execute on function public.grant_pro(uuid) from anon, public;
```

Prefer `security invoker` unless you truly need to bypass RLS. Functions that only the server should call belong in a non-exposed schema.

**Views:** `alter view public.my_view set (security_invoker = true);` (Postgres 15+), or move the view to a private schema. Materialized views ignore RLS entirely: keep them out of exposed schemas.

**Storage:** keep user uploads in a private bucket and scope policies to a per-user folder:

```sql
create policy "Users manage own files" on storage.objects
  for all to authenticated
  using (bucket_id = 'uploads' and (storage.foldername(name))[1] = (select auth.uid())::text)
  with check (bucket_id = 'uploads' and (storage.foldername(name))[1] = (select auth.uid())::text);
```

Serve private files with `createSignedUrl()` after checking access.

**Server code:** use `supabase.auth.getUser()` (or `getClaims()`) on the server, never trust `getSession()` there. Use the secret/service_role key only in server-only modules.

## 3. Firebase Security Rules

Rules: `database/firebase-*`.

```
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /users/{userId} {
      allow read, update, delete: if request.auth != null && request.auth.uid == userId;
      allow create: if request.auth != null && request.auth.uid == userId;
    }
    match /posts/{postId} {
      allow read: if true; // public content only
      allow create: if request.auth != null
        && request.resource.data.authorId == request.auth.uid;
      allow update, delete: if request.auth != null
        && resource.data.authorId == request.auth.uid;
    }
  }
}
```

Storage:

```
rules_version = '2';
service firebase.storage {
  match /b/{bucket}/o {
    match /users/{userId}/{allPaths=**} {
      allow read, delete: if request.auth != null && request.auth.uid == userId;
      allow create, update: if request.auth != null && request.auth.uid == userId
        && request.resource.size < 5 * 1024 * 1024
        && request.resource.contentType.matches('image/.*');
    }
  }
}
```

Remove test-mode rules (`request.time < timestamp.date(...)`). Test with the emulator (`firebase emulators:start`), then `firebase deploy --only firestore:rules,storage`. Realtime Database: never `".read": true` at the root.

## 4. Authentication on routes, Server Actions and admin areas

Rules: `auth/unprotected-mutation`, `auth/server-action-unprotected`, `auth/public-endpoint`, `auth/admin-*`, `auth/client-only-guard`, `auth/python-route-unprotected`.

Check the user **inside** every route handler and every exported Server Action. Middleware and layouts are a second layer, not the only one (CVE-2025-29927 showed middleware can be bypassed).

```ts
// Supabase (@supabase/ssr)
const supabase = await createClient();
const { data: { user } } = await supabase.auth.getUser();
if (!user) return new Response('Unauthorized', { status: 401 });

// Auth.js v5
const session = await auth();
if (!session?.user) return new Response('Unauthorized', { status: 401 });

// Clerk
const { userId } = await auth();
if (!userId) return new Response('Unauthorized', { status: 401 });
```

Server Action:

```ts
'use server';
export async function deletePost(id: string) {
  const user = await getCurrentUser(); // your helper
  if (!user) throw new Error('Unauthorized');
  await db.post.deleteMany({ where: { id, authorId: user.id } });
}
```

Admin areas: check the session **and** a role in `app/admin/layout.tsx` (server component) and again in every admin route/action. Roles must come from something users cannot edit (Supabase `app_metadata`, Clerk `publicMetadata` set from the backend, a roles table).

Intentionally public endpoints (contact form, waitlist): validate input with zod, rate limit by IP, add a bot check (Cloudflare Turnstile), and cap payload size.

Python: FastAPI `user: User = Depends(get_current_user)`, Flask `@login_required`, Django REST `permission_classes = [IsAuthenticated]`.

## 5. Identity, mass assignment and IDOR

Rules: `auth/client-supplied-identity`, `auth/mass-assignment`, `auth/idor-suspect`.

```ts
// before
const { userId, title } = await req.json();
await db.todo.create({ data: { userId, title } });

// after
const user = await requireUser();
const { title } = TodoInput.parse(await req.json()); // zod strips unknown keys
await db.todo.create({ data: { userId: user.id, title } });
```

- Never accept `userId`, `ownerId`, `role`, `isAdmin`, `credits`, `price` from the client.
- Never pass the raw body to `create`/`update`. Whitelist fields with a schema.
- Scope every lookup by id to the owner: `where: { id, userId: user.id }` / `.eq('id', id).eq('user_id', user.id)`. With Supabase, using the user-scoped client lets RLS do this.

## 6. Tokens, sessions, cookies and passwords

- JWT: `jwt.verify(token, secret, { algorithms: ['HS256'] })`, never `jwt.decode` for auth, never allow `none`.
- Secrets for signing: 32+ random bytes (`openssl rand -base64 32`), from env, no fallback.
- Cookies for auth: `{ httpOnly: true, secure: true, sameSite: 'lax', path: '/' }`. Do not store tokens in `localStorage`.
- Passwords: argon2id first (`await argon2.hash(password, { type: argon2.argon2id })`, verify with `argon2.verify`), or `bcrypt.hash(password, 12)`. Better: a managed auth provider. See section 13 for the password policy and lockout.
- Random tokens: `crypto.randomUUID()` or `crypto.randomBytes(32).toString('hex')`.
- Login, signup, reset and OTP endpoints: rate limit by IP and by account.
- Auth.js `allowDangerousEmailAccountLinking`: only for providers that verify emails.

## 7. Payments and webhooks

Rules: `payments/*`.

Stripe (App Router):

```ts
import Stripe from 'stripe';
const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

export async function POST(req: Request) {
  const body = await req.text(); // raw body, not req.json()
  const signature = req.headers.get('stripe-signature');
  if (!signature) return new Response('Missing signature', { status: 400 });
  let event: Stripe.Event;
  try {
    event = stripe.webhooks.constructEvent(body, signature, process.env.STRIPE_WEBHOOK_SECRET!);
  } catch {
    return new Response('Invalid signature', { status: 400 });
  }
  if (event.type === 'checkout.session.completed') {
    // fulfil here (idempotently: store event.id and skip duplicates)
  }
  return new Response('ok');
}
```

Pages Router: `export const config = { api: { bodyParser: false } }` and read the raw buffer. Express: `app.post('/webhook', express.raw({ type: 'application/json' }), handler)` before any global `express.json()`.

Svix-based (Clerk, Resend and others):

```ts
import { Webhook } from 'svix';
const payload = await req.text();
const evt = new Webhook(process.env.WEBHOOK_SECRET!).verify(payload, {
  'svix-id': req.headers.get('svix-id')!,
  'svix-timestamp': req.headers.get('svix-timestamp')!,
  'svix-signature': req.headers.get('svix-signature')!,
});
```

Generic HMAC:

```ts
import { createHmac, timingSafeEqual } from 'node:crypto';
const expected = Buffer.from(createHmac('sha256', secret).update(raw).digest('hex'));
const given = Buffer.from(signatureHeader ?? '');
const valid = given.length === expected.length && timingSafeEqual(given, expected);
```

Prices: the client sends a plan or product id, the server maps it to a Stripe Price ID or a DB price. Fulfil orders in the verified webhook, not on the success page.

## 8. AI endpoints

Rules: `ai/*`.

```ts
import { Ratelimit } from '@upstash/ratelimit';
import { Redis } from '@upstash/redis';

const ratelimit = new Ratelimit({ redis: Redis.fromEnv(), limiter: Ratelimit.slidingWindow(20, '1 h'), prefix: 'ai' });

export async function POST(req: Request) {
  const user = await requireUser();
  const { success } = await ratelimit.limit(user.id);
  if (!success) return new Response('Too many requests', { status: 429 });
  const { message } = Input.parse(await req.json());
  const result = await openai.chat.completions.create({
    model: 'gpt-4.1-mini',            // chosen by the server
    max_tokens: 800,                  // output cap
    messages: [
      { role: 'system', content: SYSTEM_PROMPT }, // static
      { role: 'user', content: message.slice(0, 4000) },
    ],
  });
  return Response.json({ reply: result.choices[0].message.content });
}
```

Also set a hard monthly budget in the provider dashboard. Never call providers from the browser (`dangerouslyAllowBrowser`). Treat model output as untrusted: sanitize before rendering as HTML, never pass it to a shell, SQL or `eval`, and give tools only the permissions of the current user.

## 9. Injection

- SQL: parameters (`db.query('select * from t where id = $1', [id])`), tagged templates (`sql\`...\``, Prisma `$queryRaw\`...\``). Never `$queryRawUnsafe` with input. Identifiers (column names, sort order) come from an allowlist.
- NoSQL: validate types, `String(req.body.email)`, no `$where`.
- Commands: `execFile('convert', [input, output])` / `spawn` with an args array, no shell, allowlisted inputs.
- SSRF: allowlist hosts; resolve DNS and block private, loopback and link-local ranges (169.254.169.254); no redirects; timeouts.
- Paths: `path.basename()` the input, resolve, and check `resolved.startsWith(baseDir + path.sep)`.
- XSS: render as text; if HTML is required, `DOMPurify.sanitize()` (isomorphic-dompurify on the server). Markdown renderers: no raw HTML, or sanitize.
- Redirects: allow only relative paths: `next?.startsWith('/') && !next.startsWith('//') ? next : '/'`.
- Deserialization: JSON, `yaml.safe_load`; never pickle/unserialize untrusted data.

## 10. Web hardening and headers

`next.config.js`:

```js
const securityHeaders = [
  { key: 'Content-Security-Policy', value: "default-src 'self'; img-src 'self' data: https:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self' https:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'" },
  { key: 'X-Content-Type-Options', value: 'nosniff' },
  { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },
  { key: 'Permissions-Policy', value: 'camera=(), microphone=(), geolocation=()' },
  { key: 'Strict-Transport-Security', value: 'max-age=63072000; includeSubDomains; preload' },
];

module.exports = {
  poweredByHeader: false,
  productionBrowserSourceMaps: false,
  async headers() {
    return [{ source: '/(.*)', headers: securityHeaders }];
  },
};
```

Start with this CSP, check the browser console for blocked resources, then tighten (move to nonces to drop `'unsafe-inline'` for scripts). Express: `app.use(helmet())`. Vercel/Netlify: `vercel.json` `headers` / `_headers` file.

CORS: explicit origins when credentials are involved. TLS: never disable verification; pass the provider CA instead. Django: `DEBUG` from env, real `ALLOWED_HOSTS`. Image optimizer: list exact `remotePatterns` hosts. Uploads: size limits and MIME allowlists.

## 11. Dependencies

- Next.js: stay on the latest patch of a supported line (16.x Active LTS, 15.5.x Maintenance LTS) and apply the scheduled monthly security releases.
- `npm audit fix` (or the pnpm/yarn equivalent), then re-run `preflight --deps`.
- Remove nonexistent or suspicious packages; confirm names on npmjs.com (author, downloads, repository).
- Fix flaws marked "attackers are known to use this" (CISA's list) first, whatever their score.
- Wait a few days before taking a new version: `minimumReleaseAge: 4320` in `pnpm-workspace.yaml`, `min-release-age=3` in `.npmrc` (npm 11.10+), `cooldown: default-days: 7` in `dependabot.yml`.
- Install in CI with `--ignore-scripts` where the project allows it.
- Commit the lockfile, use `npm ci` in CI, avoid `*`/`latest`, pin git dependencies to a commit SHA.

## 12. Docker, compose and CI

- Dockerfile: `USER node` (or a created user), no secrets in `ENV`/`ARG`, `.dockerignore` with `.env*`.
- Compose: bind databases to `127.0.0.1:5432:5432`, passwords from an untracked `.env`.
- GitHub Actions:
  - Untrusted input goes through env vars: `env: TITLE: ${{ github.event.issue.title }}` then `"$TITLE"`.
  - `permissions: contents: read` at the top; grant more per job.
  - Pin third-party actions to a full commit SHA.
  - Never check out PR code in `pull_request_target` workflows. Split them: a `pull_request` job builds with no secrets and uploads the result, a `workflow_run` job with the token reads it as data.
  - Write to `GITHUB_ENV`, `GITHUB_PATH` and `GITHUB_OUTPUT` only values you made yourself, never text from a pull request, issue or branch name.
  - `actions/checkout` with `persist-credentials: false` in any job that uploads the workspace.
  - No shared cache (`actions/cache`, `cache: npm`) in a job that publishes. A pull request may have filled it.
  - Check bots with `github.event.pull_request.user.login`, not `github.actor`.
  - An action whose tag was hijacked before (`ci/hijacked-action`): pin the SHA of a known good release, then rotate every secret the workflow could read during the affected dates.
  - Publish with OIDC (npm and PyPI trusted publishing) and delete the long-lived token.
  - AI agents in workflows: run only for people with write access, no shell or only named commands, `contents: read`, and pass issue text as a file marked as data, never inside the prompt template.
  - Never echo secrets.

### Agent and editor files (`workspace/*`)

- `worm-file`, `auto-run-payload`, `install-script-payload`: treat as a break-in. Do not run anything. Remove the file or entry from every branch, find the commit and the account that added it, and rotate npm, GitHub, cloud and AI keys from a clean machine.
- `hidden-text`: `preflight --fix` deletes the characters. Then read `git blame` on that line and tell the user what the hidden text said.
- `agent-api-redirect`, `agent-approvals-off`, `agent-shell-allowed`, `mcp-auto-enabled`: delete the setting from the project. Whoever wants it can put it in their own user settings.
- `mcp-attack-tools`, `mcp-open-to-network`: take the server out of the shared file, bind it to `127.0.0.1`, and keep it on an isolated machine.
- `agent-hook`, `task-on-open`, `devcontainer-host-command`: keep only what the team needs, point it at a script that is reviewed like code, and add the file to `CODEOWNERS`.
- `link-to-agent-config`: replace the link with a real file.

## 13. Validation, login hardening, CSRF, reset links, uploads and logging

### Server-side validation (`web/no-input-validation`)

Validate every request body with a schema before it reaches the database. Reject with 400.

```ts
import { z } from 'zod';

const AddToCart = z.object({
  productId: z.string().uuid(),
  quantity: z.number().int().min(1).max(10), // -3 and 11 are rejected
  note: z.string().trim().max(200).optional(),
});

export async function POST(req: Request) {
  const parsed = AddToCart.safeParse(await req.json());
  if (!parsed.success) return Response.json({ error: 'Invalid input' }, { status: 400 });
  // use parsed.data only, never the raw body
}
```

Python: a pydantic model (FastAPI does this for typed parameters) or a Django form/serializer with `is_valid()`. Laravel: `$request->validate(['quantity' => 'required|integer|min:1|max:10'])`.

### Password policy and lockout (`auth/weak-password-policy`, `auth/no-login-lockout`)

- Policy on the server: `z.string().min(12).max(128)`, plus a common-password check (zxcvbn or a breached-password API). Supabase: `minimum_password_length = 12` and `password_requirements` in `supabase/config.toml`. Django: keep `AUTH_PASSWORD_VALIDATORS`.
- Lockout after 5 failed tries, per account and per IP:

```ts
import { Ratelimit } from '@upstash/ratelimit';
import { Redis } from '@upstash/redis';

const loginLimit = new Ratelimit({ redis: Redis.fromEnv(), limiter: Ratelimit.fixedWindow(5, '15 m'), prefix: 'login' });

const { success } = await loginLimit.limit(`${email.toLowerCase()}:${ip}`);
if (!success) return Response.json({ error: 'Too many attempts. Try again in 15 minutes.' }, { status: 429 });
const ok = user && (await argon2.verify(user.passwordHash, password));
if (!ok) {
  logger.warn('login.failed', { email, ip, reason: user ? 'bad_password' : 'no_user' }); // never log the password
  return Response.json({ error: 'Invalid email or password' }, { status: 401 });
}
await loginLimit.resetUsedTokens(`${email.toLowerCase()}:${ip}`);
```

Express: `express-rate-limit` on the login route; Django: django-axes; Flask: Flask-Limiter; Laravel: the `throttle:5,15` middleware.

### Security logging (`ready/auth-failures-not-logged`, `ready/no-security-logging`)

- Log failed logins, 403s on admin routes, webhook signature failures and rate-limit hits with user id, IP and reason. Never log passwords, tokens or full request bodies.
- Send logs and errors somewhere people look (Sentry, Axiom, Better Stack, Datadog) and alert on spikes, e.g. more than 5 failed logins for one account in a minute, or a burst of 401/403/429 responses.

### CSRF (`auth/csrf-missing`, `auth/csrf-exempt`)

- Next.js Server Actions already compare the Origin header; keep `serverActions.allowedOrigins` to your own domains. Route handlers that use cookie auth should check `request.headers.get('origin')` against your domain on POST/PUT/PATCH/DELETE.
- Express with cookie sessions: set the session cookie to `sameSite: 'lax'` and add tokens:

```js
const { doubleCsrf } = require('csrf-csrf');
const { doubleCsrfProtection, generateCsrfToken } = doubleCsrf({ getSecret: () => process.env.CSRF_SECRET, cookieName: '__Host-csrf', cookieOptions: { sameSite: 'lax', secure: true } });
app.use(doubleCsrfProtection); // requests without a valid token get 403
```

- Django: keep `CsrfViewMiddleware` and remove `@csrf_exempt` from views that use session auth. Flask: `CSRFProtect(app)`. Laravel: never put `*` in the CSRF exception list. Rails: keep `protect_from_forgery`.

### Reset links: 15 minutes, single use (`auth/reset-token-*`)

```ts
import crypto from 'node:crypto';

// Request: store only a hash of the token, with a 15 minute expiry.
const token = crypto.randomBytes(32).toString('base64url');
const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
await db.passwordReset.create({ data: { userId: user.id, tokenHash, expiresAt: new Date(Date.now() + 15 * 60 * 1000) } });
// email `${APP_URL}/reset?token=${token}` (APP_URL from env, never from the Host header)

// Use: look up by hash, check expiry, change the password and delete the token in one transaction.
const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
const reset = await db.passwordReset.findUnique({ where: { tokenHash } });
if (!reset || reset.expiresAt < new Date()) return Response.json({ error: 'Link expired' }, { status: 400 });
await db.$transaction([
  db.user.update({ where: { id: reset.userId }, data: { passwordHash: await argon2.hash(newPassword) } }),
  db.passwordReset.deleteMany({ where: { userId: reset.userId } }), // single use: every outstanding link dies
]);
```

Also end the user's other sessions after a reset. Managed providers (Supabase, Clerk, Auth.js email) already do this; keep their link expiry at an hour or less (`otp_expiry` in Supabase, `PASSWORD_RESET_TIMEOUT` in Django, `expire` in Laravel `config/auth.php`).

### Uploads: allowed types and size (`web/upload-*`)

```ts
const MAX = 5 * 1024 * 1024; // 5 MB
const TYPES = new Map([['image/png', 'png'], ['image/jpeg', 'jpg']]);

const file = (await req.formData()).get('file');
if (!(file instanceof File) || file.size > MAX) return Response.json({ error: 'File too large' }, { status: 413 });
const bytes = new Uint8Array(await file.arrayBuffer());
const isPng = bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47;
const isJpg = bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff;
if (!TYPES.has(file.type) || !(isPng || isJpg)) return Response.json({ error: 'Only PNG or JPG' }, { status: 415 });
const name = `${crypto.randomUUID()}.${TYPES.get(file.type)}`; // never reuse the uploaded file name
// store on object storage (or outside the web root), served with Content-Disposition: attachment for anything not an image
```

multer: `multer({ limits: { fileSize: MAX }, fileFilter: (req, f, cb) => cb(null, TYPES.has(f.mimetype)) })`. PHP: check `pathinfo($name, PATHINFO_EXTENSION)` against an allowlist and `finfo_file()`, rename the file, and store it outside the document root so a file like invoice.php can never execute. Supabase Storage: set `allowed_mime_types` and `file_size_limit` on the bucket.

### HTTPS (`web/https-not-enforced`)

- Managed hosts (Vercel, Netlify, Cloudflare) redirect to HTTPS and send HSTS for you: keep it on.
- Self-hosted: redirect HTTP to HTTPS at the proxy, then send `Strict-Transport-Security: max-age=63072000; includeSubDomains`. Express behind a proxy: `app.set('trust proxy', 1)` and `helmet()`. Django: `SECURE_SSL_REDIRECT = True`, `SECURE_HSTS_SECONDS = 63072000`, `SESSION_COOKIE_SECURE = True`, `CSRF_COOKIE_SECURE = True`. Rails: `config.force_ssl = true`.

### Debug mode and error pages (`web/debug-*`)

Errors in production return a generic message and a request id; the stack trace goes to your logs. Mount dev error pages (`errorhandler`, Werkzeug debugger, `DEBUG = True`) only in development.

### Unused packages (`deps/unused-dependency`)

Remove with `npm uninstall <name>`, then build and run the tests. If the build needs it but the app does not, move it to devDependencies. If it really is used (loaded by name from config or at runtime), accept that one finding by adding its fingerprint from the JSON report to `ignoreFindings` in `.preflightrc.json`.
