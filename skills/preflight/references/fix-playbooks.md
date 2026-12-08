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
- Passwords: `await bcrypt.hash(password, 12)` and `bcrypt.compare`, or argon2id. Better: a managed auth provider.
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
- Commit the lockfile, use `npm ci` in CI, avoid `*`/`latest`, pin git dependencies to a commit SHA.

## 12. Docker, compose and CI

- Dockerfile: `USER node` (or a created user), no secrets in `ENV`/`ARG`, `.dockerignore` with `.env*`.
- Compose: bind databases to `127.0.0.1:5432:5432`, passwords from an untracked `.env`.
- GitHub Actions:
  - Untrusted input goes through env vars: `env: TITLE: ${{ github.event.issue.title }}` then `"$TITLE"`.
  - `permissions: contents: read` at the top; grant more per job.
  - Pin third-party actions to a full commit SHA.
  - Never check out PR code in `pull_request_target` workflows.
  - Never echo secrets.
