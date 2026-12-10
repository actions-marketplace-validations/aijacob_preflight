# Framework defaults

What common frameworks already protect, and what they leave to you. Reviewers read this before reporting a "missing" control: if the framework provides it by default and the project has not turned it off, it is not a finding. If the project turned it off, that is the finding.

Always check the project's own configuration for the switch named here. Versions matter: these notes describe current major versions as of late 2026.

## Next.js (App Router)

- **Gives you:** React escapes text in JSX, so `{value}` is safe. Server Actions check that the `Origin` header matches the host (a CSRF defence), unless `serverActions.allowedOrigins` widens it. Server-only modules (`import 'server-only'`) fail the build if imported from client code.
- **Does not give you:** any authentication or authorization. Every route handler, Server Action and API route is public until it checks the caller. Middleware is not enough on its own (CVE-2025-29927 bypassed it), and it does not run for every path its `matcher` misses. `dangerouslySetInnerHTML`, `href={userValue}` (`javascript:` URLs) and `redirect(userValue)` are not escaped. Security headers are not set by default.
- **Turned off by:** `serverActions.allowedOrigins: ['*']`, `images.remotePatterns` with `hostname: '**'` (an open image proxy), `productionBrowserSourceMaps: true`.

## Express, Fastify, Hono, Koa

- **Gives you:** nothing security-related beyond routing. Fastify validates bodies against a schema when one is declared. Hono and Koa set no headers.
- **Does not give you:** auth, CSRF protection, security headers (use `helmet` or equivalent), body size limits beyond defaults (`express.json()` defaults to 100 kB, which is a limit; a raised `limit` is worth a look), rate limiting, or escaping in templates you build by hand.
- **Watch for:** `app.use(auth)` registered after some routes (those routes stay public), `trust proxy` misconfigured (spoofable client IPs in rate limits), `res.sendFile` and `res.download` with request paths.

## NestJS

- **Gives you:** with `ValidationPipe({ whitelist: true })` registered globally, fields a DTO does not declare are stripped. Guards declared with `APP_GUARD` run for every route.
- **Does not give you:** a guard unless you register one. `@Public()` style decorators are project conventions: check what the guard does with them. Without `whitelist`, mass assignment is possible.

## tRPC

- **Gives you:** input validation when `.input(schema)` is used.
- **Does not give you:** auth. `publicProcedure` is public. Whatever `protectedProcedure` checks is defined in the project: read its middleware.

## Supabase

- **Gives you:** Row Level Security when it is enabled on a table and its policies are correct. The anon key is meant to be public.
- **Does not give you:** RLS on tables created without it (new tables in SQL default to off), safe policies (`using (true)` allows everyone), protection from the `service_role` / `sb_secret_` key (it bypasses RLS entirely). `SECURITY DEFINER` functions run with the owner's rights. Views bypass RLS unless `security_invoker = true`. `auth.getSession()` on the server trusts the cookie without revalidating.

## Firebase

- **Gives you:** security rules are the access control, enforced by Google.
- **Does not give you:** safe rules by default in test mode (`allow read, write: if true` or a time limit that expires into openness). Rules do not filter queries; they reject them. The web API key is public by design but should be restricted.

## Django

- **Gives you:** CSRF protection for every unsafe method (the middleware is on by default), template autoescaping, a query builder that parameterizes, clickjacking protection (`XFrameOptionsMiddleware`), password hashing with PBKDF2 or Argon2, `SECURE_*` settings for HTTPS when you turn them on, and `LoginRequiredMiddleware` (5.1+) when added.
- **Does not give you:** auth on views (every view is public unless decorated, mixed in or covered by `LoginRequiredMiddleware`), object-level ownership checks, rate limiting, or HTTPS redirects (`SECURE_SSL_REDIRECT` is off by default).
- **Turned off by:** `@csrf_exempt`, `mark_safe`, `|safe`, `{% autoescape off %}`, `.raw()` and `.extra()` with string formatting, `DEBUG = True` in production, `ALLOWED_HOSTS = ['*']`.

## Django REST framework

- **Gives you:** whatever `DEFAULT_PERMISSION_CLASSES` says. The out-of-the-box default is `AllowAny`. Serializers only write declared fields.
- **Does not give you:** object ownership. `IsAuthenticated` means "anyone signed in"; a viewset's `get_queryset` must filter by the user, or `has_object_permission` must check it. `ModelViewSet` exposes create, update and delete unless restricted.

## Flask and FastAPI

- **Flask gives you:** Jinja autoescaping for `.html` templates, signed session cookies. **Not:** CSRF (use Flask-WTF), auth, `Secure`/`HttpOnly` beyond defaults (`SESSION_COOKIE_SECURE` is off).
- **FastAPI gives you:** request validation from type hints and Pydantic models, and response filtering with `response_model`. **Not:** auth unless a dependency enforces it, rate limiting, or limits on `limit: int` query parameters (add `Query(le=...)`).

## Laravel

- **Gives you:** CSRF protection for the `web` middleware group (`VerifyCsrfToken` / `PreventRequestForgery`), Blade escaping with `{{ }}`, Eloquent parameter binding, mass-assignment protection through `$fillable` / `$guarded`, bcrypt or Argon2 password hashing, signed URLs, throttling middleware, and encrypted cookies.
- **Does not give you:** auth on routes outside an `auth` middleware group, policy checks unless `authorize()` / `can` is called, or scoping of route-model binding to the owner (`/posts/{post}` loads any post unless the binding or query scopes it).
- **Turned off by:** `{!! $value !!}`, `$guarded = []`, `DB::raw` / `whereRaw` with interpolation, `APP_DEBUG=true` in production, routes added to the CSRF `except` list.

## Rails

- **Gives you:** `protect_from_forgery` (on by default in `ActionController::Base`), ERB escaping, strong parameters (`params.require(...).permit(...)`), parameterized Active Record queries, encrypted and signed cookies, `force_ssl` when enabled, default security headers.
- **Does not give you:** auth (Devise and friends add `authenticate_user!` only where you call it), authorization (Pundit/CanCanCan only check where `authorize` is called), or scoping of `Model.find(params[:id])` to the current user.
- **Turned off by:** `skip_before_action :verify_authenticity_token`, `skip_before_action :authenticate_user!`, `html_safe` and `raw`, `params.permit!`, string interpolation in `where`, `ActionController::API` without an auth callback.

## Go (net/http, gin, echo, chi, fiber)

- **Gives you:** `html/template` escapes by context; `database/sql` parameterizes with `?` / `$1` placeholders.
- **Does not give you:** anything else. No CSRF, no auth, no headers, no body size limit (`http.MaxBytesReader` is opt-in), no timeouts on the default `http.Server` (set `ReadHeaderTimeout`), no rate limiting.
- **Turned off by:** `text/template` for HTML, `template.HTML(userValue)`, `fmt.Sprintf` into SQL, `InsecureSkipVerify: true`.

## Clerk, Auth.js, Better Auth, Supabase Auth, Firebase Auth

- **Give you:** sign-in, sessions or tokens, password hashing, email verification flows, OAuth state and PKCE.
- **Do not give you:** authorization inside your app. A valid session says who the user is, never what they may touch. Roles stored in user-editable metadata (`user_metadata`, `unsafeMetadata`) can be set by the user.
