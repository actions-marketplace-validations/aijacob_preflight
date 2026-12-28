# Verify playbook

How to prove each fix works, item by item. A fix counts as **verified** only when one of these tests passed after the change. A clean re-scan alone is not enough for items marked "runtime" below: the scanner sees code patterns, the test sees behaviour.

Run runtime tests against the app on **localhost or a staging copy the user owns**. Never hammer, brute-force or upload test files to a production site, and never to a site the user does not own. Start the app the way the project does (`npm run dev`, `docker compose up`, `python manage.py runserver`) and set:

```bash
BASE=http://localhost:3000        # the local app
COOKIE='session=<a real test-user session cookie>'   # copy from the browser dev tools after logging in as a test user
```

If the app cannot be started in this environment, say so in the report and mark those items "fixed, not runtime-verified" instead of "verified".

## 0. Every time

```bash
node <skill-dir>/scripts/preflight.mjs . --compare /tmp/preflight-before.json --json /tmp/preflight-after.json
npm test --if-present && npm run build --if-present   # or the project's own test, typecheck and build commands
```

The re-scan lists what is fixed, still open and new. The project's tests and build prove the fixes did not break the app. A fix that breaks the build is not done.

## The 27 checks

**1. Authentication** (runtime)  
Call each protected endpoint with no cookie: `curl -s -o /dev/null -w '%{http_code}\n' -X POST $BASE/api/<route>` returns 401 (or 403/redirect). With a test user's cookie it works. Sign up with password `123` is rejected.

**2. Hide API keys** (runtime + scan)  
Build, then search the client output: `grep -rEl 'sk_live_|sk-proj-|sk-ant-|service_role|sb_secret_' .next/static dist build 2>/dev/null` prints nothing. After deploy: `preflight probe <url>`.

**3. Lock the database** (runtime)  
Supabase: `curl "$SUPABASE_URL/rest/v1/<table>?select=*" -H "apikey: $ANON_KEY"` returns `[]` or 401, never rows. Logged in as user A, request user B's record by id: 404/403. Firebase: the Rules Playground denies unauthenticated reads.

**4. Enforce HTTPS** (runtime, deployed site)  
`curl -sI http://<domain>` returns 301/308 to `https://`. `curl -sI https://<domain> | grep -i strict-transport-security` shows a max-age of at least 15552000.

**5. Hash passwords** (runtime)  
Create a test user and look at the stored value: it starts with `$argon2id$` (or `$2b$12$`), never the plain password.

**6. Server-side validation** (runtime)  
Send bad values directly to the API, bypassing the form: `curl -X POST $BASE/api/cart -H 'content-type: application/json' -H "cookie: $COOKIE" -d '{"productId":"<id>","quantity":-3}'` returns 400. Same for `11`, a string, a 10,000-character name and an extra `"role":"admin"` field (ignored).

**7. Block XSS** (runtime)  
Save `<img src=x onerror=alert(1)>` as a comment, name or title, then view it: it shows as text, no alert. `curl -sI $BASE | grep -i content-security-policy` is present.

**8. Log suspicious activity** (runtime)  
Fail a login 6 times quickly. The server log (or Sentry/Axiom) shows 6 `login.failed` entries with account and IP, no passwords. If alerting is configured, it fires.

**9. Lock admin routes** (runtime)  
Logged in as a normal test user: `/admin` redirects or returns 403, and every `/api/admin/*` call returns 403. Logged out: same.

**10. Parameterized queries** (runtime + scan)  
Search or filter with `' OR '1'='1` and `"; DROP TABLE x; --`: no extra rows, no SQL error, no 500. Code review: no string-built SQL left (re-scan shows `injection/sql` fixed).

**11. Env variables** (scan)  
`git ls-files | grep -E '(^|/)\.env'` lists only `.env.example`. `grep -rn 'NEXT_PUBLIC_|VITE_|EXPO_PUBLIC_' .env* ` shows no secret names. The app still starts with the env vars set on the server only.

**12. Rate limiting** (runtime)  
Hit one endpoint 130 times: `for i in $(seq 130); do curl -s -o /dev/null -w '%{http_code}\n' -X POST $BASE/api/<route>; done | sort | uniq -c` shows 429s after the limit. Six wrong passwords for one account lock it (429) for the lockout window.

**13. Restrict CORS** (runtime)  
`curl -sI -X OPTIONS $BASE/api/<route> -H 'Origin: https://evil.example' -H 'Access-Control-Request-Method: POST' | grep -i access-control-allow-origin` returns nothing (or only your domain).

**14. Security headers** (runtime)  
`curl -sI $BASE` shows `content-security-policy` (with `frame-ancestors`), `x-content-type-options: nosniff`, `referrer-policy`, and on the deployed site `strict-transport-security`. `preflight probe <url>` passes the header checks.

**15. Secure cookies** (runtime)  
Log in and read the response: `curl -si -X POST $BASE/api/login ... | grep -i set-cookie` shows `HttpOnly; Secure; SameSite=Lax` on the session cookie (`Secure` may be absent on plain-http localhost only if the code sets it by environment).

**16. CSRF protection** (runtime)  
Replay a state-changing request with the session cookie but without the CSRF token (or with `Origin: https://evil.example`): it returns 403. With the token from the page it works.

**17. Expiring reset links** (runtime)  
Request a reset. Use the link: it works once. Use it again: rejected. Request another, wait past the expiry (or set the stored expiry in the past in the test DB): rejected.

**18. Upload limits** (runtime)  
Upload a 6 MB image: 413/400. Rename a text file to `invoice.php` (or a `.html`/`.svg` with a script) and upload it: 415/400. A small PNG/JPG works and is stored under a generated name.

**19. Verify prices** (runtime)  
Start checkout and change the price or amount in the request body (dev tools or curl): the Stripe session / order still uses the server price. Negative quantities are rejected.

**20. Debug mode off** (runtime)  
Trigger an error in a production build (`npm run build && npm start`, `DEBUG=False`): the response is a generic message, no stack trace. `curl -s -o /dev/null -w '%{http_code}' $BASE/_next/static/chunks/<file>.js.map` (or `/assets/*.map`) returns 404.

**21. Update dependencies** (scan)  
`npm audit --omit=dev` (or `pnpm audit --prod`, `yarn npm audit`) reports 0 high/critical. `preflight --deps --verify-deps` shows no `deps/*` findings above low.

**22. Remove unused packages** (scan + build)  
After `npm uninstall`, `npm run build` and the tests still pass. The re-scan shows `deps/unused-dependency` fixed.

**23. Exposed files** (runtime)  
`for p in /.env /.env.local /.git/config /backup.sql /db.sqlite /app.js.map; do curl -s -o /dev/null -w "$p %{http_code}\n" $BASE$p; done` returns 404 for each. After deploy: `preflight probe <url> --owner`.

**24. Scan Git history** (scan)  
`preflight --history` reports no `git/secret-in-history`, or every hit is a key that has been rotated (item 25).

**25. Revoke leaked keys** (user confirms)  
For each leaked key: the provider dashboard shows it revoked, and a request with the old key fails (e.g. `curl https://api.openai.com/v1/models -H "Authorization: Bearer <old key>"` returns 401). The app works with the new key from env. Only the user can do this: ask, then record their answer.

**26. Full security review** (review)  
No open `ci/*` or `workspace/*` finding at high or critical. Every item in `fort-knox-review.md` is marked verified (with file and line) or explicitly accepted by the user.

**27. Test + report** (report)  
Step 0 above passed, every runtime test that could run has a result, and the report lists Fixed, Open and Verified.

## Recording results

Keep one line per item while you work, and copy it into the report:

```
 6  Server-side validation   FIXED + VERIFIED   zod schema on /api/cart; quantity -3 -> 400, 11 -> 400, 3 -> 200
12  Rate limiting            FIXED, NOT RUNTIME-VERIFIED   upstash limiter on /api/login; app needs Redis to start locally
25  Revoke leaked keys       OPEN (user)   OpenAI key leaked in git history; user must revoke it at platform.openai.com
```
