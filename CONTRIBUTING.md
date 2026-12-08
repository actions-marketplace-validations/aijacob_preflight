# Contributing to preflight

Thanks for helping make AI-built apps safer. The bar for every change: **catch real problems without crying wolf.** A noisy scanner gets ignored.

## Setup

```bash
git clone https://github.com/aijacob/preflight
cd preflight
npm test
```

No dependencies to install. Node 18.17+.

## Adding a rule

1. Pick the area file in `skills/preflight/scripts/lib/rules/` (secrets, exposure, database, auth, payments, ai, injection, web, deps, infra, git, ready).
2. Register it in that file's `defineRules([...])` with:
   - `id`: `area/short-kebab-name` (stable forever; people suppress by id)
   - `severity`: what happens if it is real (critical = exploitable today with no special access)
   - `confidence`: how often a match is real (`high` only if you would bet on it)
   - `title`, `why` (one or two plain sentences an indie founder understands), `fix` (concrete, copy-pasteable)
   - `cwe` when one fits
3. Emit findings with `finding(ruleId, { file, index | line, message })`. Messages should name the exact thing (`/api/todos`, table `profiles`) and never contain a raw secret: use `mask()`.
4. Add tests in `test/`: at least one true positive **and** the closest false positive you can think of. Fake secrets must be assembled at runtime (see `test/helpers.mjs`) so the repo never contains secret-shaped strings.
5. Run `npm test`, `npm run selfscan` and `npm run docs`.
6. If the rule touches common frameworks, run it against a few real open-source apps and include the before/after noise in your PR description.

## Updating vulnerability data

The offline Next.js advisory table lives in `rules/deps.mjs` (`nextAdvisories`, `ADVISORY_SNAPSHOT`). Link the official advisory in your PR and bump `ADVISORY_SNAPSHOT`.

## Style

- Zero runtime dependencies. Node built-ins only.
- No em dashes in user-facing text.
- Keep messages short, specific and calm. Say what an attacker could do, not that the user did something stupid.

## Reporting a vulnerability in preflight itself

See [SECURITY.md](SECURITY.md).
