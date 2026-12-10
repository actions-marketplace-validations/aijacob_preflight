// Peer outliers: a route that skips the check its siblings make. When nine handlers for /api/projects check
// the caller and the tenth does not, the tenth is usually a forgotten check, not a public endpoint.
import { defineRules, finding } from './registry.mjs';
import { view } from '../context.mjs';
import { entryPoints, isMutating, groupLabel, ADMINISH, SELF_ROUTE, isAuthArea, strongAuth } from '../surface.mjs';

defineRules([
  { id: 'auth/route-outlier', category: 'auth', severity: 'high', confidence: 'medium', title: 'Route skips the auth check its sibling routes make', why: 'The other handlers in this group check who is calling; this one does not. When every sibling is protected, the odd one out is almost always a forgotten check, and attackers look for exactly that.', fix: 'Add the same check its siblings use (the same wrapper, guard, middleware or `getUser()` call) and scope its queries to the caller. If it is public on purpose, add `// preflight-ignore auth/route-outlier -- <why it is public>`.', cwe: 'CWE-862' },
  { id: 'auth/route-role-outlier', category: 'auth', severity: 'high', confidence: 'medium', title: 'Admin route checks login but not the role its siblings check', why: 'The other handlers in this admin group check the caller\'s role or permission; this one only checks that someone is signed in. Any user who signs up can call it.', fix: 'Add the same role or permission check its siblings use (`requireAdmin()`, `@Roles(...)`, `adminProcedure`, `is_superuser`) on the server, inside this handler or its wrapper.', cwe: 'CWE-285' },
  { id: 'auth/public-form-no-bot-check', category: 'auth', severity: 'low', confidence: 'low', title: 'Public forms with no bot check', why: 'Sign-up, contact and waitlist endpoints are open to anyone, and nothing in the project checks for bots (no CAPTCHA, Turnstile, hCaptcha, BotID or similar). Scripts can create fake accounts, flood your inbox and spend your email credits.', fix: 'Add a bot check to public forms (Cloudflare Turnstile, hCaptcha, reCAPTCHA, Vercel BotID, Arcjet) and verify the token on the server before doing any work. Keep rate limiting by IP as well.', cwe: 'CWE-799' },
  { id: 'ready/admin-actions-not-logged', category: 'ready', severity: 'low', confidence: 'low', title: 'Admin actions are not logged', why: 'Admin endpoints change data, but the project keeps no audit log. If an admin account is stolen or misused, there is no record of who changed what and when.', fix: 'Write an audit log entry for every admin action (who, what, which record, when, from which IP) to a table admins cannot edit, e.g. an `audit_log` table, Laravel activitylog, django-simple-history or PaperTrail.', cwe: 'CWE-778' },
]);

const MIN_PEERS = 3;
const FORM_WORDS = /(?:^|[\/._-])(?:sign-?up|register|registration|contact|waitlist|wait-list|newsletter|subscribe|feedback|join|request-demo|demo-request|support-request|enquiry|inquiry|lead|leads)(?:[\/._-]|$)/i;
const BOT_CHECK = /turnstile|recaptcha|hcaptcha|captcha|botid|arcjet|friendly-?captcha|altcha|honeypot|bot-?protection|isBot\s*\(/i;
const AUDIT = /audit|activity_?log|activityLog|admin_?log|adminLog|logAction|log_action|LogEntry|paper_?trail|PaperTrail|\baudited\b|laravel-activitylog|simple_history|auditlog|eventLog|security_?event|changelog_entry|recordAction/i;

function projectHas(ctx, re, key) {
  ctx._projectHas ??= new Map();
  if (ctx._projectHas.has(key)) return ctx._projectHas.get(key);
  const deps = [...ctx.deps.keys(), ...ctx.python].some((d) => re.test(d));
  const code = deps || ctx.files.some((f) => !f.isBuilt && !f.isNonProd && ['js', 'py', 'php', 'sql', 'toml', 'text', 'json', 'yaml'].includes(f.lang) && f.size < 400_000 && !f.isLockfile && re.test(view(f)?.code || ''));
  ctx._projectHas.set(key, code);
  return code;
}

function projectChecks(ctx, entries, out) {
  // Public forms without any bot check anywhere in the project. One finding, at the first such form.
  const forms = entries.filter((e) => !e.auth && !e.webhook && e.method !== 'GET' && FORM_WORDS.test(e.path));
  const managedSignup = ['@clerk/nextjs', '@clerk/clerk-react', '@clerk/express', '@auth0/nextjs-auth0', '@kinde-oss/kinde-auth-nextjs', '@workos-inc/authkit-nextjs'].some((d) => ctx.deps.has(d));
  const supabaseCaptcha = ctx.files.some((f) => /(^|\/)supabase\/config\.toml$/.test(f.path) && /\[auth\.captcha\][^[]*enabled\s*=\s*true/.test(view(f)?.code || ''));
  const relevant = forms.filter((e) => !(managedSignup && /sign-?up|register/i.test(e.path)));
  if (relevant.length && !supabaseCaptcha && !projectHas(ctx, BOT_CHECK, 'bot')) {
    const e = relevant[0];
    out.push(finding('auth/public-form-no-bot-check', {
      file: e.file,
      line: e.line,
      message: `\`${e.method} ${e.path}\`${relevant.length > 1 ? ` and ${relevant.length - 1} other public form endpoint${relevant.length > 2 ? 's' : ''}` : ''} accept${relevant.length > 1 ? '' : 's'} submissions from anyone, and the project has no CAPTCHA or bot check.`,
      matchKey: 'botcheck',
    }));
  }
  // Admin writes without an audit trail anywhere in the project.
  const adminWrites = entries.filter((e) => e.writes && e.method !== "GET" && (ADMINISH.test(e.path) || ADMINISH.test(e.file.path)) && e.auth);
  if (adminWrites.length && !projectHas(ctx, AUDIT, 'audit')) {
    const e = adminWrites[0];
    out.push(finding('ready/admin-actions-not-logged', {
      file: e.file,
      line: e.line,
      message: `${adminWrites.length} admin endpoint${adminWrites.length > 1 ? 's change' : ' changes'} data (for example \`${e.method} ${e.path}\`), and the project keeps no audit log of admin actions.`,
      matchKey: 'adminaudit',
    }));
  }
}
const RATIO = 0.8;

export function checkOutliers(ctx) {
  const out = [];
  // Handlers whose protection lives outside what we can read (an external base class) are left out entirely.
  const entries = entryPoints(ctx).filter((e) => !e.file.isNonProd && !e.authUnknown);
  const groups = new Map();
  for (const e of entries) {
    const k = `${e.group}\0${isMutating(e) ? 'w' : 'r'}`;
    if (!groups.has(k)) groups.set(k, []);
    groups.get(k).push(e);
  }
  const reported = new Set();
  const report = (e, peers, ruleId, scope) => {
    const key = `${ruleId}\0${e.file.path}\0${e.method}\0${e.path}`;
    if (reported.has(key)) return;
    reported.add(key);
    const authed = peers.filter((p) => (ruleId === 'auth/route-outlier' ? strongAuth(p) : p.role));
    const via = [...new Set(authed.map((p) => p.authVia).filter((x) => x && x !== 'none' && x !== 'handler'))].slice(0, 2);
    const examples = [...new Set(authed.map((p) => `${p.method} ${p.path}`))].slice(0, 2).map((x) => `\`${x}\``).join(', ');
    const what = ruleId === 'auth/route-outlier' ? 'check who is calling' : 'check the caller\'s role or permission';
    out.push(finding(ruleId, {
      file: e.file,
      line: e.line,
      severity: ruleId === 'auth/route-outlier' && !isMutating(e) ? 'medium' : undefined,
      confidence: ruleId === 'auth/route-outlier' && !isMutating(e) ? 'low' : undefined,
      message: `\`${e.method} ${e.path}\` ${ruleId === 'auth/route-outlier' ? 'has no auth check' : 'checks login but not the role'}, but ${authed.length} of its ${peers.length} sibling ${isMutating(e) ? 'write' : 'read'} handlers in ${scope} ${what} (for example ${examples}${via.length ? `, via ${via.join(' / ')}` : ''}).`,
      matchKey: `${ruleId}:${e.method}:${e.path}`,
      evidence: { group: e.group, peers: peers.length, protectedPeers: authed.length, supersedes: ruleId === 'auth/route-outlier' ? ['auth/public-endpoint'] : [] },
    }));
  };

  for (const [k, list] of groups) {
    for (const e of list) {
      const peers = list.filter((p) => p !== e && !p.publicByDesign && !p.webhook && !p.devOnly);
      if (peers.length < MIN_PEERS) continue;
      const scope = groupLabel(e);
      // Missing auth. Reads are judged more strictly: public read endpoints next to private ones are common by design.
      if (!e.auth && !e.publicByDesign && !e.devOnly && !e.capability && !e.rate && !isAuthArea(e)) {
        const authedPeers = peers.filter(strongAuth).length;
        if (isMutating(e)) {
          if (authedPeers >= MIN_PEERS && authedPeers / peers.length >= RATIO) report(e, peers, 'auth/route-outlier', scope);
        } else if (e.reads && e.kind !== 'trpc-procedure' && !/[[{:<](?:\w*(?:uid|slug|token|hash|code|key|share)\w*)/i.test(e.path)) {
          if (authedPeers >= 4 && authedPeers === peers.length) report(e, peers, 'auth/route-outlier', scope);
        }
      }
      // Missing role in an admin group.
      if (e.auth && !e.role && (ADMINISH.test(e.path) || ADMINISH.test(e.file.path)) && !SELF_ROUTE.test(e.path)) {
        const signedIn = peers.filter((p) => p.auth && !SELF_ROUTE.test(p.path));
        const rolePeers = signedIn.filter((p) => p.role).length;
        if (signedIn.length >= MIN_PEERS && rolePeers >= MIN_PEERS && rolePeers / signedIn.length >= RATIO && (isMutating(e) || e.reads)) report(e, signedIn, 'auth/route-role-outlier', scope);
      }
    }
    void k;
  }
  projectChecks(ctx, entryPoints(ctx).filter((e) => !e.file.isNonProd), out);
  return out;
}
