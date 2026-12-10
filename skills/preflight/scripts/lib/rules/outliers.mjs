// Peer outliers: a route that skips the check its siblings make. When nine handlers for /api/projects check
// the caller and the tenth does not, the tenth is usually a forgotten check, not a public endpoint.
import { defineRules, finding } from './registry.mjs';
import { entryPoints, isMutating, groupLabel, ADMINISH, SELF_ROUTE, isAuthArea, strongAuth } from '../surface.mjs';

defineRules([
  { id: 'auth/route-outlier', category: 'auth', severity: 'high', confidence: 'medium', title: 'Route skips the auth check its sibling routes make', why: 'The other handlers in this group check who is calling; this one does not. When every sibling is protected, the odd one out is almost always a forgotten check, and attackers look for exactly that.', fix: 'Add the same check its siblings use (the same wrapper, guard, middleware or `getUser()` call) and scope its queries to the caller. If it is public on purpose, add `// preflight-ignore auth/route-outlier -- <why it is public>`.', cwe: 'CWE-862' },
  { id: 'auth/route-role-outlier', category: 'auth', severity: 'high', confidence: 'medium', title: 'Admin route checks login but not the role its siblings check', why: 'The other handlers in this admin group check the caller\'s role or permission; this one only checks that someone is signed in. Any user who signs up can call it.', fix: 'Add the same role or permission check its siblings use (`requireAdmin()`, `@Roles(...)`, `adminProcedure`, `is_superuser`) on the server, inside this handler or its wrapper.', cwe: 'CWE-285' },
]);

const MIN_PEERS = 3;
const RATIO = 0.8;

export function checkOutliers(ctx) {
  const out = [];
  const entries = entryPoints(ctx).filter((e) => !e.file.isNonProd);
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
  return out;
}
