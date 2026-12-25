// Database access control: Supabase (Postgres RLS) and Firebase Security Rules.
import { defineRules, finding, matches } from './registry.mjs';
import { view } from '../context.mjs';

defineRules([
  {
    id: 'database/rls-disabled',
    category: 'database',
    severity: 'critical',
    title: 'Supabase table without Row Level Security',
    why: 'Tables in the public schema are served by the Supabase REST API. Without RLS, anyone holding your public anon key (it is in your frontend) can read, edit and delete every row.',
    fix: 'Add `alter table public.<name> enable row level security;` in a new migration, then write policies that compare rows to `(select auth.uid())`. A table with RLS and no policies is closed to the client, which is a safe default.',
    cwe: 'CWE-284',
  },
  {
    id: 'database/policy-allows-anyone',
    category: 'database',
    severity: 'critical',
    title: 'RLS policy lets anyone write',
    why: 'This policy allows INSERT/UPDATE/DELETE without checking who the user is (`true`, or no reference to auth.uid()). RLS is on, but it protects nothing.',
    fix: 'Scope the policy to the owner, e.g. `using ((select auth.uid()) = user_id) with check ((select auth.uid()) = user_id)`, and restrict it `to authenticated`.',
    cwe: 'CWE-284',
  },
  {
    id: 'database/policy-any-authenticated',
    category: 'database',
    severity: 'high',
    title: 'RLS policy lets any signed-in user modify every row',
    why: 'The policy only checks that someone is logged in (`auth.role() = \'authenticated\'` / `auth.uid() is not null`). Sign-up is usually open, so any stranger can create an account and change other users\' data.',
    fix: 'Compare the row owner to the caller: `using ((select auth.uid()) = user_id)`.',
    cwe: 'CWE-639',
  },
  {
    id: 'database/policy-public-read',
    category: 'database',
    severity: 'low',
    title: 'RLS policy makes rows public',
    why: 'This SELECT policy returns rows to anyone without checking the user. Fine for public content (blog posts, products), a data leak for anything personal.',
    fix: 'If the table holds personal data, scope reads to the owner: `using ((select auth.uid()) = user_id)`.',
    cwe: 'CWE-200',
  },
  {
    id: 'database/policy-user-metadata',
    category: 'database',
    severity: 'high',
    title: 'RLS policy trusts user_metadata',
    why: '`user_metadata` (raw_user_meta_data) can be edited by the user themselves via `supabase.auth.updateUser()`. A policy that grants access based on it (e.g. a role) can be bypassed by anyone.',
    fix: 'Store roles in `app_metadata` (only the service role can write it) or in a separate table protected by RLS.',
    cwe: 'CWE-639',
  },
  {
    id: 'database/security-definer-view',
    category: 'database',
    severity: 'high',
    title: 'View bypasses Row Level Security',
    why: 'Postgres views run with the privileges of their owner by default, so a view in the public schema exposes the underlying rows through the API regardless of RLS.',
    fix: 'Create it `with (security_invoker = true)` (Postgres 15+), or move it to a schema that is not exposed to the API.',
    cwe: 'CWE-284',
  },
  {
    id: 'database/security-definer-function',
    category: 'database',
    severity: 'medium',
    title: 'SECURITY DEFINER function without a fixed search_path',
    why: 'A SECURITY DEFINER function runs with its owner\'s privileges. Without `set search_path`, callers can shadow the objects it uses. Functions in the public schema are also callable through the API (RPC).',
    fix: 'Add `set search_path = \'\'` and fully qualify every object (`public.table`). Revoke EXECUTE from anon/public if clients should not call it.',
    cwe: 'CWE-426',
  },
  {
    id: 'database/definer-rpc-writes',
    category: 'database',
    severity: 'high',
    title: 'SECURITY DEFINER RPC writes data without checking the caller',
    why: 'This function bypasses RLS, modifies data, is callable through the Supabase API as an RPC, and never looks at auth.uid().',
    fix: 'Check the caller inside the function (`if auth.uid() is null then raise exception ...`) or make it `security invoker`, and `revoke execute on function ... from anon, public`.',
    confidence: 'medium',
    cwe: 'CWE-284',
  },
  {
    id: 'database/public-bucket',
    category: 'database',
    severity: 'medium',
    title: 'Public storage bucket',
    why: 'Files in a public bucket are readable by anyone with the URL. Fine for marketing assets, a leak for user uploads (IDs, invoices, private photos).',
    fix: 'Keep user uploads in a private bucket and serve them with `createSignedUrl()` after checking access.',
    confidence: 'medium',
    cwe: 'CWE-200',
  },
  {
    id: 'database/firebase-open-rules',
    category: 'database',
    severity: 'critical',
    title: 'Firebase rules allow open access',
    why: 'These Security Rules let anyone on the internet read or write the data with nothing but your public Firebase config.',
    fix: 'Require auth and ownership: `allow read, write: if request.auth != null && request.auth.uid == userId;` under `match /users/{userId}`. Test with the Firebase emulator.',
    cwe: 'CWE-284',
  },
  {
    id: 'database/firebase-test-mode',
    category: 'database',
    severity: 'critical',
    title: 'Firebase rules still in test mode',
    why: 'Test-mode rules (`request.time < timestamp.date(...)`) allow anyone to read and write everything until the date passes, then break your app.',
    fix: 'Replace them with per-collection rules that check `request.auth.uid`.',
    cwe: 'CWE-284',
  },
  {
    id: 'database/firebase-any-authenticated',
    category: 'database',
    severity: 'high',
    title: 'Firebase rules only check that a user is signed in',
    why: '`if request.auth != null` lets any account (and sign-up is usually open) access every document the rule matches, including other users\' data.',
    fix: 'Compare the signed-in user to the document owner: `request.auth.uid == userId` or `== resource.data.ownerId`.',
    cwe: 'CWE-639',
  },
]);

const SENSITIVE_TABLE = /(user|profile|account|order|payment|message|customer|subscription|invoice|email|address|note|chat|transaction|secret|token|key|session|log|lead|contact|billing|card|ssn|patient|health|document|file|upload|private|employee|salary|member)/i;
const AUTH_REF = /auth\.(?:uid|jwt|role|email)\s*\(|current_user|session_user|current_setting\(\s*'request\.jwt/i;
const AUTH_REF_G = new RegExp(AUTH_REF.source, 'gi');
const ONLY_LOGGED_IN = /^\(*\s*(?:\(\s*select\s+)?auth\.role\(\)\s*\)?\s*=\s*'authenticated'\s*\)*$|^\(*\s*(?:\(\s*select\s+)?auth\.uid\(\)\s*\)?\s+is\s+not\s+null\s*\)*$/i;

/** Split SQL into statements, respecting quotes and dollar-quoted bodies. */
export function splitSql(sql) {
  const stmts = [];
  let start = 0;
  let i = 0;
  const n = sql.length;
  while (i < n) {
    const c = sql[i];
    if (c === "'") {
      i++;
      while (i < n) {
        if (sql[i] === "'" && sql[i + 1] === "'") i += 2;
        else if (sql[i] === "'") break;
        else i++;
      }
      i++;
      continue;
    }
    if (c === '"') {
      i = sql.indexOf('"', i + 1);
      if (i === -1) break;
      i++;
      continue;
    }
    if (c === '$') {
      const m = sql.slice(i).match(/^\$([A-Za-z_][A-Za-z0-9_]*)?\$/);
      if (m) {
        const tag = m[0];
        const end = sql.indexOf(tag, i + tag.length);
        i = end === -1 ? n : end + tag.length;
        continue;
      }
    }
    if (c === ';') {
      stmts.push({ text: sql.slice(start, i), index: start });
      start = i + 1;
    }
    i++;
  }
  if (sql.slice(start).trim()) stmts.push({ text: sql.slice(start), index: start });
  return stmts.map((s) => {
    const lead = s.text.match(/^\s*/)[0].length;
    return { text: s.text.slice(lead), index: s.index + lead };
  });
}

function normName(raw) {
  const parts = raw.replace(/"/g, '').toLowerCase().split('.');
  return parts.length === 1 ? { schema: 'public', name: parts[0] } : { schema: parts[0], name: parts[1] };
}

function balanced(text, openIdx) {
  let depth = 0;
  for (let i = openIdx; i < text.length; i++) {
    if (text[i] === '(') depth++;
    else if (text[i] === ')') {
      depth--;
      if (depth === 0) return text.slice(openIdx + 1, i);
    }
  }
  return text.slice(openIdx + 1);
}

function clause(text, keywordRe) {
  const m = text.match(keywordRe);
  if (!m) return null;
  const open = text.indexOf('(', m.index + m[0].length - 1);
  return open === -1 ? null : balanced(text, open).trim();
}

function isTrue(expr) {
  return expr != null && /^\(*\s*true\s*\)*$/i.test(expr.trim());
}

function stripDollarBodies(text) {
  return text.replace(/\$([A-Za-z_][A-Za-z0-9_]*)?\$[\s\S]*?\$\1\$/g, ' ');
}

export function checkDatabase(ctx) {
  const out = [];
  const sqlFiles = ctx.files.filter((f) => f.lang === 'sql' && !f.isTest).sort((a, b) => a.path.localeCompare(b.path));
  const anyAuthUid = sqlFiles.some((f) => /auth\.uid\(\)/.test(view(f)?.code || ''));
  if (sqlFiles.length && (ctx.has.supabase || anyAuthUid)) checkSupabaseSql(ctx, sqlFiles, out);
  // Example apps, seeds and local dev data ship nowhere: still worth knowing, never a launch blocker.
  for (const fnd of out) {
    const file = ctx.fileMap.get(fnd.file);
    if (file?.isNonProd && fnd.severity !== 'low' && fnd.severity !== 'info') {
      fnd.severity = 'low';
      fnd.message += ' (In example or development code: fix it if this code is copied into a real project.)';
    }
  }
  checkFirebase(ctx, out);
  return out;
}

function checkSupabaseSql(ctx, sqlFiles, out) {
  const tables = new Map(); // key schema.name -> { rls, file, index, policies: [] }
  const views = new Map();
  const key = (t) => `${t.schema}.${t.name}`;

  for (const f of sqlFiles) {
    const v = view(f);
    if (!v) continue;
    for (const st of splitSql(v.code)) {
      const s = st.text;
      const low = s.toLowerCase();
      let m;
      if ((m = low.match(/^create\s+(?:(?:global\s+|local\s+)?(?:temporary|temp)\s+|unlogged\s+)?table\s+(?:if\s+not\s+exists\s+)?([\w."]+)/))) {
        if (/^create\s+(?:(?:global\s+|local\s+)?(?:temporary|temp))/.test(low)) continue;
        const t = normName(m[1]);
        if (!tables.has(key(t))) tables.set(key(t), { ...t, rls: false, file: f, index: st.index, policies: [] });
        continue;
      }
      if ((m = low.match(/^alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?([\w."]+)\s+rename\s+to\s+([\w"]+)/))) {
        const from = normName(m[1]);
        const to = { schema: from.schema, name: m[2].replace(/"/g, '') };
        if (tables.has(key(from))) {
          const t = tables.get(key(from));
          tables.delete(key(from));
          tables.set(key(to), { ...t, ...to });
        }
        continue;
      }
      if ((m = low.match(/^alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?([\w."]+)[\s\S]*?\b(enable|disable)\s+row\s+level\s+security/))) {
        const t = normName(m[1]);
        const entry = tables.get(key(t)) || { ...t, rls: false, file: f, index: st.index, policies: [], external: true };
        entry.rls = m[2] === 'enable';
        entry.rlsFile = f;
        entry.rlsIndex = st.index;
        tables.set(key(t), entry);
        continue;
      }
      if ((m = low.match(/^drop\s+table\s+(?:if\s+exists\s+)?([\w.",\s]+?)(?:\s+cascade|\s+restrict)?\s*$/))) {
        for (const name of m[1].split(',')) tables.delete(key(normName(name.trim())));
        continue;
      }
      if ((m = s.match(/^create\s+policy\s+("[^"]+"|[\w-]+)\s+on\s+([\w."]+)([\s\S]*)$/i))) {
        const t = normName(m[2]);
        const rest = m[3];
        const cmd = (rest.match(/\bfor\s+(all|select|insert|update|delete)\b/i)?.[1] || 'all').toLowerCase();
        const rolesM = rest.match(/\bto\s+([\w\s,"]+?)(?=\s+using\b|\s+with\s+check\b|\s*$)/i);
        const roles = rolesM ? rolesM[1].toLowerCase().split(',').map((r) => r.trim().replace(/"/g, '')) : ['public'];
        const restrictive = /\bas\s+restrictive\b/i.test(rest);
        const using = clause(rest, /\busing\s*\(/i);
        const check = clause(rest, /\bwith\s+check\s*\(/i);
        const policy = { name: m[1].replace(/"/g, ''), cmd, roles, using, check, restrictive, file: f, index: st.index };
        const entry = tables.get(key(t)) || { ...t, rls: t.schema === 'storage', file: f, index: st.index, policies: [], external: true };
        entry.policies.push(policy);
        tables.set(key(t), entry);
        continue;
      }
      if ((m = low.match(/^create\s+(?:or\s+replace\s+)?(materialized\s+)?view\s+(?:if\s+not\s+exists\s+)?([\w."]+)/))) {
        const t = normName(m[2]);
        const header = low.split(/\bas\b/)[0];
        const invoker = /security_invoker\s*=\s*(true|on|1|'true'|'on')/.test(header);
        views.set(key(t), { ...t, invoker, materialized: !!m[1], file: f, index: st.index });
        continue;
      }
      if ((m = low.match(/^alter\s+view\s+(?:if\s+exists\s+)?([\w."]+)\s+set\s*\(\s*security_invoker\s*=\s*(true|on|1)/))) {
        const t = normName(m[1]);
        if (views.has(key(t))) views.get(key(t)).invoker = true;
        continue;
      }
      if ((m = low.match(/^create\s+(?:or\s+replace\s+)?function\s+([\w."]+)/))) {
        const t = normName(m[1]);
        if (t.schema !== 'public') continue;
        const outer = stripDollarBodies(low);
        if (!/\bsecurity\s+definer\b/.test(outer)) continue;
        const body = low;
        const writes = /\b(insert\s+into|update\s+[\w."]+\s+set|delete\s+from)\b/.test(body);
        const checksCaller = AUTH_REF.test(body);
        const trigger = /returns\s+"?trigger"?/.test(outer);
        const revoked = sqlFiles.some((g) => new RegExp(`revoke\\s+(?:all|execute)[^;]{0,200}?function\\s+(?:"?public"?\\.)?"?${t.name}"?\\b[^;]{0,200}?from\\s+[^;]{0,80}\\banon\\b`, 'i').test(view(g)?.code || ''));
        const insertOnly = writes && !/\b(update\s+[\w."]+\s+set|delete\s+from)\b/.test(body) && !/insert\s+into\s+"?auth"?\./.test(body);
        if (!/\bset\s+search_path\b/.test(outer)) {
          out.push(finding('database/security-definer-function', { file: f, index: st.index, message: `Function \`${t.name}\` is SECURITY DEFINER without \`set search_path\`.`, matchKey: `fn:${t.name}` }));
        }
        if (writes && !checksCaller && !trigger && !revoked) {
          out.push(finding('database/definer-rpc-writes', {
            file: f,
            index: st.index,
            severity: insertOnly ? 'medium' : undefined,
            message: insertOnly
              ? `\`public.${t.name}()\` runs as its owner and inserts rows without checking auth.uid(). Anyone with your anon key can call it via \`supabase.rpc('${t.name}')\`. Fine for a public form; add rate limiting, and revoke EXECUTE from anon if only signed-in users should submit.`
              : `\`public.${t.name}()\` runs as its owner, writes data, and never checks auth.uid(). Anyone with your anon key can call it via \`supabase.rpc('${t.name}')\`.`,
            matchKey: `rpc:${t.name}`,
          }));
        }
        continue;
      }
      if (/^insert\s+into\s+storage\.buckets/.test(low)) {
        const cols = (low.match(/storage\.buckets\s*\(([^)]*)\)/) || [])[1];
        const vals = (low.match(/values\s*\(([^)]*)\)/) || [])[1];
        if (cols && vals) {
          const c = cols.split(',').map((x) => x.trim());
          const vv = vals.split(',').map((x) => x.trim());
          const pub = c.indexOf('public');
          if (pub !== -1 && /^true$/.test(vv[pub] || '')) {
            const id = (vv[c.indexOf('id')] || vv[0] || '').replace(/'/g, '');
            // Avatars and logos are public on purpose; everything else in a public bucket is readable by URL.
            const avatarLike = /avatar|profile[_-]?(?:image|pic|photo|picture)s?|logo|banner|cover|thumbnail|public|asset|static/i.test(id);
            const userFiles = SENSITIVE_TABLE.test(id) && !avatarLike;
            out.push(finding('database/public-bucket', { file: f, index: st.index, message: avatarLike ? `Storage bucket \`${id}\` is public, which is normal for images like this. Keep private uploads in a separate, private bucket.` : `Storage bucket \`${id}\` is public.${userFiles ? ' Its name suggests user files.' : ''}`, severity: avatarLike ? 'low' : userFiles ? 'high' : 'medium', matchKey: `bucket:${id}` }));
          }
        }
      }
    }
  }

  for (const t of tables.values()) {
    const fq = `${t.schema}.${t.name}`;
    if (t.schema === 'public' && !t.rls && !t.external) {
      const hasPolicies = t.policies.length > 0;
      out.push(finding('database/rls-disabled', {
        file: t.file,
        index: t.index,
        message: hasPolicies
          ? `Table \`${t.name}\` has ${t.policies.length} RLS polic${t.policies.length === 1 ? 'y' : 'ies'} but RLS is never enabled, so the policies do nothing and the table is wide open.`
          : `Table \`${t.name}\` is in the public schema without Row Level Security. Anyone with your anon key can read and modify every row.`,
        matchKey: `rls:${fq}`,
      }));
    }
    if (t.schema !== 'public' && t.schema !== 'storage') continue;
    for (const p of t.policies) {
      if (p.restrictive) continue;
      const expr = [p.using, p.check].filter((x) => x != null).join(' and ');
      if (!expr) continue;
      const anonymous = p.roles.some((r) => ['public', 'anon'].includes(r));
      const sensitive = SENSITIVE_TABLE.test(t.name) || t.schema === 'storage';
      if (/user_metadata|raw_user_meta_data/i.test(expr)) {
        out.push(finding('database/policy-user-metadata', { file: p.file, index: p.index, message: `Policy "${p.name}" on \`${fq}\` grants access based on user_metadata, which every user can edit for themselves.`, matchKey: `meta:${fq}:${p.name}` }));
        continue;
      }
      const always = isTrue(p.using ?? 'false') || isTrue(p.check ?? 'false');
      const refsAuth = AUTH_REF.test(expr);
      const customFn = /\b(?!auth\.|coalesce|lower|upper|now|length|trim|array_length|exists|in\b|any|not|cast)[a-z_][\w]*(?:\.[a-z_][\w]*)?\s*\(/i.test(expr.replace(AUTH_REF_G, ''));
      const clauses = [p.using, p.check].filter((x) => x != null);
      const onlyLoggedIn = clauses.length > 0 && clauses.every((c) => ONLY_LOGGED_IN.test(c.trim()));
      const write = p.cmd !== 'select';
      const label = `Policy "${p.name}" (${p.cmd.toUpperCase()} on \`${fq}\`, to ${p.roles.join(', ')})`;
      if (write) {
        if (always || (!refsAuth && !customFn)) {
          // INSERT-only: callers can add rows but not read, change or delete anyone else's. Fine for public
          // forms (feedback, contact, sign-up lists); a spam and storage-abuse risk, not a data breach.
          const insertOnly = p.cmd === 'insert';
          out.push(finding('database/policy-allows-anyone', {
            file: p.file,
            index: p.index,
            severity: insertOnly ? (/order|payment|invoice|transaction|subscription|user|profile|account|member|role|admin|credit|balance|wallet/i.test(t.name) ? (anonymous ? 'high' : 'medium') : anonymous ? 'medium' : 'low') : anonymous ? 'critical' : 'high',
            confidence: always ? 'high' : 'medium',
            message: insertOnly
              ? `${label} lets ${anonymous ? 'anyone, logged in or not,' : 'any signed-in user'} ${t.schema === 'storage' ? 'upload files' : 'insert rows'} without checking who they are. They cannot read or change existing ${t.schema === 'storage' ? 'files' : 'rows'} through this policy. Fine for a public form; add rate limiting or a captcha, and if rows have an owner column, check \`(select auth.uid()) = user_id\` so nobody can create rows as someone else.`
              : `${label} ${always ? 'is `true`' : 'never checks the user'}: ${anonymous ? 'anyone, logged in or not,' : 'any signed-in user'} can ${p.cmd === 'all' ? 'read and write' : p.cmd} ${t.schema === 'storage' ? 'files' : 'any row'}.`,
            matchKey: `pol:${fq}:${p.name}`,
          }));
        } else if (onlyLoggedIn) {
          out.push(finding('database/policy-any-authenticated', { file: p.file, index: p.index, message: `${label} only checks that someone is logged in, so any user can ${p.cmd} other users' rows.`, matchKey: `pol:${fq}:${p.name}` }));
        }
      } else if (always || (!refsAuth && !customFn) || onlyLoggedIn) {
        const who = anonymous && !onlyLoggedIn ? 'anyone' : 'any signed-in user';
        // `using (sharing <> 'private')` or `using (published)` is a deliberate public-share filter, not "every row".
        const filtered = !always && !onlyLoggedIn && p.using && p.using.trim().length > 0;
        if (filtered) {
          const cond = p.using.trim().replace(/\s+/g, ' ');
          out.push(finding('database/policy-public-read', {
            file: p.file,
            index: p.index,
            severity: sensitive ? 'medium' : 'low',
            confidence: 'low',
            message: `${label} lets ${who} read every row where \`${cond.length > 80 ? cond.slice(0, 77) + '...' : cond}\`. Make sure that condition only ever matches rows meant to be public${sensitive ? ` (\`${t.name}\` sounds like it holds private data)` : ''}.`,
            matchKey: `pol:${fq}:${p.name}`,
          }));
        } else {
          const sev = sensitive ? (anonymous && !onlyLoggedIn ? 'high' : 'medium') : 'low';
          out.push(finding('database/policy-public-read', {
            file: p.file,
            index: p.index,
            severity: sev,
            message: `${label} returns every row to ${who}${sensitive ? `, and \`${t.name}\` sounds like it holds private data` : ''}.`,
            matchKey: `pol:${fq}:${p.name}`,
          }));
        }
      }
    }
  }

  for (const vw of views.values()) {
    if (vw.schema !== 'public' || vw.invoker) continue;
    out.push(finding('database/security-definer-view', {
      file: vw.file,
      index: vw.index,
      message: `${vw.materialized ? 'Materialized view' : 'View'} \`${vw.name}\` in the public schema ${vw.materialized ? 'is exposed through the API and materialized views never apply RLS' : 'runs with its owner\'s privileges, so it ignores RLS on the tables it reads'}.`,
      matchKey: `view:${vw.name}`,
    }));
  }
}

function checkFirebase(ctx, out) {
  for (const f of ctx.files) {
    if (f.isTest) continue;
    if (f.base === 'database.rules.json' || (f.lang === 'json' && /rules/i.test(f.base) && /"rules"\s*:/.test(view(f)?.raw || '') && /"\.(read|write)"/.test(view(f)?.raw || ''))) {
      checkRtdb(f, out);
      continue;
    }
    if (f.lang !== 'rules') continue;
    const v = view(f);
    if (!v) continue;
    const code = v.code;
    if (!/service\s+(cloud\.firestore|firebase\.storage)|rules_version/.test(code)) continue;
    const kind = /firebase\.storage/.test(code) ? 'Storage' : 'Firestore';
    for (const m of matches(code, /allow\s+([a-z,\s]+?)\s*(?::\s*if\s+([^;]+?)\s*)?;/g)) {
      const ops = m[1].split(',').map((x) => x.trim()).filter(Boolean);
      const cond = (m[2] || '').trim();
      const writes = ops.some((o) => ['write', 'create', 'update', 'delete'].includes(o));
      const createOnly = ops.every((o) => o === 'create');
      const matchPath = [...code.slice(0, m.index).matchAll(/match\s+(\/[^\s{]*(?:\{[^}]*\}[^\s{]*)*)\s*\{/g)].pop()?.[1] || '';
      const everything = /\{\w+=\*\*\}/.test(matchPath) && !/\/[a-zA-Z]/.test(matchPath.replace(/\/databases\/\{[^}]+\}\/documents|\/b\/\{[^}]+\}\/o/g, ''));
      const sensitive = everything || SENSITIVE_TABLE.test(matchPath);
      const where = matchPath ? ` at \`${matchPath}\`` : '';
      if (!cond || /^true$/.test(cond)) {
        out.push(finding('database/firebase-open-rules', {
          file: f,
          index: m.index,
          severity: writes ? 'critical' : sensitive ? 'high' : 'medium',
          message: `${kind} rule \`allow ${ops.join(', ')}${cond ? ': if true' : ''}\`${where} lets anyone on the internet ${writes ? 'read and overwrite' : 'read'} the matched data.${!writes && !sensitive ? ' Fine for public content; a breach for anything personal.' : ''}`,
        }));
        continue;
      }
      const tm = cond.match(/request\.time\s*<\s*timestamp\.date\(\s*(\d{4})\s*,\s*(\d{1,2})\s*,\s*(\d{1,2})\s*\)/);
      if (tm) {
        const until = new Date(Date.UTC(+tm[1], +tm[2] - 1, +tm[3]));
        const expired = until < new Date();
        out.push(finding('database/firebase-test-mode', {
          file: f,
          index: m.index,
          message: `${kind} is in test mode: open to everyone until ${until.toISOString().slice(0, 10)}${expired ? ' (already expired, so the app is probably broken or someone extended it)' : ''}.`,
        }));
        continue;
      }
      if (/^request\.auth\s*!=\s*null$|^request\.auth\.uid\s*!=\s*null$/.test(cond)) {
        out.push(finding('database/firebase-any-authenticated', {
          file: f,
          index: m.index,
          severity: writes && !createOnly ? 'high' : 'medium',
          message: createOnly
            ? `${kind} rule \`allow create: if ${cond}\`${where} lets any signed-in account create documents with any content, including someone else's user id. Validate fields, e.g. \`request.resource.data.userId == request.auth.uid\`.`
            : `${kind} rule \`allow ${ops.join(', ')}: if ${cond}\`${where} lets any signed-in account ${writes ? 'modify' : 'read'} every matched document, including other users' data.`,
        }));
      }
    }
  }
}

function checkRtdb(f, out) {
  const v = view(f);
  if (!v) return;
  let json;
  try {
    json = JSON.parse(v.raw.replace(/^[^\S\r\n]*\/\/.*$/gm, ''));
  } catch {
    return;
  }
  const walk = (node, depth, path) => {
    if (!node || typeof node !== 'object') return;
    for (const [k, val] of Object.entries(node)) {
      if (k === '.read' || k === '.write') {
        const s = String(val).trim();
        const lineIdx = v.raw.indexOf(`"${k}"`);
        if (s === 'true') {
          out.push(finding('database/firebase-open-rules', {
            file: f,
            index: lineIdx >= 0 ? lineIdx : 0,
            severity: k === '.write' || depth <= 1 ? 'critical' : 'high',
            message: `Realtime Database \`${k}: true\` at \`/${path.join('/')}\` opens it to everyone.`,
            matchKey: `${path.join('/')}${k}`,
          }));
        } else if (/^auth\s*!=\s*null$/.test(s) && depth <= 1) {
          out.push(finding('database/firebase-any-authenticated', {
            file: f,
            index: lineIdx >= 0 ? lineIdx : 0,
            severity: k === '.write' ? 'high' : 'medium',
            message: `Realtime Database \`${k}: "auth != null"\` at the root lets any signed-in user ${k === '.write' ? 'overwrite' : 'read'} the whole database.`,
            matchKey: `${path.join('/')}${k}`,
          }));
        }
      } else walk(val, depth + 1, [...path, k]);
    }
  };
  walk(json.rules || json, 0, []);
}
