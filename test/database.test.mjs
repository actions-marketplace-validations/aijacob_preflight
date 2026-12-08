import { test } from 'node:test';
import assert from 'node:assert/strict';
import { project, scan, byRule, ids, cleanup } from './helpers.mjs';
import { splitSql } from '../skills/preflight/scripts/lib/rules/database.mjs';

const sb = (sql, extra = {}) => project({ 'supabase/config.toml': 'project_id = "t"\n', 'supabase/migrations/001_init.sql': sql, ...extra });

test('splitSql respects dollar-quoted bodies and strings', () => {
  const parts = splitSql("create function f() returns void as $$ begin perform 1; end; $$ language plpgsql; select 'a;b'; create table t(id int);");
  assert.equal(parts.length, 3);
  assert.match(parts[0].text, /^create function/);
  assert.match(parts[2].text, /^create table t/);
});

test('table without RLS is critical; enabling later (even in another migration) clears it', async () => {
  let dir = sb('create table public.profiles (id uuid primary key);');
  assert.equal(byRule(await scan(dir), 'database/rls-disabled').length, 1);
  cleanup(dir);
  dir = project({ 'supabase/config.toml': '', 'supabase/migrations/001.sql': 'create table "public"."Profiles" (id uuid);', 'supabase/migrations/002.sql': 'ALTER TABLE ONLY public."Profiles" ENABLE ROW LEVEL SECURITY;' });
  assert.equal(byRule(await scan(dir), 'database/rls-disabled').length, 0);
  cleanup(dir);
});

test('disable after enable, renames and drops are tracked', async () => {
  let dir = sb('create table a (id int);\nalter table a enable row level security;\nalter table a disable row level security;');
  assert.equal(byRule(await scan(dir), 'database/rls-disabled').length, 1);
  cleanup(dir);
  dir = sb('create table tmp_x (id int);\nalter table tmp_x rename to final_x;\nalter table final_x enable row level security;');
  assert.equal(byRule(await scan(dir), 'database/rls-disabled').length, 0);
  cleanup(dir);
  dir = sb('create table gone (id int);\ndrop table if exists gone;');
  assert.equal(byRule(await scan(dir), 'database/rls-disabled').length, 0);
  cleanup(dir);
});

test('non-public schemas and temp tables are ignored', async () => {
  const dir = sb('create table private.secrets (id int);\ncreate temporary table scratch (id int);');
  assert.equal(byRule(await scan(dir), 'database/rls-disabled').length, 0);
  cleanup(dir);
});

test('policies with RLS but no effective RLS enable are explained', async () => {
  const dir = sb('create table posts (id int, user_id uuid);\ncreate policy "own" on posts for select using (auth.uid() = user_id);');
  const f = byRule(await scan(dir), 'database/rls-disabled')[0];
  assert.match(f.message, /policies do nothing/);
  cleanup(dir);
});

test('policy analysis: true / missing auth / logged-in only / user_metadata / owner scoped', async () => {
  const dir = sb(`
create table orders (id int, user_id uuid);
alter table orders enable row level security;
create policy "p1" on orders for insert with check (true);
create policy "p2" on orders for update to authenticated using (status = 'open');
create policy "p3" on orders for delete to authenticated using ((select auth.uid()) is not null);
create policy "p4" on orders for update using ((auth.jwt() -> 'user_metadata' ->> 'role') = 'admin');
create policy "p5" on orders for update to authenticated using ((select auth.uid()) = user_id) with check ((select auth.uid()) = user_id);
create policy "p6" on orders for select using (true);
create policy "p7" on orders for update using (private.is_member(team_id));
create policy "p8" on orders as restrictive for all using (true);
`);
  const res = await scan(dir);
  const names = (id) => byRule(res, id).map((f) => f.message.match(/"(p\d)"/)[1]).sort();
  assert.deepEqual(names('database/policy-allows-anyone'), ['p1', 'p2']);
  // Insert-only on a table that sounds private: anyone can create orders, but not read or change them.
  assert.equal(byRule(res, 'database/policy-allows-anyone').find((f) => f.message.includes('"p1"')).severity, 'high');
  assert.equal(byRule(res, 'database/policy-allows-anyone').find((f) => f.message.includes('"p2"')).severity, 'high');
  assert.deepEqual(names('database/policy-any-authenticated'), ['p3']);
  assert.deepEqual(names('database/policy-user-metadata'), ['p4']);
  assert.deepEqual(names('database/policy-public-read'), ['p6']);
  assert.equal(byRule(res, 'database/policy-public-read')[0].severity, 'high'); // "orders" looks private
  cleanup(dir);
});

test('storage: public buckets and anonymous uploads', async () => {
  const dir = sb(`
insert into storage.buckets (id, name, public) values ('avatars', 'avatars', true);
insert into storage.buckets (id, name, public) values ('marketing', 'marketing', true);
insert into storage.buckets (id, name, public) values ('user_documents', 'user_documents', true);
create policy "upload" on storage.objects for insert to authenticated with check (bucket_id = 'avatars');
create policy "own upload" on storage.objects for insert to authenticated with check (bucket_id = 'docs' and (storage.foldername(name))[1] = auth.uid()::text);
`);
  const res = await scan(dir);
  const buckets = byRule(res, 'database/public-bucket');
  assert.equal(buckets.length, 3);
  assert.equal(buckets.find((b) => /avatars/.test(b.message)).severity, 'low'); // public avatars are normal
  assert.equal(buckets.find((b) => /marketing/.test(b.message)).severity, 'medium');
  assert.equal(buckets.find((b) => /user_documents/.test(b.message)).severity, 'high');
  assert.equal(byRule(res, 'database/policy-allows-anyone').length, 1);
  cleanup(dir);
});

test('security definer functions and views', async () => {
  const dir = sb(`
create or replace function public.safe() returns void language plpgsql security definer set search_path = '' as $$ begin if auth.uid() is null then raise exception 'no'; end if; update public.t set x = 1; end; $$;
create function public.unsafe(uid uuid) returns void language plpgsql security definer as $$ begin delete from public.t where id = uid; end; $$;
create function public.on_signup() returns trigger language plpgsql security definer set search_path = '' as $$ begin insert into public.profiles(id) values (new.id); return new; end; $$;
create view public.v1 as select 1;
create view public.v2 with (security_invoker = true) as select 1;
create view public.v3 as select 1;
alter view public.v3 set (security_invoker = true);
`);
  const res = await scan(dir);
  assert.deepEqual(byRule(res, 'database/security-definer-function').map((f) => f.message.match(/`(\w+)`/)[1]), ['unsafe']);
  assert.deepEqual(byRule(res, 'database/definer-rpc-writes').map((f) => f.message.match(/public\.(\w+)/)[1]), ['unsafe']);
  assert.deepEqual(byRule(res, 'database/security-definer-view').map((f) => f.message.match(/`(\w+)`/)[1]), ['v1']);
  cleanup(dir);
});

test('plain Postgres projects without Supabase are not held to RLS', async () => {
  const dir = project({ 'db/schema.sql': 'create table users (id int);', 'package.json': '{"dependencies":{"pg":"^8.0.0"}}' });
  assert.equal(byRule(await scan(dir), 'database/rls-disabled').length, 0);
  cleanup(dir);
});

test('firebase rules: open, test mode, any-auth, owner-scoped, RTDB', async () => {
  const dir = project({
    'firestore.rules': `rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /public/{id} { allow read; }
    match /posts/{id} { allow read, write: if true; }
    match /tmp/{id} { allow read, write: if request.time < timestamp.date(2099, 1, 1); }
    match /notes/{id} { allow write: if request.auth != null; }
    // allow read, write: if true;
    match /users/{userId} { allow read, write: if request.auth != null && request.auth.uid == userId; }
  }
}`,
    'database.rules.json': JSON.stringify({ rules: { '.read': true, '.write': 'auth != null' } }),
  });
  const res = await scan(dir);
  const open = byRule(res, 'database/firebase-open-rules');
  assert.equal(open.filter((f) => f.file === 'firestore.rules').length, 2);
  assert.equal(open.find((f) => /posts|read, write/.test(f.message) && f.file === 'firestore.rules' && f.severity === 'critical') != null, true);
  assert.equal(byRule(res, 'database/firebase-test-mode').length, 1);
  assert.equal(byRule(res, 'database/firebase-any-authenticated').filter((f) => f.file === 'firestore.rules').length, 1);
  assert.ok(open.some((f) => f.file === 'database.rules.json'));
  assert.ok(byRule(res, 'database/firebase-any-authenticated').some((f) => f.file === 'database.rules.json'));
  cleanup(dir);
});

test('ids helper sanity', async () => {
  const dir = sb('create table x (id int); alter table x enable row level security;');
  assert.ok(!ids(await scan(dir)).has('database/rls-disabled'));
  cleanup(dir);
});
