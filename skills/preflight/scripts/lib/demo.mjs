// Builds throwaway demo projects for `preflight demo` and the test suite.
// Fake credentials are generated at runtime so no secret-shaped string ever
// lives in this repository (keeps GitHub push protection and scanners quiet).
import { mkdirSync, writeFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';

const B62 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
export function rand(n, alphabet = B62) {
  const bytes = randomBytes(n);
  let s = '';
  for (let i = 0; i < n; i++) s += alphabet[bytes[i] % alphabet.length];
  return s;
}
const b64url = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');

/** Fake, well-formed credentials. None of them work anywhere. */
export function fakeSecrets() {
  const j = (...p) => p.join('');
  return {
    stripeLive: j('sk', '_', 'live', '_', '51', rand(96)),
    stripeWebhook: j('wh', 'sec', '_', rand(32)),
    openai: j('sk', '-', 'proj', '-', rand(64, B62 + '_-'), 'T3Bl', 'bkFJ', rand(20)),
    anthropic: j('sk', '-', 'ant', '-', 'api03', '-', rand(93, B62 + '_-'), 'AA'),
    github: j('gh', 'p_', rand(36)),
    awsId: j('AK', 'IA', rand(16, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567')),
    awsSecret: rand(40, B62 + '/+'),
    sendgrid: j('SG', '.', rand(22), '.', rand(43)),
    serviceRole: [b64url({ alg: 'HS256', typ: 'JWT' }), b64url({ iss: 'supabase', ref: 'demo' + rand(16).toLowerCase(), role: 'service_role', iat: 1700000000, exp: 2000000000 }), rand(43, B62 + '_-')].join('.'),
    anonKey: [b64url({ alg: 'HS256', typ: 'JWT' }), b64url({ iss: 'supabase', ref: 'demo', role: 'anon', iat: 1700000000, exp: 2000000000 }), rand(43, B62 + '_-')].join('.'),
    dbPassword: rand(24),
    privateKeyBody: rand(64 * 12, B62 + '+/'),
  };
}

function write(root, files) {
  for (const [p, content] of Object.entries(files)) {
    const abs = join(root, p);
    mkdirSync(dirname(abs), { recursive: true });
    writeFileSync(abs, content.replace(/^\n/, ''));
  }
}

function git(root, ...args) {
  execFileSync('git', ['-C', root, ...args], { stdio: 'ignore' });
}

export function initRepo(root) {
  git(root, 'init', '-q');
  git(root, 'config', 'user.email', 'demo@example.invalid');
  git(root, 'config', 'user.name', 'preflight demo');
  git(root, 'config', 'commit.gpgsign', 'false');
}

export function commitAll(root, msg = 'init', exclude = []) {
  git(root, 'add', '-A', '--', '.', ...exclude.map((e) => `:(exclude)${e}`));
  git(root, 'commit', '-q', '-m', msg, '--no-verify');
}

/** A deliberately broken vibe-coded app: Next.js + Supabase + Stripe + OpenAI. */
export function writeVulnerableApp(root, { withGit = true } = {}) {
  const s = fakeSecrets();
  const pk = ['-----BEGIN', ' PRIVATE KEY-----'].join('');
  write(root, {
    'package.json': JSON.stringify({ name: 'vibe-app', private: true, scripts: { dev: 'next dev' }, dependencies: { next: '15.1.2', react: '19.0.0', 'react-dom': '19.0.0', '@supabase/supabase-js': '^2.45.0', stripe: '^17.0.0', openai: '^4.70.0', expresss: '^1.0.0', 'left-padder': '*' } }, null, 2),
    'package-lock.json': JSON.stringify({ name: 'vibe-app', lockfileVersion: 3, packages: { '': { name: 'vibe-app' }, 'node_modules/next': { version: '15.1.2' }, 'node_modules/react': { version: '19.0.0' } } }, null, 2),
    '.gitignore': 'node_modules\n.next\n',
    '.env': `STRIPE_SECRET_KEY=${s.stripeLive}\nDATABASE_URL=postgresql://postgres.demo:${s.dbPassword}@aws-0-eu-central-1.pooler.supabase.com:6543/postgres\n`,
    '.env.local': `NEXT_PUBLIC_SUPABASE_URL=https://demo.supabase.co\nNEXT_PUBLIC_SUPABASE_ANON_KEY=${s.anonKey}\nNEXT_PUBLIC_OPENAI_API_KEY=${s.openai}\nSUPABASE_SERVICE_ROLE_KEY=${s.serviceRole}\nJWT_SECRET=secret\n`,
    'next.config.js': `module.exports = {\n  productionBrowserSourceMaps: true,\n  images: { remotePatterns: [{ protocol: 'https', hostname: '**' }] },\n  typescript: { ignoreBuildErrors: true },\n};\n`,
    'src/lib/stripe.ts': `import Stripe from 'stripe';\n\nexport const stripe = new Stripe('${s.stripeLive}');\n`,
    'src/lib/supabase-admin.ts': `import { createClient } from '@supabase/supabase-js';\n\nexport const supabaseAdmin = createClient(\n  process.env.NEXT_PUBLIC_SUPABASE_URL!,\n  process.env.SUPABASE_SERVICE_ROLE_KEY!,\n);\n`,
    'src/lib/auth.ts': `import jwt from 'jsonwebtoken';\n\nconst SECRET = process.env.JWT_SECRET || 'dev-secret-change-me';\n\nexport function readUser(token: string) {\n  return jwt.decode(token) as { id: string; role: string };\n}\n\nexport function makeResetToken() {\n  return Math.random().toString(36).slice(2); // reset token\n}\n`,
    'src/components/AdminPanel.tsx': `'use client';\nimport { useSearchParams } from 'next/navigation';\nimport { supabaseAdmin } from '@/lib/supabase-admin';\n\nexport function AdminPanel() {\n  const searchParams = useSearchParams();\n  localStorage.setItem('access_token', 'x');\n  return <div dangerouslySetInnerHTML={{ __html: searchParams.get('note') ?? '' }} />;\n}\n`,
    'src/app/api/todos/route.ts': `import { supabaseAdmin } from '@/lib/supabase-admin';\n\nexport async function POST(req: Request) {\n  const { title, userId } = await req.json();\n  const { data } = await supabaseAdmin.from('todos').insert({ title, user_id: userId });\n  return Response.json(data);\n}\n`,
    'src/app/api/profile/route.ts': `import { prisma } from '@/lib/db';\n\nexport async function PATCH(req: Request) {\n  const body = await req.json();\n  const user = await prisma.user.update({ where: { id: body.id }, data: body });\n  return Response.json(user);\n}\n`,
    'src/app/api/chat/route.ts': `import OpenAI from 'openai';\n\nconst openai = new OpenAI();\n\nexport async function POST(req: Request) {\n  const body = await req.json();\n  const completion = await openai.chat.completions.create({\n    model: body.model,\n    messages: [\n      { role: 'system', content: \`You are a helpful assistant for \${body.company}\` },\n      { role: 'user', content: body.message },\n    ],\n  });\n  return Response.json(completion);\n}\n`,
    'src/app/api/webhooks/stripe/route.ts': `import { stripe } from '@/lib/stripe';\nimport { supabaseAdmin } from '@/lib/supabase-admin';\n\nexport async function POST(req: Request) {\n  const event = await req.json();\n  if (event.type === 'checkout.session.completed') {\n    await supabaseAdmin.from('profiles').update({ is_pro: true }).eq('id', event.data.object.client_reference_id);\n  }\n  return new Response('ok');\n}\n`,
    'src/app/api/checkout/route.ts': `import { stripe } from '@/lib/stripe';\n\nexport async function POST(req: Request) {\n  const body = await req.json();\n  const session = await stripe.checkout.sessions.create({\n    mode: 'payment',\n    line_items: [{ price_data: { currency: 'usd', product_data: { name: 'Pro' }, unit_amount: body.amount }, quantity: 1 }],\n    success_url: 'http://localhost:3000/success',\n  });\n  return Response.json({ url: session.url });\n}\n`,
    'src/app/api/files/route.ts': `import { readFile } from 'node:fs/promises';\nimport path from 'node:path';\n\nexport async function GET(req: Request) {\n  const { searchParams } = new URL(req.url);\n  const name = searchParams.get('name');\n  const data = await readFile(path.join(process.cwd(), 'uploads', name!));\n  return new Response(data);\n}\n`,
    'src/app/api/search/route.ts': `import { db } from '@/lib/db';\n\nexport async function GET(req: Request) {\n  const q = new URL(req.url).searchParams.get('q');\n  const rows = await db.query(\`SELECT * FROM products WHERE name LIKE '%\${q}%'\`);\n  return Response.json(rows);\n}\n`,
    'src/app/api/debug/route.ts': `export async function GET() {\n  return Response.json({ env: process.env });\n}\n`,
    'src/app/admin/page.tsx': `import { supabaseAdmin } from '@/lib/supabase-admin';\n\nexport default async function AdminPage() {\n  const { data: users } = await supabaseAdmin.from('profiles').select('*');\n  return <pre>{JSON.stringify(users, null, 2)}</pre>;\n}\n`,
    'src/app/login/redirect.ts': `import { redirect } from 'next/navigation';\n\nexport function afterLogin(searchParams: URLSearchParams) {\n  const next = searchParams.get('next');\n  redirect(next!);\n}\n`,
    'supabase/config.toml': 'project_id = "demo"\n',
    'supabase/migrations/20250101000000_init.sql': `create table public.profiles (\n  id uuid primary key references auth.users,\n  email text,\n  is_pro boolean default false\n);\n\ncreate table public.orders (\n  id bigint generated always as identity primary key,\n  user_id uuid references auth.users,\n  total numeric\n);\nalter table public.orders enable row level security;\ncreate policy "anyone can do anything" on public.orders for all using (true) with check (true);\n\ncreate table public.notes (id bigint primary key, user_id uuid, body text);\nalter table public.notes enable row level security;\ncreate policy "logged in users" on public.notes for update to authenticated using (auth.role() = 'authenticated');\n\ncreate function public.grant_pro(uid uuid) returns void language plpgsql security definer as $$\nbegin\n  update public.profiles set is_pro = true where id = uid;\nend;\n$$;\n`,
    'firestore.rules': `rules_version = '2';\nservice cloud.firestore {\n  match /databases/{database}/documents {\n    match /{document=**} {\n      allow read, write: if request.time < timestamp.date(2025, 1, 1);\n    }\n  }\n}\n`,
    'scripts/deploy-key.pem': `${pk}\n${s.privateKeyBody.match(/.{1,64}/g).join('\n')}\n-----END PRIVATE KEY-----\n`,
    'Dockerfile': `FROM node:20\nWORKDIR /app\nENV OPENAI_API_KEY=${s.openai}\nCOPY . .\nRUN npm ci && npm run build\nCMD ["npm", "start"]\n`,
    'docker-compose.yml': `services:\n  db:\n    image: postgres:16\n    environment:\n      POSTGRES_PASSWORD: postgres\n    ports:\n      - "5432:5432"\n`,
    '.github/workflows/triage.yml': `name: triage\non:\n  issues:\n    types: [opened]\njobs:\n  label:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: some-org/labeler@v2\n      - run: echo "New issue: \${{ github.event.issue.title }}"\n`,
  });
  if (withGit) {
    initRepo(root);
    commitAll(root, 'initial commit', ['.env.local']);
  }
  return s;
}

/** A well-built app that should come out clean (false-positive control). */
export function writeCleanApp(root, { withGit = true } = {}) {
  write(root, {
    'package.json': JSON.stringify({ name: 'clean-app', private: true, dependencies: { next: '^16.5.0', react: '^19.2.3', 'react-dom': '^19.2.3', '@supabase/ssr': '^0.8.0', '@supabase/supabase-js': '^2.80.0', stripe: '^19.0.0', openai: '^6.0.0', '@upstash/ratelimit': '^2.0.0', zod: '^4.1.0', 'isomorphic-dompurify': '^2.30.0', '@sentry/nextjs': '^10.0.0' } }, null, 2),
    'package-lock.json': JSON.stringify({ name: 'clean-app', lockfileVersion: 3, packages: { '': { name: 'clean-app' }, 'node_modules/next': { version: '16.5.0' }, 'node_modules/sharp': { version: '0.35.5' } } }, null, 2),
    '.gitignore': 'node_modules\n.next\n.env\n.env.*\n!.env.example\n',
    '.env.example': 'NEXT_PUBLIC_SUPABASE_URL=\nNEXT_PUBLIC_SUPABASE_ANON_KEY=\nSUPABASE_SECRET_KEY=\nSTRIPE_SECRET_KEY=\nSTRIPE_WEBHOOK_SECRET=\nOPENAI_API_KEY=\nUPSTASH_REDIS_REST_URL=\nUPSTASH_REDIS_REST_TOKEN=\n',
    'next.config.ts': `const csp = "default-src 'self'; frame-ancestors 'none'";\n\nexport default {\n  async headers() {\n    return [{ source: '/(.*)', headers: [\n      { key: 'Content-Security-Policy', value: csp },\n      { key: 'X-Content-Type-Options', value: 'nosniff' },\n    ] }];\n  },\n};\n`,
    'src/lib/supabase/server.ts': `import 'server-only';\nimport { createServerClient } from '@supabase/ssr';\nimport { cookies } from 'next/headers';\n\nexport async function createClient() {\n  const store = await cookies();\n  return createServerClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!, {\n    cookies: { getAll: () => store.getAll(), setAll: (list) => list.forEach(({ name, value, options }) => store.set(name, value, options)) },\n  });\n}\n`,
    'src/instrumentation.ts': `import * as Sentry from '@sentry/nextjs';\n\nexport function register() {\n  Sentry.init({ dsn: process.env.SENTRY_DSN, tracesSampleRate: 0.1 });\n}\n\nexport const onRequestError = Sentry.captureRequestError;\n`,
    'src/lib/ratelimit.ts': `import 'server-only';\nimport { Ratelimit } from '@upstash/ratelimit';\nimport { Redis } from '@upstash/redis';\n\nexport const ratelimit = new Ratelimit({ redis: Redis.fromEnv(), limiter: Ratelimit.slidingWindow(10, '1 m') });\n`,
    'src/app/api/todos/route.ts': `import { z } from 'zod';\nimport { createClient } from '@/lib/supabase/server';\n\nconst Todo = z.object({ title: z.string().min(1).max(200) });\n\nexport async function POST(req: Request) {\n  const supabase = await createClient();\n  const { data: { user } } = await supabase.auth.getUser();\n  if (!user) return new Response('Unauthorized', { status: 401 });\n  const input = Todo.parse(await req.json());\n  const { data, error } = await supabase.from('todos').insert({ title: input.title, user_id: user.id }).select().single();\n  if (error) return new Response('Could not save', { status: 400 });\n  return Response.json(data);\n}\n`,
    'src/app/api/chat/route.ts': `import OpenAI from 'openai';\nimport { createClient } from '@/lib/supabase/server';\nimport { ratelimit } from '@/lib/ratelimit';\n\nconst openai = new OpenAI();\n\nexport async function POST(req: Request) {\n  const supabase = await createClient();\n  const { data: { user } } = await supabase.auth.getUser();\n  if (!user) return new Response('Unauthorized', { status: 401 });\n  const { success } = await ratelimit.limit(user.id);\n  if (!success) return new Response('Too many requests', { status: 429 });\n  const { message } = await req.json();\n  const completion = await openai.chat.completions.create({\n    model: 'gpt-4.1-mini',\n    max_tokens: 500,\n    messages: [\n      { role: 'system', content: 'You are a helpful assistant.' },\n      { role: 'user', content: String(message).slice(0, 4000) },\n    ],\n  });\n  return Response.json({ reply: completion.choices[0].message.content });\n}\n`,
    'src/app/api/webhooks/stripe/route.ts': `import Stripe from 'stripe';\n\nconst stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);\n\nexport async function POST(req: Request) {\n  const raw = await req.text();\n  let event: Stripe.Event;\n  try {\n    event = stripe.webhooks.constructEvent(raw, req.headers.get('stripe-signature')!, process.env.STRIPE_WEBHOOK_SECRET!);\n  } catch {\n    return new Response('Bad signature', { status: 400 });\n  }\n  if (event.type === 'checkout.session.completed') {\n    // fulfil the order here\n  }\n  return new Response('ok');\n}\n`,
    'src/app/api/checkout/route.ts': `import Stripe from 'stripe';\nimport { createClient } from '@/lib/supabase/server';\n\nconst stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);\nconst PRICES: Record<string, string> = { pro: 'price_pro_monthly' };\n\nexport async function POST(req: Request) {\n  const supabase = await createClient();\n  const { data: { user } } = await supabase.auth.getUser();\n  if (!user) return new Response('Unauthorized', { status: 401 });\n  const { plan } = await req.json();\n  const price = PRICES[plan];\n  if (!price) return new Response('Unknown plan', { status: 400 });\n  const session = await stripe.checkout.sessions.create({ mode: 'subscription', line_items: [{ price, quantity: 1 }], client_reference_id: user.id, success_url: \`\${process.env.NEXT_PUBLIC_APP_URL}/success\` });\n  return Response.json({ url: session.url });\n}\n`,
    'src/app/admin/layout.tsx': `import { redirect } from 'next/navigation';\nimport { createClient } from '@/lib/supabase/server';\n\nexport default async function AdminLayout({ children }: { children: React.ReactNode }) {\n  const supabase = await createClient();\n  const { data: { user } } = await supabase.auth.getUser();\n  if (!user || user.app_metadata?.role !== 'admin') redirect('/');\n  return <>{children}</>;\n}\n`,
    'src/app/admin/page.tsx': `export default function AdminPage() {\n  return <h1>Admin</h1>;\n}\n`,
    'src/components/Post.tsx': `'use client';\nimport DOMPurify from 'isomorphic-dompurify';\n\nexport function Post({ html }: { html: string }) {\n  return <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />;\n}\n`,
    'supabase/config.toml': 'project_id = "clean"\n',
    'supabase/migrations/20250101000000_init.sql': `create table public.todos (\n  id bigint generated always as identity primary key,\n  user_id uuid not null references auth.users on delete cascade,\n  title text not null\n);\nalter table public.todos enable row level security;\n\ncreate policy "owners read" on public.todos for select to authenticated using ((select auth.uid()) = user_id);\ncreate policy "owners write" on public.todos for insert to authenticated with check ((select auth.uid()) = user_id);\ncreate policy "owners update" on public.todos for update to authenticated using ((select auth.uid()) = user_id) with check ((select auth.uid()) = user_id);\ncreate policy "owners delete" on public.todos for delete to authenticated using ((select auth.uid()) = user_id);\n\ncreate view public.todo_counts with (security_invoker = true) as select user_id, count(*) from public.todos group by user_id;\n`,
    'Dockerfile': `FROM node:22-alpine\nWORKDIR /app\nCOPY package*.json ./\nRUN npm ci\nCOPY . .\nRUN npm run build\nUSER node\nCMD ["npm", "start"]\n`,
    '.dockerignore': 'node_modules\n.env*\n.git\n',
    '.github/workflows/ci.yml': `name: ci\non: [push, pull_request]\npermissions:\n  contents: read\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: actions/setup-node@v4\n      - run: npm ci && npm test\n`,
  });
  if (withGit) {
    initRepo(root);
    commitAll(root, 'initial commit');
  }
}
