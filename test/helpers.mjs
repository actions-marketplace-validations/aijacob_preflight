import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { tmpdir } from 'node:os';
import { execFileSync, spawnSync } from 'node:child_process';
import { randomInt } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { runScan } from '../skills/preflight/scripts/lib/scan.mjs';

export const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
export const CLI = join(ROOT, 'skills/preflight/scripts/preflight.mjs');
export const GUARD = join(ROOT, 'skills/preflight/scripts/guard.mjs');

export function tmp(prefix = 'pf-test-') {
  return mkdtempSync(join(tmpdir(), prefix));
}

export function project(files, { git = false, commit = true, exclude = [] } = {}) {
  const dir = tmp();
  for (const [p, content] of Object.entries(files)) {
    const abs = join(dir, p);
    mkdirSync(dirname(abs), { recursive: true });
    writeFileSync(abs, content);
  }
  if (git) {
    execFileSync('git', ['init', '-q'], { cwd: dir });
    execFileSync('git', ['config', 'user.email', 't@example.invalid'], { cwd: dir });
    execFileSync('git', ['config', 'user.name', 't'], { cwd: dir });
    execFileSync('git', ['config', 'commit.gpgsign', 'false'], { cwd: dir });
    if (commit) {
      execFileSync('git', ['add', '-A', '--', '.', ...exclude.map((e) => `:(exclude)${e}`)], { cwd: dir });
      execFileSync('git', ['commit', '-q', '-m', 'init', '--no-verify'], { cwd: dir });
    }
  }
  return dir;
}

export async function scan(dir, opts = {}) {
  return runScan(dir, opts);
}

export function ids(result) {
  return new Set(result.findings.map((f) => f.ruleId));
}

export function byRule(result, id) {
  return result.findings.filter((f) => f.ruleId === id);
}

export function cli(args, opts = {}) {
  return spawnSync(process.execPath, [CLI, ...args], { encoding: 'utf8', ...opts });
}

export function cleanup(dir) {
  rmSync(dir, { recursive: true, force: true });
}

const j = (...p) => p.join('');
export const B62 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
export function r(n, alphabet = B62) {
  let s = '';
  for (let i = 0; i < n; i++) s += alphabet[randomInt(alphabet.length)];
  return s;
}
const HEX = '0123456789abcdef';
const b64url = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');

/** One realistic (fake) sample per provider pattern, assembled at runtime. */
export function samples() {
  return {
    'aws-access-key-id': j('AK', 'IA', r(16, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567')),
    'aws-secret-access-key': `aws_secret_access_key = "${r(40, B62 + '/+')}"`,
    'github-token': j('gh', 'p_', r(36)),
    'gitlab-token': j('gl', 'pat-', r(20)),
    'stripe-live-secret': j('sk', '_live_', r(99)),
    'stripe-test-secret': j('sk', '_test_', r(99)),
    'webhook-signing-secret': j('wh', 'sec_', r(32)),
    'openai-key': j('sk-', 'proj-', r(60), 'T3Bl', 'bkFJ', r(20)),
    'anthropic-key': j('sk-', 'ant-', 'api03-', r(93), 'AA'),
    'openrouter-key': j('sk-', 'or-', 'v1-', r(64, HEX)),
    'google-api-key': j('AI', 'za', r(35)),
    'google-oauth-secret': j('GOC', 'SPX-', r(28)),
    'private-key': `${j('-----BEGIN', ' RSA PRIVATE KEY-----')}\n${r(64 * 8, B62 + '+/').match(/.{1,64}/g).join('\n')}\n-----END RSA PRIVATE KEY-----`,
    'slack-token': j('xo', 'xb-', r(13, '0123456789'), '-', r(13, '0123456789'), '-', r(24)),
    'slack-webhook': j('https://hooks.', 'slack.com/services/T', r(9, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'), '/B', r(9, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'), '/', r(24)),
    'discord-webhook': j('https://discord.com/api/', 'webhooks/', r(18, '0123456789'), '/', r(68, B62 + '_-')),
    'discord-bot-token': `const discordBotToken = "${j('M', r(25), '.', r(6), '.', r(38))}"`,
    'telegram-bot-token': j(r(9, '123456789'), ':AA', r(33)),
    'twilio-api-key': `twilio("${j('S', 'K', r(32, HEX))}")`,
    'sendgrid-key': j('S', 'G.', r(22), '.', r(43)),
    'mailgun-key': `mailgun({ key: "${j('ke', 'y-', r(32, HEX))}" })`,
    'mailchimp-key': j(r(32, HEX), '-us', '21'),
    'resend-key': j('r', 'e_', r(10), '_', r(24)),
    'huggingface-token': j('h', 'f_', r(34, 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz')),
    'replicate-token': j('r8', '_', r(37)),
    'groq-key': j('gs', 'k_', r(52)),
    'xai-key': j('xa', 'i-', r(80)),
    'perplexity-key': j('pp', 'lx-', r(48)),
    'elevenlabs-key': `elevenlabs key: ${j('s', 'k_', r(48, HEX))}`,
    'pinecone-key': j('pc', 'sk_', r(60)),
    'npm-token': j('np', 'm_', r(36)),
    'pypi-token': j('pypi-', 'AgEIcHlwaS5vcmc', r(60)),
    'shopify-token': j('shp', 'at_', r(32, HEX)),
    'digitalocean-token': j('do', 'p_v1_', r(64, HEX)),
    'supabase-secret-key': j('sb_', 'secret_', r(32)),
    'supabase-access-token': j('sb', 'p_', r(40, HEX)),
    'supabase-service-role': [b64url({ alg: 'HS256', typ: 'JWT' }), b64url({ iss: 'supabase', role: 'service_role' }), r(43)].join('.'),
    'database-url': `postgres://app:${r(20)}@db.prod-cluster.acme-internal.net:5432/app`,
    'azure-storage-key': j('DefaultEndpointsProtocol=https;AccountName=prodstore;', 'AccountKey=', r(86, B62 + '+/'), '=='),
    'fcm-server-key': j('AAAA', r(7), ':APA91b', r(134)),
    'sentry-token': j('sntr', 'ys_', r(80)),
    'linear-key': j('lin', '_api_', r(40)),
    'notion-token': j('nt', 'n_', r(46)),
    'airtable-token': j('pa', 't', r(14), '.', r(64, HEX)),
    'figma-token': j('fi', 'gd_', r(40)),
    'vault-token': j('hv', 's.', r(95)),
    'planetscale-token': j('pscale', '_pw_', r(43)),
    'doppler-token': j('dp', '.pt.', r(43)),
    'newrelic-key': j('NR', 'AK-', r(27, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789')),
    'atlassian-token': j('ATA', 'TT3', r(190)),
    'grafana-token': j('gl', 'sa_', r(32), '_', r(8, HEX)),
    'age-secret-key': j('AGE-SECRET', '-KEY-1', r(58, 'QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L')),
    'square-token': j('sq0', 'atp-', r(22)),
    'meta-access-token': `const FACEBOOK_TOKEN = "${j('E', 'AA', r(120))}"`,
    'braintree-token': j('access_token', '$production$', r(16, 'abcdefghijklmnopqrstuvwxyz0123456789'), '$', r(32, HEX)),
    'mapbox-secret': j('s', 'k.eyJ', r(60), '.', r(22)),
    'contentful-token': j('CF', 'PAT-', r(43)),
    'postman-key': j('PM', 'AK-', r(24, HEX), '-', r(34, HEX)),
    'cloudinary-url': j('cloudinary', '://', r(15, '0123456789'), ':', r(27), '@democloud'),
    'docker-hub-token': j('dckr', '_pat_', r(27)),
    'rubygems-key': j('ruby', 'gems_', r(48, HEX)),
    'crates-io-token': `cargo login ${j('ci', 'o', r(32))}`,
    'circleci-token': j('CCI', 'PAT_', r(22), '_', r(40, HEX)),
    'cloudflare-token': j('cf', 'ut_', r(40), r(8, HEX)),
    'azure-client-secret': j('abc', '8Q~', r(34)),
    'aws-bedrock-key': j('AB', 'SK', r(128)),
    'databricks-token': j('da', 'pi', r(32, HEX)),
    'terraform-cloud-token': j(r(14), '.atlas', 'v1.', r(67)),
    'pulumi-token': j('pu', 'l-', r(40, HEX)),
    'tailscale-key': j('tskey', '-auth-', r(12), 'CNTRL-', r(32)),
    'onepassword-token': j('ops', '_eyJ', r(260)),
    'fly-token': j('fo', '1_', r(43)),
    'heroku-key': j('HR', 'KU-AA', r(58)),
    'netlify-token': j('nf', 'p_', r(36)),
    'neon-key': j('na', 'pi_', r(64, 'abcdefghijklmnopqrstuvwxyz0123456789')),
    'langsmith-key': j('lsv2', '_pt_', r(32, HEX), '_', r(10, HEX)),
    'hubspot-token': j('pat', '-na1-', r(8, HEX), '-', r(4, HEX), '-', r(4, HEX), '-', r(4, HEX), '-', r(12, HEX)),
    'vercel-blob-token': j('vercel_blob', '_rw_', r(16), '_', r(30)),
  };
}
