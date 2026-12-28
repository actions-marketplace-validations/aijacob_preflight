// Hardcoded credential detection. Provider patterns are prefix-anchored to keep
// false positives near zero; the generic rule adds entropy and name checks.
import { defineRules, finding, matches } from './registry.mjs';
import { view } from '../context.mjs';
import { isPlaceholder, isPublicByDesign, entropy, mask, decodeJwtPayload, sha } from '../util.mjs';

const B = '(?<![A-Za-z0-9_-])'; // left boundary
const E = '(?![A-Za-z0-9_-])'; // right boundary

/**
 * Provider secret patterns. Capture group 1 is the secret.
 * severity: impact if leaked. context: regex that must appear in the file.
 */
export const SECRET_PATTERNS = [
  { id: 'aws-access-key-id', name: 'AWS access key ID', re: /(?<![A-Z0-9])((?:AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16})(?![A-Z0-9])/g, severity: 'high', rotate: 'AWS IAM console > Users > Security credentials: deactivate and delete the key, then check CloudTrail for use.' },
  { id: 'aws-secret-access-key', name: 'AWS secret access key', re: /(?:aws_?secret_?access_?key|aws_?secret_?key|secret_?access_?key|aws_?secret)["']?\s*[:=>]{1,2}\s*["']?([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])/gi, severity: 'critical', minEntropy: 4.0, rotate: 'AWS IAM console: deactivate the access key pair, create a new one, then review CloudTrail.' },
  { id: 'github-token', name: 'GitHub token', re: new RegExp(`${B}((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59})${E}`, 'g'), severity: 'critical', rotate: 'https://github.com/settings/tokens (revoke), or the GitHub App settings for app tokens.' },
  { id: 'gitlab-token', name: 'GitLab token', re: new RegExp(`${B}(gl(?:pat|dt|rt|cbt|ptt|agent|oas)-[A-Za-z0-9_.-]{20,})${E}`, 'g'), severity: 'critical', rotate: 'GitLab > Preferences > Access tokens: revoke.' },
  { id: 'stripe-live-secret', name: 'Live Stripe (or Clerk) secret key', re: new RegExp(`${B}((?:sk|rk)_live_[A-Za-z0-9]{20,})${E}`, 'g'), severity: 'critical', rotate: 'https://dashboard.stripe.com/apikeys (roll the key). Clerk keys: Clerk dashboard > API keys.' },
  { id: 'stripe-test-secret', name: 'Stripe test-mode secret key', re: new RegExp(`${B}((?:sk|rk)_test_[A-Za-z0-9]{20,})${E}`, 'g'), severity: 'low', rotate: 'https://dashboard.stripe.com/test/apikeys (roll the key).' },
  { id: 'webhook-signing-secret', name: 'Webhook signing secret (Stripe/Svix/Clerk)', re: new RegExp(`${B}(whsec_[A-Za-z0-9+/=]{24,})${E}`, 'g'), severity: 'high', rotate: 'Roll the signing secret on the webhook endpoint in your provider dashboard.' },
  { id: 'openai-key', name: 'OpenAI API key', re: new RegExp(`${B}(sk-(?:(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,}|[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}))${E}`, 'g'), severity: 'critical', rotate: 'https://platform.openai.com/api-keys (revoke), then set a usage limit.' },
  { id: 'anthropic-key', name: 'Anthropic API key', re: new RegExp(`${B}(sk-ant-(?:api|admin)\\d{2}-[A-Za-z0-9_-]{80,})${E}`, 'g'), severity: 'critical', rotate: 'https://console.anthropic.com/settings/keys (disable and delete).' },
  { id: 'openrouter-key', name: 'OpenRouter API key', re: new RegExp(`${B}(sk-or-v1-[a-f0-9]{64})${E}`, 'g'), severity: 'critical', rotate: 'OpenRouter dashboard > Keys: delete the key.' },
  { id: 'google-api-key', name: 'Google API key', re: new RegExp(`${B}(AIza[0-9A-Za-z_-]{35})${E}`, 'g'), severity: 'medium', rotate: 'https://console.cloud.google.com/apis/credentials: restrict the key (HTTP referrers + API list) or regenerate it.' },
  { id: 'google-oauth-secret', name: 'Google OAuth client secret', re: new RegExp(`${B}(GOCSPX-[A-Za-z0-9_-]{28})${E}`, 'g'), severity: 'high', rotate: 'https://console.cloud.google.com/apis/credentials: reset the client secret.' },
  { id: 'private-key', name: 'Private key', re: /-----BEGIN ((?:RSA |DSA |EC |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?)-----/g, severity: 'critical', privateKey: true, rotate: 'Generate a new key pair, deploy it, then revoke the old one everywhere it was trusted (servers, cloud IAM, app stores).' },
  { id: 'slack-token', name: 'Slack token', re: new RegExp(`${B}(xox[baprse]-(?:\\d+-)?[A-Za-z0-9-]{10,}|xapp-\\d-[A-Z0-9]+-\\d+-[a-f0-9]{32,})${E}`, 'g'), severity: 'high', minLength: 24, needsDigit: true, needsTokenSegment: true, rotate: 'https://api.slack.com/apps > your app > OAuth & Permissions: rotate or revoke tokens.' },
  { id: 'slack-webhook', name: 'Slack incoming webhook URL', re: /(https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]{6,}\/B[A-Z0-9]{6,}\/[A-Za-z0-9]{20,})/g, severity: 'high', rotate: 'Slack app settings > Incoming Webhooks: remove and recreate the webhook.' },
  { id: 'discord-webhook', name: 'Discord webhook URL', re: /(https:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\/\d{15,20}\/[A-Za-z0-9_-]{60,72})/g, prefix: /^.{0,800}\//, severity: 'high', rotate: 'Discord channel settings > Integrations > Webhooks: delete and recreate.' },
  { id: 'discord-bot-token', name: 'Discord bot token', re: new RegExp(`${B}([MNO][A-Za-z0-9_-]{23,27}\\.[A-Za-z0-9_-]{6}\\.[A-Za-z0-9_-]{27,40})${E}`, 'g'), severity: 'high', context: /discord|bot.?token/i, confidence: 'medium', rotate: 'Discord developer portal > Bot > Reset token.' },
  { id: 'telegram-bot-token', name: 'Telegram bot token', re: /(?<![0-9A-Za-z])(\d{8,10}:AA[A-Za-z0-9_-]{33})(?![A-Za-z0-9_-])/g, severity: 'high', rotate: 'Message @BotFather: /revoke for the bot.' },
  { id: 'twilio-api-key', name: 'Twilio API key', re: /(?<![A-Za-z0-9])(SK[0-9a-f]{32})(?![A-Za-z0-9])/g, severity: 'high', context: /twilio/i, rotate: 'Twilio console > Account > API keys: delete the key.' },
  { id: 'sendgrid-key', name: 'SendGrid API key', re: new RegExp(`${B}(SG\\.[A-Za-z0-9_-]{22}\\.[A-Za-z0-9_-]{43})${E}`, 'g'), severity: 'critical', rotate: 'SendGrid > Settings > API Keys: delete the key.' },
  { id: 'mailgun-key', name: 'Mailgun API key', re: /(?<![A-Za-z0-9])(key-[0-9a-f]{32})(?![A-Za-z0-9])/g, severity: 'high', context: /mailgun/i, rotate: 'Mailgun > API security: delete the key.' },
  { id: 'mailchimp-key', name: 'Mailchimp API key', re: /(?<![A-Za-z0-9])([0-9a-f]{32}-us\d{1,2})(?![A-Za-z0-9])/g, severity: 'high', rotate: 'Mailchimp > Account > Extras > API keys: revoke.' },
  { id: 'resend-key', name: 'Resend API key', re: /(?<![A-Za-z0-9_])(re_[A-Za-z0-9]{8,}_[A-Za-z0-9]{16,})(?![A-Za-z0-9_])/g, severity: 'high', minEntropy: 3.5, rotate: 'Resend dashboard > API Keys: delete the key.' },
  { id: 'huggingface-token', name: 'Hugging Face token', re: /(?<![A-Za-z0-9_])(hf_[A-Za-z]{34})(?![A-Za-z0-9_])/g, severity: 'high', minEntropy: 3.8, rotate: 'https://huggingface.co/settings/tokens (invalidate).' },
  { id: 'replicate-token', name: 'Replicate API token', re: /(?<![A-Za-z0-9_])(r8_[A-Za-z0-9]{37})(?![A-Za-z0-9_])/g, severity: 'high', rotate: 'Replicate account > API tokens: delete.' },
  { id: 'groq-key', name: 'Groq API key', re: /(?<![A-Za-z0-9_])(gsk_[A-Za-z0-9]{52})(?![A-Za-z0-9_])/g, severity: 'high', rotate: 'Groq console > API Keys: delete.' },
  { id: 'xai-key', name: 'xAI API key', re: /(?<![A-Za-z0-9_-])(xai-[A-Za-z0-9]{70,90})(?![A-Za-z0-9_-])/g, severity: 'high', rotate: 'xAI console > API keys: delete.' },
  { id: 'perplexity-key', name: 'Perplexity API key', re: /(?<![A-Za-z0-9_-])(pplx-[A-Za-z0-9]{40,64})(?![A-Za-z0-9_-])/g, severity: 'high', rotate: 'Perplexity settings > API: revoke.' },
  { id: 'elevenlabs-key', name: 'ElevenLabs API key', re: /(?<![A-Za-z0-9_])(sk_[a-f0-9]{48})(?![A-Za-z0-9_])/g, severity: 'high', context: /elevenlabs|xi-api-key/i, rotate: 'ElevenLabs profile > API keys: delete.' },
  { id: 'pinecone-key', name: 'Pinecone API key', re: /(?<![A-Za-z0-9_])(pcsk_[A-Za-z0-9_]{50,})(?![A-Za-z0-9_])/g, severity: 'high', rotate: 'Pinecone console > API keys: delete.' },
  { id: 'npm-token', name: 'npm access token', re: /(?<![A-Za-z0-9_])(npm_[A-Za-z0-9]{36})(?![A-Za-z0-9_])/g, severity: 'critical', rotate: 'npmjs.com > Access Tokens: delete. Check recent publishes of your packages.' },
  { id: 'pypi-token', name: 'PyPI API token', re: /(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,})/g, severity: 'critical', rotate: 'pypi.org > Account settings > API tokens: remove.' },
  { id: 'shopify-token', name: 'Shopify access token', re: /(?<![A-Za-z0-9_])(shp(?:at|ss|ca|pa)_[a-fA-F0-9]{32})(?![A-Za-z0-9_])/g, severity: 'critical', rotate: 'Shopify admin > Apps > Develop apps: rotate the app credentials.' },
  { id: 'digitalocean-token', name: 'DigitalOcean token', re: /(?<![A-Za-z0-9_])(do[opr]_v1_[a-f0-9]{64})(?![A-Za-z0-9_])/g, severity: 'critical', rotate: 'DigitalOcean > API > Tokens: revoke.' },
  { id: 'supabase-secret-key', name: 'Supabase secret key', re: /(?<![A-Za-z0-9_])(sb_secret_[A-Za-z0-9_-]{20,})(?![A-Za-z0-9_-])/g, severity: 'critical', rotate: 'Supabase dashboard > Project Settings > API Keys: create a new secret key, deploy it, delete the old one.' },
  { id: 'supabase-access-token', name: 'Supabase personal access token', re: /(?<![A-Za-z0-9_])(sbp_[a-f0-9]{40})(?![A-Za-z0-9_])/g, severity: 'critical', rotate: 'Supabase dashboard > Account > Access Tokens: revoke.' },
  { id: 'supabase-service-role', name: 'Supabase service_role key (bypasses all RLS)', re: new RegExp(`${B}(eyJ[A-Za-z0-9_-]{10,}\\.eyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,})${E}`, 'g'), severity: 'critical', jwtRole: true, rotate: 'Supabase dashboard > Project Settings > API: rotate the JWT secret / move to the new sb_secret_ keys, then redeploy. Every service_role key derived from the old secret stops working.' },
  { id: 'database-url', name: 'Database connection string with password', re: /((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql|sqlserver):\/\/)([^:\s'"`/@]{1,800}):([^@\s'"`]{1,800})@([^\s'"`/:?#,]+)/g, severity: 'critical', dbUrl: true, rotate: 'Change the database user password (and restrict network access) in your database provider, then update the env var.' },
  { id: 'azure-storage-key', name: 'Azure Storage connection string', re: /(DefaultEndpointsProtocol=https?;AccountName=[^;'"\s]{1,800};AccountKey=[A-Za-z0-9+/=]{60,})/g, severity: 'critical', rotate: 'Azure portal > Storage account > Access keys: rotate key1/key2.' },
  { id: 'fcm-server-key', name: 'Firebase Cloud Messaging server key', re: /(AAAA[A-Za-z0-9_-]{7}:APA91b[A-Za-z0-9_-]{120,})/g, severity: 'high', rotate: 'Firebase console > Project settings > Cloud Messaging: migrate to HTTP v1 and delete the legacy key.' },
  { id: 'sentry-token', name: 'Sentry auth token', re: /(?<![A-Za-z0-9_])(sntrys_[A-Za-z0-9+/=_-]{60,}|sntryu_[a-f0-9]{64})(?![A-Za-z0-9_])/g, severity: 'high', rotate: 'Sentry > Settings > Auth Tokens: revoke.' },
  { id: 'linear-key', name: 'Linear API key', re: /(?<![A-Za-z0-9_])(lin_api_[A-Za-z0-9]{40})(?![A-Za-z0-9_])/g, severity: 'high', rotate: 'Linear > Settings > API: revoke.' },
  { id: 'notion-token', name: 'Notion integration token', re: /(?<![A-Za-z0-9_])(secret_[A-Za-z0-9]{43}|ntn_[A-Za-z0-9]{40,50})(?![A-Za-z0-9_])/g, severity: 'high', minEntropy: 4.0, rotate: 'Notion > Settings > Connections > Develop integrations: refresh the secret.' },
  { id: 'airtable-token', name: 'Airtable personal access token', re: /(?<![A-Za-z0-9_])(pat[A-Za-z0-9]{14}\.[a-f0-9]{64})(?![A-Za-z0-9_])/g, severity: 'high', rotate: 'Airtable > Developer hub > Personal access tokens: delete.' },
  { id: 'figma-token', name: 'Figma access token', re: /(?<![A-Za-z0-9_])(figd_[A-Za-z0-9_-]{40,})(?![A-Za-z0-9_-])/g, severity: 'high', rotate: 'Figma > Settings > Personal access tokens: revoke.' },
  { id: 'vault-token', name: 'HashiCorp Vault token', re: /(?<![A-Za-z0-9_])(hvs\.[A-Za-z0-9_-]{90,})(?![A-Za-z0-9_-])/g, severity: 'critical', rotate: 'vault token revoke <token>' },
  { id: 'planetscale-token', name: 'PlanetScale credential', re: /(?<![A-Za-z0-9_])(pscale_(?:pw|tkn|oauth)_[A-Za-z0-9_.=-]{32,64})(?![A-Za-z0-9_-])/g, severity: 'critical', rotate: 'PlanetScale > Settings > Passwords / Service tokens: delete.' },
  { id: 'doppler-token', name: 'Doppler token', re: /(?<![A-Za-z0-9_])(dp\.(?:pt|st|sa|ct|scim|audit)\.[A-Za-z0-9]{40,44})(?![A-Za-z0-9_])/g, severity: 'critical', rotate: 'Doppler dashboard: revoke the token.' },
  { id: 'newrelic-key', name: 'New Relic user API key', re: /(?<![A-Za-z0-9_])(NRAK-[A-Z0-9]{27})(?![A-Za-z0-9_])/g, severity: 'high', rotate: 'New Relic > API keys: delete.' },
  { id: 'atlassian-token', name: 'Atlassian API token', re: /(?<![A-Za-z0-9_])(ATATT3[A-Za-z0-9_=-]{180,})(?![A-Za-z0-9_])/g, severity: 'high', rotate: 'id.atlassian.com > Security > API tokens: revoke.' },
  { id: 'grafana-token', name: 'Grafana token', re: /(?<![A-Za-z0-9_])(glc_[A-Za-z0-9+/]{32,}={0,2}|glsa_[A-Za-z0-9]{32}_[a-f0-9]{8})(?![A-Za-z0-9_])/g, severity: 'high', rotate: 'Grafana > Administration > Service accounts / Access policies: delete the token.' },
  { id: 'age-secret-key', name: 'age encryption secret key', re: /(AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58})/g, prefix: /^AGE-SECRET-KEY-1/, severity: 'critical', rotate: 'Generate a new age identity and re-encrypt everything that used the old one.' },
  { id: 'square-token', name: 'Square access token', re: /(?<![A-Za-z0-9_-])((?:sq0atp|sq0csp)-[A-Za-z0-9_-]{22,43}|EAAA[A-Za-z0-9_+=-]{60})(?![A-Za-z0-9_-])/g, severity: 'critical', contextFor: { EAAA: /square/i }, rotate: 'Square developer dashboard > Credentials: replace the access token.' },
  { id: 'meta-access-token', name: 'Meta (Facebook/Instagram/WhatsApp) access token', re: /(?<![A-Za-z0-9])(EAA[A-Za-z0-9]{90,})(?![A-Za-z0-9])/g, severity: 'high', context: /facebook|fb_|meta|graph\.facebook|instagram|whatsapp/i, rotate: 'Meta Business Settings > System users / Apps: invalidate the token (change the app secret to kill all tokens).' },
  { id: 'braintree-token', name: 'Braintree/PayPal production access token', re: /(access_token\$production\$[a-z0-9]{16}\$[a-f0-9]{32})/g, prefix: /^access_token\$production\$/, severity: 'critical', rotate: 'PayPal/Braintree control panel: revoke the access token.' },
  { id: 'mapbox-secret', name: 'Mapbox secret token', re: /(?<![A-Za-z0-9_])(sk\.eyJ[A-Za-z0-9_-]{50,}\.[A-Za-z0-9_-]{20,})(?![A-Za-z0-9_-])/g, severity: 'high', rotate: 'Mapbox account > Tokens: delete the secret token.' },
  { id: 'contentful-token', name: 'Contentful management token', re: /(?<![A-Za-z0-9_])(CFPAT-[A-Za-z0-9_-]{43})(?![A-Za-z0-9_-])/g, severity: 'high', rotate: 'Contentful > Settings > CMA tokens: revoke.' },
  { id: 'postman-key', name: 'Postman API key', re: /(?<![A-Za-z0-9_])(PMAK-[a-f0-9]{24}-[a-f0-9]{34})(?![A-Za-z0-9_])/g, severity: 'high', rotate: 'Postman > Settings > API keys: revoke.' },
  { id: 'cloudinary-url', name: 'Cloudinary URL with API secret', re: /(cloudinary:\/\/\d{10,}:[A-Za-z0-9_-]{20,}@[a-z0-9-]+)/g, severity: 'high', rotate: 'Cloudinary console > Settings > API keys: generate a new pair and delete the old one.' },
  { id: 'vercel-blob-token', name: 'Vercel Blob read-write token', re: /(?<![A-Za-z0-9_])(vercel_blob_rw_[A-Za-z0-9]{10,}_[A-Za-z0-9]{20,})(?![A-Za-z0-9_])/g, severity: 'high', rotate: 'Vercel dashboard > Storage > Blob store > Settings: rotate the token.' },
  // Tokens that let a worm publish packages, start builds or reach a cloud account
  { id: 'docker-hub-token', name: 'Docker Hub access token', re: new RegExp(`${B}(dckr_(?:pat|oat)_[A-Za-z0-9_-]{27,})${E}`, 'g'), severity: 'critical', rotate: 'Docker Hub > Account settings > Personal access tokens: delete.' },
  { id: 'rubygems-key', name: 'RubyGems API key', re: new RegExp(`${B}(rubygems_[a-f0-9]{48})${E}`, 'g'), severity: 'critical', rotate: 'rubygems.org > Settings > API keys: delete, then check the versions you published.' },
  { id: 'crates-io-token', name: 'crates.io API token', re: new RegExp(`${B}(cio[A-Za-z0-9]{32})${E}`, 'g'), severity: 'critical', context: /cargo|crates/i, rotate: 'crates.io > Account settings > API tokens: revoke.' },
  { id: 'circleci-token', name: 'CircleCI API token', re: new RegExp(`${B}(CCI(?:PAT|PRJ)_[A-Za-z0-9]{22}_[a-f0-9]{40})${E}`, 'g'), severity: 'high', rotate: 'CircleCI > User settings > Personal API tokens: delete.' },
  { id: 'cloudflare-token', name: 'Cloudflare API token', re: new RegExp(`${B}(cf(?:ut|at|k)_[A-Za-z0-9]{40}[a-f0-9]{8}|v1\\.0-[a-f0-9]{24}-[a-f0-9]{146})${E}`, 'g'), severity: 'critical', rotate: 'Cloudflare dashboard > My profile > API tokens: roll or delete.' },
  { id: 'azure-client-secret', name: 'Azure app client secret', re: /(?<![A-Za-z0-9_~.-])([A-Za-z0-9_~.]{3}\dQ~[A-Za-z0-9_~.-]{31,34})(?![A-Za-z0-9_~.-])/g, severity: 'critical', rotate: 'Azure portal > App registrations > Certificates & secrets: delete the secret.' },
  { id: 'aws-bedrock-key', name: 'Amazon Bedrock API key', re: /(?<![A-Za-z0-9+/])(ABSK[A-Za-z0-9+/]{109,269}={0,2})(?![A-Za-z0-9+/=])/g, severity: 'critical', rotate: 'AWS console > Bedrock > API keys: delete, then check usage.' },
  { id: 'databricks-token', name: 'Databricks access token', re: new RegExp(`${B}(dapi[a-f0-9]{32}(?:-\\d)?)${E}`, 'g'), severity: 'critical', rotate: 'Databricks > Settings > Developer > Access tokens: revoke.' },
  { id: 'terraform-cloud-token', name: 'Terraform Cloud token', re: /(?<![A-Za-z0-9])([A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_=-]{60,70})(?![A-Za-z0-9_=-])/g, severity: 'critical', rotate: 'app.terraform.io > User settings > Tokens: delete.' },
  { id: 'pulumi-token', name: 'Pulumi access token', re: new RegExp(`${B}(pul-[a-f0-9]{40})${E}`, 'g'), severity: 'critical', rotate: 'app.pulumi.com > Personal access tokens: delete.' },
  { id: 'tailscale-key', name: 'Tailscale key', re: new RegExp(`${B}(tskey-(?:auth|api|client|scim|webhook)-[A-Za-z0-9]{8,20}(?:CNTRL)?-[A-Za-z0-9]{20,40})${E}`, 'g'), severity: 'critical', rotate: 'Tailscale admin console > Settings > Keys: revoke.' },
  { id: 'onepassword-token', name: '1Password service account token', re: /(?<![A-Za-z0-9_])(ops_eyJ[A-Za-z0-9+/_-]{250,}={0,3})(?![A-Za-z0-9+/_=-])/g, severity: 'critical', rotate: '1Password > Developer tools > Service accounts: rotate the token, then every item it could read.' },
  { id: 'fly-token', name: 'Fly.io token', re: new RegExp(`${B}(fo1_[A-Za-z0-9_-]{43})${E}`, 'g'), severity: 'critical', rotate: 'fly.io > Account > Access tokens: revoke.' },
  { id: 'heroku-key', name: 'Heroku API key', re: new RegExp(`${B}(HRKU-AA[A-Za-z0-9_-]{58})${E}`, 'g'), severity: 'high', rotate: 'Heroku > Account settings > API key: regenerate.' },
  { id: 'netlify-token', name: 'Netlify access token', re: new RegExp(`${B}(nf[pcobu]_[A-Za-z0-9]{36})${E}`, 'g'), severity: 'high', rotate: 'Netlify > User settings > Applications > Personal access tokens: delete.' },
  { id: 'neon-key', name: 'Neon API key', re: new RegExp(`${B}(napi_[a-z0-9]{60,70})${E}`, 'g'), severity: 'critical', rotate: 'Neon console > Account settings > API keys: revoke.' },
  { id: 'langsmith-key', name: 'LangSmith API key', re: new RegExp(`${B}(lsv2_(?:pt|sk)_[a-f0-9]{32}_[a-f0-9]{10})${E}`, 'g'), severity: 'high', rotate: 'LangSmith > Settings > API keys: delete. Traces can hold customer messages.' },
  { id: 'hubspot-token', name: 'HubSpot private app token', re: new RegExp(`${B}(pat-(?:na|eu|ap)\\d-[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12})${E}`, 'g'), severity: 'high', rotate: 'HubSpot > Settings > Integrations > Private apps: rotate.' },
];

const PATTERN_BY_ID = new Map(SECRET_PATTERNS.map((p) => [p.id, p]));

const TRIVIAL_PASSWORDS = new Set(['password', 'pass', 'passwd', 'postgres', 'root', 'admin', 'secret', 'changeme', 'mysecretpassword', 'example', 'test', 'testing', '123456', 'password123', 'user', 'guest', 'mongo', 'redis', 'mysql', 'dev', 'local', 'pw', 'docker', 'default', 'toor', 'qwerty', 'letmein', 'supersecret', 'admin123']);
const LOCAL_HOSTS = /^(localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|host\.docker\.internal|db|database|postgres|postgresql|mysql|mariadb|mongo|mongodb|redis|rabbitmq|cache|[a-z0-9_-]+)$/i;

defineRules([
  ...SECRET_PATTERNS.map((p) => ({
    id: `secrets/${p.id}`,
    category: 'secrets',
    severity: p.severity,
    confidence: p.confidence || 'high',
    title: `${p.name} in source`,
    why: `A ${p.name} is written into the code. Anyone who can read this repository, a build artifact or a shipped bundle can use it.`,
    fix: `Move it to an environment variable that is never committed (e.g. .env.local, gitignored), read it on the server only, then ROTATE it: removing it from the code does not un-leak it. ${p.rotate}`,
    cwe: 'CWE-798',
    rotate: p.rotate,
  })),
  {
    id: 'secrets/generic-secret',
    category: 'secrets',
    severity: 'high',
    confidence: 'medium',
    title: 'Hardcoded secret-like value',
    why: 'A variable named like a secret (password, token, api key, secret) is assigned a high-entropy literal.',
    fix: 'Read it from an environment variable or a secret manager instead. If it was ever real, rotate it.',
    cwe: 'CWE-798',
  },
  {
    id: 'secrets/hardcoded-fallback',
    category: 'secrets',
    severity: 'high',
    title: 'Secret env var with a hardcoded fallback',
    why: 'If the environment variable is missing in production, the app silently falls back to a secret that is public in your source code (a classic JWT/session forgery bug).',
    fix: 'Remove the fallback and fail fast at startup when the variable is missing: `const s = process.env.X; if (!s) throw new Error("X is not set")`.',
    cwe: 'CWE-1188',
  },
  {
    id: 'secrets/django-insecure-key',
    category: 'secrets',
    severity: 'high',
    title: 'Django development SECRET_KEY',
    why: 'A `django-insecure-` SECRET_KEY is committed. Django signs sessions, password reset tokens and CSRF tokens with it.',
    fix: 'Load SECRET_KEY from the environment in production (`os.environ["DJANGO_SECRET_KEY"]`) and generate a fresh one.',
    cwe: 'CWE-798',
  },
]);

const GENERIC_NAME = /(?<![A-Za-z0-9_])([A-Za-z0-9_]*?(?:secret|passwd|password|pwd|private[_-]?key|api[_-]?key|apikey|access[_-]?key|auth[_-]?token|access[_-]?token|refresh[_-]?token|client[_-]?secret|signing[_-]?key|encryption[_-]?key|master[_-]?key|admin[_-]?key|bearer[_-]?token|token)[A-Za-z0-9_]*)["']?\s*(?::|=|=>|:=)\s*(["'`])([^"'`\s]{8,200})\2/gi;
const PUBLIC_NAME = /(publishable|public|anon|site_?key|sitekey|client_?id|recaptcha_?site|vapid_?public|measurement|tracking|analytics|pixel|gtm|ga_|mapbox_?access|firebase_?api|google_?maps|segment|posthog|amplitude|mixpanel|sentry_?dsn|dsn$|intercom_?app|crisp)/i;
const NON_SECRET_SUFFIX = /(name|label|field|header|url|uri|endpoint|type|types|id|ids|path|placeholder|hint|length|len|min|max|regex|pattern|prefix|suffix|env|var|ref|file|storage|cookie|param|query|key_?name|count|expiry|expires|ttl|ms|seconds|error|message|msg|title|text|description|selector|testid|route|policy|strength|visible|input|schema|column|attr|attribute|event|scope|scopes|audience|issuer|algorithm|alg|format|version|mode|status|notification|notifications|template|templates|flag|flags|changed|reset|enabled|disabled|toggle|setting|settings|action|tool|step|tab|page|view|link|icon|option|options|tooltip|button|modal|dialog|section|state|required|rules?|validation|strategy|provider|method|kind|category|reason|code_?name|feature|model|models|hash|digest|checksum|class|identifier|uuid|guid|manager|at|on|date|time|timestamp|label_?key|storage_?key|cache_?key|query_?key|header_?key|i18n_?key|translation_?key)$/i;

function generic(ctx, f, v, out) {
  if (f.isEnv || f.isDoc || f.isTest || f.isBuilt || f.isLockfile) return;
  if (!['js', 'py', 'php', 'json', 'yaml', 'toml', 'text', 'docker', 'html'].includes(f.lang)) return;
  if (f.base === 'package.json' || f.base === 'tsconfig.json' || /\.(lock|map)$/.test(f.base)) return;
  if (f.isNonProd || /(^|\/)\.github\//.test(f.path)) return; // test/CI values; provider rules still catch real keys
  if (/(^|\/)(docs?|documentation|stories|storybook|__stories__)\//i.test(f.path) || /\.stories\.[jt]sx?$|(^|\/)[^/]*storybook[^/]*\//i.test(f.path)) return; // documentation and component showcases
  // Translation catalogs map keys like "password" to the word in each language.
  if (LOCALE_PATH.test(f.path)) return;
  // Sample payloads, fixtures and mocks shipped as data (`hookdeck-samples.json`, `export const samples = [...]`).
  if (/(^|\/)[^/]*(?:samples?|fixtures?|mocks?|examples?)[^/]*\.(?:json|[cm]?[jt]s)$/i.test(f.path) || /export\s+const\s+(?:samples|fixtures|mocks|examples|sample\w*)\s*(?::[^=]{1,80})?=|\bSampleRecord\b/.test(v.code)) return;
  const algolia = /algolia|docsearch/i.test(v.code);
  for (const m of matches(v.code, GENERIC_NAME)) {
    const name = m[1];
    const value = m[3];
    if (PUBLIC_NAME.test(name)) continue;
    if (/[^\x20-\x7e]/.test(value)) continue; // non-ASCII text is a label or a sentence, not a credential
    if (algolia && /^[0-9a-f]{32}$/.test(value) && !/admin|write/i.test(name)) continue; // Algolia search-only keys are public by design
    if (inExample(v, m.index)) continue; // OpenAPI / Swagger `example:` values document the shape of a response
    if (isPlaceholderToken(value)) continue;
    if (isPublicByDesign(value)) continue;
    // Identifiers, not credentials: no digits, and either the value spells a secret word itself
    // ("authemailnotificationpasswordchanged", "immich:changeToken", "org:apikey:write") or it is a
    // multi-word camelCase / PascalCase name ("McpElicitURLMode", "frontComponentHostCommunicationApi").
    if (/^[A-Za-z._:-]+$/.test(value) && (/password|secret|token|passwd|key/i.test(value) || /^[A-Za-z][a-z]+(?:[A-Z][a-z]*|[A-Z]+(?=[A-Z]|$)){2,}$/.test(value))) continue;
    if (/^--[\w-]+$/.test(value)) continue; // CSS custom property names: design "tokens"
    if (/^[a-z_]\w*(?:\.[A-Za-z_]\w*){2,}$/.test(value)) continue; // dotted module paths: django.contrib.auth.tokens.X
    if (/^\d{6,}/.test(name)) continue; // a migration name used as a JSON key ("20250326_add_api_keys": "<checksum>")
    // AAGUIDs and other UUID constants keyed by a PascalCase name (`OnePassword = "bada…"`) are identifiers.
    if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value) && (/^[A-Z][A-Za-z]*[a-z]/.test(name) || !/(secret|password|passwd|token|key|pass)$/i.test(name))) continue;
    if (/dummy|fake|example|sample|mock|placeholder|^test|_test|test_/i.test(name)) continue;
    // Marked as reviewed for other scanners on the same line, or explained right above it.
    const ln = v.pos(m.index).line;
    if (/gitleaks:allow|pragma:\s*allowlist\s+secret|NOSONAR|nosec\b|detect-secrets/i.test(v.line(ln))) continue;
    if (/not (?:actually |really )?(?:a )?(?:real )?secret|not sensitive|public by design|safe to (?:commit|expose|share)/i.test(`${v.line(ln - 2)}\n${v.line(ln - 1)}`)) continue;
    if (/^this\s?is\s?(?:a|an|my)?\s?(?:password|secret|key|token)/i.test(value)) continue;
    if (NON_SECRET_SUFFIX.test(name) && !/(secret|password|passwd|token|key)$/i.test(name)) continue;
    if (/^(true|false|null|none|undefined|bearer|basic|string|number|object|required|optional|text|password|hidden|new-password|current-password|one-time-code)$/i.test(value)) continue;
    if (/\$\{|#\{|\{\{|%\(/.test(value)) continue; // built at runtime, not hardcoded
    if (/^(https?:|\/|\.\/|\.\.\/|#|\$|%|@|\{|<)/.test(value) || /\.(png|jpe?g|svg|gif|webp|js|ts|css|json|html?)$/i.test(value)) continue;
    if (isPlaceholder(value)) continue;
    const isPassword = /pass|pwd/i.test(name);
    if (isPassword && /^(postgres|root|admin|password|mysql|mariadb|redis|guest|secret|changeme)$/i.test(value)) {
      const ln2 = v.pos(m.index).line;
      const around = [-4, -3, -2, -1, 1, 2, 3, 4].map((d) => v.line(ln2 + d)).join('\n');
      if (/127\.0\.0\.1|localhost|['"]db['"]|['"]postgres['"]\s*,?\s*$|github_actions|\bci\b/i.test(around)) continue; // local/CI default
    }
    if (!isPassword && value.length < 16) continue;
    const e = entropy(value);
    if (e < (isPassword ? 2.5 : 3.5)) continue;
    if (/^[a-z]+(?:[-_.][a-z]+)+$/.test(value)) continue; // words-with-dashes identifiers
    // Paths, routes and metric names made of words: `ai-chat/output-tokens`, `developers/apis/:apiKeyId`.
    if (/^[\w:.-]*\/[\w:./-]*$/.test(value) && value.split(/[/:._-]+/).filter(Boolean).every((w) => /^[A-Za-z]+$/.test(w) || /^\d{1,4}$/.test(w))) continue;
    if (/^[A-Z][A-Z0-9_]+$/.test(value)) continue; // ENV_VAR_NAME constants
    if (/^django-insecure-/.test(value)) continue; // dedicated rule
    if (looksLikeProviderSecret(value)) continue; // provider rule already reports it
    const compose = /(^|\/)(docker-)?compose[\w.-]*\.ya?ml$/.test(f.path);
    out.push(finding('secrets/generic-secret', {
      file: f,
      index: m.index,
      severity: compose ? 'medium' : undefined,
      message: `\`${name}\` is assigned a hardcoded ${isPassword ? 'password' : 'secret'} (${mask(value)}).${compose ? ' In a compose file this is often local-only: never reuse the value in production.' : ''}`,
      snippet: redactLine(v, m.index, value),
      matchKey: sha(value),
    }));
  }
}

const LOCALE_PATH = /(^|\/)(locales?|i18n|l10n|translations?|lang|langs|messages)\/[^/]{0,800}(\/[^/]{0,800})?\.(json|ya?ml|po|properties|ts|js|php)$/i;

function inExample(v, index) {
  const { line } = v.pos(index);
  const before = [v.line(line - 3), v.line(line - 2), v.line(line - 1), v.line(line)].join('\n');
  return /\bexamples?\s*["']?\s*[:=]|@example\b/i.test(before);
}

// A base64-encoded JSON blob ("eyJ...") whose secret-looking fields are all placeholders.
function isPlaceholderToken(value) {
  if (!/^eyJ[A-Za-z0-9+/=_-]+$/.test(value)) return false;
  let obj;
  try {
    obj = JSON.parse(Buffer.from(value, 'base64').toString('utf8'));
  } catch {
    return false;
  }
  if (!obj || typeof obj !== 'object') return false;
  const secrets = Object.entries(obj).filter(([k, x]) => typeof x === 'string' && /key|secret|token|password/i.test(k));
  return secrets.length > 0 && secrets.every(([, x]) => isPlaceholder(x) || x.length < 12);
}

function looksLikeProviderSecret(value) {
  for (const p of SECRET_PATTERNS) {
    p.re.lastIndex = 0;
    if (p.re.test(value)) {
      p.re.lastIndex = 0;
      return true;
    }
  }
  return false;
}

function redactLine(v, index, secret) {
  const p = v.pos(index);
  const full = v.line(p.line);
  if (full.length <= 300) return full.split(secret).join(mask(secret)).trim().slice(0, 200);
  // Long (minified) line: cut a window around the secret itself, then mask, so the cut can
  // never fall inside the secret and leave part of it readable.
  const at = full.indexOf(secret, Math.max(0, p.column - 1));
  const s0 = at === -1 ? p.column - 1 : at;
  const from = Math.max(0, s0 - 60);
  const to = Math.min(full.length, s0 + String(secret).length + 60);
  const piece = full.slice(from, to).split(secret).join(mask(secret));
  return `${from > 0 ? '… ' : ''}${piece}${to < full.length ? ' …' : ''}`.trim().slice(0, 200);
}

/**
 * Validate a provider match. Returns { ok, severity?, message? }.
 * `text` is the whole file (for context checks).
 */
export function validateSecret(p, m, text) {
  const secret = m[1];
  if (p.privateKey) {
    const after = text.slice(m.index + m[0].length, m.index + m[0].length + 400).replace(/\\n|\\r|\s|"|'|\+/g, '');
    const b64 = (after.match(/^[A-Za-z0-9+/=]+/) || [''])[0];
    if (b64.length < 64) return { ok: false };
    if (isPlaceholder(b64.slice(0, 64))) return { ok: false };
    const isSA = /"type"\s*:\s*"service_account"/.test(text);
    return { ok: true, secretValue: b64.slice(0, 120), message: isSA ? 'A Google Cloud / Firebase service account private key is committed. It grants admin-level access to the project.' : `A ${m[1].toLowerCase()} is committed.` };
  }
  if (p.dbUrl) {
    const user = m[2];
    const pass = m[3];
    const host = m[4];
    if (/YOUR[_-]|PROJECT[_-]?REF|<[^>]{1,40}>|\[[^\]]{1,40}\]|\{\{|\bxxx|(?:^|[.@-])(?:example|abc|xyz|foo|bar|dummy|fake|placeholder|your-?project|project-?ref|ref|myproject|my-project)\./i.test(`${user}@${host}`) || /\.example$|\.invalid$|^(?:my|your|the)?-?(?:db|database|postgres|pg|mysql|redis|mongo)?-?host(?:name)?$|^(?:my|your)(?:host|server|db)\w*$/i.test(host)) return { ok: false }; // documentation placeholder
    if (isPlaceholder(pass) || /^\$|^\{|^<|^\*+$|^\[/.test(pass) || /^(user|username)$/i.test(user) && /^(pass|password)$/i.test(pass)) return { ok: false };
    // A host filled in at runtime (${host}, {host}, %s) is not known to be remote; a throwaway test container is local.
    const interpolated = /^(?:\$\{|\{|%s|%\(|\$[A-Za-z_]|<)/.test(host);
    const container = /testcontainers|GenericContainer|PostgreSqlContainer|MySqlContainer|MongoDBContainer|RedisContainer|getMappedPort|\.getHost\(\)/.test(text);
    const sameAsUser = pass === user;
    if (interpolated) {
      const dev = container || sameAsUser || TRIVIAL_PASSWORDS.has(pass.toLowerCase());
      return { ok: true, secretValue: pass, severity: dev ? 'low' : 'medium', confidence: 'low', message: dev ? `A connection string with a development password is committed; its host is filled in at runtime${container ? ' (a throwaway test container)' : ''}. Harmless only if this password is never used for a real database.` : 'A connection string with a hardcoded password is committed; its host is filled in at runtime, so check whether it can point at a real database. Prefer reading the whole URL from an env var.' };
    }
    const local = LOCAL_HOSTS.test(host) && !host.includes('.') || /^(localhost|127\.0\.0\.1|0\.0\.0\.0|host\.docker\.internal)$/i.test(host);
    const trivial = TRIVIAL_PASSWORDS.has(pass.toLowerCase()) || sameAsUser;
    if (local && trivial) return { ok: false };
    if (local) return { ok: true, secretValue: pass, severity: 'low', confidence: 'medium', message: `Local development database credentials for \`${host}\` are committed. Harmless only if this password is never reused anywhere real.` };
    // Cluster-internal service names (Kubernetes, Docker networks) are only reachable inside that network.
    if (trivial && /\.svc(?:\.cluster\.local)?$|\.cluster\.local$|\.internal$|^[a-z][\w-]*$/i.test(host)) return { ok: true, secretValue: pass, severity: 'medium', confidence: 'medium', message: `A connection string for the cluster-internal host \`${host}\` uses the default password "${pass}". Only reachable inside that network, but anyone who gets in there owns the database: set a real password from a secret.` };
    if (trivial) return { ok: true, secretValue: pass, severity: 'high', message: `A connection string for remote host \`${host}\` uses the trivial password "${pass}".` };
    return { ok: true, secretValue: pass, message: `A connection string with the password for remote database host \`${host}\` is committed. Anyone with the repo can connect directly to your database.` };
  }
  if (p.jwtRole) {
    const payload = decodeJwtPayload(secret);
    if (!payload) return { ok: false };
    const role = payload.role;
    if (!['service_role', 'supabase_admin', 'postgres'].includes(role)) return { ok: false };
    if (payload.iss === 'supabase-demo') return { ok: false }; // well-known local `supabase start` key, public by design
    return { ok: true, secretValue: secret, message: `A Supabase JWT with role "${role}" is in the code. It bypasses every Row Level Security policy: full read/write on your whole database.` };
  }
  if (!secret) return { ok: false };
  if (p.id === 'azure-storage-key' && /AccountName=devstoreaccount1;/.test(secret)) return { ok: false }; // Azurite emulator well-known key
  if (p.id === 'aws-access-key-id' && /EXAMPLE$/.test(secret)) return { ok: false }; // the example key ID in AWS documentation ends in EXAMPLE
  // An access key ID alone cannot sign requests: without its secret key it names an account, it does not open one.
  if (p.id === 'aws-access-key-id' && !/(?:secret|aws_?sk)[\w-]{0,30}["']?\s*[:=]\s*["']?[A-Za-z0-9/+]{40}(?![A-Za-z0-9/+])/i.test(text)) {
    return { ok: true, secretValue: secret, severity: 'medium', confidence: 'medium', message: 'An AWS access key ID is committed without its secret key. On its own it cannot sign requests, but it identifies your AWS account and user: if the matching secret ever leaked too, rotate the pair.' };
  }
  const body = p.prefix ? secret.replace(p.prefix, '') : secret.replace(/^[A-Za-z]{2,8}[_-](?:[a-z0-9]{2,8}[_-])?/, '');
  if (isPlaceholder(body)) return { ok: false };
  if (p.minEntropy && entropy(body) < p.minEntropy) return { ok: false };
  if (p.minLength && secret.length < p.minLength) return { ok: false };
  if (p.needsDigit && !/\d/.test(secret)) return { ok: false };
  // Only the numeric ids of a token, with the secret part masked or cut off.
  if (p.needsTokenSegment && !secret.split('-').some((seg) => seg.length >= 10 && /[A-Za-z]/.test(seg))) return { ok: false };
  if (entropy(body) < 2.8 && body.length > 10) return { ok: false };
  if (p.context && !p.context.test(text)) return { ok: false };
  if (p.contextFor) {
    for (const [prefix, rx] of Object.entries(p.contextFor)) if (secret.startsWith(prefix) && !rx.test(text)) return { ok: false };
  }
  if (p.id === 'google-api-key') {
    if (/authDomain|messagingSenderId|firebaseapp\.com|projectId/.test(text)) {
      return { ok: true, secretValue: secret, severity: 'low', confidence: 'medium', message: 'A Firebase web API key. These are public by design, but an unrestricted key can be abused for other Google APIs on your bill.', fix: 'In Google Cloud console > Credentials, restrict this key to your domains (HTTP referrers) and to the Firebase APIs only. Your Security Rules, not this key, protect your data.' };
    }
  }
  return { ok: true, secretValue: secret };
}

/** Scan arbitrary text with provider patterns. Used by the guard hook, history scan and live probe. */
export function scanTextForSecrets(text, { minSeverity = 'low', onlyHighConfidence = false } = {}) {
  const hits = [];
  const rank = { critical: 4, high: 3, medium: 2, low: 1 };
  for (const p of SECRET_PATTERNS) {
    if (onlyHighConfidence && p.confidence === 'medium') continue;
    p.re.lastIndex = 0;
    let m;
    while ((m = p.re.exec(text))) {
      const r = validateSecret(p, m, text);
      if (!r.ok) continue;
      const severity = r.severity || p.severity;
      if (rank[severity] < rank[minSeverity]) continue;
      hits.push({ id: p.id, name: p.name, severity, index: m.index, secret: r.secretValue || m[1], masked: mask(r.secretValue || m[1]), rotate: p.rotate, message: r.message });
    }
    p.re.lastIndex = 0;
  }
  return hits;
}

export function checkSecrets(ctx) {
  const out = [];
  for (const f of ctx.files) {
    if (f.isLockfile) continue;
    // Env files that git ignores are exactly where secrets belong.
    if (f.isEnv && f.ignored) continue;
    if (f.isEnv && ctx.git.isRepo === false) continue;
    const v = view(f);
    if (!v) continue;
    const text = v.raw;
    for (const p of SECRET_PATTERNS) {
      for (const m of matches(text, p.re)) {
        const r = validateSecret(p, m, text);
        if (!r.ok) continue;
        const secretValue = r.secretValue || m[1];
        let message = r.message || `${p.name} found: ${mask(secretValue)}.`;
        let severity = r.severity || p.severity;
        if (f.isTest) {
          // Test fixtures: TLS keys for a test database, connection strings for a test server.
          // Two steps down: tests are full of fakes that only look like keys. A live-format key still shows up as medium.
          severity = p.privateKey || p.dbUrl ? 'low' : { critical: 'medium', high: 'low', medium: 'low', low: 'low' }[severity];
          message += ' It is in a test file: if it is a real credential, rotate it; if it is a fake, consider generating it at runtime so scanners and GitHub push protection stay quiet.';
        }
        if (f.untracked) message += ' The file is not committed yet, but it is not gitignored either, so the next `git add .` will publish it.';
        if (f.isBuilt) message += ' It is inside build output, which means it ships to users.';
        const fnd = finding(`secrets/${p.id}`, {
          file: f,
          index: m.index,
          severity,
          confidence: r.confidence,
          message,
          fix: r.fix,
          snippet: p.privateKey ? `-----BEGIN ${m[1]}----- …` : redactLine(v, m.index, m[0].includes(secretValue) ? secretValue : m[1]),
          matchKey: sha(secretValue),
        });
        fnd.secretKey = sha(secretValue);
        out.push(fnd);
      }
    }
    generic(ctx, f, v, out);
    // Hardcoded fallbacks: process.env.JWT_SECRET || "dev-secret"
    if (f.lang === 'js' && !f.isTest) {
      const rx = /process\.env\.([A-Z0-9_]*(?:SECRET|KEY|TOKEN|PASSWORD|PASS|SALT|PEPPER)[A-Z0-9_]*)\s*(?:\|\||\?\?)\s*(["'`])([^"'`]{4,})\2/g;
      for (const m of matches(v.code, rx)) {
        if (PUBLIC_NAME.test(m[1])) continue;
        if (m[3].trim() === '') continue;
        // A placeholder fallback ("dev-secret-change-me") is still the real secret whenever the env var is missing.
        if (isPublicByDesign(m[3])) continue;
        const weakDefault = /^(postgres|password|root|admin|secret|mysql|redis|guest|changeme|supabase_admin)$/i.test(m[3]);
        // API_KEY_PREFIX ?? "cal_" is configuration, not a secret.
        if (NON_SECRET_SUFFIX.test(m[1]) && !/(SECRET|PASSWORD|PASS|TOKEN|KEY|SALT|PEPPER)$/.test(m[1])) continue;
        out.push(finding('secrets/hardcoded-fallback', {
          file: f,
          index: m.index,
          severity: f.isNonProd ? 'low' : weakDefault ? 'medium' : undefined,
          message: weakDefault
            ? `\`process.env.${m[1]}\` falls back to the well-known default "${m[3]}" when unset. Fine for local development; make the app refuse to start without it in production.`
            : `\`process.env.${m[1]}\` falls back to a hardcoded value when unset. Anyone reading the source can forge whatever this secret protects.`,
          snippet: redactLine(v, m.index, m[3]),
        }));
      }
    }
    if (f.lang === 'py' && !f.isTest) {
      for (const m of matches(v.code, /SECRET_KEY\s*=\s*["'](django-insecure-[^"']{1,800})["']/g)) {
        out.push(finding('secrets/django-insecure-key', { file: f, index: m.index, snippet: redactLine(v, m.index, m[1]), matchKey: sha(m[1]) }));
      }
    }
  }
  return out;
}

export { PATTERN_BY_ID };
