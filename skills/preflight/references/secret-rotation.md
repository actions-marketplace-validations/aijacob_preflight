# Secret rotation

Where to revoke or rotate each credential type preflight detects. Rotate first, then remove the value from code and history. Generated from the rule registry; do not edit by hand.

| Credential | Rule | Default severity | How to rotate |
|---|---|---|---|
| AWS access key ID | `secrets/aws-access-key-id` | high | AWS IAM console > Users > Security credentials: deactivate and delete the key, then check CloudTrail for use. |
| AWS secret access key | `secrets/aws-secret-access-key` | critical | AWS IAM console: deactivate the access key pair, create a new one, then review CloudTrail. |
| GitHub token | `secrets/github-token` | critical | https://github.com/settings/tokens (revoke), or the GitHub App settings for app tokens. |
| GitLab token | `secrets/gitlab-token` | critical | GitLab > Preferences > Access tokens: revoke. |
| Live Stripe (or Clerk) secret key | `secrets/stripe-live-secret` | critical | https://dashboard.stripe.com/apikeys (roll the key). Clerk keys: Clerk dashboard > API keys. |
| Stripe test-mode secret key | `secrets/stripe-test-secret` | low | https://dashboard.stripe.com/test/apikeys (roll the key). |
| Webhook signing secret (Stripe/Svix/Clerk) | `secrets/webhook-signing-secret` | high | Roll the signing secret on the webhook endpoint in your provider dashboard. |
| OpenAI API key | `secrets/openai-key` | critical | https://platform.openai.com/api-keys (revoke), then set a usage limit. |
| Anthropic API key | `secrets/anthropic-key` | critical | https://console.anthropic.com/settings/keys (disable and delete). |
| OpenRouter API key | `secrets/openrouter-key` | critical | OpenRouter dashboard > Keys: delete the key. |
| Google API key | `secrets/google-api-key` | medium | https://console.cloud.google.com/apis/credentials: restrict the key (HTTP referrers + API list) or regenerate it. |
| Google OAuth client secret | `secrets/google-oauth-secret` | high | https://console.cloud.google.com/apis/credentials: reset the client secret. |
| Private key | `secrets/private-key` | critical | Generate a new key pair, deploy it, then revoke the old one everywhere it was trusted (servers, cloud IAM, app stores). |
| Slack token | `secrets/slack-token` | high | https://api.slack.com/apps > your app > OAuth & Permissions: rotate or revoke tokens. |
| Slack incoming webhook URL | `secrets/slack-webhook` | high | Slack app settings > Incoming Webhooks: remove and recreate the webhook. |
| Discord webhook URL | `secrets/discord-webhook` | high | Discord channel settings > Integrations > Webhooks: delete and recreate. |
| Discord bot token | `secrets/discord-bot-token` | high | Discord developer portal > Bot > Reset token. |
| Telegram bot token | `secrets/telegram-bot-token` | high | Message @BotFather: /revoke for the bot. |
| Twilio API key | `secrets/twilio-api-key` | high | Twilio console > Account > API keys: delete the key. |
| SendGrid API key | `secrets/sendgrid-key` | critical | SendGrid > Settings > API Keys: delete the key. |
| Mailgun API key | `secrets/mailgun-key` | high | Mailgun > API security: delete the key. |
| Mailchimp API key | `secrets/mailchimp-key` | high | Mailchimp > Account > Extras > API keys: revoke. |
| Resend API key | `secrets/resend-key` | high | Resend dashboard > API Keys: delete the key. |
| Hugging Face token | `secrets/huggingface-token` | high | https://huggingface.co/settings/tokens (invalidate). |
| Replicate API token | `secrets/replicate-token` | high | Replicate account > API tokens: delete. |
| Groq API key | `secrets/groq-key` | high | Groq console > API Keys: delete. |
| xAI API key | `secrets/xai-key` | high | xAI console > API keys: delete. |
| Perplexity API key | `secrets/perplexity-key` | high | Perplexity settings > API: revoke. |
| ElevenLabs API key | `secrets/elevenlabs-key` | high | ElevenLabs profile > API keys: delete. |
| Pinecone API key | `secrets/pinecone-key` | high | Pinecone console > API keys: delete. |
| npm access token | `secrets/npm-token` | critical | npmjs.com > Access Tokens: delete. Check recent publishes of your packages. |
| PyPI API token | `secrets/pypi-token` | critical | pypi.org > Account settings > API tokens: remove. |
| Shopify access token | `secrets/shopify-token` | critical | Shopify admin > Apps > Develop apps: rotate the app credentials. |
| DigitalOcean token | `secrets/digitalocean-token` | critical | DigitalOcean > API > Tokens: revoke. |
| Supabase secret key | `secrets/supabase-secret-key` | critical | Supabase dashboard > Project Settings > API Keys: create a new secret key, deploy it, delete the old one. |
| Supabase personal access token | `secrets/supabase-access-token` | critical | Supabase dashboard > Account > Access Tokens: revoke. |
| Supabase service_role key (bypasses all RLS) | `secrets/supabase-service-role` | critical | Supabase dashboard > Project Settings > API: rotate the JWT secret / move to the new sb_secret_ keys, then redeploy. Every service_role key derived from the old secret stops working. |
| Database connection string with password | `secrets/database-url` | critical | Change the database user password (and restrict network access) in your database provider, then update the env var. |
| Azure Storage connection string | `secrets/azure-storage-key` | critical | Azure portal > Storage account > Access keys: rotate key1/key2. |
| Firebase Cloud Messaging server key | `secrets/fcm-server-key` | high | Firebase console > Project settings > Cloud Messaging: migrate to HTTP v1 and delete the legacy key. |
| Sentry auth token | `secrets/sentry-token` | high | Sentry > Settings > Auth Tokens: revoke. |
| Linear API key | `secrets/linear-key` | high | Linear > Settings > API: revoke. |
| Notion integration token | `secrets/notion-token` | high | Notion > Settings > Connections > Develop integrations: refresh the secret. |
| Airtable personal access token | `secrets/airtable-token` | high | Airtable > Developer hub > Personal access tokens: delete. |
| Figma access token | `secrets/figma-token` | high | Figma > Settings > Personal access tokens: revoke. |
| HashiCorp Vault token | `secrets/vault-token` | critical | vault token revoke <token> |
| PlanetScale credential | `secrets/planetscale-token` | critical | PlanetScale > Settings > Passwords / Service tokens: delete. |
| Doppler token | `secrets/doppler-token` | critical | Doppler dashboard: revoke the token. |
| New Relic user API key | `secrets/newrelic-key` | high | New Relic > API keys: delete. |
| Atlassian API token | `secrets/atlassian-token` | high | id.atlassian.com > Security > API tokens: revoke. |
| Grafana token | `secrets/grafana-token` | high | Grafana > Administration > Service accounts / Access policies: delete the token. |
| age encryption secret key | `secrets/age-secret-key` | critical | Generate a new age identity and re-encrypt everything that used the old one. |
| Square access token | `secrets/square-token` | critical | Square developer dashboard > Credentials: replace the access token. |
| Meta (Facebook/Instagram/WhatsApp) access token | `secrets/meta-access-token` | high | Meta Business Settings > System users / Apps: invalidate the token (change the app secret to kill all tokens). |
| Braintree/PayPal production access token | `secrets/braintree-token` | critical | PayPal/Braintree control panel: revoke the access token. |
| Mapbox secret token | `secrets/mapbox-secret` | high | Mapbox account > Tokens: delete the secret token. |
| Contentful management token | `secrets/contentful-token` | high | Contentful > Settings > CMA tokens: revoke. |
| Postman API key | `secrets/postman-key` | high | Postman > Settings > API keys: revoke. |
| Cloudinary URL with API secret | `secrets/cloudinary-url` | high | Cloudinary console > Settings > API keys: generate a new pair and delete the old one. |
| Vercel Blob read-write token | `secrets/vercel-blob-token` | high | Vercel dashboard > Storage > Blob store > Settings: rotate the token. |
| Docker Hub access token | `secrets/docker-hub-token` | critical | Docker Hub > Account settings > Personal access tokens: delete. |
| RubyGems API key | `secrets/rubygems-key` | critical | rubygems.org > Settings > API keys: delete, then check the versions you published. |
| crates.io API token | `secrets/crates-io-token` | critical | crates.io > Account settings > API tokens: revoke. |
| CircleCI API token | `secrets/circleci-token` | high | CircleCI > User settings > Personal API tokens: delete. |
| Cloudflare API token | `secrets/cloudflare-token` | critical | Cloudflare dashboard > My profile > API tokens: roll or delete. |
| Azure app client secret | `secrets/azure-client-secret` | critical | Azure portal > App registrations > Certificates & secrets: delete the secret. |
| Amazon Bedrock API key | `secrets/aws-bedrock-key` | critical | AWS console > Bedrock > API keys: delete, then check usage. |
| Databricks access token | `secrets/databricks-token` | critical | Databricks > Settings > Developer > Access tokens: revoke. |
| Terraform Cloud token | `secrets/terraform-cloud-token` | critical | app.terraform.io > User settings > Tokens: delete. |
| Pulumi access token | `secrets/pulumi-token` | critical | app.pulumi.com > Personal access tokens: delete. |
| Tailscale key | `secrets/tailscale-key` | critical | Tailscale admin console > Settings > Keys: revoke. |
| 1Password service account token | `secrets/onepassword-token` | critical | 1Password > Developer tools > Service accounts: rotate the token, then every item it could read. |
| Fly.io token | `secrets/fly-token` | critical | fly.io > Account > Access tokens: revoke. |
| Heroku API key | `secrets/heroku-key` | high | Heroku > Account settings > API key: regenerate. |
| Netlify access token | `secrets/netlify-token` | high | Netlify > User settings > Applications > Personal access tokens: delete. |
| Neon API key | `secrets/neon-key` | critical | Neon console > Account settings > API keys: revoke. |
| LangSmith API key | `secrets/langsmith-key` | high | LangSmith > Settings > API keys: delete. Traces can hold customer messages. |
| HubSpot private app token | `secrets/hubspot-token` | high | HubSpot > Settings > Integrations > Private apps: rotate. |

After rotating: update the value in your hosting provider environment settings and in `.env.local`, redeploy, and confirm the old credential no longer works.
