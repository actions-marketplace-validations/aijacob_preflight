// Payments and webhooks: unverified webhooks, client-controlled prices.
import { defineRules, finding, matches } from './registry.mjs';
import { view } from '../context.mjs';
import { escapeRe } from '../util.mjs';
import { isWebhookRoute, AUTH_SIGNAL } from './auth.mjs';

defineRules([
  { id: 'payments/stripe-webhook-unverified', category: 'payments', severity: 'critical', title: 'Stripe webhook without signature verification', why: 'The webhook trusts whatever JSON is POSTed to it. Anyone can send a fake `checkout.session.completed` and get your product for free, or mark invoices paid.', fix: 'Read the raw body (`await req.text()`), then `stripe.webhooks.constructEvent(raw, req.headers.get("stripe-signature"), process.env.STRIPE_WEBHOOK_SECRET)` and reject on error.', cwe: 'CWE-345' },
  { id: 'payments/webhook-unverified', category: 'payments', severity: 'high', confidence: 'medium', title: 'Webhook endpoint without signature verification', why: 'This webhook acts on the incoming payload without verifying it came from the provider (Clerk/Svix, GitHub, Shopify, Lemon Squeezy, Razorpay, PayPal...). Anyone can forge events.', fix: 'Verify the provider signature over the raw request body with your webhook secret (e.g. `new Webhook(secret).verify(raw, headers)` for Svix/Clerk, HMAC + timingSafeEqual for others).', cwe: 'CWE-345' },
  { id: 'payments/webhook-parsed-body', category: 'payments', severity: 'high', title: 'Webhook signature checked against re-serialized JSON', why: 'Signatures are computed over the exact raw bytes. Verifying `JSON.stringify(body)` fails for real events, which usually ends with someone disabling verification.', fix: 'Pass the raw body: `const raw = await req.text()` (App Router) or `bodyParser: false` + raw buffer (Pages Router / Express `express.raw()`).', cwe: 'CWE-345' },
  { id: 'payments/pages-webhook-bodyparser', category: 'payments', severity: 'medium', title: 'Pages Router webhook without bodyParser disabled', why: 'Next.js parses the body before your handler runs, so the raw bytes needed for signature verification are gone.', fix: 'Add `export const config = { api: { bodyParser: false } }` and read the raw stream (e.g. `buffer(req)` from micro).', cwe: 'CWE-345' },
  { id: 'payments/client-controlled-price', category: 'payments', severity: 'high', title: 'Price or amount taken from the client', why: 'The checkout amount comes from the request. A user can edit it in DevTools and pay 1 cent for anything.', fix: 'Send only a product/price ID from the client and look the price up on the server (your DB or a Stripe Price ID).', cwe: 'CWE-602' },
  { id: 'payments/client-fulfillment', category: 'payments', severity: 'high', confidence: 'low', title: 'Order fulfilled from the success page', why: 'Access is granted when the user lands on the success URL. That URL can be visited without paying, and real payments that never reach the page are lost.', fix: 'Fulfil orders in the verified webhook (`checkout.session.completed`). On the success page only display status, after retrieving the session server-side.', cwe: 'CWE-602' },
]);

export function checkPayments(ctx) {
  const out = [];
  for (const f of ctx.files) {
    if (f.lang !== 'js' || f.isBuilt || f.isNonProd) continue;
    const v = view(f);
    if (!v) continue;
    const code = v.code;
    const serverish = f.isServer || f.isRoute || f.isAction;

    // A route that authenticates its caller (or is wrapped by withX(...)) is an API for users, not an incoming webhook.
    const wrapped = /export\s+const\s+(?:GET|POST|PUT|PATCH|DELETE)\s*=\s*with\w*\s*\(/.test(code) && !/export\s+const\s+(?:POST)\s*=\s*with(?:Axiom|Logging|Sentry|ErrorHandler|Tracing)\s*\(/.test(code);
    // `export { default } from "@pkg/app/api/webhook"`: the handler (and its verification) lives in another file.
    const reExportOnly = /^[^\S\r\n]*export\s+(?:\{[^}]{0,800}\}|\*)\s+from\s+['"][^'"]{1,800}['"]/m.test(code) && !/export\s+(?:async\s+)?function|export\s+const\s+(?:GET|POST|PUT|PATCH|DELETE)\b|export\s+default\s+(?:async\s+)?(?:function|\()/.test(code);
    // A stub that never reads the request (`res.status(404)`), or a tRPC router that manages webhook settings, receives nothing.
    const readsPayload = /\b(?:req|request)\s*\.\s*(?:body|json|text|arrayBuffer|formData|blob|on)\b|buffer\(\s*req|rawBody|getRawBody|readBody|readRawBody|readValidatedBody|\bevent\.body\b|\bc\.req\.|readable\s*\(|for\s+await\s*\(\s*const\s+\w+\s+of\s+req\b/.test(code);
    const trpcRouter = /createNextApiHandler|fetchRequestHandler|createNextRouteHandler|createOpenApiNextHandler/.test(code);
    if (f.isRoute && isWebhookRoute(f, code) && readsPayload && !trpcRouter && !reExportOnly && !(AUTH_SIGNAL.test(code) && !/constructEvent|stripe/i.test(code)) && !wrapped) {
      const stripe = /from\s+['"]stripe['"]|require\(\s*['"]stripe['"]\s*\)|\bstripe\.|Stripe\.Event|checkout\.session\.completed|payment_intent\./.test(code);
      const verified = /constructEvent(?:Async)?\s*\(/.test(code);
      const anyVerify = /constructEvent(?:Async)?\s*\(|\bsvix\b|new\s+Webhook\s*\(|\.verify\w*\s*\(|verify\w*(?:Signature|Webhook|Hmac|Request)\w*\s*\(|validate\w*(?:Signature|Webhook)\w*\s*\(|createHmac|timingSafe\w*|crypto\.subtle\.(?:verify|importKey)|standardwebhooks|verifyKey|isValidSignature|unwrap\s*\(|isIpInRange|IP_RANGES|ipAllowlist|allowedIps|Receiver\s*\(|verifySignatureAppRouter|CRON_SECRET/i.test(code)
        || (/signature/i.test(code) && /===|!==|compare|equals?\(/i.test(code))
        // a shared-secret header: `if (request.headers.get(SECRET_HEADER) !== SYNC_SECRET) return 403`
        || /headers\.get\([^)]{0,800}\)[^;\n]{0,40}(?:!==?|===?)\s*[\w.]*(?:secret|token|key)\w*|(?:secret|token|key)\w*\s*(?:!==?|===?)\s*[\w.]*headers\.get\(/i.test(code)
        || /headers\[\s*['"][^'"]{0,800}(?:secret|token|signature)[^'"]{0,800}['"]\s*\][^;\n]{0,40}(?:!==?|===?)/i.test(code)
        || headerVarCompared(code);
      // The raw request is handed to a service (`processWebhook(provider, request)`): verification may happen
      // there, out of sight. Report it, but as something to confirm rather than a certain hole.
      const delegated = !anyVerify && /\b\w*(?:webhook|Webhook|verify|Verify|validate|Validate)\w*\s*\([^)]{0,800}\b(?:req|request)\b[^)]{0,800}\)/.test(code);
      if (stripe && !verified) {
        out.push(finding('payments/stripe-webhook-unverified', { file: f, line: 1, matchKey: f.path, message: `\`${f.path}\` handles Stripe events without \`stripe.webhooks.constructEvent()\`. Anyone can POST a fake event.` }));
      } else if (!stripe && !anyVerify) {
        out.push(finding('payments/webhook-unverified', delegated
          ? { file: f, line: 1, matchKey: f.path, severity: 'medium', confidence: 'low', message: 'This webhook passes the raw request to another function and verifies nothing here. Confirm that function checks the provider signature before acting on the payload.' }
          : { file: f, line: 1, matchKey: f.path }));
      }
      for (const m of matches(code, /constructEvent(?:Async)?\s*\(\s*JSON\.stringify\(/g)) out.push(finding('payments/webhook-parsed-body', { file: f, index: m.index }));
      if (/pages\/api\//.test(f.path) && verified && !/bodyParser\s*:\s*false/.test(code)) {
        out.push(finding('payments/pages-webhook-bodyparser', { file: f, line: 1, matchKey: f.path }));
      }
      if (/app\/.{0,800}route\.[jt]s/.test(f.path) && verified && /await\s+(?:req|request)\.json\(\)/.test(code) && !/await\s+(?:req|request)\.text\(\)|arrayBuffer\(\)/.test(code)) {
        const m = code.match(/await\s+(?:req|request)\.json\(\)/);
        out.push(finding('payments/webhook-parsed-body', { file: f, index: m.index, message: 'The webhook reads `req.json()`, but Stripe signature verification needs the raw `await req.text()` body.' }));
      }
    }

    if (serverish && /checkout\.sessions\.create|paymentIntents\.create|paymentLinks\.create|invoiceItems\.create|prices\.create|orders\.create|createOrder|razorpay|paypal|lemonsqueezy|createCheckout|charges\.create/i.test(code)) {
      const reqRef = '(?:body|req\\.body|request\\.body|req\\.query|searchParams|formData)';
      const direct = new RegExp(`\\b(?:unit_amount|amount|price|total|unit_price|amount_total|value)\\s*:\\s*[^,\\n}]{0,800}\\b${reqRef}\\b(?!\\.(?:priceId|price_id|productId|product_id|variantId|planId|plan|tier|sku|id)\\b)`, 'g');
      for (const m of matches(code, direct)) {
        if (/priceId|price_id|productId|product_id|lookup_key|variantId|planId/.test(m[0])) continue;
        out.push(finding('payments/client-controlled-price', { file: f, index: m.index }));
      }
      for (const m of matches(code, /(?:const|let)\s*\{([^}]{0,800})\}\s*=\s*(?:await\s+)?(?:req\.json\(\)|request\.json\(\)|req\.body|request\.body|body|input|await\s+req\.json\(\)|await\s+request\.json\(\)|data|payload)/g)) {
        const names = m[1].split(',').map((x) => x.split(':').pop().trim()).filter(Boolean);
        const money = names.filter((n) => /^(amount|price|total|unitAmount|unit_amount|cost|value)$/.test(n));
        for (const n of money) {
          const use = new RegExp(`\\b(?:unit_amount|amount|price|total|unit_price|value)\\s*:\\s*(?:Math\\.\\w+\\()?\\(?\\s*(?:Number\\(|parseInt\\(|parseFloat\\()?\\s*${n}\\b`);
          const um = code.slice(m.index).match(use);
          if (um) out.push(finding('payments/client-controlled-price', { file: f, index: m.index + um.index, message: `\`${n}\` is read from the request body and used as the charge amount.`, matchKey: `price:${n}` }));
        }
        const lists = names.filter((n) => /^(items|cart|cartItems|products|lineItems|line_items)$/.test(n));
        if (lists.length) {
          const um = code.slice(m.index).match(/unit_amount\s*:\s*[^,\n}]{0,800}\b(?:item|product|p|i|x|ci|li|cartItem)\.(?:price|amount|unit_amount|unitAmount|cost)\b/);
          if (um) out.push(finding('payments/client-controlled-price', { file: f, index: m.index + um.index, message: 'Line-item prices come from the cart the client sent.', matchKey: 'price:items' }));
        }
      }
    }

    // Fulfilment on the success page: success page that writes to the DB / grants access.
    if (/(?:^|\/)(?:success|thank-?you|payment-success|checkout\/success)(?:\/page|\/index)?\.[jt]sx?$/.test(f.path) || /(?:^|\/)app\/(?:.{0,800}\/)?(?:success|thank-?you)\/page\.[jt]sx?$/.test(f.path)) {
      const grants = /\.(?:update|insert|upsert|create)\s*\(|subscription_status|is_?pro|isPremium|plan\s*:\s*['"](?:pro|premium)|credits\s*[+:]/i.test(code);
      if (grants && /session_id|searchParams/.test(code)) out.push(finding('payments/client-fulfillment', { file: f, line: 1, matchKey: f.path }));
    }
  }
  return out;
}

// const h = request.headers.get(SECRET_HEADER); if (h !== SYNC_SECRET) ...
function headerVarCompared(code) {
  for (const m of code.matchAll(/(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:\w+\.)?(?:headers\.get\(|headers\[)/g)) {
    const name = escapeRe(m[1]);
    const cmp = new RegExp(`(?<![\\w$])${name}\\s*(?:!==?|===?)\\s*[\\w.]*(?:secret|token|key)|(?:secret|token|key)\\w*\\s*(?:!==?|===?)\\s*${name}(?![\\w$])|timingSafeEqual\\([^)]*${name}`, 'i');
    if (cmp.test(code)) return true;
  }
  return false;
}
