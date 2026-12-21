import { test } from 'node:test';
import assert from 'node:assert/strict';
import { project, scan, cleanup } from './helpers.mjs';

// Patterns from a real support desk review: each vulnerable snippet must be found, each fixed one must not.
const ids = (r, prefix) => r.findings.filter((f) => f.ruleId === prefix).map((f) => f.file);

test('trust checks find the vulnerable versions', async () => {
  const dir = project({
    'server/files.go': 'package s\nfunc serve(ct string) bool {\n\treturn strings.HasPrefix(ct, "image/") && ct != "image/svg+xml"\n}\n',
    'server/clean.go': 'package s\nvar scriptRe = regexp.MustCompile(`(?is)<(script|style)[^>]*>.*?</(script|style)>`)\n',
    'server/search.go': 'package s\nfunc q(q string) { db.Query(`SELECT id FROM contacts WHERE name LIKE ?`, "%" + q + "%") }\n',
    'server/number.go': 'package s\nfunc n() { tx.QueryRow(`SELECT COALESCE(MAX(number), 1000) + 1 FROM conversations`) }\n',
    'server/mail.go': 'package s\nfunc from(h Header) string {\n\tif rt, _ := h.AddressList("Reply-To"); len(rt) > 0 {\n\t\treturn rt[0].Address\n\t}\n\treturn ""\n}\n',
    'api/ip.js': "export function ip(req) {\n  const xff = req.headers['x-forwarded-for'];\n  return xff ? xff.split(',')[0].trim() : req.socket.remoteAddress;\n}\n",
    'web/login.js': "const box = document.querySelector('.error');\nbox.textContent = new URLSearchParams(location.search).get('error');\n",
    'server/sso.go': 'package s\nfunc cb(w http.ResponseWriter, r *http.Request) {\n\thttp.Redirect(w, r, "/?e="+r.URL.Query().Get("error_description"), 302)\n}\n',
    'server/tg.go': 'package s\nfunc call(token, m string) { http.Post("https://api.telegram.org/bot"+token+"/"+m, "application/json", nil) }\n',
    'ai/tools.py': 'TOOLS = [{"name": "save_contact_details", "description": "Save the name, email and phone the customer gives"}]\n',
    'server/portal.go': 'package s\nfunc redeem(h string) {\n\tdb.QueryRow(`SELECT contact_id FROM portal_tokens WHERE id = ?`, h).Scan(&cid)\n\tdb.Exec(`DELETE FROM portal_tokens WHERE id = ?`, h)\n}\n',
  });
  const r = await scan(dir);
  for (const [rule, file] of [
    ['web/svg-exact-type-check', 'server/files.go'],
    ['injection/regex-html-sanitizer', 'server/clean.go'],
    ['injection/like-wildcards', 'server/search.go'],
    ['ready/max-plus-one-number', 'server/number.go'],
    ['auth/reply-to-identity', 'server/mail.go'],
    ['auth/client-ip-first-forwarded', 'api/ip.js'],
    ['web/message-from-url', 'web/login.js'],
    ['web/message-from-url', 'server/sso.go'],
    ['web/token-in-request-url', 'server/tg.go'],
    ['ai/tool-edits-identity', 'ai/tools.py'],
    ['auth/token-redeemed-two-steps', 'server/portal.go'],
  ]) {
    assert.ok(ids(r, rule).includes(file), `${rule} missing in ${file}`);
  }
  cleanup(dir);
});

test('trust checks stay quiet on the fixed versions', async () => {
  const dir = project({
    'server/files.go': 'package s\nfunc serve(raw string) bool {\n\tct, _, _ := mime.ParseMediaType(raw)\n\treturn ct == "image/png" || ct != "image/svg+xml" && false\n}\n',
    'server/clean.go': 'package s\n// Allowlist sanitizer on html.NewTokenizer.\nvar scriptRe = regexp.MustCompile(`(?is)<(script|style)[^>]*>.*?</(script|style)>`)\nfunc s() { z := html.NewTokenizer(r) }\n',
    'server/search.go': 'package s\nfunc q(q string) { db.Query(`SELECT id FROM contacts WHERE name LIKE ? ESCAPE \'\\\\\'`, "%" + escapeLike(q) + "%") }\n',
    'server/number.go': 'package s\n// Numbers used to come from MAX(number) + 1, which raced.\nfunc n() { tx.QueryRow(`UPDATE counters SET n = n + 1 WHERE name = \'c\' RETURNING n`) }\n',
    'server/mail.go': 'package s\nfunc out(h Header) { h.Set("Reply-To", "support@example.com") }\n',
    'server/tg.go': 'package s\nfunc call(token, m string) error {\n\t_, err := http.Post("https://api.telegram.org/bot"+token+"/"+m, "application/json", nil)\n\tvar ue *url.Error\n\tif errors.As(err, &ue) { return ue.Err }\n\treturn err\n}\n',
    'ai/tools.py': 'TOOLS = [{"name": "save_contact_details", "description": "Save the email and phone"}]\ndef save(cur, email):\n    if cur.email is not None:\n        return "already has an email"\n',
    'server/portal.go': 'package s\nfunc redeem(h string) {\n\tdb.QueryRow(`SELECT contact_id FROM portal_tokens WHERE id = ?`, h).Scan(&cid)\n\tres, _ := db.Exec(`DELETE FROM portal_tokens WHERE id = ?`, h)\n\tif n, _ := res.RowsAffected(); n != 1 { return }\n}\nfunc logout(h string) {\n\tdb.Exec(`DELETE FROM portal_tokens WHERE id = ?`, h)\n}\n',
  });
  const r = await scan(dir);
  const rules = ['web/svg-exact-type-check', 'injection/regex-html-sanitizer', 'injection/like-wildcards', 'ready/max-plus-one-number', 'auth/reply-to-identity', 'web/token-in-request-url', 'ai/tool-edits-identity', 'auth/token-redeemed-two-steps'];
  const noisy = r.findings.filter((f) => rules.includes(f.ruleId));
  assert.deepEqual(noisy.map((f) => `${f.ruleId}@${f.file}:${f.line}`), []);
  cleanup(dir);
});
