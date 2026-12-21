# Security policy

Please report vulnerabilities privately through **Security → Report a vulnerability** on this
repository, not in a public issue. Include the affected route or file and the steps to reproduce it.

Only the latest version on the default branch gets security fixes.

## Running it safely

- Never commit `.dev.vars` or `wrangler.toml`.
- Back up `ONP_HOST_PRIVATE_KEY`. Anyone who has it can impersonate your server to your apps.
- Developer registration is open to anyone who can reach the panel. Each developer only sees their
  own data. If you don't want sign-ups, block `POST /api/developer/register`,
  `/api/admin/register` and `/api/seller/register` in Cloudflare.
- Client-side checks can be patched out by a determined user. Keep anything that matters on the server.
- Rate limits and login lockouts use Workers KV, which is eventually consistent. Add Cloudflare
  rate limiting rules if you need strict limits.
