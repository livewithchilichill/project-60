# @lwcc/cap-service

Standalone Cloudflare Worker for the public `cap.livewith.cc` Cap service. It
uses the pinned `capjs-core@0.1.23` protocol and `cap-widget@0.1.65` browser
assets. The Wrangler action only performs a local dry-run bundle; deployment is
outside this package.

## Routes

- `POST /:siteKey/challenge` creates a native `capjs-core` challenge. The request
  `Origin` must match an enabled site's allowlist. Its response is the native
  `{ token, format: 2, challenges, expires }` object expected by cap-widget.
- `POST /:siteKey/redeem` validates the native challenge and atomically consumes its
  signature. It accepts JSON and `application/x-www-form-urlencoded`, returning
  `{ success: true, token, expires }` on success or
  `{ success: false, error, reason? }` on rejection.
- `POST /:siteKey/siteverify` consumes a site-bound verification token. It accepts
  service calls without `Origin`; when `Origin` is present it is validated.
  JSON/form fields are `secret` (the independently issued site secret) and
  `response`. Success is
  `{ success: true, siteKey, riskFlags }`; a missing/used/expired token is the exact
  `404 {"success":false,"error":"Token not found"}` denial.
- `GET /assets/widget.js`, `/assets/floating.js`,
  `/assets/cap_wasm_bg.wasm`, and `/assets/hashwx.wasm` serve immutable assets
  embedded from the pinned packages.
- `GET /health/live`, `GET /health/ready`, and `GET /health` expose process and
  D1 schema readiness.
- `/api/v1/admin/*` uses `Authorization: Bearer <CAP_ADMIN_TOKEN>`:
  `GET /overview`, `GET|POST /keys`, `PATCH|DELETE /keys/:siteKey`,
  `POST /keys/:siteKey/rotate-secret`, and `GET /events`. Events accept
  `siteKey`, `eventType`, `limit`, and either `cursor` or `offset`.

Create a key with:

```json
{
  "name": "Passport",
  "allowedOrigins": ["https://passport.livewith.cc"],
  "enabled": true,
  "protocol": "hashwx",
  "difficulty": 1000000,
  "instrumentation": false
}
```

The `201` response contains the generated `key.siteKey` and the plaintext `secret`.
`protocol` is `hashwx` (default) or `sha256-pow`. `difficulty` is `1..16`
for SHA-256 and `1..1000000000` for HashWX. `GET /keys` and `PATCH` omit
`secret`.

## Widget configuration

```html
<script>
  window.CAP_CUSTOM_WASM_URL = "https://cap.livewith.cc/assets/cap_wasm_bg.wasm";
  window.CAP_CUSTOM_HASHWX_URL = "https://cap.livewith.cc/assets/hashwx.wasm";
</script>
<script src="https://cap.livewith.cc/assets/widget.js" defer></script>
<cap-widget
  data-cap-api-endpoint="https://cap.livewith.cc/passport/"
></cap-widget>
```

`floating.js` can be loaded after `widget.js`; it delegates to a visible
`cap-widget` selected with `data-cap-floating`.

## Configuration

Secrets are set with `wrangler secret put`:

- `CAP_ADMIN_TOKEN`: at least 32 random bytes, required for admin routes.
- `CAP_SECRET`: at least 16 random bytes. It encrypts every per-site signing
  secret with AES-256-GCM and is never returned by an endpoint.
- `CAP_BOOTSTRAP_SECRET`: at least 16 bytes, used only as the initial plaintext
  secret for the configured bootstrap site.
- `CAP_BOOTSTRAP_SITE_KEY`: optional, defaults to `passport`.
- `CAP_BOOTSTRAP_ALLOWED_ORIGINS`: comma-separated exact origins. Production
  defaults to `https://passport.livewith.cc,https://api.livewith.cc`.

`CAP_DB` is independent from the community database. Replace the production
placeholder database ID with the provisioned D1 ID before deployment. Apply
`migrations/0001_cap_init.sql`
with Wrangler before `/health/ready` can pass. The bootstrap site is created on
the first public or verification request. Its plaintext secret is hashed and
encrypted before insertion. `INSERT OR IGNORE` guarantees a managed disabled or
rotated key is never overwritten by bootstrap configuration.

All failures are deny-first. Stored site secrets are encrypted with the global
`CAP_SECRET`; site verification compares the SHA-256 digest of the supplied
site secret with the stored digest before consuming a token. Admin responses
never expose stored secrets; newly issued or rotated secrets are returned only
in the mutating response. Rate limits use an IP digest. Events record only the IP prefix.
