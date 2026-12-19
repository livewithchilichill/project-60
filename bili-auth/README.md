# server/bili-auth — self-hosted bili-auth OAuth bridge artifacts

Deployment artifacts for the **self-hosted** [icyux/bili-auth](https://github.com/icyux/bili-auth)
DM-auth OAuth bridge that Lw/CC rides for bilibili login (addendum R4,
PROVIDER_OAUTH_RESEARCH_FREEZE §1). **We do not use the public instance**
`bili-auth.icyu.me:41259` (supply-chain boundary). The operational runbook
(bot prerequisites, rotation, capacity, risk register, probe/circuit semantics)
is [`project-60/docs/OAUTH_PROVIDERS_AND_BRIDGES.md`](../docs/OAUTH_PROVIDERS_AND_BRIDGES.md).

These files are templates. They deploy nothing by themselves and contain no
credentials. Deployment and provider enablement are separate user-authorized
steps; until then the runtime keeps bilibili honestly `provider_disabled`.

## Optional FaaS relay for embedded verification

`faas-proxy-huawei.mjs` is a standalone ES module for the embedded Passport
Bilibili collector, not the enterprise OAuth bridge below. Use a runtime with
ES modules and Web Fetch (Node.js 18 or newer on the cloud platforms).

| Runtime | Entry |
| --- | --- |
| Huawei FunctionGraph / Volcano Engine veFaaS / Alibaba FC HTTP gateway events | `faas-proxy-huawei.handler` |
| Tencent SCF API Gateway events | `faas-proxy-huawei.main_handler` |
| Alibaba FC HTTP request/response runtime (FC HTTP response methods or Node HTTP) | `faas-proxy-huawei.handler` with the runtime's HTTP handler signature |
| Custom HTTP runtime | `node faas-proxy-huawei.mjs` (`PORT`, default `8000`) |
| Web Fetch / Deno / Bun | import the named `fetch` handler; Bun also supports the default `{ fetch }` export |

Expose a POST HTTPS endpoint and configure `BILI_PROXY_SECRET` on the relay.
Set the same secret and endpoint in Dashboard under `#passport/bili-auth`.
The relay receives the verification bot Cookie and returns data used to prove
identity: operate it on a trusted service and disable request-body logging.
For Deno, grant its environment and network permissions to the hosting script.
In event mode the HTTP gateway must propagate the returned `statusCode`,
`headers` and `body` to the caller.

## Supply-chain pin

| Fact | Value |
| --- | --- |
| Upstream | `icyux/bili-auth` (Apache-2.0, Python/Flask/Docker) |
| Pinned commit | `c0fe76b094be3d3a5b64b1200eaf72dc774549be` (v0.7.3, 2026-10-01) |
| Local patch | `patches/0001-forward-oauth-state.patch` (**required**, see below) |
| Runtime base | `python:3.11.5-slim-bullseye`, container port 80, gunicorn |
| Health face | `GET /api/status` → `{status:'up'\|'degraded', msg}` (v0.7.3) |

The Docker Hub image `icyu/bili-auth` is amd64-only and documented as "pull
latest" with no pinned tag (and the Docker path is upstream-flagged as testing
phase). We therefore **build from the checked-out commit** rather than pull a
floating image. The runtime constant `BILI_AUTH_PINNED_COMMIT`
(`apps/api/src/provider-assembly.ts`) references the same pin.

## Why the local patch is required

Better Auth's genericOAuth social channel binds every callback to a signed
`auth-state:` cookie + single-use verification row; the callback must return the
exact `state` query parameter. Source verification at the pinned commit shows
upstream `server/static/authorize.js` `redirectCallback()` appends only `code=`
and **drops `state`**. Without the patch every bilibili callback fails the
official state check (proven by the negative leg in
`apps/api/test/provider-assembly.workerd.integration.mjs`). The patch forwards
`state` verbatim and changes nothing else. It is a supply-chain-visible local
modification — re-apply and re-verify on every upstream bump.

## Prepare the build context

Run on the approved self-hosted host (Docker + git + patch available). Keep the
clone outside this repo; `./upstream` is the build context.

```sh
cd server/bili-auth
git clone https://github.com/icyux/bili-auth.git upstream
git -C upstream checkout c0fe76b094be3d3a5b64b1200eaf72dc774549be
# Apply the required state-forward patch (verifies clean against the pin).
(cd upstream && patch -p1 < ../patches/0001-forward-oauth-state.patch)
```

The upstream `Dockerfile` installs Python deps from the Tsinghua PyPI mirror
(`pypi.tuna.tsinghua.edu.cn`); the build host must reach it (or adjust the index
in the checked-out Dockerfile — record any such change as a local deviation).

## credential.toml (bot account — secret, never commit)

Create `server/bili-auth/credential.toml` (mounted read-only at `/app/credential.toml`):

```toml
cookies = "<bot account cookie string copied from browser request headers>"
refresh_token = "<localStorage['ac_time_value'] from the bot browser session>"
```

- The bot is a normal Bilibili account that can send/receive private messages.
- Copy the full cookie string from an authenticated browser request header
  (the upstream doc does not enumerate individual cookie names; copy the whole
  `Cookie:` header value).
- `refresh_token` = the browser console value `localStorage['ac_time_value']`.
- **After extracting, clear the browser's Bilibili cookies** so browser-side
  refresh does not invalidate the bot credential (upstream `doc/deploy.md`).
- Rotation procedure: runbook "bot cookie 轮换".

## config.toml (service config — hmac_key is secret)

Create `server/bili-auth/config.toml` (mounted read-only at `/app/config.toml`).
Start from the upstream `server/config.toml` and set at least:

```toml
[service]
container = "gunicorn"
host = "0.0.0.0"
port = 80

[database]
type = "sqlite3"
# Point inside the persisted volume (docker-compose mounts bili-auth-db at /app/db).
path = "/app/db/bili-auth.db3"

[bili]
auto_user_agent = true
saveRawUserInfo = false   # /api/user returns {uid,name,avatar}; raw_data omitted

[oauth_service]
# base64 64-byte key. MUST be pinned: empty regenerates randomly each run and
# breaks state/HMAC continuity across restarts. Generate once:
#   head -c 64 /dev/random | base64
hmac_key = "<base64 64-byte key>"
```

## Initialize the persisted database (one-time)

The image initializes `/app/bili-auth.db3` at build time only. With the DB path
moved into the volume, initialize the schema there once before first start
(the schema file ships in the image at `/app/schema_sqlite3.sql`):

```sh
cd server/bili-auth
cp .env.example .env   # adjust BILI_AUTH_BIND if needed
docker compose build
docker compose run --rm bili-auth python3 -c \
  "import sqlite3; db=sqlite3.connect('/app/db/bili-auth.db3'); db.executescript(open('/app/schema_sqlite3.sql').read()); db.close()"
```

## Start and verify

```sh
docker compose up -d
# Health face (through the host reverse proxy HTTPS origin in production):
curl -s http://127.0.0.1:8080/api/status   # expect {"status":"up","msg":"ok"}
```

Then register the OAuth application and inject credentials per the runbook
("OAuth 应用注册与凭据注入"): create the app via the instance UI
(`/oauth/application/new`, bot-authenticated), set the app **prefix** to the
exact callback URL `https://passport.livewith.cc/api/auth/callback/bilibili`
(the bridge enforces `redirect_uri.indexOf(prefix) === 0`), and inject the issued
`client_id`/`client_secret` into `identity_provider_config` via the Admin managed
command. Set the Worker managed variable `BILI_AUTH_ORIGIN=https://<instance-host>`.
Enablement (`enabled=1`) stays a separate user-authorized Admin action.

## Runtime integration semantics

- `BILI_AUTH_ORIGIN` absent/invalid → bilibili not assembled → honest
  `provider_disabled` (`parseBiliAuthOrigin`, `apps/api/src/provider-assembly.ts`).
- Health probe `GET /api/status` with a TTL circuit breaker: `degraded`/down →
  bilibili-only `provider_disabled`; other providers unaffected
  (`refreshBiliAuthBridge` / `requireEnabledProvider`).
- Bridge OAuth shape (source-verified): `POST /oauth/access_token` query
  parameters → `{token,user}` (getToken hook); `GET /api/user` Bearer →
  `{uid,name,avatar}` (getUserInfo hook); subject = `uid` verbatim; no email →
  synthetic reserved-domain email (L1 §3); no PKCE → `pkce:false`.
