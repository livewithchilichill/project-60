// P4 (third-party provider integration): the official provider assembly factory.
//
// Scope (addendum R3/R4, PROVIDER_OAUTH_RESEARCH_FREEZE §1/§3/§4):
// - google/microsoft/github ride the Better Auth 1.7.15 built-in social
//   providers through the SAME genericOAuth social-provider channel (the
//   registry's genericOAuth entry registers them as first-class social
//   providers; signIn.social + /api/auth/callback/:providerId).
// - bilibili rides the self-hosted icyux/bili-auth DM-auth OAuth bridge via a
//   generic bridge config. The bridge is NON-STANDARD (source-verified at
//   commit c0fe76b094be3d3a5b64b1200eaf72dc774549be, v0.7.3):
//     * POST /oauth/access_token takes client_id/client_secret/code as QUERY
//       parameters and answers {token, user:{uid,name,avatar}} — not the
//       standard {access_token,...} form → a getToken hook carries the exchange.
//     * GET /api/user answers {uid,name,avatar} with Authorization: Bearer.
//       The subject is the Bilibili user id verbatim (the bridge names it uid;
//       the contract calls the same numeric id mid — L1 §2.3 原样保持).
//     * The bridge has no email → a synthetic reserved-domain email per L1 §3
//       (stable per uid, emailVerified=false, never a credential/recovery key).
//     * No PKCE, no scope parameter → pkce:false, scopes:[] honestly.
//     * authorize.js drops the OAuth `state` parameter on the callback redirect
//       (source-verified). The self-hosted build MUST carry the state-forward
//       patch (server/bili-auth/patches, runbook); without it the official
//       state cookie check rejects every callback. The assembly cannot detect
//       that patch remotely — deployment verification owns it (runbook gate).
// - The bridge origin comes from the managed variable BILI_AUTH_ORIGIN. Absent
//   or invalid → bilibili is NOT assembled → the runtime gate keeps it honestly
//   provider_disabled. A health probe (GET /api/status → {status:'up'}) with a
//   TTL circuit breaker degrades ONLY bilibili when the instance is down.
//
// This module never enables a provider by itself: enablement stays the Admin
// identity_provider_config fact (enabled=1 + credentials) checked by
// requireEnabledProvider. The factory only builds the engine plugin configs
// for rows that already pass that gate, and registers the bridge probe fact.
import type { IdentityProviderId } from '@lwcc/contracts/identity-v2';
import type { GenericOAuthConfig } from 'better-auth/plugins/generic-oauth';
import {
  PROVIDER_DEFINITIONS,
  syntheticEmailFor,
  setBiliAuthBridgeState,
  getBiliAuthBridgeState,
  biliAuthBridgeReady,
  type BiliAuthBridgeState,
} from './identity-runtime.ts';
import type { PassportGenericOAuthProviderConfig } from './passport-plugins.ts';
import { embeddedBiliCredentialsReady, readPassportBiliConfig, type BiliAuthMode } from './passport-bili-config.ts';

// The pinned upstream commit the deployment artifacts build from (runbook +
// server/bili-auth). Kept here so the runtime face and the deploy artifacts
// reference one supply-chain pin.
export const BILI_AUTH_PINNED_COMMIT = 'c0fe76b094be3d3a5b64b1200eaf72dc774549be';

// Synthetic email namespace for bridge accounts without an email (L1 §3).
// Distinct from MIGRATION_NAMESPACE so new OAuth signups never collide with
// migrated reserved-domain addresses; the identifier is the uid verbatim.
export const BILI_AUTH_EMAIL_NAMESPACE = 'lwcc-bilibili-oauth';

// The registry-facing config: the frozen PassportGenericOAuthProviderConfig
// fields plus the optional genericOAuth hook surface the P4 passport-plugins
// wiring patch forwards verbatim. Typed against the official plugin config so
// the hooks can never drift from the engine's expected signatures.
export type OfficialProviderConfig = PassportGenericOAuthProviderConfig
  & Partial<Pick<GenericOAuthConfig, 'getToken' | 'getUserInfo' | 'accountSubject'>>;

class OAuthRedirectRefusedError extends Error {
  readonly status: number;
  constructor(status: number) {
    super('OAuth endpoint returned a redirect. Redirects are refused.');
    this.name = 'OAuthRedirectRefusedError';
    this.status = status;
  }
}

export async function fetchRefusingRedirects(fetcher: typeof fetch, url: string, init: RequestInit = {}): Promise<Response> {
  const response = await fetcher(url, { ...init, redirect: 'manual' });
  // Workers' Response type omits filtered responses that other fetchers can return.
  if ((response.type as string) === 'opaqueredirect' || (response.status >= 300 && response.status < 400)) {
    throw new OAuthRedirectRefusedError(response.status);
  }
  return response;
}

function oauthFetchErrorName(error: unknown): string {
  if (error instanceof OAuthRedirectRefusedError) return 'OAuthRedirectRefusedError';
  const name = (error as { name?: unknown } | null)?.name;
  return name === 'TypeError' || name === 'TimeoutError' || name === 'AbortError' || name === 'SyntaxError' ? name : 'Error';
}

// ---- BILI_AUTH_ORIGIN managed-variable shape -------------------------------------------

// Accepts exactly an https origin (scheme + host + optional port, no path /
// query / fragment / userinfo). http is admitted ONLY for loopback test
// assemblies via the explicit allowLoopbackHttp flag — production managed
// variables never set it. Returns the normalized origin or null (unassembled).
export function parseBiliAuthOrigin(value: unknown, options: { allowLoopbackHttp?: boolean } = {}): string | null {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  if (!trimmed || trimmed.length > 200) return null;
  let url: URL;
  try { url = new URL(trimmed); } catch { return null; }
  const loopback = url.hostname === '127.0.0.1' || url.hostname === 'localhost' || url.hostname === '::1';
  const httpsOk = url.protocol === 'https:';
  const loopbackHttpOk = url.protocol === 'http:' && options.allowLoopbackHttp === true && loopback;
  if (!httpsOk && !loopbackHttpOk) return null;
  if (url.username || url.password) return null;
  if (url.search || url.hash) return null;
  if (url.pathname !== '/' && url.pathname !== '') return null;
  if (!url.hostname) return null;
  return url.origin;
}

// ---- bridge health probe + circuit breaker ---------------------------------------------

export interface BiliAuthProbeResult {
  healthy: boolean;
  // Honest failure class for the provider_disabled reason (no secrets, no raw
  // upstream bodies): 'http_<status>' | 'status_<value>' | 'redirect_refused' | 'unreachable' | 'timeout' | 'invalid_response'.
  detail: string | null;
}

// GET {origin}/api/status — the bridge's own health face (v0.7.3 changelog:
// 新增健康状态指示与监控 API). 'up' = the bot message loop acked within 10 min
// and no 5xx in the last 10 min; 'degraded' = the bot loop or the service is
// unhealthy → the circuit opens (honest provider_disabled for bilibili only).
export async function probeBiliAuthHealth(origin: string, options: { fetcher?: typeof fetch; timeoutMs?: number } = {}): Promise<BiliAuthProbeResult> {
  const fetcher = options.fetcher ?? fetch;
  const timeoutMs = options.timeoutMs ?? 5_000;
  let response: Response;
  try {
    response = await fetchRefusingRedirects(fetcher, `${origin}/api/status`, {
      method: 'GET',
      headers: { Accept: 'application/json' },
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (error) {
    if (error instanceof OAuthRedirectRefusedError) return { healthy: false, detail: 'redirect_refused' };
    const name = oauthFetchErrorName(error);
    return { healthy: false, detail: name === 'TimeoutError' || name === 'AbortError' ? 'timeout' : 'unreachable' };
  }
  if (!response.ok) return { healthy: false, detail: `http_${response.status}` };
  let body: unknown;
  try { body = await response.json(); } catch { return { healthy: false, detail: 'invalid_response' }; }
  const status = (body as { status?: unknown })?.status;
  if (status === 'up') return { healthy: true, detail: null };
  return { healthy: false, detail: typeof status === 'string' ? `status_${status.slice(0, 32)}` : 'invalid_response' };
}

export interface BiliAuthCircuitOptions {
  fetcher?: typeof fetch;
  now?: () => number;
  // Probe result TTL. Within the TTL the cached outcome is reused (no per-request
  // upstream call); after it, the next assembly re-probes. A failed probe opens
  // the circuit for the same TTL — honest degradation, not a retry storm.
  ttlMs?: number;
  timeoutMs?: number;
}

// Refreshes the module-level bridge readiness fact consumed by
// requireEnabledProvider / passportProviderFaces / identityLinkStatus. Called by
// the worker assembly (P4 integration patch) before building provider configs.
// Never throws: an unreachable instance is a degraded fact, not a 503.
export async function refreshBiliAuthBridge(origin: string | null, options: BiliAuthCircuitOptions = {}): Promise<Readonly<BiliAuthBridgeState>> {
  const now = options.now ?? Date.now;
  const ttlMs = options.ttlMs ?? 30_000;
  const previous = getBiliAuthBridgeState();
  if (origin === null) {
    const next: BiliAuthBridgeState = { origin: null, healthy: false, checkedAt: now(), detail: null };
    setBiliAuthBridgeState(next);
    return next;
  }
  if (previous.origin === origin && previous.checkedAt > 0 && now() - previous.checkedAt < ttlMs) {
    return previous;
  }
  const probe = await probeBiliAuthHealth(origin, { fetcher: options.fetcher, timeoutMs: options.timeoutMs });
  const next: BiliAuthBridgeState = { origin, healthy: probe.healthy, checkedAt: now(), detail: probe.detail };
  setBiliAuthBridgeState(next);
  return next;
}

// ---- provider config factory ------------------------------------------------------------

// The credential facts the factory consumes: one identity_provider_config row
// that already passed requireEnabledProvider (enabled=1 + client_id + secret).
export interface ProviderCredentialFact {
  provider: IdentityProviderId;
  clientId: string;
  clientSecret: string;
}

export interface ProviderAssemblyOptions {
  // Validated BILI_AUTH_ORIGIN (parseBiliAuthOrigin output). null/undefined =
  // the bridge is not assembled → bilibili is skipped honestly.
  biliAuthOrigin?: string | null;
  biliMode?: BiliAuthMode;
  fetcher?: typeof fetch;
}

// Built-in social providers assembled through the genericOAuth channel. The
// endpoint facts come from PROVIDER_DEFINITIONS (the frozen contract order);
// google/microsoft use OIDC scopes with PKCE S256; github uses pkce: false
// (GitHub OAuth Apps ignore code_challenge and rely on state + client_secret).
const BUILTIN_SOCIAL_PROVIDERS: readonly IdentityProviderId[] = ['google', 'microsoft', 'github'];

const PASSPORT_USER_AGENT = 'LiveWithChiliChill-Passport/1.0';
const GITHUB_TOKEN_ERROR_CODES = new Set([
  'incorrect_client_credentials', 'redirect_uri_mismatch', 'bad_verification_code', 'unverified_user_email',
]);
const text = (value: unknown): string => typeof value === 'string' ? value.trim() : '';
const emailAddress = (value: unknown): string => {
  const email = text(value);
  return /^[^\s@]+@[^\s@]+$/.test(email) ? email : '';
};
const githubId = (id: unknown): string => typeof id === 'number' && Number.isSafeInteger(id) ? String(id) : text(id);

function oidcUsername(value: unknown): string {
  const username = text(value);
  // Entra guest UPNs are tenant-local aliases, not mailbox addresses or names.
  return /#ext#/i.test(username) ? '' : username;
}

function jsonRecord(value: unknown): Record<string, unknown> {
  return value && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : {};
}

function decodeIdToken(idToken?: string): Record<string, unknown> {
  try {
    const segments = idToken?.split('.');
    const payload = segments?.[1];
    if (segments?.length !== 3 || !payload || !/^[\w-]+$/.test(payload)) return {};
    const padded = payload.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(payload.length / 4) * 4, '=');
    const binary = atob(padded);
    return jsonRecord(JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: false }).decode(Uint8Array.from(binary, (char) => char.charCodeAt(0)))));
  } catch { return {}; }
}

async function fetchOAuthJson(
  fetcher: typeof fetch, provider: IdentityProviderId, stage: 'userinfo' | 'emails', url: string, accessToken: string,
): Promise<unknown> {
  const headers = {
    Authorization: `Bearer ${accessToken}`,
    Accept: provider === 'github' ? 'application/vnd.github+json' : 'application/json',
    'User-Agent': PASSPORT_USER_AGENT,
    ...(provider === 'github' ? { 'X-GitHub-Api-Version': '2022-11-28' } : {}),
  };
  let response: Response | undefined;
  try {
    response = await fetchRefusingRedirects(fetcher, url, { method: 'GET', headers, signal: AbortSignal.timeout(10_000) });
    if (response.ok) return await response.json();
    console.error('OAuth profile request failed', { provider, stage, status: response.status });
  } catch (error) {
    // Never emit upstream error messages, which can embed request URLs or response data.
    console.error('OAuth profile request failed', {
      provider, stage,
      ...(response ? { status: response.status } : {}),
      errorName: oauthFetchErrorName(error),
    });
  }
  return null;
}

function builtinConfig(fact: ProviderCredentialFact, fetcher: typeof fetch): OfficialProviderConfig {
  const definition = PROVIDER_DEFINITIONS[fact.provider];
  const config: OfficialProviderConfig = {
    providerId: fact.provider,
    clientId: fact.clientId,
    clientSecret: fact.clientSecret,
    authorizationUrl: definition.authorizeUrl,
    tokenUrl: definition.tokenUrl,
    userInfoUrl: definition.profileUrl,
    scopes: definition.scopes.split(' ').filter(Boolean),
    pkce: definition.pkce,
  };
  if (fact.provider === 'github') return {
    ...config,
    authorizationHeaders: { 'User-Agent': PASSPORT_USER_AGENT },
    accountSubject: ({ profile }) => {
      const id = githubId(profile.id);
      if (!id) throw new Error('GitHub profile missing id');
      return id;
    },
    getUserInfo: async (tokens) => {
      const rawError = jsonRecord(tokens.raw).error;
      if (!tokens.accessToken || rawError) {
        let code = rawError ? 'token_error' : 'missing_access_token';
        if (typeof rawError === 'string' && GITHUB_TOKEN_ERROR_CODES.has(rawError)) code = rawError;
        console.error('GitHub OAuth token missing/error', { code });
        return null;
      }
      const profile = jsonRecord(await fetchOAuthJson(fetcher, 'github', 'userinfo', definition.profileUrl, tokens.accessToken));
      const id = githubId(profile.id);
      if (!id) return null;
      let email = emailAddress(profile.email);
      if (!email) {
        const entries = await fetchOAuthJson(fetcher, 'github', 'emails', 'https://api.github.com/user/emails', tokens.accessToken);
        if (Array.isArray(entries)) {
          const verified = entries.map(jsonRecord).filter((entry) => entry.verified === true && emailAddress(entry.email));
          email = emailAddress((verified.find((entry) => entry.primary === true) ?? verified[0])?.email);
        }
      }
      return {
        id, name: (text(profile.name) || text(profile.login) || 'GitHub User').slice(0, 48),
        email: email || syntheticEmailFor(id, 'lwcc-github-oauth'), emailVerified: Boolean(email),
        image: typeof profile.avatar_url === 'string' ? profile.avatar_url : undefined,
      };
    },
  };
  const microsoft = fact.provider === 'microsoft';
  return {
    ...config,
    // Without discovery genericOAuth defaults to profile.id, even for OIDC.
    accountSubject: ({ profile }) => {
      const sub = profile.sub ?? profile.id;
      if (typeof sub !== 'string' || !sub) throw new Error('OIDC profile missing subject');
      return sub;
    },
    getUserInfo: async (tokens) => {
      // These claims come from the server-side authorization-code exchange.
      const idToken = decodeIdToken(tokens.idToken);
      const tokenSub = text(idToken.sub);
      const tokenName = text(idToken.name);
      const preferredUsername = oidcUsername(idToken.preferred_username);
      const tokenEmail = emailAddress(idToken.email);
      const tokenAliasEmail = emailAddress(preferredUsername) || emailAddress(oidcUsername(idToken.upn));
      const userInfo = tokens.accessToken && (!tokenSub || !tokenName || !(tokenEmail || tokenAliasEmail))
        ? jsonRecord(await fetchOAuthJson(fetcher, fact.provider, 'userinfo', definition.profileUrl, tokens.accessToken)) : {};
      const profileSub = text(userInfo.sub) || text(userInfo.id);
      if (tokenSub && profileSub && tokenSub !== profileSub) return null;
      const sub = tokenSub || profileSub;
      if (!sub) return null;
      const profileEmail = emailAddress(userInfo.email);
      const rawEmail = tokenEmail || profileEmail || tokenAliasEmail
        || emailAddress(oidcUsername(userInfo.preferred_username)) || emailAddress(oidcUsername(userInfo.upn));
      const emailVerified = Boolean(rawEmail && (
        (rawEmail === tokenEmail && idToken.email_verified === true)
        || (rawEmail === profileEmail && userInfo.email_verified === true)
      ));
      const name = tokenName || text(userInfo.name) || preferredUsername
        || rawEmail.split('@')[0] || (microsoft ? 'Microsoft User' : 'Google User');
      return {
        id: sub, sub, name: name.slice(0, 48),
        email: rawEmail || syntheticEmailFor(sub, microsoft ? 'lwcc-microsoft-oauth' : 'lwcc-google-oauth'),
        emailVerified, image: text(idToken.picture) || text(userInfo.picture) || undefined,
      };
    },
  };
}

// The bilibili bridge config. The getToken/getUserInfo hooks carry the
// non-standard exchange and the uid→subject mapping; accountSubject pins the
// subject to the uid verbatim (auditable, never the mapped local user).
// mapProfileToUser is deliberately absent — it must never return id
// (RESEARCH_FREEZE §4). The synthetic email is stable per uid and lives on the
// reserved placeholder domain (L1 §3): emailVerified=false, never a
// login/recovery key (the credential paths reject placeholder domains).
export function biliAuthBridgeConfig(fact: ProviderCredentialFact, origin: string, fetcher: typeof fetch = fetch): OfficialProviderConfig {
  const definition = PROVIDER_DEFINITIONS.bilibili;
  const authorizationUrl = new URL(definition.authorizeUrl, origin).href;
  const tokenUrl = new URL(definition.tokenUrl, origin).href;
  const userInfoUrl = new URL(definition.profileUrl, origin).href;
  return {
    providerId: 'bilibili',
    clientId: fact.clientId,
    clientSecret: fact.clientSecret,
    authorizationUrl,
    tokenUrl,
    userInfoUrl,
    scopes: [],
    pkce: false,
    accountSubject: ({ profile }) => {
      // getUserInfo below validates uid before this resolver ever runs; the
      // subject is the Bilibili user id verbatim (L1 §2.3).
      const uid = (profile as { uid?: unknown }).uid;
      if (typeof uid !== 'string' || !/^[1-9][0-9]{0,15}$/.test(uid)) {
        throw new Error('bili-auth profile carries no valid uid subject');
      }
      return uid;
    },
    getToken: async ({ code }) => {
      // The bridge takes the exchange parameters as QUERY parameters (source:
      // server/service/oauth.py createAccessToken reads request.args). The
      // client secret travels server-side only; the URL never reaches a browser.
      const url = new URL(tokenUrl);
      url.searchParams.set('client_id', fact.clientId);
      url.searchParams.set('client_secret', fact.clientSecret);
      url.searchParams.set('code', code);
      const response = await fetchRefusingRedirects(fetcher, url.href, {
        method: 'POST',
        headers: { Accept: 'application/json' },
        signal: AbortSignal.timeout(10_000),
      }).catch((error: unknown) => {
        if (error instanceof OAuthRedirectRefusedError) throw error;
        // The engine logs exchange failures. Keep the credential-bearing URL out of them.
        throw new Error(`bili-auth token exchange failed: ${oauthFetchErrorName(error)}`);
      });
      if (!response.ok) throw new Error(`bili-auth token exchange failed: http_${response.status}`);
      const { token } = jsonRecord(await response.json().catch(() => null));
      if (typeof token !== 'string' || !token) throw new Error('bili-auth token exchange failed: invalid_response');
      return { accessToken: token, tokenType: 'Bearer' };
    },
    getUserInfo: async (tokens) => {
      if (!tokens.accessToken) return null;
      const profile = jsonRecord(await fetchOAuthJson(fetcher, 'bilibili', 'userinfo', userInfoUrl, tokens.accessToken));
      const uid = typeof profile.uid === 'number' && Number.isSafeInteger(profile.uid) && profile.uid > 0 ? String(profile.uid)
        : typeof profile.uid === 'string' && /^[1-9][0-9]{0,15}$/.test(profile.uid) ? profile.uid : null;
      if (!uid) return null;
      return {
        // id = the subject verbatim (uid) for the default non-OIDC resolver;
        // accountSubject above pins the same value explicitly.
        id: uid,
        uid,
        name: typeof profile.name === 'string' ? profile.name : '',
        image: typeof profile.avatar === 'string' ? profile.avatar : undefined,
        email: syntheticEmailFor(uid, BILI_AUTH_EMAIL_NAMESPACE),
        emailVerified: false,
      };
    },
  };
}

// Build the engine plugin configs for every credential fact that already passed
// the runtime gate. bilibili is included ONLY when the bridge origin is
// assembled; the caller (worker assembly) refreshes the bridge health fact
// first and skips bilibili when the circuit is open. Unknown/unsupported
// providers (qq/wechat/xiaohongshu this round) are never assembled here.
export function buildOfficialProviderConfigs(
  facts: readonly ProviderCredentialFact[],
  options: ProviderAssemblyOptions = {},
): OfficialProviderConfig[] {
  const origin = options.biliAuthOrigin ?? null;
  const fetcher = options.fetcher ?? fetch;
  const configs: OfficialProviderConfig[] = [];
  for (const fact of facts) {
    if (BUILTIN_SOCIAL_PROVIDERS.includes(fact.provider)) {
      configs.push(builtinConfig(fact, fetcher));
    } else if (fact.provider === 'bilibili' && options.biliMode === 'enterprise_api' && origin !== null) {
      configs.push(biliAuthBridgeConfig(fact, origin, fetcher));
    }
    // qq/wechat/xiaohongshu: no assembly this round (verdict table) — the gate
    // keeps them honestly disabled; linked rows stay inert.
  }
  return configs;
}

// Review #1/#6 closure: ONE enabled-rows query per request instead of seven
// serial per-provider reads on every host face (media/static/feed included).
// The fingerprint carries updated_at_ms so a client_secret rotation (client_id
// unchanged) rebuilds the cached engine on the next request. Bridge health is
// evaluated here per request from the module-level probe fact; the probe itself
// runs in ctx.waitUntil (see worker) so no user request blocks on the bridge.
export interface ProviderAssemblySnapshot {
  configs: OfficialProviderConfig[];
  fingerprint: string;
  biliMode: BiliAuthMode;
}

export async function assembleOfficialProviders(db: D1Database, biliAuthOrigin: string | null, identitySecret?: string): Promise<ProviderAssemblySnapshot> {
  const bili = await readPassportBiliConfig(db);
  const biliMode = bili?.active_mode ?? 'disabled';
  const bridgeReady = biliAuthBridgeReady(biliAuthOrigin);
  const embeddedReady = biliMode === 'bili_auth' && await embeddedBiliCredentialsReady(bili, identitySecret);
  const rows = (await db.prepare(
    'SELECT provider, client_id, client_secret, updated_at_ms FROM identity_provider_config WHERE enabled = 1 ORDER BY provider',
  ).all<{ provider: IdentityProviderId; client_id: string | null; client_secret: string | null; updated_at_ms: number }>()).results ?? [];
  const facts: ProviderCredentialFact[] = [];
  for (const row of rows) {
    if (!row.client_id || !row.client_secret) continue;
    if (row.provider === 'bilibili') {
      if (biliMode !== 'enterprise_api' || !bridgeReady || !row.client_secret.trim()) continue;
    } else if (!BUILTIN_SOCIAL_PROVIDERS.includes(row.provider)) {
      continue;
    }
    facts.push({ provider: row.provider, clientId: row.client_id, clientSecret: row.client_secret });
  }
  return {
    configs: buildOfficialProviderConfigs(facts, { biliAuthOrigin, biliMode }),
    fingerprint: JSON.stringify({ providers: rows.map((row) => [row.provider, row.client_id, row.updated_at_ms, Boolean(row.client_secret)]),
      biliMode, biliAuthOrigin, ready: biliMode === 'enterprise_api' ? bridgeReady && facts.some(fact => fact.provider === 'bilibili') : embeddedReady,
      biliRevision: bili?.revision ?? 0 }),
    biliMode,
  };
}

// True when the bridge probe fact is stale (or absent) and a background refresh
// is due. The worker schedules refreshBiliAuthBridge via ctx.waitUntil only then.
export function biliAuthProbeDue(ttlMs = 30_000, now: () => number = Date.now, origin?: string): boolean {
  const state = getBiliAuthBridgeState();
  return (origin !== undefined && state.origin !== origin) || state.checkedAt === 0 || now() - state.checkedAt >= ttlMs;
}
