// BA4-P2-O: the centralized declarative plugin registry (BA4_REPLACEABILITY_ADDENDUM
// §2 扩展准入). Every official or community extension enters the engine only through
// this compile-time list; unapproved entries or missing configuration stay disabled
// by default. Each registration carries its version surface, data owner, startup
// condition, migration and rollback note so a new official plugin costs exactly
// "install + register + migrate" with no engine-graph edits.
//
// Production context: username only. customSession and genericOAuth activate only
// in explicit verification/test assemblies (BA4-P2-O card: 隔离验证用；未配置禁用).
import { username as usernamePlugin } from 'better-auth/plugins/username';
import { customSession, genericOAuth } from 'better-auth/plugins';
import type { BetterAuthPlugin } from 'better-auth';
import type { GenericOAuthConfig } from 'better-auth/plugins/generic-oauth';
import type { ContentSafetyPort } from '@lwcc/edge-core/core-ports';
import { validRegistrationDisplayName } from './identity-better-auth.ts';
import { createPasskeyPlugin, createPasskey2faPlugin, type PasskeyPluginOptions } from './passport-passkey.ts';
import { createPassportEmailPlugin, type EmailVerificationOptions } from './passport-email.ts';
import { captureOAuthSubject, createPassportOAuthChoicePlugin } from './passport-oauth-choice.ts';

export const USERNAME_PLUGIN_CONFIG = {
  minUsernameLength: 3,
  maxUsernameLength: 32,
  usernameNormalization: (value: string) => value.trim().toLowerCase(),
  usernameValidator: (value: string) => /^[a-z0-9][a-z0-9._-]{2,31}$/.test(value),
  validationOrder: { username: 'post-normalization' as const },
};

export interface PassportGenericOAuthProviderConfig {
  providerId: string;
  clientId: string;
  clientSecret: string;
  authorizationUrl: string;
  tokenUrl: string;
  userInfoUrl: string;
  scopes: string[];
  pkce: boolean;
  authorizationHeaders?: Record<string, string>;
  // P4 (addendum R4): optional genericOAuth hook pass-through for non-standard
  // bridges and provider-specific profile mappings.
  getToken?: GenericOAuthConfig['getToken'];
  getUserInfo?: GenericOAuthConfig['getUserInfo'];
  accountSubject?: GenericOAuthConfig['accountSubject'];
}

export interface PassportSessionProjection {
  // customSession 验证装配：投影附加字段（只读、遵从 DTO 边界；不承担持久化或权限写入）。
  additionalSessionFields?: (session: { userId: string; expiresAt: Date }, user: { id: string }) => Record<string, unknown>;
}

export interface PassportPluginContext {
  contentSafety?: ContentSafetyPort;
  // BA-4 §7: registration gate fact (drives official disableSignUp upstream).
  registrationEnabled: boolean;
  // Official provider assembly readiness: full credential configs supplied.
  officialProviders?: PassportGenericOAuthProviderConfig[];
  oauthChoiceOrigin?: string;
  passportBiliOrigin?: string;
  biliEnterpriseOrigin?: string | null;
  // customSession projection (verification assemblies only).
  sessionProjection?: PassportSessionProjection;
  // P3 (addendum R5/R8): passkey 2FA assembly readiness. rpID + the exact
  // three-slot origin list supply both the official passkey plugin and the
  // custom passkey-2fa plugin; absent → both stay disabled (no passkey surface).
  passkeyOptions?: PasskeyPluginOptions;
  securityDb?: D1Database;
  // EMAIL_VERIFICATION_FREEZE §2: registration verify-then-create assembly.
  // Supplied by the production governance block (the egress port may be
  // not-ready — registration then answers the honest 503 face). Absent keeps
  // the legacy direct sign-up for local/test assemblies.
  emailVerification?: EmailVerificationOptions;
}

export interface PassportPluginRegistration {
  id: string;
  // 官方插件工厂；factory 只在 enabled 判定通过后被调用。
  factory: (context: PassportPluginContext) => BetterAuthPlugin;
  enabled: (context: PassportPluginContext) => boolean;
  // 冻结补件登记项：版本面、数据 Owner、启动条件、迁移与回退。
  versionSurface: string;
  dataOwner: string;
  startupCondition: string;
  migrations: string;
  fallback: string;
}

export const PASSPORT_PLUGIN_REGISTRY: readonly PassportPluginRegistration[] = Object.freeze([
  {
    id: 'username',
    factory: () => usernamePlugin(USERNAME_PLUGIN_CONFIG),
    enabled: () => true,
    versionSurface: 'better-auth/plugins/username (engine-pinned version)',
    dataOwner: 'BA user table columns username/displayUsername (@lwcc schema 0016+)',
    startupCondition: 'always (首发启用)',
    migrations: 'none beyond the approved BA schema (username/displayUsername columns)',
    fallback: 'remove from registry → engine refuses username sign-in; password/email flows unaffected',
  },
  {
    id: 'customSession',
    factory: (context: PassportPluginContext) => customSession(async (session) => {
      const projection = context.sessionProjection?.additionalSessionFields;
      if (!projection) return session;
      return { ...session, user: { ...session.user, ...(projection(session.session, session.user) ?? {}) } };
    }),
    enabled: (context) => Boolean(context.sessionProjection),
    versionSurface: 'better-auth/plugins customSession (engine-pinned version)',
    dataOwner: 'read-only projection; no storage ownership',
    startupCondition: 'verification assemblies only (开/关/回切验证)',
    migrations: 'none (read-only)',
    fallback: 'disable in context → plain session shape returns; no data migration',
  },
  {
    id: 'genericOAuth',
    factory: (context: PassportPluginContext) => genericOAuth({
      config: (context.officialProviders ?? []).map((provider) => ({
        providerId: provider.providerId,
        clientId: provider.clientId,
        clientSecret: provider.clientSecret,
        authorizationUrl: provider.authorizationUrl,
        tokenUrl: provider.tokenUrl,
        userInfoUrl: provider.userInfoUrl,
        scopes: provider.scopes,
        pkce: provider.pkce,
        ...(provider.authorizationHeaders ? { authorizationHeaders: provider.authorizationHeaders } : {}),
        ...(provider.getToken ? { getToken: provider.getToken } : {}),
        ...(provider.getUserInfo ? { getUserInfo: provider.getUserInfo } : {}),
        ...(context.oauthChoiceOrigin ? {
          // All new accounts on the Passport face use its pending-create form.
          // The provider callback still signs in or links an existing account.
          disableSignUp: true,
          accountSubject: captureOAuthSubject(provider.providerId, provider.accountSubject),
        } : { disableSignUp: !context.registrationEnabled, accountSubject: provider.accountSubject }),
      })),
    }),
    enabled: (context) => Boolean(context.officialProviders?.length),
    versionSurface: 'better-auth/plugins genericOAuth (engine-pinned version)',
    dataOwner: 'BA account table rows for the configured provider ids',
    startupCondition: 'full provider credential assembly supplied (真实 OAuth 后置；未配置禁用)',
    migrations: 'BA account schema already present; provider rows ride identity_provider_config enablement',
    fallback: 'disable in context → providers answer honest provider_disabled; linked accounts stay inert',
  },
  {
    id: 'passport-oauth-choice',
    factory: (context) => createPassportOAuthChoicePlugin({
      origin: (context.oauthChoiceOrigin ?? context.passportBiliOrigin)!, db: context.securityDb!, registrationEnabled: context.registrationEnabled,
      passkeyOptions: context.passkeyOptions, biliEnterpriseOrigin: context.biliEnterpriseOrigin,
      contentSafety: context.contentSafety,
    }),
    enabled: (context) => Boolean((context.oauthChoiceOrigin || context.passportBiliOrigin) && context.securityDb),
    versionSurface: 'Better Auth callback after-hook and verified OAuth state',
    dataOwner: 'verification rows in the oauth-pending-* namespace',
    startupCondition: 'Passport origin and security database configured',
    migrations: 'none (existing verification, account and user tables)',
    fallback: 'remove oauthChoiceOrigin to use the standard OAuth callback',
  },
  {
    // P3 (addendum R5/R6/R8): official passkey plugin — registration + self-service
    // management only. The passwordless authentication pair is governance-blocked
    // by the passkey-2fa before-hook (403 passkey_passwordless_disabled).
    id: 'passkey',
    factory: (context: PassportPluginContext) => createPasskeyPlugin(context.passkeyOptions!),
    enabled: (context) => Boolean(context.passkeyOptions && context.passkeyOptions.origins.length > 0),
    versionSurface: '@better-auth/passkey@1.7.15 (peer-locked to better-auth 1.7.15 / better-call 1.4.4; matrix B leg passkey@1.7.27 lockstep)',
    dataOwner: 'passkey table (0028_passkey_2fa.sql); Passport verification advances the counter',
    startupCondition: 'passkeyOptions supplied (rpID + non-empty three-slot origins); worker.ts always supplies it under the engine flag',
    migrations: '0028_passkey_2fa.sql (additive; 0024 bytes untouched)',
    fallback: 'remove passkeyOptions → plugin unmounts; existing passkey rows stay inert (no 2FA interception, credential login issues a session directly)',
  },
  {
    // P3 (addendum R8): custom 2FA interception plugin. Mirrors the official
    // two-factor 1.7.15 revoke-three-step + verification pending idiom, extended
    // to social/callback sign-in, terminated by @simplewebauthn/server verify.
    id: 'passkey-2fa',
    factory: (context) => createPasskey2faPlugin(context.passkeyOptions!, context.securityDb!),
    enabled: (context) => Boolean(context.securityDb && context.passkeyOptions?.origins.length),
    versionSurface: 'custom plugin over @simplewebauthn/server@13.3.2 + better-auth 1.7.15 internalAdapter/cookies (version-pinned, no stability promise)',
    dataOwner: 'verification table pending/attempts/lock/failure rows (passkey-2fa-* namespace) + signed passkey_2fa cookie; passkey.counter advance on verify',
    startupCondition: 'passkeyOptions supplied (paired with the official passkey plugin so the passkey model is registered)',
    migrations: '0028 passkey table and 0033 security preferences',
    fallback: 'remove passkeyOptions → no interception; credential/social login issues a session directly; pending rows expire by TTL',
  },
  {
    // EMAIL_VERIFICATION_FREEZE §2: registration verify-then-create. The
    // /sign-up/email interception lives in the engine before-hook (after the
    // frozen governance checks); this entry carries the verify/resend endpoints.
    id: 'email-verification',
    factory: (context) => createPassportEmailPlugin(context.emailVerification!),
    enabled: (context) => Boolean(context.emailVerification),
    versionSurface: 'custom plugin over better-auth 1.7.15 internalAdapter/cookies + Cloudflare Email Service send_email binding (EMAIL)',
    dataOwner: 'verification table email-register-* pending/attempts/lock/failure/resend rows + signed email_register cookie; user/account/session rows created only by the verify step',
    startupCondition: 'emailVerification supplied (production governance block; egress port may be not-ready → honest 503)',
    migrations: '0031_email_verification.sql (policy/consumption tables; registration rows ride the core verification table)',
    fallback: 'remove emailVerification → legacy direct sign-up returns; pending rows expire by TTL',
  },
]);

export function activePassportPlugins(context: PassportPluginContext): BetterAuthPlugin[] {
  return PASSPORT_PLUGIN_REGISTRY
    .filter((entry) => entry.enabled(context))
    .map((entry) => entry.factory(context));
}

export function buildPassportPluginContext(options: { registrationEnabled?: boolean; pluginContext?: Partial<PassportPluginContext> }): PassportPluginContext {
  return {
    registrationEnabled: options.registrationEnabled !== false,
    ...(options.pluginContext ?? {}),
  };
}

// Re-exported so the display-name rule stays the single engine-side definition
// (server/security.mjs parity lives in identity-better-auth.ts).
export { validRegistrationDisplayName };
