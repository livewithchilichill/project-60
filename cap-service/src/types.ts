export interface Env {
  CAP_DB: D1Database;
  CAP_SECRET?: string;
  CAP_ADMIN_TOKEN?: string;
  CAP_BOOTSTRAP_SITE_KEY?: string;
  CAP_BOOTSTRAP_SECRET?: string;
  CAP_BOOTSTRAP_ALLOWED_ORIGINS?: string;
  CAP_CHALLENGE_RATE_LIMIT?: string;
  CAP_REDEEM_RATE_LIMIT?: string;
  CAP_SITEVERIFY_RATE_LIMIT?: string;
}

export interface SiteRecord {
  site_key: string;
  name: string;
  secret_enc: string | null;
  secret_hash: string;
  allowed_origins_json: string;
  protocol: ChallengeProtocol;
  hashwx_difficulty: number;
  sha256_fallback: number;
  instrumentation: number;
  block_automated_browsers: number;
  enabled: number;
  created_at: string;
  updated_at: string;
}

export type ChallengeProtocol = 'hashwx' | 'sha256-pow';

export interface ChallengeConfig {
  protocol: ChallengeProtocol;
  difficulty: number;
  sha256Fallback: boolean;
  instrumentation: boolean;
  blockAutomatedBrowsers: boolean;
}

export interface PublicSite {
  siteKey: string;
  name: string;
  secret: string;
  secretHash: string;
  allowedOrigins: string[];
  challenge: ChallengeConfig;
  enabled: boolean;
}

export interface RequestContext {
  request: Request;
  env: Env;
  now: number;
}
