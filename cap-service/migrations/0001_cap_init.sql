PRAGMA foreign_keys = ON;

CREATE TABLE cap_site_keys (
  site_key TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  secret_hash TEXT NOT NULL,
  secret_enc TEXT,
  allowed_origins_json TEXT NOT NULL,
  protocol TEXT NOT NULL DEFAULT 'hashwx',
  hashwx_difficulty INTEGER NOT NULL DEFAULT 1000000,
  sha256_fallback INTEGER NOT NULL DEFAULT 1 CHECK (sha256_fallback IN (0, 1)),
  instrumentation INTEGER NOT NULL DEFAULT 1 CHECK (instrumentation IN (0, 1)),
  block_automated_browsers INTEGER NOT NULL DEFAULT 0 CHECK (block_automated_browsers IN (0, 1)),
  enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE cap_nonces (
  sig TEXT PRIMARY KEY,
  expires_at_ms INTEGER NOT NULL
);

CREATE INDEX cap_nonces_expiry_idx ON cap_nonces(expires_at_ms);

CREATE TABLE cap_tokens (
  token_key TEXT PRIMARY KEY,
  site_key TEXT NOT NULL,
  scope TEXT NOT NULL,
  expires_at_ms INTEGER NOT NULL,
  risk_flags_json TEXT,
  created_at_ms INTEGER NOT NULL
);

CREATE INDEX cap_tokens_site_expiry_idx ON cap_tokens(site_key, expires_at_ms);
CREATE INDEX cap_tokens_expiry_idx ON cap_tokens(expires_at_ms);

CREATE TABLE cap_events (
  id TEXT PRIMARY KEY,
  site_key TEXT NOT NULL,
  event_type TEXT NOT NULL,
  reason TEXT,
  ip_prefix TEXT,
  created_at_ms INTEGER NOT NULL
);

CREATE INDEX cap_events_site_created_idx ON cap_events(site_key, created_at_ms);
CREATE INDEX cap_events_type_created_idx ON cap_events(event_type, created_at_ms);
CREATE INDEX cap_events_created_idx ON cap_events(created_at_ms);

CREATE TABLE cap_rate_limits (
  bucket_key TEXT PRIMARY KEY,
  count INTEGER NOT NULL,
  reset_at_ms INTEGER NOT NULL
);

CREATE INDEX cap_rate_limits_reset_idx ON cap_rate_limits(reset_at_ms);
