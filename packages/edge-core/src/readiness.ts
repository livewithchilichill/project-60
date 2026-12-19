export type ReadinessReason =
  | 'database_binding_missing'
  | 'cursor_secret_missing_or_invalid'
  | 'schema_missing_or_incompatible'
  | 'database_unavailable';

export interface PublicReadReadiness {
  ready: boolean;
  reasons: readonly ReadinessReason[];
}
