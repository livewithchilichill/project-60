// Re-export the shared HTTP error envelope implementation from the identity
// protocol so protocol middleware and edge-core consumers share one ApiFailure
// class identity.
export * from '@lwcc/identity-protocol/errors';
