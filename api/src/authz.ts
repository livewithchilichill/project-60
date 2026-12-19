// Shared authorization and request-guard middleware now lives in the versioned
// identity protocol. Project-60 keeps this compatibility export for its own
// route modules and the single-Worker assembly.
export * from '@lwcc/identity-protocol/authz';
