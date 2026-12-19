/// <reference types="vite/client" />

interface ImportMetaEnv {
  // BA-4 §11: explicit HTTPS Passport origin (or a loopback origin in the isolated local setup).
  // Unset and empty both mean absent. Only Vite DEV allows the local account-view fallback.
  readonly VITE_PASSPORT_ORIGIN?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
