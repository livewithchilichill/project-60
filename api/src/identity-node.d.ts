// S6-ID-W2-EDGE: minimal type surface for the node built-ins the identity runtime
// uses. The production worker runs with nodejs_compat (workerd natively supports
// node:crypto; BA-3 smoke evidence) while the local test process runs the same
// module on real Node. @cloudflare/workers-types does not declare node: modules
// and @types/node is not an apps/api dependency, so this file declares exactly the
// subset identity-runtime.ts consumes. No global scope is touched.

declare module 'node:crypto' {
  export interface ScryptOptions { N?: number | undefined; r?: number | undefined; p?: number | undefined; maxmem?: number | undefined }
  export function scrypt(
    password: string | Uint8Array,
    salt: string | Uint8Array,
    keylen: number,
    options: ScryptOptions,
    callback: (error: Error | null, derivedKey: Uint8Array) => void,
  ): void;
  export function randomBytes(size: number): Uint8Array;
  export function timingSafeEqual(a: Uint8Array | ArrayBuffer, b: Uint8Array | ArrayBuffer): boolean;
  export interface HashLike {
    update(data: string | Uint8Array): HashLike;
    digest(): ArrayBuffer;
    digest(encoding: 'hex' | 'base64url' | 'base64'): string;
  }
  export function createHash(algorithm: 'sha256'): HashLike;
  export function createHmac(algorithm: 'sha256', key: string | Uint8Array): HashLike;
}
