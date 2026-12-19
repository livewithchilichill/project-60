// Keep bot credentials independent from the Better Auth signing key and from
// each other. The version and purpose are authenticated along with the cipher.
const encoder = new TextEncoder();
type Purpose = 'cookie' | 'refresh-token' | 'proxy-secret';

async function keyFor(secret: string, purpose: Purpose): Promise<CryptoKey> {
  const material = encoder.encode(secret);
  if (material.byteLength < 32) throw new Error('bili_credentials_unavailable');
  const key = await crypto.subtle.importKey('raw', material, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256',
    salt: encoder.encode('lwcc.passport.bili-auth.v1'), info: encoder.encode(purpose) },
  key, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

function encode(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes)).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}

function decode(value: string): Uint8Array<ArrayBuffer> {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) throw new Error('invalid_ciphertext');
  return Uint8Array.from(atob(value.replaceAll('-', '+').replaceAll('_', '/')), ch => ch.charCodeAt(0));
}

export async function encryptBiliCredential(secret: string, purpose: Purpose, value: string): Promise<string> {
  if (!value) return '';
  try {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: encoder.encode(`v1:${purpose}`) },
      await keyFor(secret, purpose), encoder.encode(value));
    return `v1.${encode(iv)}.${encode(new Uint8Array(ciphertext))}`;
  } catch {
    throw new Error('bili_credentials_unavailable');
  }
}

export async function decryptBiliCredential(secret: string, purpose: Purpose, value: string): Promise<string> {
  if (!value) return '';
  try {
    const [version, nonce, ciphertext, extra] = value.split('.');
    if (version !== 'v1' || extra !== undefined) throw new Error('invalid_ciphertext');
    const iv = decode(nonce);
    if (iv.length !== 12) throw new Error('invalid_ciphertext');
    const plaintext = await crypto.subtle.decrypt({ name: 'AES-GCM', iv, additionalData: encoder.encode(`v1:${purpose}`) },
      await keyFor(secret, purpose), decode(ciphertext));
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(plaintext);
  } catch {
    throw new Error('bili_credentials_unavailable');
  }
}
