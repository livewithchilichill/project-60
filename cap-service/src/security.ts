const encoder = new TextEncoder();
const decoder = new TextDecoder();

export async function sha256Hex(value: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', encoder.encode(value));
  return [...new Uint8Array(digest)].map(byte => byte.toString(16).padStart(2, '0')).join('');
}

export function randomBase64Url(bytes: number): string {
  const value = new Uint8Array(bytes);
  crypto.getRandomValues(value);
  let binary = '';
  for (const byte of value) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}

function bytesToBase64Url(value: Uint8Array): string {
  let binary = '';
  for (const byte of value) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}

function base64UrlToBytes(value: string): Uint8Array<ArrayBuffer> {
  const base64 = value.replaceAll('-', '+').replaceAll('_', '/');
  const padded = base64.padEnd(Math.ceil(base64.length / 4) * 4, '=');
  const binary = atob(padded);
  const bytes = new Uint8Array(new ArrayBuffer(binary.length));
  for (let index = 0; index < binary.length; index += 1) {
    bytes[index] = binary.charCodeAt(index);
  }
  return bytes;
}

async function siteEncryptionKey(masterSecret: string): Promise<CryptoKey> {
  if (masterSecret.length < 16) throw new ConfigurationError('CAP_SECRET is too short');
  const digest = await crypto.subtle.digest('SHA-256', encoder.encode(masterSecret));
  return crypto.subtle.importKey('raw', digest, 'AES-GCM', false, ['encrypt', 'decrypt']);
}

export async function encryptSiteSecret(
  masterSecret: string,
  siteKey: string,
  siteSecret: string,
): Promise<string> {
  const key = await siteEncryptionKey(masterSecret);
  const iv = new Uint8Array(12);
  crypto.getRandomValues(iv);
  const ciphertext = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: encoder.encode(`cap-site:${siteKey}`) },
    key,
    encoder.encode(siteSecret),
  );
  return `v1:${bytesToBase64Url(iv)}:${bytesToBase64Url(new Uint8Array(ciphertext))}`;
}

export async function decryptSiteSecret(
  masterSecret: string,
  siteKey: string,
  envelope: string,
): Promise<string> {
  const [version, ivValue, ciphertextValue, ...rest] = envelope.split(':');
  if (version !== 'v1' || !ivValue || !ciphertextValue || rest.length > 0) {
    throw new ConfigurationError('Stored site secret envelope is invalid');
  }
  try {
    const key = await siteEncryptionKey(masterSecret);
    const plaintext = await crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: base64UrlToBytes(ivValue),
        additionalData: encoder.encode(`cap-site:${siteKey}`),
      },
      key,
      base64UrlToBytes(ciphertextValue),
    );
    return decoder.decode(plaintext);
  } catch {
    throw new ConfigurationError('Stored site secret could not be decrypted');
  }
}

export async function constantTimeEqual(left: string, right: string): Promise<boolean> {
  if (left.length === 0 || right.length === 0) return false;
  const [leftHash, rightHash] = await Promise.all([sha256Hex(left), sha256Hex(right)]);
  let difference = 0;
  for (let index = 0; index < leftHash.length; index += 1) {
    difference |= leftHash.charCodeAt(index) ^ rightHash.charCodeAt(index);
  }
  return difference === 0;
}

export async function hasAdminBearer(request: Request, expectedToken: string | undefined): Promise<boolean> {
  if (!expectedToken || expectedToken.length < 16) return false;
  const authorization = request.headers.get('Authorization');
  if (!authorization?.startsWith('Bearer ')) return false;
  const supplied = authorization.slice('Bearer '.length);
  return constantTimeEqual(supplied, expectedToken);
}

export function clientIpHash(request: Request): Promise<string> {
  const clientIp = request.headers.get('CF-Connecting-IP') ?? 'unknown-client';
  return sha256Hex(`cap-ip:${clientIp}`);
}

export function clientIpPrefix(request: Request): string {
  const clientIp = request.headers.get('CF-Connecting-IP');
  if (!clientIp) return 'unknown';
  if (clientIp.includes(':')) {
    return `${clientIp.split(':').slice(0, 4).join(':')}::/64`;
  }
  const octets = clientIp.split('.');
  return octets.length === 4 ? `${octets.slice(0, 3).join('.')}.0/24` : 'unknown';
}

export function normalizeOrigin(value: string): string {
  const candidate = value.trim();
  if (!candidate) throw new InputError('Invalid origin');
  const parsed = new URL(candidate);
  if (parsed.origin !== candidate) throw new InputError('Origins must be exact serialized origins');
  const loopback = parsed.hostname === '127.0.0.1'
    || parsed.hostname === 'localhost'
    || parsed.hostname.endsWith('.localhost')
    || parsed.hostname === '[::1]';
  if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && loopback)) {
    throw new InputError('Origins must use HTTPS (HTTP is allowed only for loopback development)');
  }
  return parsed.origin;
}

export function parseOriginList(value: unknown): string[] {
  const source = Array.isArray(value)
    ? value
    : typeof value === 'string'
      ? value.split(',')
      : [];
  const origins = source.map(item => {
    if (typeof item !== 'string') throw new InputError('Origins must be strings');
    return normalizeOrigin(item);
  });
  if (origins.length === 0) throw new InputError('At least one allowed origin is required');
  return [...new Set(origins)];
}

export class InputError extends Error {}
export class ConfigurationError extends Error {}
