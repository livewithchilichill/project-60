import {
  canonicalIamControlDispatch, IAM_CONTROL_ENDPOINTS, IAM_CONTROL_LIMITS, IAM_CONTROL_WIRE_VERSION,
  matchIamControlCurrentResponse, parseIamControlApplyRequest, parseIamControlCurrentRequest,
  parseIamControlReceipt, parseIamControlReceiptRequest, parseIamDirectoryDetail, parseIamDirectoryList,
  parseIamUserDetailRequest, parseIamUserListRequest,
} from '@lwcc/contracts/iam-control-v1';
import type {
  IamControlApplyRequest, IamControlCurrentConfirmation, IamControlReceipt, IamDirectoryDetail, IamDirectoryList,
} from '@lwcc/contracts/iam-control-v1';
import type { AdminUserQuery } from '@lwcc/contracts/admin-control-v2';
import { unavailable } from '@lwcc/edge-core/errors';
import { exactObject } from './step-up-wire.ts';

export interface IamControlAdapter {
  list(query: AdminUserQuery): Promise<IamDirectoryList>;
  detail(userId: string): Promise<IamDirectoryDetail | null>;
  apply(request: IamControlApplyRequest): Promise<IamControlReceipt>;
  receipt(commandId: string, userId: string): Promise<IamControlReceipt>;
  current(originalApply: IamControlApplyRequest): Promise<IamControlCurrentConfirmation>;
}

const encoder = new TextEncoder();
const responseDomain = 'lwcc.iam.control.response.v1';
const directoryNotFound = Symbol('IAM directory user not found');

function hex(bytes: Uint8Array): string {
  return [...bytes].map(value => value.toString(16).padStart(2, '0')).join('');
}

function nonce(): string {
  return btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32))))
    .replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}

function freeze<T>(value: T): T {
  if (value !== null && typeof value === 'object') {
    for (const child of Object.values(value)) freeze(child);
    Object.freeze(value);
  }
  return value;
}

function active(signal: AbortSignal): void {
  if (signal.aborted) throw new Error('IAM control deadline exceeded');
}

function clock(now: () => number): number {
  const value = now();
  if (!Number.isSafeInteger(value) || value < 0) throw new Error('Invalid IAM control clock');
  return value;
}

function validEndpoint(endpoint: string): URL {
  const url = new URL(endpoint);
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password || url.hash || url.search
    || url.pathname !== '/internal/community/resolve-session') throw new Error('Invalid IAM bridge URL');
  return url;
}

async function rawBody(response: Response, limit: number, signal: AbortSignal): Promise<Uint8Array> {
  const contentType = response.headers.get('Content-Type') ?? '';
  const contentLength = response.headers.get('Content-Length');
  if (!/^application\/json(?:[ \t]*;[ \t]*charset[ \t]*=[ \t]*(?:utf-8|"utf-8"))?[ \t]*$/i.test(contentType)
    || response.headers.has('Content-Encoding') || !response.body
    || (contentLength !== null && (!/^(?:0|[1-9][0-9]*)$/.test(contentLength)
      || !Number.isSafeInteger(Number(contentLength)) || Number(contentLength) > limit))) {
    void response.body?.cancel().catch(() => {});
    throw new Error('Invalid IAM control response');
  }
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let length = 0;
  const cancel = () => { void reader.cancel().catch(() => {}); };
  signal.addEventListener('abort', cancel, { once: true });
  try {
    active(signal);
    while (true) {
      const chunk = await reader.read();
      active(signal);
      if (chunk.done) break;
      length += chunk.value.byteLength;
      if (length > limit) throw new Error('IAM control response is too large');
      chunks.push(chunk.value);
    }
    if (contentLength !== null && Number(contentLength) !== length) throw new Error('Invalid IAM control length');
    const bytes = new Uint8Array(length);
    let offset = 0;
    for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
    return bytes;
  } catch (error) {
    cancel();
    throw error;
  } finally {
    signal.removeEventListener('abort', cancel);
    reader.releaseLock();
  }
}

export function createIamControlAdapter(
  fetcher: typeof fetch,
  endpoint: string,
  secret: string,
  now: () => number = Date.now,
): IamControlAdapter {
  const base = validEndpoint(endpoint);
  const secretBytes = encoder.encode(secret);
  if (secretBytes.byteLength < 32) throw new Error('IAM bridge secret is invalid');

  // The race covers crypto as well as fetch implementations that ignore AbortSignal.
  async function bounded<T>(operation: (signal: AbortSignal, startedAt: number) => Promise<T>): Promise<T> {
    const signal = AbortSignal.timeout(IAM_CONTROL_LIMITS.deadlineMs);
    let abort: () => void = () => {};
    const expired = new Promise<never>((_, reject) => {
      abort = () => reject(new Error('IAM control deadline exceeded'));
      signal.addEventListener('abort', abort, { once: true });
    });
    try {
      active(signal);
      const result = await Promise.race([operation(signal, clock(now)), expired]);
      active(signal);
      return freeze(result);
    } catch { return unavailable('identity_bridge_not_ready'); }
    finally { signal.removeEventListener('abort', abort); }
  }

  async function digest(value: string, signal: AbortSignal): Promise<string> {
    active(signal);
    const result = hex(new Uint8Array(await crypto.subtle.digest('SHA-256', encoder.encode(value))));
    active(signal);
    return result;
  }

  async function dispatchDigest(value: IamControlApplyRequest, signal: AbortSignal): Promise<string> {
    const canonical = canonicalIamControlDispatch(value);
    if (canonical === null) throw new Error('Invalid IAM control dispatch');
    return digest(canonical, signal);
  }

  async function call(path: string, payload: unknown, signal: AbortSignal): Promise<unknown> {
    const target = new URL(path, base.origin);
    const body = JSON.stringify(payload);
    if (encoder.encode(body).byteLength > IAM_CONTROL_LIMITS.requestBytes) throw new Error('IAM control request is too large');
    const timestamp = String(clock(now));
    const requestNonce = nonce();
    const bodyHash = await digest(body, signal);
    active(signal);
    const key = await crypto.subtle.importKey('raw', secretBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
    active(signal);
    const canonical = `POST\n${target.pathname}\n${timestamp}\n${requestNonce}\n${bodyHash}`;
    const signature = hex(new Uint8Array(await crypto.subtle.sign('HMAC', key, encoder.encode(canonical))));
    active(signal);
    const response = await fetcher(target, {
      method: 'POST', redirect: 'manual', signal, body,
      headers: { 'Content-Type': 'application/json', 'X-IAM-Timestamp': timestamp,
        'X-IAM-Nonce': requestNonce, 'X-IAM-Signature': signature },
    });
    if (signal.aborted) {
      void response.body?.cancel().catch(() => {});
      active(signal);
    }
    if (response.redirected || (response.status >= 300 && response.status < 400)) {
      void response.body?.cancel().catch(() => {});
      throw new Error('Invalid IAM control redirect');
    }
    const responseTimestamp = response.headers.get('X-IAM-Response-Timestamp') ?? '';
    const responseSignature = response.headers.get('X-IAM-Response-Signature') ?? '';
    if (!/^(?:0|[1-9][0-9]*)$/.test(responseTimestamp) || !Number.isSafeInteger(Number(responseTimestamp))
      || Math.abs(Number(responseTimestamp) - clock(now)) > IAM_CONTROL_LIMITS.clockSkewMs
      || !/^[a-f0-9]{64}$/.test(responseSignature)) {
      void response.body?.cancel().catch(() => {});
      throw new Error('Invalid IAM control authentication');
    }
    const bytes = await rawBody(response, path === IAM_CONTROL_ENDPOINTS.usersList
      ? IAM_CONTROL_LIMITS.listResponseBytes : IAM_CONTROL_LIMITS.otherResponseBytes, signal);
    const hash = hex(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)));
    active(signal);
    const responseCanonical = `${responseDomain}\nPOST\n${path}\n${timestamp}\n${requestNonce}\n${response.status}\n${responseTimestamp}\n${hash}`;
    const mac = Uint8Array.from(responseSignature.match(/../g)!, pair => Number.parseInt(pair, 16));
    const verified = await crypto.subtle.verify('HMAC', key, mac, encoder.encode(responseCanonical));
    active(signal);
    if (!verified
      || Math.abs(Number(responseTimestamp) - clock(now)) > IAM_CONTROL_LIMITS.clockSkewMs) throw new Error('Invalid IAM control response MAC');
    const value: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: false }).decode(bytes));
    if (response.status === 200) return value;
    if (path === IAM_CONTROL_ENDPOINTS.usersDetail && response.status === 404
      && exactObject(value, ['error']) && exactObject(value.error, ['code', 'message'])
      && value.error.code === 'not_found' && value.error.message === 'IAM control request rejected.') return directoryNotFound;
    throw new Error('Invalid IAM control response status');
  }

  function requireValue<T>(value: T | null): T {
    if (value === null) throw new Error('Invalid IAM control schema');
    return value;
  }

  return Object.freeze({
    list(query: AdminUserQuery) {
      return bounded(async signal => {
        const request = requireValue(parseIamUserListRequest({ wireVersion: IAM_CONTROL_WIRE_VERSION, query }));
        return requireValue(parseIamDirectoryList(await call(IAM_CONTROL_ENDPOINTS.usersList, request, signal), request.query));
      });
    },
    detail(userId: string) {
      return bounded(async signal => {
        const request = requireValue(parseIamUserDetailRequest({ wireVersion: IAM_CONTROL_WIRE_VERSION, userId }));
        const result = await call(IAM_CONTROL_ENDPOINTS.usersDetail, request, signal);
        return result === directoryNotFound ? null : requireValue(parseIamDirectoryDetail(result, request.userId));
      });
    },
    apply(value: IamControlApplyRequest) {
      return bounded(async signal => {
        const request = requireValue(parseIamControlApplyRequest(value));
        const expectedDigest = await dispatchDigest(request, signal);
        const receipt = requireValue(parseIamControlReceipt(await call(IAM_CONTROL_ENDPOINTS.apply, request, signal)));
        if (receipt.commandId !== request.command.commandId || receipt.userId !== request.command.userId
          || receipt.generation !== request.command.generation || receipt.dispatchDigest !== expectedDigest
          || receipt.requested.role !== request.command.desired.role || receipt.requested.status !== request.command.desired.status) {
          throw new Error('Mismatched IAM control receipt');
        }
        return receipt;
      });
    },
    receipt(commandId: string, userId: string) {
      return bounded(async signal => {
        const request = requireValue(parseIamControlReceiptRequest({ wireVersion: IAM_CONTROL_WIRE_VERSION, commandId, userId }));
        const receipt = requireValue(parseIamControlReceipt(await call(IAM_CONTROL_ENDPOINTS.receipt, request, signal)));
        if (receipt.commandId !== request.commandId || receipt.userId !== request.userId) throw new Error('Mismatched IAM control receipt');
        return receipt;
      });
    },
    current(value: IamControlApplyRequest) {
      return bounded(async (signal, startedAt) => {
        const apply = requireValue(parseIamControlApplyRequest(value));
        const hash = await dispatchDigest(apply, signal);
        const challenge = nonce();
        const request = requireValue(parseIamControlCurrentRequest({ wireVersion: IAM_CONTROL_WIRE_VERSION,
          commandId: apply.command.commandId, userId: apply.command.userId, generation: apply.command.generation,
          dispatchDigest: hash, challenge }));
        const response = await call(IAM_CONTROL_ENDPOINTS.current, request, signal);
        return requireValue(matchIamControlCurrentResponse(apply, hash, challenge, response, startedAt, clock(now)));
      });
    },
  });
}
