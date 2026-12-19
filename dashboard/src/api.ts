import {
  COMMUNITY_CONTRACT_HEADER, COMMUNITY_CONTRACT_VERSION,
  parseAdminIdentity, parsePerformancePolicy, parseModerationList as decodeModerationList, parsePostModerationReceipt,
  parseFlagPostReceipt,
} from '@lwcc/contracts/v2';
import type {
  AdminIdentity, AdminList, ApiError, ModerationItem, PerformancePolicy, PostModerationReceipt,
  FlagPostReceipt, ModerationQuery,
} from '@lwcc/contracts/v2';
import { IDENTITY_ENDPOINTS, IDENTITY_PROVIDER_IDS, parseIdentityError } from '@lwcc/contracts/identity-v2';
import type { IdentityErrorCode } from '@lwcc/contracts/identity-v2';
import { MOTION_ENDPOINTS, parseMotionError } from '@lwcc/contracts/motion-v2';
import { validateControlEndpoint } from './control-queries.ts';

// BA-4 §11: production assets need an explicit Passport origin. Only Vite DEV
// can fall back to the local main-site account view when configuration is absent.
export const PASSPORT_LOGIN_FALLBACK = 'http://127.0.0.1:5173/?view=account';
const viteEnv: ImportMetaEnv | undefined = import.meta.env;
export const PASSPORT_ORIGIN: string | null = viteEnv?.VITE_PASSPORT_ORIGIN || null;

function parseLoginOrigin(value: string | null): URL | null {
  // Check the raw shape before URL can normalize paths, empty delimiters or whitespace.
  if (value === null || !/^https?:\/\/[^/?#@\\\s\u0000-\u001f\u007f]+\/?$/i.test(value)) return null;
  try { return new URL(value); } catch { return null; }
}

function isLoopbackPassportHost(hostname: string): boolean {
  const host = hostname.replace(/\.$/, '');
  return host === 'localhost' || host.endsWith('.localhost') || host === '[::1]'
    || /^127(?:\.\d{1,3}){3}$/.test(host)
    || /^\[::ffff:7f[\da-f]{2}:[\da-f]{1,4}\]$/.test(host);
}

export function passportLoginUrl(passportOrigin: string | null, dashboardOrigin: string | null, isDev = false): string | null {
  if (passportOrigin === null || passportOrigin === '') return isDev ? PASSPORT_LOGIN_FALLBACK : null;
  const passport = parseLoginOrigin(passportOrigin);
  if (!passport) return null;
  const dashboard = parseLoginOrigin(dashboardOrigin);
  const dashboardIsLoopback = dashboard !== null && ['127.0.0.1', 'localhost', '[::1]'].includes(dashboard.hostname);
  if (isLoopbackPassportHost(passport.hostname) && !dashboardIsLoopback) return null;
  if (passport.protocol !== 'https:'
    && !(dashboardIsLoopback && /^http:\/\/127\.0\.0\.1:\d+\/?$/i.test(passportOrigin))) return null;

  // BA-4 §2: send only the current Dashboard origin's root; Passport enforces its allowlist.
  return dashboard && (dashboard.protocol === 'https:' || dashboardIsLoopback)
    ? `${passport.origin}/?next=${encodeURIComponent(`${dashboard.origin}/`)}`
    : `${passport.origin}/`;
}
export const LOGIN_PATH = passportLoginUrl(
  PASSPORT_ORIGIN, typeof window === 'undefined' ? null : window.location.origin, viteEnv?.DEV === true,
);
export const PASSPORT_NOT_READY_REASON = PASSPORT_ORIGIN === null
  ? '当前 Dashboard 构建未配置 VITE_PASSPORT_ORIGIN。'
  : 'VITE_PASSPORT_ORIGIN 不是当前 Dashboard 可用的可信 Passport origin。';
export const TRUSTED_PASSPORT_ORIGIN = PASSPORT_ORIGIN && LOGIN_PATH ? new URL(LOGIN_PATH).origin : null;
export const UNAUTHENTICATED_MESSAGE = '当前会话未登录或已失效。';
export const REQUEST_TIMEOUT_MS = 10_000;
export const PASSPORT_TOS_PATH = '/api/admin/passport/tos';
export const BILI_AUTH_PATH = '/api/admin/passport/bili-auth';
type BiliAdminErrorCode = 'provider_mode_conflict' | 'bili_provider_not_ready' | 'bili_collector_unavailable'
  | 'bili_credentials_unavailable' | 'bili_bot_probe_failed' | 'bili_room_resolve_failed' | 'bili_challenge_unavailable';
const errorMessages: Record<ApiError['error']['code'] | IdentityErrorCode | BiliAdminErrorCode, string> = {
  validation_failed: '提交内容未通过校验，请检查输入后重试。',
  unauthenticated: UNAUTHENTICATED_MESSAGE,
  identity_changed: '当前账号已切换，请重新验证管理会话。',
  forbidden: '当前账户缺少此操作所需权限，请联系授权管理员。',
  step_up_required: '此操作需要近期二次验证，请完成验证后重试。',
  conflict: '资源修订已更新，请重新读取当前版本并确认操作。',
  contract_mismatch: '管理服务契约版本尚未切换到 v2，请等待服务升级后重新检查。',
  quota_exceeded: '操作频率或额度已达上限，请稍后重试或联系管理员。',
  service_unavailable: '管理服务暂未就绪，请稍后重试。',
  not_found: '未找到请求的记录，请检查资源 ID 或稍后重试。',
  // Identity vertical slice error envelope (contracts identity-v2): surface the frozen
  // codes verbatim so the S6-SYSTEM-01 UI can drive CAS conflict recovery.
  account_not_linked: '账号尚未关联该登录方式，请先完成绑定。',
  provider_already_linked: '该登录方式已关联，无需重复绑定。',
  last_login_method_protected: '最后一种登录方式受保护，不能解除。',
  provider_disabled: '该登录平台当前停用，请查看具体不可用原因。',
  provider_unknown: '未知的登录平台。',
  synthetic_email_not_linkable: '保留域合成邮箱不能作为关联或恢复凭据。',
  identity_revision_conflict: '身份配置修订已变化（CAS 冲突），请重新读取最新修订后重试。',
  precondition_failed: '请求前置条件不满足，请重新读取后重试。',
  not_authorized: '当前操作者未被授权执行此命令。',
  // BA-4 registration gate (freeze §7): frozen identity-v2 error code; the admin console
  // does not register accounts, but the shared error map stays exhaustive over the union.
  registration_closed: '注册通道当前已关闭，请稍后重试或联系管理员。',
  provider_mode_conflict: 'B 站登录通道互斥，请重新读取当前模式。',
  bili_provider_not_ready: 'B 站验证通道尚未配置就绪，请先完成所选模式的配置。',
  bili_collector_unavailable: 'B 站服务暂不可用，请检查机器人 Cookie 与直播间配置后重试。',
  bili_credentials_unavailable: 'B 站凭据无法安全读取或保存，请检查身份加密密钥及已保存凭据。',
  bili_bot_probe_failed: '机器人 Cookie 探活失败，请确认 Cookie 有效且对应机器人账号。',
  bili_room_resolve_failed: '直播间解析失败，请确认直播间号或链接有效后重试。',
  bili_challenge_unavailable: '该验证请求已结束，请重新读取验证流水。',
};

export function biliProxyErrorMessage(detailCode: unknown): string | undefined {
  if (typeof detailCode !== 'string' || !/^proxy_http_[1-5][0-9]{2}$/.test(detailCode)) return undefined;
  return detailCode === 'proxy_http_403' ? `FaaS 转发服务拒绝请求，请核对转发密钥和访问权限（${detailCode}）`
    : `FaaS 转发请求失败，请检查转发出口配置和服务状态（${detailCode}）`;
}

const collectorDiagnostic = (value: unknown): string | undefined => typeof value === 'string'
  && /^(?:(?:proxy_)?http_[1-5][0-9]{2}|bili_-?\d{1,16}|bili_error|redirect_refused|timeout|network_error|invalid_(?:json|payload|proxy_url)|collector_error)$/.test(value)
  ? value : undefined;

export function biliCollectorErrorMessage(code: string | undefined, detailCode: unknown): string | undefined {
  if (code !== 'bili_bot_probe_failed' && code !== 'bili_room_resolve_failed') return undefined;
  const diagnostic = collectorDiagnostic(detailCode);
  return biliProxyErrorMessage(diagnostic) ?? errorMessages[code] + (diagnostic ? `（${diagnostic}）` : '');
}

function userErrorMessage(code: string, detailCode?: unknown): string {
  return biliCollectorErrorMessage(code, detailCode) ?? (Object.hasOwn(errorMessages, code) ? errorMessages[code as ApiError['error']['code']]
    : '管理服务请求失败，请重试；如持续失败，请提供请求编号联系维护人员。');
}

export class AdminApiError extends Error {
  privateEpoch?: number;
  readonly statusCode: number;
  readonly code: string;
  readonly requestId: string | null;
  readonly diagnosticMessage = null;
  readonly error?: { readonly detailCode: string };
  constructor(statusCode: number, code: string, message: string, requestId: string | null = null, detailCode?: string) {
    super(message);
    this.name = 'AdminApiError';
    this.statusCode = statusCode;
    this.code = code;
    if (detailCode) this.error = { detailCode };
    this.requestId = typeof requestId === 'string' && /^[A-Za-z0-9][A-Za-z0-9_:-]{0,127}$/.test(requestId) ? requestId : null;
  }
}

export function object(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    && (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null);
}

function protocolError(): never {
  throw new AdminApiError(502, 'invalid_response', '服务响应格式异常，请重试并联系维护人员。');
}
function contractError(): never {
  throw new AdminApiError(503, 'contract_mismatch', userErrorMessage('contract_mismatch'));
}

export function parseIdentity(value: unknown): AdminIdentity {
  if (object(value) && !Object.hasOwn(value, 'role') && !Object.hasOwn(value, 'iamRevision')) contractError();
  const identity = parseAdminIdentity(value);
  if (!identity) protocolError();
  return identity;
}

export function parseModerationList(value: unknown, queryOrSize: ModerationQuery | number = 50): AdminList<ModerationItem> {
  if (object(value) && Array.isArray(value.data)
    && value.data.some((item: unknown) => object(item) && !Object.hasOwn(item, 'stateRevision'))) contractError();
  const query: ModerationQuery = typeof queryOrSize === 'number'
    ? { page: 1, pageSize: queryOrSize, kind: null, status: null, reviewState: null, sort: 'submittedAt', order: 'desc' }
    : queryOrSize;
  const result = decodeModerationList(value, query);
  if (!result) protocolError();
  return result;
}

export function parsePolicy(value: unknown): PerformancePolicy {
  if (object(value) && !Object.hasOwn(value, 'moderationMode')) contractError();
  const policy = parsePerformancePolicy(value);
  if (!policy) protocolError();
  return policy;
}

export function parseReceipt(value: unknown): PostModerationReceipt | FlagPostReceipt {
  if (object(value) && !Object.hasOwn(value, 'contractVersion')) contractError();
  const receipt = parsePostModerationReceipt(value) ?? parseFlagPostReceipt(value);
  if (!receipt) protocolError();
  return receipt;
}

export interface AdminClientOptions {
  fetch?: typeof globalThis.fetch;
  onUnauthenticated?: (error: AdminApiError) => void;
  timeoutMs?: number;
}
export interface AdminResponse {
  readonly status: number;
  readonly body: unknown;
}

export function abortable<T>(operation: () => Promise<T>, signal: AbortSignal): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const cleanup = () => signal.removeEventListener('abort', onAbort);
    const onAbort = () => { cleanup(); reject(signal.reason); };
    if (signal.aborted) { reject(signal.reason); return; }
    signal.addEventListener('abort', onAbort, { once: true });
    try {
      operation().then((value) => { cleanup(); resolve(value); }, (error) => { cleanup(); reject(error); });
    } catch (error) { cleanup(); reject(error); }
  });
}

export function createAdminClient(options: AdminClientOptions = {}) {
  const fetcher = options.fetch ?? globalThis.fetch.bind(globalThis);
  const timeoutMs = options.timeoutMs ?? REQUEST_TIMEOUT_MS;
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 60_000) {
    throw new RangeError('Admin request deadline must be between 1 and 60000 milliseconds.');
  }
  // S6-SYSTEM-01 identity endpoints; provider ids stay in sync with the frozen contract list.
  const identityProviderPattern = `(?:${IDENTITY_PROVIDER_IDS.join('|')})`;
  const identitySystemReadPattern = new RegExp(
    `^${IDENTITY_ENDPOINTS.adminSystem.replaceAll('/', '\\/')}$`,
  );
  const identityProviderUpdatePattern = new RegExp(
    `^${IDENTITY_ENDPOINTS.adminProviderUpdate.replaceAll('/', '\\/').replace(':provider', identityProviderPattern)}$`,
  );
  const identityProviderSecretPattern = new RegExp(
    `^${IDENTITY_ENDPOINTS.adminProviderSecret.replaceAll('/', '\\/').replace(':provider', identityProviderPattern)}$`,
  );
  const identityEndpoint = new RegExp(
    [IDENTITY_ENDPOINTS.adminSystem, IDENTITY_ENDPOINTS.adminProviderUpdate, IDENTITY_ENDPOINTS.adminProviderSecret]
      .map(segment => `^${segment.replaceAll('/', '\\/').replace(':provider', identityProviderPattern)}$`)
      .join('|'),
  );
  // S5-QUOTA-01 motion quota admin endpoints: singleton policy read/update and the
  // credits ledger read with optional userDid / weekKey filters (userDid mirrors the
  // id() contract pattern, weekKey is the Monday YYYY-MM-DD shape; server revalidates).
  const motionUserDid = '[A-Za-z0-9](?:[A-Za-z0-9_:-]|%3A){0,127}';
  const motionWeekKey = '\\d{4}-\\d{2}-\\d{2}';
  const motionEndpoint = (segment: string) => `^${segment.replaceAll('/', '\\/')}$`;
  const motionPolicyPattern = new RegExp(motionEndpoint(MOTION_ENDPOINTS.adminPolicy));
  const motionCreditsReadPattern = new RegExp(
    `^${MOTION_ENDPOINTS.adminCredits.replaceAll('/', '\\/')}`
    + `(?:\\?(?:userDid=${motionUserDid}(?:&weekKey=${motionWeekKey})?|weekKey=${motionWeekKey}))?$`,
  );
  const motionCreditsWritePattern = new RegExp(motionEndpoint(MOTION_ENDPOINTS.adminCredits));
  // SITE-FEDERATION §2.1：模块声明端点的声明式白名单 seam。注册表校验后合并注册，
  // 新增模块不再需要中央编辑下方 readable/writable 列表（加法；中央条目保持有效）。
  // :param 段编译为有界标识符正则；仅接受注册表校验过的 /api/ 路径模式。
  const declaredEndpoints: { method: string; pattern: string; regex: RegExp }[] = [];
  const declaredSeen = new Set<string>();
  const declaredQueryPolicies = new Map<string, RegExp[]>();
  const declaredQuery = /^(?:[A-Za-z][A-Za-z0-9]*=(?:[A-Za-z0-9_.:-]|%3A){1,512})(?:&[A-Za-z][A-Za-z0-9]*=(?:[A-Za-z0-9_.:-]|%3A){1,512}){0,8}$/;
  function declaredMatch(path: string, method: string) {
    if (path.includes('#') || path.includes('\\')) return false;
    const queryAt = path.indexOf('?');
    const pathname = queryAt === -1 ? path : path.slice(0, queryAt);
    const search = queryAt === -1 ? '' : path.slice(queryAt + 1);
    if (pathname.includes('%')) return false;
    if (pathname.split('/').some(segment => segment === '.' || segment.includes('..'))) return false;
    // Bili challenge list keeps a dedicated status whitelist below; never accept
    // its query via the generic declared-query shape.
    if (pathname === `${BILI_AUTH_PATH}/challenges` && search !== '') return false;
    const matching = declaredEndpoints.filter(entry => entry.method === method && entry.regex.test(pathname));
    if (matching.length === 0) return false;
    if (search === '') return true;
    if (method !== 'GET') return false;
    if (declaredQuery.test(search)) return true;
    return matching.some(entry => (declaredQueryPolicies.get(`${entry.method} ${entry.pattern}`) ?? [])
      .some(pattern => pattern.test(search)));
  }
  function registerEndpointPatterns(patterns: readonly { method: string; pattern: string }[]) {
    for (const entry of patterns) {
      const key = `${entry.method} ${entry.pattern}`;
      if (declaredSeen.has(key)) continue;
      const source = entry.pattern.split('/')
        .map(segment => segment.startsWith(':')
          ? '[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}'
          : segment.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))
        .join('/');
      declaredEndpoints.push({ method: entry.method, pattern: entry.pattern, regex: new RegExp(`^${source}$`) });
      declaredSeen.add(key);
    }
  }
  function registerEndpointQueryPolicies(policies: readonly {
    method: string; pattern: string; query: RegExp;
  }[]) {
    for (const entry of policies) {
      const key = `${entry.method} ${entry.pattern}`;
      const existing = declaredQueryPolicies.get(key) ?? [];
      if (!existing.includes(entry.query)) existing.push(entry.query);
      declaredQueryPolicies.set(key, existing);
    }
  }
  const pending = new Set<AbortController>();
  async function execute(path: string, init: RequestInit = {}): Promise<AdminResponse> {
    const method = (init.method ?? 'GET').toUpperCase();
    const readable = ['/api/admin/me', '/api/admin/csrf', '/api/admin/step-up/readiness'].includes(path)
      // Motion quota admin reads (S5-QUOTA-01): singleton policy + filtered credits ledger.
      || motionPolicyPattern.test(path)
      || motionCreditsReadPattern.test(path)
      // Identity system config (S6-SYSTEM-01): GET singleton config.
      || identitySystemReadPattern.test(path)
      || path === PASSPORT_TOS_PATH
      || /^\/api\/admin\/cap\/events\?cursor=[A-Za-z0-9_-]{1,128}$/.test(path);
    const writable = ['/api/admin/step-up/challenges', '/api/admin/step-up/verify-password'].includes(path)
      // Identity system commands (S6-SYSTEM-01): provider update + secret channel.
      || identityProviderUpdatePattern.test(path)
      || identityProviderSecretPattern.test(path)
      // Motion quota commands (S5-QUOTA-01): CAS policy update is PUT-only (below);
      // credit grant is POST.
      || motionCreditsWritePattern.test(path);
    const motionWritable = motionPolicyPattern.test(path) && method === 'PUT';
    const tosWritable = path === PASSPORT_TOS_PATH && method === 'PUT';
    // The challenges list is the only new query-bearing Passport endpoint.
    // Keep its query whitelist bound to the module's declared GET ownership.
    const biliChallengeQuery = /^\/api\/admin\/passport\/bili-auth\/challenges\?page=(?:[1-9][0-9]{0,3}|10000)&pageSize=(?:[1-9]|[1-4][0-9]|50)(?:&status=(?:pending|verified|expired|revoked|failed))?$/.test(path);
    const declaredHit = declaredMatch(path, method)
      || (biliChallengeQuery && declaredEndpoints.some(entry => entry.method === 'GET' && entry.pattern === `${BILI_AUTH_PATH}/challenges`));
    if (!(readable && method === 'GET' || writable && method === 'POST' || motionWritable || tosWritable || declaredHit || validateControlEndpoint(path, method))) {
      throw new AdminApiError(400, 'invalid_endpoint', '该 API 路径未在管理台白名单中。');
    }
    const headers = new Headers(init.headers);
    headers.set('Accept', 'application/json');
    headers.set(COMMUNITY_CONTRACT_HEADER, COMMUNITY_CONTRACT_VERSION);
    const controller = new AbortController();
    const signal = init.signal ? AbortSignal.any([init.signal, controller.signal]) : controller.signal;
    // Room resolution and the bot/danmaku probe may each require two bounded
    // upstream reads. Preserve the existing timeout on all other operations.
    const biliIo = declaredHit && ((method === 'PUT' && path === BILI_AUTH_PATH) || (method === 'POST' && path === `${BILI_AUTH_PATH}/probe`));
    const timer = setTimeout(() => controller.abort(new AdminApiError(503, 'service_unavailable', '管理服务请求超时，请重试；命令重试请沿用原幂等键。')), options.timeoutMs ?? (biliIo ? 30_000 : timeoutMs));
    pending.add(controller);
    try {
      let response: Response;
      try {
        response = await abortable(() => fetcher(path, { ...init, headers, signal, credentials: 'same-origin', cache: 'no-store', redirect: 'error' }), signal);
      } catch (error) {
        signal.throwIfAborted();
        if (error instanceof Error && error.name === 'AbortError') throw error;
        throw new AdminApiError(503, 'service_unavailable', '管理服务暂未就绪，请稍后重试。');
      }
      let payload: unknown;
      try { payload = await abortable(() => response.json(), signal); }
      catch { signal.throwIfAborted(); payload = null; }
      signal.throwIfAborted();
      // Do not cancel this response while invalidating the other private reads.
      pending.delete(controller);
      if (!response.ok) {
        const detail = object(payload) && object(payload.error) ? payload.error : null;
        // Identity endpoints speak the frozen identity error envelope only (S6-SYSTEM-01):
        // a conformant body maps its validated code/requestId; anything else fails to the
        // generic request_failed mapping instead of trusting an unvalidated shape.
        const isIdentityEndpoint = identityEndpoint.test(path);
        const identityEnvelope = isIdentityEndpoint ? parseIdentityError(payload) : null;
        // Motion quota endpoints speak the frozen motion error envelope (S5-QUOTA-01,
        // §7.1): a conformant body maps its validated code/requestId (detailCode rides the
        // code mapping, e.g. REVISION_CONFLICT -> conflict/409); tampered bodies fall back
        // to the generic detail mapping instead of trusting an unvalidated shape.
        const isMotionEndpoint = path === MOTION_ENDPOINTS.adminPolicy
          || path.startsWith(MOTION_ENDPOINTS.adminCredits);
        const motionEnvelope = isMotionEndpoint ? parseMotionError(payload) : null;
        const code = identityEnvelope ? identityEnvelope.error.code
          : isIdentityEndpoint ? 'request_failed'
            : motionEnvelope && Object.hasOwn(errorMessages, motionEnvelope.error.code) ? motionEnvelope.error.code
              : motionEnvelope ? 'request_failed'
                : typeof detail?.code === 'string' && Object.hasOwn(errorMessages, detail.code) ? detail.code
                  : 'request_failed';
        const requestId = identityEnvelope ? identityEnvelope.error.requestId
          : motionEnvelope ? motionEnvelope.error.requestId
            : typeof detail?.requestId === 'string' ? detail.requestId : null;
        const detailCode = (code === 'bili_bot_probe_failed' || code === 'bili_room_resolve_failed')
          ? collectorDiagnostic(detail?.detailCode) : undefined;
        const error = new AdminApiError(response.status, code, userErrorMessage(code, detailCode), requestId, detailCode);
        if (response.status === 401) options.onUnauthenticated?.(error);
        throw error;
      }
      const wireVersion = response.headers?.get(COMMUNITY_CONTRACT_HEADER);
      if (wireVersion !== null && wireVersion !== undefined && wireVersion !== COMMUNITY_CONTRACT_VERSION) contractError();
      return Object.freeze({ status: response.status, body: payload });
    } finally { clearTimeout(timer); pending.delete(controller); }
  }
  return {
    registerEndpointPatterns,
    registerEndpointQueryPolicies,
    cancelPrivateRequests() {
      for (const controller of pending) controller.abort();
      pending.clear();
    },
    async request(path: string, init: RequestInit = {}): Promise<unknown> {
      return (await execute(path, init)).body;
    },
    requestWithStatus(path: string, init: RequestInit = {}): Promise<AdminResponse> {
      return execute(path, init);
    },
  };
}

export type AdminClient = ReturnType<typeof createAdminClient>;
