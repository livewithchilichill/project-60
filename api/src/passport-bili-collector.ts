import { biliNumericId } from './passport-bili-config.ts';
import { fetchRefusingRedirects } from './provider-assembly.ts';

export interface BiliBotIdentity { uid: string; name: string; face: string }
export interface BiliRoomIdentity { realRoomId: string; title: string; anchorName: string }
export interface BiliVerificationMessage extends BiliBotIdentity { text: string; sentAtMs: number }
export interface BiliProxy { url: string; secret?: string }

export interface BiliCollectorPort {
  probeBot(cookie: string, proxy?: BiliProxy): Promise<BiliBotIdentity>;
  resolveRoom(roomInput: string, cookie?: string, proxy?: BiliProxy): Promise<BiliRoomIdentity>;
  fetchRecentDanmaku(input: { cookie: string; roomId: string; sinceMs: number }, proxy?: BiliProxy): Promise<BiliVerificationMessage[]>;
  fetchRecentDmMessages(input: { cookie: string; botUid: string; sinceMs: number }, proxy?: BiliProxy): Promise<BiliVerificationMessage[]>;
}

const WEB = 'https://www.bilibili.com';
const LIVE = 'https://live.bilibili.com';
const MESSAGE = 'https://message.bilibili.com';
const API = 'https://api.bilibili.com';
const LIVE_API = 'https://api.live.bilibili.com';
const DM_API = 'https://api.vc.bilibili.com';
const USER_AGENT = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

export class BiliCollectorError extends Error {
  readonly detail: string;
  constructor(detail = 'collector_error') {
    super('bili_collector_unavailable');
    this.name = 'BiliCollectorError';
    this.detail = detail;
  }
}

const record = (value: unknown): Record<string, unknown> => value && typeof value === 'object' && !Array.isArray(value)
  ? value as Record<string, unknown> : {};
const records = (value: unknown) => Array.isArray(value) ? value.map(record) : [];

export function biliDisplayText(value: unknown, limit = 120): string {
  return typeof value === 'string' ? [...value.replace(/[\p{Cc}\p{Cf}\uD800-\uDFFF]/gu, '').trim()].slice(0, limit).join('') : '';
}

export function biliFaceUrl(value: unknown): string {
  if (typeof value !== 'string' || value.length > 512) return '';
  try {
    const url = new URL(value.startsWith('//') ? `https:${value}` : value);
    if (url.protocol === 'https:' && !url.username && !url.password && !url.port && !url.search && !url.hash
      && /^(?:[a-z0-9-]+\.)*hdslb\.com$/.test(url.hostname)) return url.href;
  } catch { /* Unsafe or unavailable avatar. */ }
  return '';
}

// Admin input is a room identifier or a canonical live-room URL, never an
// arbitrary network destination. Every collector request has a fixed origin.
export function parseBiliRoomInput(value: string): string {
  const id = biliNumericId(value.trim());
  if (id) return id;
  const match = /^https:\/\/live\.bilibili\.com\/([1-9][0-9]{0,15})\/?$/.exec(value.trim());
  return match?.[1] ?? '';
}

export function biliMessageTime(value: unknown): number {
  if (typeof value === 'string' && /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/.test(value)) {
    // The live history endpoint's timeline is China Standard Time.
    const ms = Date.parse(`${value.replace(' ', 'T')}+08:00`);
    return Number.isFinite(ms) ? ms : 0;
  }
  const time = typeof value === 'string' && /^\d+$/.test(value) ? Number(value) : value;
  if (typeof time !== 'number' || !Number.isSafeInteger(time) || time <= 0) return 0;
  if (time >= 1e15) return Math.floor(time / 1000); // session_ts uses microseconds
  return time < 1e12 ? time * 1000 : time;
}

function danmakuMessage(value: Record<string, unknown>): BiliVerificationMessage | null {
  const uid = biliNumericId(value.uid);
  const name = biliDisplayText(value.nickname);
  const sentAtMs = biliMessageTime(value.timeline ?? value.timestamp);
  if (!uid || !name || !sentAtMs || typeof value.text !== 'string' || value.text.length > 256) return null;
  return { uid, name, face: biliFaceUrl(value.face), text: value.text, sentAtMs };
}

function dmMessage(value: Record<string, unknown>, talker: BiliBotIdentity, botUid: string): BiliVerificationMessage | null {
  // Only an incoming one-to-one text message from this conversation's peer
  // proves its sender. Outgoing, group, recall and structured messages do not.
  if (value.msg_type !== 1 || biliNumericId(value.sender_uid) !== talker.uid
    || biliNumericId(value.receiver_id) !== botUid || value.receiver_type !== 1 || typeof value.content !== 'string') return null;
  const sentAtMs = biliMessageTime(value.timestamp);
  if (!sentAtMs || value.content.length > 4096) return null;
  let content: Record<string, unknown>;
  try { content = record(JSON.parse(value.content)); } catch { return null; }
  if (typeof content.content !== 'string' || content.content.length > 256) return null;
  return { ...talker, text: content.content, sentAtMs };
}

export function createBiliCollector(fetcher: typeof fetch = fetch, defaultProxy?: BiliProxy): BiliCollectorPort {
  async function get(url: URL, origin: string, cookie?: string, proxy = defaultProxy, signal = AbortSignal.timeout(10_000)) {
    const proxyUrl = proxy?.url;
    let response: Response;
    try {
      response = await fetchRefusingRedirects(fetcher, proxyUrl || url.href, proxyUrl ? {
        method: 'POST', signal,
        headers: { 'Content-Type': 'application/json', Accept: 'application/json', ...(proxy?.secret ? { 'X-Bili-Proxy-Secret': proxy.secret } : {}) },
        body: JSON.stringify({ url: url.href, origin, ...(cookie ? { cookie } : {}) }),
      } : {
        method: 'GET', signal,
        headers: { Accept: 'application/json', 'User-Agent': USER_AGENT, Origin: origin, Referer: `${origin}/`, ...(cookie ? { Cookie: cookie } : {}) },
      });
    } catch (error) {
      const failure = error as { name?: unknown; status?: unknown } | null;
      if (failure?.name === 'OAuthRedirectRefusedError') {
        throw new BiliCollectorError(proxyUrl && failure.status ? `proxy_http_${failure.status}` : 'redirect_refused');
      }
      if (failure?.name === 'TimeoutError' || failure?.name === 'AbortError') throw new BiliCollectorError('timeout');
      throw new BiliCollectorError('network_error');
    }
    if (!response.ok) {
      void response.body?.cancel().catch(() => {});
      throw new BiliCollectorError(`${proxyUrl ? 'proxy_http' : 'http'}_${response.status}`);
    }
    let payload: unknown;
    try { payload = await response.json(); } catch { throw new BiliCollectorError('invalid_json'); }
    let body = record(payload);
    if (body !== payload) throw new BiliCollectorError('invalid_payload');
    if (proxyUrl && typeof body.status === 'number' && record(body.body) === body.body) {
      if (!Number.isInteger(body.status) || body.status < 100 || body.status > 599) throw new BiliCollectorError('invalid_payload');
      if (body.status < 200 || body.status >= 300) throw new BiliCollectorError(`http_${body.status}`);
      body = body.body as Record<string, unknown>;
    }
    if (!Object.hasOwn(body, 'code')) throw new BiliCollectorError('invalid_payload');
    if (body.code !== 0) throw new BiliCollectorError(Number.isSafeInteger(body.code) ? `bili_${body.code}` : 'bili_error');
    const data = record(body.data);
    if (data !== body.data) throw new BiliCollectorError('invalid_payload');
    return data;
  }
  function endpoint(origin: string, path: string, params: Record<string, string> = {}) {
    const url = new URL(path, origin);
    url.search = new URLSearchParams(params).toString();
    return url;
  }
  return {
    async probeBot(cookie, proxy) {
      const data = await get(endpoint(API, '/x/web-interface/nav'), WEB, cookie, proxy);
      const uid = biliNumericId(data.mid);
      const name = biliDisplayText(data.uname);
      if (data.isLogin !== true || !uid || !name) throw new BiliCollectorError('invalid_payload');
      return { uid, name, face: biliFaceUrl(data.face) };
    },
    async resolveRoom(roomInput, cookie, proxy) {
      const id = parseBiliRoomInput(roomInput);
      if (!id) throw new BiliCollectorError('invalid_payload');
      const data = await get(endpoint(LIVE_API, '/room/v1/Room/get_info', { room_id: id }), LIVE, cookie, proxy);
      const realRoomId = biliNumericId(data.room_id);
      const title = biliDisplayText(data.title);
      if (!realRoomId) throw new BiliCollectorError('invalid_payload');
      let anchorName = biliDisplayText(data.uname ?? data.anchor_name);
      if (!anchorName) {
        try {
          const anchor = await get(endpoint(LIVE_API, '/xlive/web-room/v1/index/getInfoByRoom', { room_id: realRoomId }), LIVE, cookie, proxy);
          anchorName = biliDisplayText(record(record(anchor.anchor_info).base_info).uname);
        } catch { anchorName = ''; }
      }
      return { realRoomId, title, anchorName };
    },
    async fetchRecentDanmaku({ cookie, roomId, sinceMs }, proxy) {
      if (!biliNumericId(roomId)) throw new BiliCollectorError('invalid_payload');
      const data = await get(endpoint(LIVE_API, '/xlive/web-room/v1/dM/gethistory', { roomid: roomId }), LIVE, cookie, proxy);
      if (!Array.isArray(data.room) || !Array.isArray(data.admin)) throw new BiliCollectorError('invalid_payload');
      return [...records(data.room), ...records(data.admin)].map(danmakuMessage)
        .filter((message): message is BiliVerificationMessage => message !== null && message.sentAtMs >= sinceMs);
    },
    async fetchRecentDmMessages({ cookie, botUid, sinceMs }, proxy) {
      if (!biliNumericId(botUid)) throw new BiliCollectorError('invalid_payload');
      const signal = AbortSignal.timeout(15_000);
      const data = await get(endpoint(DM_API, '/session_svr/v1/session_svr/get_sessions', { session_type: '1', size: '20' }), MESSAGE, cookie, proxy, signal);
      if (data.session_list === null) return [];
      if (!Array.isArray(data.session_list)) throw new BiliCollectorError('invalid_payload');
      const messages: BiliVerificationMessage[] = [];
      const sessions = records(data.session_list).slice(0, 20).filter(session => session.session_type === 1
        && biliNumericId(session.talker_id) && biliNumericId(session.talker_id) !== botUid
        && Math.max(biliMessageTime(session.session_ts), biliMessageTime(record(session.last_msg).timestamp)) >= sinceMs);
      // Read only the bounded, recent private conversations of the configured
      // bot. Do not persist, log or expose unrelated message contents.
      for (let offset = 0; offset < sessions.length; offset += 4) {
        const recent = await Promise.all(sessions.slice(offset, offset + 4).map(async session => {
          const uid = biliNumericId(session.talker_id);
          const info = record(session.account_info);
          const talker = { uid, name: biliDisplayText(info.name ?? info.uname ?? session.talker_name) || `UID ${uid}`,
            face: biliFaceUrl(info.face ?? session.face) };
          const history = await get(endpoint(DM_API, '/svr_sync/v1/svr_sync/fetch_session_msgs', {
            talker_id: uid, session_type: '1', size: '20', begin_seqno: '0',
          }), MESSAGE, cookie, proxy, signal);
          if (history.messages !== null && !Array.isArray(history.messages)) throw new BiliCollectorError('invalid_payload');
          return [record(session.last_msg), ...records(history.messages).slice(0, 20)]
            .map(message => dmMessage(message, talker, botUid))
            .filter((message): message is BiliVerificationMessage => message !== null && message.sentAtMs >= sinceMs);
        }));
        messages.push(...recent.flat());
      }
      return messages;
    },
  };
}
