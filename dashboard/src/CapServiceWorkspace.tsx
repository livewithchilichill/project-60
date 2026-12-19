import { useEffect, useState } from 'react';
import { AdminConfirmDialog, AdminModal, adminActionError } from './AdminConfirmDialog.tsx';
import type { AdminConfirmation } from './AdminConfirmDialog.tsx';
import { AdminApiError, object } from './api.ts';
import type { DashboardWorkspaceProps } from './dashboard-module.ts';
import { CAP_PATH } from './modules/cap-service/module.ts';
import type { PassportAdminTransport } from './passport-admin-transport.ts';
import { invalidPassportResponse, unsigned } from './passport-users.ts';

const presets = { 500000: '宽松 · 50 万', 1000000: '均衡 · 100 万', 3000000: '严格 · 300 万' };
const eventLabels: Record<string, string> = {
  challenge: '挑战', challenge_fail: '拦截 · 签发挑战', redeem_ok: '通过 · 完成挑战',
  redeem_fail: '拦截 · 完成挑战', verify_ok: '通过 · 验证凭证', verify_fail: '拦截 · 验证凭证',
};
interface Site {
  siteKey: string; name: string; protocol: 'hashwx' | 'sha256-pow'; allowedOrigins: string[];
  difficulty: number; sha256Fallback: boolean; enabled: boolean;
}
type Event = { id: string; siteKey: string | null; eventType: string; reason: string | null; ipPrefix: string | null; createdAt: number };
type Events = { events: Event[]; nextCursor: string | null };
const safeKey = (value: unknown): value is string => typeof value === 'string' && /^[A-Za-z0-9_-]{1,64}$/.test(value);
const nullableString = (value: unknown): value is string | null => value === null || typeof value === 'string';
const dateTime = new Intl.DateTimeFormat('zh-CN', { dateStyle: 'short', timeStyle: 'medium' });

function parseOverview(value: unknown) {
  if (!object(value) || !object(value.siteCounts) || !unsigned(value.siteCounts.total) || !object(value.stats)
    || !object(value.stats.last24h)) invalidPassportResponse();
  const { challenge, redeem, verify } = value.stats.last24h;
  if (!object(challenge) || !unsigned(challenge.issued) || !unsigned(challenge.rejected)
    || !object(redeem) || !unsigned(redeem.fail) || !unsigned(redeem.ok) || !object(verify) || !unsigned(verify.fail) || !unsigned(verify.ok)) invalidPassportResponse();
  return { sites: value.siteCounts.total, challenges: challenge.issued, passed: redeem.ok, blocked: challenge.rejected + redeem.fail + verify.fail };
}
function parseSite(value: unknown): Site {
  if (!object(value) || !safeKey(value.siteKey) || typeof value.name !== 'string' || !Array.isArray(value.allowedOrigins)
    || !value.allowedOrigins.every(origin => typeof origin === 'string') || !unsigned(value.difficulty)
    || !(value.protocol === 'hashwx' || value.protocol === 'sha256-pow') || typeof value.sha256Fallback !== 'boolean'
    || typeof value.enabled !== 'boolean') invalidPassportResponse();
  return value as unknown as Site;
}
function parseKeys(value: unknown) {
  if (!object(value) || !Array.isArray(value.keys)) invalidPassportResponse();
  return value.keys.map(parseSite);
}
function parseEvents(value: unknown): Events {
  if (!object(value) || !Array.isArray(value.events) || typeof value.hasMore !== 'boolean'
    || (value.hasMore ? typeof value.nextCursor !== 'string' || !/^[A-Za-z0-9_-]{1,128}$/.test(value.nextCursor) : value.nextCursor !== null)) invalidPassportResponse();
  const events = value.events.map((event: unknown) => {
    if (!object(event) || typeof event.id !== 'string' || !nullableString(event.siteKey) || typeof event.eventType !== 'string'
      || !nullableString(event.reason) || !nullableString(event.ipPrefix) || !unsigned(event.createdAt) || event.createdAt > 8.64e15) invalidPassportResponse();
    return event as unknown as Event;
  });
  return { events, nextCursor: value.nextCursor as string | null };
}
function parseSecret(value: unknown) {
  if (!object(value) || typeof value.secret !== 'string' || value.secret.length < 16 || value.secret.length > 512) invalidPassportResponse();
  return value.secret;
}

export function CapServiceWorkspace({ runtime }: DashboardWorkspaceProps) {
  const api = runtime.controller as PassportAdminTransport;
  const [data, setData] = useState<{ overview: ReturnType<typeof parseOverview>; keys: Site[]; logs: Events }>();
  const [loadError, setLoadError] = useState<{ text: string; unavailable: boolean }>();
  const [editor, setEditor] = useState<Site | 'new' | null>(null);
  const [action, setAction] = useState<AdminConfirmation | null>(null);
  const [secret, setSecret] = useState<string | null>(null);
  const [notice, setNotice] = useState('');
  const [loadingLogs, setLoadingLogs] = useState(false);
  async function refresh(signal?: AbortSignal) {
    try {
      const [overview, keys, logs] = await Promise.all([
        api.read(`${CAP_PATH}/overview`, parseOverview, signal), api.read(`${CAP_PATH}/keys`, parseKeys, signal),
        api.read(`${CAP_PATH}/events`, parseEvents, signal),
      ]);
      setData({ overview, keys, logs }); setLoadError(undefined);
    } catch (failure) {
      if (!signal?.aborted) setLoadError({ text: adminActionError(failure), unavailable: failure instanceof AdminApiError
        && failure.statusCode === 503 && failure.code === 'service_unavailable' });
      throw failure;
    }
  }
  useEffect(() => {
    const abort = new AbortController();
    void refresh(abort.signal).catch(() => {});
    return () => abort.abort();
  }, [api]);
  function updated(message: string) { setNotice(message); void refresh().catch(() => {}); }
  async function more(cursor: string) {
    setLoadingLogs(true);
    try {
      const next = await api.read(`${CAP_PATH}/events?cursor=${cursor}`, parseEvents);
      setData(current => current?.logs.nextCursor === cursor ? { ...current, logs: {
        events: [...current.logs.events, ...next.events], nextCursor: next.nextCursor,
      } } : current);
    } catch (failure) { setNotice(adminActionError(failure)); }
    finally { setLoadingLogs(false); }
  }
  return <div className="lw-passport lw-passport-stack">
    {!data && !loadError && <p role="status">正在读取人机验证服务…</p>}
    {loadError && <section className="lw-card lw-passport-stack" role="status">
      {loadError.unavailable ? <><h2>公共人机验证服务（cap.livewith.cc）尚未接入当前环境</h2>
        <p>在网关配置 <code>CAP_SERVICE</code> 服务绑定或 <code>CAP_ORIGIN</code> 服务地址，并设置 <code>CAP_ADMIN_TOKEN</code>。</p>
        <p className="lw-muted">如果已配置，请检查服务连通性和管理令牌是否有效。</p></> : <p>{loadError.text}</p>}
      <div><button type="button" className="lw-btn lw-btn--tonal" onClick={() => { void refresh().catch(() => {}); }}>重新检查</button></div>
    </section>}
    {notice && <p role="status">{notice}</p>}
    {data && !loadError && <>
      <section className="lw-card lw-passport-stack"><div className="lw-row"><h2>服务概览</h2><span className="lw-pill lw-pill--ok">服务在线</span></div>
        <dl className="lw-passport-facts lw-passport-grid">
          {Object.entries({ '已配置站点': data.overview.sites, '近 24 小时挑战': data.overview.challenges, '近 24 小时通过': data.overview.passed,
            '近 24 小时拦截': data.overview.blocked }).map(([label, value]) => <div key={label}><dt>{label}</dt><dd className="lw-passport-data lw-passport-count">{value.toLocaleString('zh-CN')}</dd></div>)}
        </dl><p className="lw-muted">通过数按完成挑战统计，拦截数包含挑战签发、完成挑战和凭证验证失败。</p>
      </section>
      <section className="lw-card lw-passport-stack">
        <div className="lw-row"><h2>站点密钥</h2><button type="button" className="lw-btn" onClick={() => setEditor('new')}>新建站点密钥</button></div>
        {data.keys.length ? <div className="lw-table-wrap" tabIndex={0} aria-label="站点密钥，可横向滚动"><table className="lw-table"><thead><tr>
          <th scope="col">站点</th><th scope="col">允许来源</th><th scope="col">难度</th><th scope="col">状态</th><th scope="col">操作</th>
        </tr></thead><tbody>{data.keys.map(site => <tr key={site.siteKey}>
          <td><strong>{site.name}</strong><br /><code className="lw-passport-data">{site.siteKey}</code></td>
          <td>{site.allowedOrigins.map(origin => <div className="lw-passport-data" key={origin}>{origin}</div>)}</td>
          <td>{site.protocol === 'hashwx' && presets[site.difficulty as keyof typeof presets] || <span className="lw-passport-data">{site.difficulty.toLocaleString('zh-CN')}</span>}</td>
          <td><span className={`lw-pill${site.enabled ? ' lw-pill--ok' : ''}`}>{site.enabled ? '已启用' : '已停用'}</span></td>
          <td><div className="lw-row"><button type="button" className="lw-btn lw-btn--tonal" onClick={() => setEditor(site)}>编辑</button>
            <button type="button" className="lw-btn lw-btn--tonal" onClick={() => setAction({ title: `即将轮换「${site.name}」的密钥`,
              description: '旧密钥将立即失效，请准备更新站点配置。', destructive: true, refresh,
              async execute() {
                const result = await api.write(`${CAP_PATH}/keys/${site.siteKey}/rotate-secret`, 'POST', undefined, value => {
                  if (!object(value) || value.success !== true || value.siteKey !== site.siteKey) invalidPassportResponse();
                  return parseSecret(value);
                });
                setSecret(result); updated('站点密钥已轮换。');
              },
            })}>轮换密钥</button>
            <button type="button" className="lw-btn lw-passport-danger" onClick={() => setAction({ title: `即将删除站点「${site.name}」`,
              description: '此站点将无法继续使用当前密钥进行人机验证。', destructive: true, refresh,
              async execute() {
                await api.write(`${CAP_PATH}/keys/${site.siteKey}`, 'DELETE', undefined, value => {
                  if (!object(value) || value.success !== true || value.siteKey !== site.siteKey) invalidPassportResponse();
                });
                updated('站点已删除。');
              },
            })}>删除</button></div></td>
        </tr>)}</tbody></table></div> : <p>尚未创建站点密钥。</p>}
      </section>
      <section className="lw-card lw-passport-stack"><h2>近期验证日志</h2>
        {data.logs.events.length ? <div className="lw-table-wrap" tabIndex={0} aria-label="近期验证日志，可横向滚动"><table className="lw-table"><thead><tr>
          <th scope="col">时间</th><th scope="col">站点</th><th scope="col">事件</th><th scope="col">原因</th><th scope="col">脱敏 IP 前缀</th>
        </tr></thead><tbody>{data.logs.events.map(event => <tr key={event.id}>
          <td><time className="lw-passport-data" dateTime={new Date(event.createdAt).toISOString()}>{dateTime.format(event.createdAt)}</time></td>
          <td>{data.keys.find(site => site.siteKey === event.siteKey)?.name ?? <span className="lw-passport-data">{event.siteKey ?? '—'}</span>}</td>
          <td>{eventLabels[event.eventType] ?? '其他事件'}</td><td>{event.reason ?? '—'}</td><td className="lw-passport-data">{event.ipPrefix ?? '—'}</td>
        </tr>)}</tbody></table></div> : <p>暂无验证记录。</p>}
        {data.logs.nextCursor && <div><button type="button" className="lw-btn lw-btn--tonal" disabled={loadingLogs}
          onClick={() => { void more(data.logs.nextCursor!); }}>{loadingLogs ? '正在读取…' : '加载更多'}</button></div>}
      </section>
    </>}
    {editor && <SiteEditor site={editor === 'new' ? null : editor} onClose={() => setEditor(null)} onSave={patch => {
      const site = editor === 'new' ? null : editor;
      setEditor(null);
      setAction({ title: site ? `即将更新站点「${site.name}」` : `即将创建站点「${patch.name}」`, refresh,
        async execute() {
          const created = await api.write(site ? `${CAP_PATH}/keys/${site.siteKey}` : `${CAP_PATH}/keys`, site ? 'PATCH' : 'POST', patch, value => {
            if (!object(value)) invalidPassportResponse();
            const key = parseSite(value.key);
            if (site && key.siteKey !== site.siteKey) invalidPassportResponse();
            return site ? null : parseSecret(value);
          });
          if (created) setSecret(created);
          updated(site ? '站点配置已保存。' : '站点密钥已创建。');
        },
      });
    }} />}
    {action && <AdminConfirmDialog action={action} onClose={() => setAction(null)} />}
    {secret && !action && <SecretNotice secret={secret} onClose={() => setSecret(null)} />}
  </div>;
}

type SitePatch = Pick<Site, 'name' | 'allowedOrigins' | 'sha256Fallback' | 'enabled'> & Partial<Pick<Site, 'difficulty' | 'protocol'>>;
function SiteEditor({ site, onClose, onSave }: { site: Site | null; onClose(): void; onSave(patch: SitePatch): void }) {
  const [error, setError] = useState('');
  const initial = site?.difficulty ?? 1_000_000;
  return <AdminModal title={site ? `编辑站点「${site.name}」` : '新建站点密钥'} onDismiss={onClose}>
    <form className="lw-passport-stack" onSubmit={event => {
      event.preventDefault();
      const fields = new FormData(event.currentTarget);
      const name = String(fields.get('name') ?? '').trim();
      const origins = String(fields.get('origins') ?? '').trim().split(/[\s,]+/).filter(Boolean);
      const allowedOrigins: string[] = [];
      for (const origin of origins) {
        const raw = origin.includes('://') ? origin : `https://${origin}`;
        try {
          const url = new URL(raw);
          if (!/^https?:\/\/[^/?#@\\]+\/?$/i.test(raw)) throw new Error();
          if (!allowedOrigins.includes(url.origin)) allowedOrigins.push(url.origin);
        } catch { setError('请输入站点域名或来源地址，例如 https://example.com，地址中请省略页面路径。'); return; }
      }
      if (!name || !allowedOrigins.length || allowedOrigins.length > 32) { setError('请填写站点名称和 1 至 32 个允许来源。'); return; }
      const difficulty = Number(fields.get('difficulty') ?? initial);
      if (site?.protocol === 'sha256-pow' && (!Number.isInteger(difficulty) || difficulty < 1 || difficulty > 16)) {
        setError('SHA-256 难度须为 1 至 16 的整数。'); return;
      }
      const difficultyPatch = !site || difficulty !== initial ? { difficulty, protocol: site?.protocol ?? 'hashwx' as const } : {};
      onSave({ name, allowedOrigins, ...difficultyPatch,
        sha256Fallback: fields.has('fallback'), enabled: fields.has('enabled') });
    }}>
      <label>站点名称<input className="lw-field" name="name" required maxLength={120} defaultValue={site?.name} /></label>
      <label>允许来源域名（每行一个）<textarea className="lw-textarea lw-passport-data" name="origins" rows={4} required maxLength={8192}
        defaultValue={site?.allowedOrigins.join('\n')} placeholder="https://example.com" /></label>
      {site?.protocol === 'sha256-pow' ? <label>SHA-256 难度<input className="lw-field lw-passport-data" type="number" name="difficulty"
        min={1} max={16} step={1} required defaultValue={initial} /></label>
        : <label>难度<select name="difficulty" defaultValue={initial}>
          {!Object.hasOwn(presets, initial) && <option value={initial}>保留当前难度（{initial.toLocaleString('zh-CN')}）</option>}
          {Object.entries(presets).map(([value, label]) => <option value={value} key={value}>{label}</option>)}
        </select></label>}
      <label className="lw-opt lw-passport-option"><input type="checkbox" name="fallback" defaultChecked={site?.sha256Fallback ?? true} />允许 SHA-256 降级</label>
      <label className="lw-opt lw-passport-option"><input type="checkbox" name="enabled" defaultChecked={site?.enabled ?? true} />启用站点</label>
      {error && <p role="alert" className="lw-err">{error}</p>}
      <div className="lw-row"><button type="button" className="lw-btn lw-btn--tonal" onClick={onClose}>取消</button><button className="lw-btn">{site ? '保存配置' : '创建密钥'}</button></div>
    </form>
  </AdminModal>;
}

function SecretNotice({ secret, onClose }: { secret: string; onClose(): void }) {
  const [notice, setNotice] = useState('');
  return <AdminModal title="复制站点密钥" description="密钥只显示这一次，请复制并存入站点的密钥管理工具。" onDismiss={onClose}>
    <div className="lw-passport-stack"><label>站点密钥<input className="lw-field lw-passport-data" readOnly value={secret} onFocus={event => event.currentTarget.select()} /></label>
      {notice && <p role="status">{notice}</p>}
      <div className="lw-row"><button type="button" className="lw-btn" autoFocus onClick={async () => {
        try { await navigator.clipboard.writeText(secret); setNotice('密钥已复制。'); }
        catch { setNotice('无法使用剪贴板，请选中密钥手动复制。'); }
      }}>复制密钥</button><button type="button" className="lw-btn lw-btn--tonal" onClick={onClose}>关闭</button></div>
    </div>
  </AdminModal>;
}
