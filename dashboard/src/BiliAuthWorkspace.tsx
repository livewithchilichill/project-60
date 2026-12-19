import { useEffect, useRef, useState } from 'react';
import type { FormEvent } from 'react';
import type { AdminIdentity } from '@lwcc/contracts/v2';
import { BILI_AUTH_PATH, biliProxyErrorMessage, object } from './api.ts';
import { canAccess, IDENTITY_SYSTEM_ACTION } from './authorization.ts';
import { AdminConfirmDialog, adminActionError } from './AdminConfirmDialog.tsx';
import type { AdminConfirmation } from './AdminConfirmDialog.tsx';
import {
  BILI_MODES, BILI_MODE_LABELS, BILI_METHOD_LABELS, BILI_STATUSES, BILI_STATUS_LABELS,
  biliChallengePath, changeBiliMode, parseBiliAdminConfig, parseBiliChallengePage, parseBiliProbe, saveBiliProxy,
} from './bili-auth-admin.ts';
import type { BiliAdminConfig, BiliMethod, BiliMode, BiliStatus, BiliChallengePage } from './bili-auth-admin.ts';
import type { PassportAdminTransport } from './passport-admin-transport.ts';
import { invalidPassportResponse, unsigned } from './passport-users.ts';

interface Props { identity: AdminIdentity; transport: PassportAdminTransport }
const PAGE_SIZE = 20;
const timeText = (value: string | number | null) => value ? new Date(value).toLocaleString('zh-CN', { hour12: false }) : '—';
const fieldText = (fields: FormData, name: string) => String(fields.get(name) ?? '').trim();
const probeMessages: Record<string, string> = {
  bot_ready: '机器人在线', cookie_cleared: '机器人凭据已清除', bot_unavailable: '机器人探活失败', danmaku_unavailable: '直播间弹幕读取失败',
};
const BOT_UNAVAILABLE_PREFIX = 'bot_unavailable:';
const DANMAKU_UNAVAILABLE_PREFIX = 'danmaku_unavailable:';
function probeMessage(message: string): string | undefined {
  if (message.startsWith(BOT_UNAVAILABLE_PREFIX)) {
    const detail = message.slice(BOT_UNAVAILABLE_PREFIX.length);
    return biliProxyErrorMessage(detail) ?? `机器人探活失败（${detail}）`;
  }
  if (message.startsWith(DANMAKU_UNAVAILABLE_PREFIX)) {
    return biliProxyErrorMessage(message.slice(DANMAKU_UNAVAILABLE_PREFIX.length)) ?? probeMessages.danmaku_unavailable;
  }
  return Object.hasOwn(probeMessages, message) ? probeMessages[message] : undefined;
}

export function BiliAuthWorkspace({ identity, transport }: Props) {
  if (identity.role !== 'admin' || !canAccess(identity, 'bili-auth', IDENTITY_SYSTEM_ACTION)) return null;
  return <BiliAuthContent transport={transport} />;
}

function BiliAuthContent({ transport }: Pick<Props, 'transport'>) {
  const [config, setConfig] = useState<BiliAdminConfig | null>(null);
  const [loadError, setLoadError] = useState('');
  const [listError, setListError] = useState('');
  const [notice, setNotice] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const running = useRef(false);
  const [confirmation, setConfirmation] = useState<AdminConfirmation | null>(null);
  const [page, setPage] = useState(1);
  const [filter, setFilter] = useState<BiliStatus | ''>('');
  const [records, setRecords] = useState<BiliChallengePage | null>(null);
  const [listRevision, setListRevision] = useState(0);

  async function refresh(signal?: AbortSignal) {
    try {
      const current = await transport.read(BILI_AUTH_PATH, parseBiliAdminConfig, signal);
      if (signal?.aborted) return;
      setConfig(current); setLoadError('');
    } catch (failure) {
      if (!signal?.aborted) setLoadError(adminActionError(failure));
      throw failure;
    }
  }
  useEffect(() => {
    const abort = new AbortController();
    void refresh(abort.signal).catch(() => {});
    return () => abort.abort();
  }, [transport]);
  useEffect(() => {
    const abort = new AbortController();
    setRecords(null); setListError('');
    void transport.read(biliChallengePath(page, PAGE_SIZE, filter), value => parseBiliChallengePage(value, page, PAGE_SIZE, filter), abort.signal)
      .then(value => {
        if (abort.signal.aborted) return;
        const lastPage = Math.max(1, Math.min(10000, Math.ceil(value.total / PAGE_SIZE)));
        if (page > lastPage) setPage(lastPage);
        else setRecords(value);
      }).catch(failure => { if (!abort.signal.aborted) setListError(adminActionError(failure)); });
    return () => abort.abort();
  }, [transport, page, filter, listRevision]);
  const reloadList = () => setListRevision(value => value + 1);
  async function reload() { await refresh(); reloadList(); }
  async function mutate(operation: () => Promise<string>) {
    if (running.current) return;
    running.current = true; setBusy(true); setError(''); setNotice('');
    try { setNotice(await operation()); reloadList(); }
    finally { running.current = false; setBusy(false); }
  }
  function run(operation: () => Promise<string>) {
    void mutate(operation).catch(failure => setError(adminActionError(failure)));
  }
  async function save(updates: object, message: string) {
    if (!config) return '';
    const saved = await transport.write(BILI_AUTH_PATH, 'PUT', { ...updates, expectedRevision: config.revision }, value => {
      const parsed = parseBiliAdminConfig(value);
      if (parsed.revision !== config.revision + 1 || parsed.mode !== config.mode) invalidPassportResponse();
      return parsed;
    });
    setConfig(saved);
    return message;
  }
  function submitProxy(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!config || locked) return;
    const fields = new FormData(event.currentTarget);
    const secretField = event.currentTarget.elements.namedItem('proxySecret') as HTMLInputElement;
    const patch = { proxyUrl: fieldText(fields, 'proxyUrl'), ...(secretField.value ? { proxySecret: secretField.value } : {}) };
    secretField.value = '';
    run(async () => {
      try {
        setConfig(await saveBiliProxy(transport, config, patch));
        return '转发配置已保存。可使用「实时探活」检查新出口。';
      } finally { delete patch.proxySecret; }
    });
  }
  function clearProxy() {
    if (!config || locked) return;
    setConfirmation({ title: '清除转发配置',
      description: '将清除转发 URL 和密钥。内嵌 B 站验证将恢复直连，机器人凭据保持不变。', destructive: true, refresh: reload,
      async execute() {
        await mutate(async () => {
          setConfig(await saveBiliProxy(transport, config, { proxyUrl: '', proxySecret: '' }));
          return '转发配置已清除，已恢复直连。';
        });
      },
    });
  }
  function switchMode(next: BiliMode) {
    if (!config || next === config.mode) return;
    const captured = config;
    setConfirmation({ title: `切换 B 站登录模式为${BILI_MODE_LABELS[next]}`,
      description: '切换后将撤销尚未完成的 B 站验证以及待确认的首次登录，已有账号关联和登录会话保留。',
      destructive: next === 'disabled', refresh: reload,
      async execute() {
        await mutate(async () => {
          setConfig(await changeBiliMode(transport, captured, next));
          return 'B 站登录模式已切换。';
        });
      },
    });
  }
  function probe(testDanmaku: boolean) {
    if (!config) return;
    run(async () => {
      const result = await transport.write(`${BILI_AUTH_PATH}/probe`, 'POST', {
        expectedRevision: config.revision, testDanmaku,
      }, parseBiliProbe);
      setConfig(result.config);
      return result.config.lastProbe.ok
        ? (testDanmaku ? `弹幕读取成功，最近一分钟收到 ${result.danmakuCount ?? 0} 条有效格式的弹幕。` : '机器人探活成功。')
        : (probeMessage(result.config.lastProbe.message) ?? '探活失败，请检查配置。');
    });
  }
  function revoke(id: string) {
    setConfirmation({ title: '撤销本次验证', description: '此请求的验证码将立即失效。', destructive: true, refresh: reload,
      async execute() {
        await mutate(async () => {
          await transport.write(`${BILI_AUTH_PATH}/challenges/${id}/revoke`, 'POST', undefined, value => {
            if (!object(value) || value.revoked !== true) invalidPassportResponse();
          });
          return '验证请求已撤销。';
        });
      },
    });
  }
  function cleanup() {
    setConfirmation({ title: '清理已过期验证记录', description: '删除所有已过期的待验证记录，保留已验证及已撤销流水。', destructive: true, refresh: reload,
      async execute() {
        await mutate(async () => {
          const removed = await transport.write(`${BILI_AUTH_PATH}/challenges/cleanup`, 'POST', undefined, value => {
            if (!object(value) || !unsigned(value.deleted)) invalidPassportResponse();
            return value.deleted;
          });
          return `已清理 ${removed} 条过期记录。`;
        });
      },
    });
  }
  const locked = busy || Boolean(confirmation) || Boolean(loadError);
  return <div className="lw-passport lw-passport-stack" data-bili-auth-workspace>
    {busy && <p role="status">正在处理 B 站验证配置…</p>}
    {notice && <p role="status">{notice}</p>}
    {(loadError || error) && <div className="lw-row"><p className="lw-err" role="alert">{loadError || error}</p>
      <button type="button" className="lw-btn lw-btn--tonal" disabled={busy} onClick={() => {
        setError(''); void reload().catch(() => {});
      }}>重新读取</button></div>}
    {!config && !loadError && <p role="status">正在读取验证配置…</p>}
    {config && <>
      <section className="lw-card lw-passport-stack" aria-labelledby="bili-mode-title">
        <div className="lw-row"><img src="/admin/bilibili.svg" width={40} height={40} alt="" className="lw-passport-provider-mark" />
          <h2 id="bili-mode-title">B 站登录通道</h2><span className={`lw-pill${config.enabled || config.mode === 'enterprise_api' ? ' lw-pill--ok' : ''}`}>{BILI_MODE_LABELS[config.mode]}</span></div>
        <div className="lw-passport-grid">
          <div><span className="lw-muted">内嵌验证配置</span><p>{config.ready ? '已就绪' : '待配置'}</p></div>
          <div><span className="lw-muted">企业 API 凭据</span><p>{config.enterpriseReady ? '已就绪' : '待配置'}</p></div>
          <div><span className="lw-muted">配置修订</span><p className="lw-passport-data">{config.revision}</p></div>
        </div>
        <div className="lw-row" role="group" aria-label="选择 B 站登录模式">
          {BILI_MODES.map(mode => <button key={mode} className="lw-btn lw-btn--tonal lw-passport-filter" type="button"
            aria-pressed={mode === config.mode} disabled={locked || (mode === 'bili_auth' && !config.ready) || (mode === 'enterprise_api' && !config.enterpriseReady)}
            onClick={() => switchMode(mode)}>{BILI_MODE_LABELS[mode]}</button>)}
        </div>
        <a href="#passport/providers">前往登录与安全策略配置企业 API</a>
      </section>
      <section className="lw-card lw-passport-stack" aria-labelledby="bili-proxy-title">
        <div className="lw-row"><h2 id="bili-proxy-title">前置 FaaS 转发出口（可选）</h2>
          <span className={`lw-pill${config.proxyUrl ? ' lw-pill--ok' : ''}`}>{config.proxyUrl ? 'FaaS 转发' : '直接连接'}</span>
        </div>
        <p className="lw-muted">仅用于内嵌 B 站验证。兼容华为云 FunctionGraph、阿里云 FC、腾讯云 SCF、火山引擎 veFaaS 等 HTTP 转发接口。转发出口会接收机器人 Cookie，请使用可信服务。</p>
        <form key={config.revision} className="lw-passport-stack" onSubmit={submitProxy}>
          <label>转发 URL<input className="lw-field" name="proxyUrl" type="url" defaultValue={config.proxyUrl}
            required maxLength={2048} disabled={locked} autoComplete="off" spellCheck={false} aria-describedby="bili-proxy-url-help"
            placeholder="https://proxy.example.com/bili" /></label>
          <p id="bili-proxy-url-help" className="lw-muted">填写完整的 HTTPS 地址与调用路径，不含查询参数或片段。</p>
          <label>转发密钥（选填）<input className="lw-field" name="proxySecret" type="password" autoComplete="new-password"
            spellCheck={false} maxLength={512} disabled={locked} aria-describedby="bili-proxy-secret-help" placeholder="留空保留现有密钥" /></label>
          <p id="bili-proxy-secret-help" className="lw-muted">{config.proxySecretConfigured ? `已加密保存 ${config.proxySecretMasked}。` : '未配置密钥。'}留空时保持原设置。</p>
          <div className="lw-row"><button type="submit" className="lw-btn" disabled={locked}>保存转发配置</button>
            <button type="button" className="lw-btn lw-passport-danger" disabled={locked || !(config.proxyUrl || config.proxySecretConfigured)}
              onClick={clearProxy}>清除转发配置</button></div>
        </form>
      </section>
      <section className="lw-card lw-passport-stack" aria-labelledby="bili-bot-title">
        <h2 id="bili-bot-title">验证机器人</h2>
        <dl className="lw-passport-facts">
          <div><dt>机器人账号</dt><dd>{config.bot.name || '未配置'}{config.bot.uid && <span className="lw-passport-data"> · UID {config.bot.uid}</span>}</dd></div>
          <div><dt>Cookie</dt><dd>{config.cookieConfigured ? `已加密保存 ${config.cookieMasked}` : '未配置'}</dd></div>
          <div><dt>刷新凭据（ac_time_value）</dt><dd>{config.refreshTokenConfigured ? '已加密保存' : '未配置'}</dd></div>
          <div><dt>最近探活</dt><dd>{config.lastProbe.at ? `${probeMessage(config.lastProbe.message) ?? (config.lastProbe.ok ? '成功' : '失败')} · ${timeText(config.lastProbe.at)}` : '尚未探活'}</dd></div>
        </dl>
        <form className="lw-passport-stack" onSubmit={event => {
          event.preventDefault();
          if (locked) return;
          const cookieField = event.currentTarget.elements.namedItem('botCookie') as HTMLInputElement;
          const refreshField = event.currentTarget.elements.namedItem('botRefreshToken') as HTMLInputElement;
          const updates: { botCookie?: string; botRefreshToken?: string } = {};
          if (cookieField.value.trim()) updates.botCookie = cookieField.value.trim();
          if (refreshField.value.trim()) updates.botRefreshToken = refreshField.value.trim();
          cookieField.value = ''; refreshField.value = '';
          if (!Object.keys(updates).length) { setError('请填写新的 Cookie 或刷新凭据。'); return; }
          run(async () => {
            try { return await save(updates, '机器人凭据已加密保存。'); }
            finally { delete updates.botCookie; delete updates.botRefreshToken; }
          });
        }}>
          <label>新 Cookie<input className="lw-field" name="botCookie" type="password" autoComplete="off" spellCheck={false} maxLength={16384} disabled={locked}
            placeholder={config.cookieConfigured ? '留空保留现有 Cookie' : '填写专用验证机器人的 Cookie'} /></label>
          <label>新 ac_time_value（选填）<input className="lw-field" name="botRefreshToken" type="password" autoComplete="off" spellCheck={false} maxLength={16384} disabled={locked}
            placeholder="轮换 Cookie 时同时更新刷新凭据" /></label>
          <p className="lw-muted">保存新 Cookie 时会实时核验机器人账号，并替换旧的刷新凭据。刷新凭据单独保存时保持现有 Cookie。</p>
          <div className="lw-row"><button className="lw-btn" disabled={locked}>加密保存 / 轮换</button>
            <button type="button" className="lw-btn lw-btn--tonal" disabled={locked || !config.cookieConfigured} onClick={() => probe(false)}>实时探活</button>
            {config.cookieConfigured && <button type="button" className="lw-btn lw-passport-danger" disabled={locked || config.mode === 'bili_auth'} onClick={() => {
              setConfirmation({ title: '清除机器人凭据', description: '将删除已保存的 Cookie 和刷新凭据。', destructive: true, refresh: reload,
                async execute() { await mutate(() => save({ botCookie: '', botRefreshToken: '' }, '机器人凭据已清除。')); } });
            }}>清除凭据</button>}
          </div>
        </form>
      </section>
      <BiliMethodsForm key={config.revision} config={config} busy={locked} onSave={patch => run(() => save(patch, '私信与通用配置已保存。'))}
        onSaveRoom={patch => run(() => save(patch, '直播间弹幕配置已保存并完成解析。'))}
        probe={() => probe(true)} />
    </>}
    <section className="lw-card lw-passport-stack" aria-labelledby="bili-challenges-title">
      <h2 id="bili-challenges-title">验证请求流水</h2>
      <div className="lw-row"><label>状态<select value={filter} disabled={busy} onChange={event => { setPage(1); setFilter(event.target.value as BiliStatus | ''); }}>
        <option value="">全部</option>{BILI_STATUSES.map(status => <option key={status} value={status}>{BILI_STATUS_LABELS[status]}</option>)}
      </select></label>
        <button type="button" className="lw-btn lw-btn--tonal" disabled={busy} onClick={reloadList}>刷新流水</button>
        <button type="button" className="lw-btn lw-passport-danger" disabled={busy || Boolean(confirmation)} onClick={cleanup}>清理过期记录</button>
      </div>
      {listError && <p role="alert" className="lw-err">{listError}</p>}
      {!listError && !records && <p role="status">正在读取验证流水…</p>}
      {records && <>
        {!records.items.length ? <p className="lw-muted">当前筛选没有验证记录。</p> : <div className="lw-table-wrap"><table className="lw-table">
          <thead><tr><th>验证请求</th><th>方式 / 用途</th><th>状态</th><th>B 站账号 / 关联用户</th><th>创建时间</th><th>截止 / 验证时间</th><th>操作</th></tr></thead>
          <tbody>{records.items.map(item => <tr key={item.id}>
            <td><code className="lw-passport-data">{item.id}</code></td>
            <td>{BILI_METHOD_LABELS[item.method]}<br />{item.intent === 'login' ? '登录' : '绑定'}</td>
            <td><span className={`lw-pill${item.status === 'verified' ? ' lw-pill--ok' : ''}`}>{BILI_STATUS_LABELS[item.status]}</span></td>
            <td>{item.biliName || '—'}{item.biliUid && <><br /><code className="lw-passport-data">UID {item.biliUid}</code></>}
              {item.userId && <><br /><code className="lw-passport-data">{item.userId}</code></>}</td>
            <td>{timeText(item.createdAtMs)}</td><td>{timeText(item.expiresAtMs)}{item.verifiedAtMs !== null && <><br />验证于 {timeText(item.verifiedAtMs)}</>}</td>
            <td>{item.status === 'pending' && <button className="lw-btn lw-passport-danger" type="button" disabled={busy || Boolean(confirmation)} onClick={() => revoke(item.id)}>撤销</button>}</td>
          </tr>)}</tbody>
        </table></div>}
        <div className="lw-row"><span>{records.total} 条 · 第 {page} 页</span>
          <button className="lw-btn lw-btn--tonal" type="button" disabled={busy || page <= 1} onClick={() => setPage(value => value - 1)}>上一页</button>
          <button className="lw-btn lw-btn--tonal" type="button" disabled={busy || page >= 10000 || page * PAGE_SIZE >= records.total} onClick={() => setPage(value => value + 1)}>下一页</button>
        </div>
      </>}
    </section>
    {confirmation && <AdminConfirmDialog action={confirmation} onClose={() => setConfirmation(null)} />}
  </div>;
}

function BiliMethodsForm({ config, busy, onSave, onSaveRoom, probe }: {
  config: BiliAdminConfig; busy: boolean; onSave(patch: object): void; onSaveRoom(patch: object): void; probe(): void;
}) {
  const [dm, setDm] = useState(config.dmEnabled);
  const [danmaku, setDanmaku] = useState(config.danmakuEnabled);
  const [defaultMethod, setDefaultMethod] = useState<BiliMethod>(config.defaultMethod);
  const [error, setError] = useState('');
  const [roomInput, setRoomInput] = useState(config.roomInput);
  const defaultAvailable = defaultMethod === 'dm' ? dm : danmaku;
  const selected = defaultAvailable ? defaultMethod : danmaku ? 'danmaku' : dm ? 'dm' : defaultMethod;
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    const fields = new FormData(event.currentTarget);
    if (config.mode === 'bili_auth' && !(dm || danmaku)) {
      setError('内嵌验证启用时至少保留一种验证方式。'); return;
    }
    setError('');
    onSave({ dmEnabled: dm, danmakuEnabled: danmaku, defaultMethod: selected,
      codePrefix: fieldText(fields, 'codePrefix').toUpperCase(), codeTtlSeconds: Number(fields.get('codeTtlSeconds')),
      guidanceDm: fieldText(fields, 'guidanceDm') });
  }
  function submitRoom(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    if (config.mode === 'bili_auth' && danmaku && !roomInput.trim()) {
      setError('启用弹幕验证需要填写直播间。'); return;
    }
    setError('');
    onSaveRoom({ danmakuEnabled: danmaku, roomInput: roomInput.trim(), guidanceDanmaku: fieldText(new FormData(event.currentTarget), 'guidanceDanmaku') });
  }
  return <section className="lw-card lw-passport-stack" aria-labelledby="bili-method-title">
    <h2 id="bili-method-title">私信与通用验证配置</h2>
    <form className="lw-passport-stack" onSubmit={submit}>
      <label className="lw-opt lw-passport-option"><input type="checkbox" checked={dm} disabled={busy} onChange={event => setDm(event.target.checked)} />启用私信验证</label>
      <label>默认验证方式<select value={selected} disabled={busy || !(dm || danmaku)} onChange={event => setDefaultMethod(event.target.value as BiliMethod)}>
        <option value="danmaku" disabled={!danmaku}>弹幕验证</option><option value="dm" disabled={!dm}>私信验证</option>
      </select></label>
      <div className="lw-passport-grid"><label>验证码前缀<input className="lw-field" name="codePrefix" defaultValue={config.codePrefix}
        required maxLength={12} pattern="[A-Za-z0-9]{1,12}" disabled={busy} /></label>
        <label>有效期（秒）<input className="lw-field" name="codeTtlSeconds" type="number" required min={60} max={900} step={1}
          defaultValue={config.codeTtlSeconds} disabled={busy} /></label></div>
      <label>私信验证指引<textarea name="guidanceDm" className="lw-textarea" rows={3} maxLength={1000} defaultValue={config.guidanceDm}
        disabled={busy} placeholder="留空使用 Passport 默认指引" /></label>
      {error && <p role="alert" className="lw-err">{error}</p>}
      <div className="lw-row"><button className="lw-btn" disabled={busy}>保存私信与通用配置</button></div>
    </form>
    <form className="lw-passport-stack" onSubmit={submitRoom}>
      <h3>直播间弹幕验证</h3>
      <label className="lw-opt lw-passport-option"><input type="checkbox" checked={danmaku} disabled={busy} onChange={event => setDanmaku(event.target.checked)} />启用弹幕验证</label>
      <label>直播间号 / 直播间链接<input className="lw-field" name="roomInput" value={roomInput} onChange={event => setRoomInput(event.target.value)} maxLength={256} disabled={busy}
        placeholder="直播间号或 https://live.bilibili.com/…" /></label>
      <p className="lw-muted">保存时自动解析真实房间号、直播间标题与主播昵称。</p>
      <dl className="lw-passport-facts"><div><dt>已解析直播间</dt><dd>{config.room.realRoomId ? <>
        <a href={`https://live.bilibili.com/${config.room.realRoomId}`} target="_blank" rel="noopener noreferrer">{config.room.title || config.room.realRoomId}</a>
        {' · '}{config.room.anchorName || '主播名称未提供'} · {config.room.realRoomId}</> : '尚未解析'}</dd></div></dl>
      <label>弹幕验证指引<textarea name="guidanceDanmaku" className="lw-textarea" rows={3} maxLength={1000} defaultValue={config.guidanceDanmaku}
        disabled={busy} placeholder="留空使用 Passport 默认指引" /></label>
      {error && <p role="alert" className="lw-err">{error}</p>}
      <div className="lw-row"><button className="lw-btn" disabled={busy}>保存弹幕配置并解析直播间</button>
        <button type="button" className="lw-btn lw-btn--tonal" disabled={busy || !config.cookieConfigured || !config.room.realRoomId} onClick={probe}>测试最近弹幕</button></div>
    </form>
  </section>;
}
