import { useEffect, useRef, useState } from 'react';
import type { FormEvent } from 'react';
import { useList } from '@refinedev/core';
import type { AdminIdentityProviderConfig, AdminIdentitySystemConfig } from '@lwcc/contracts/identity-v2';
import { EMAIL_REQUIREMENTS, EMAIL_VERIFICATION_ACTIONS } from '@lwcc/contracts/identity-email-v2';
import type { AdminEmailPolicyState, EmailRequirement } from '@lwcc/contracts/identity-email-v2';
import type { AdminIdentity } from '@lwcc/contracts/v2';
import { isHttpsLink } from '../../shared/inline-markdown.ts';
import { AdminApiError, BILI_AUTH_PATH, object, PASSPORT_TOS_PATH, TRUSTED_PASSPORT_ORIGIN } from './api.ts';
import { canAccess, IDENTITY_SYSTEM_ACTION } from './authorization.ts';
import type { IdentitySystemController } from './identity-system-controller.ts';
import type { EmailPolicyController } from './modules/identity-system/module.ts';
import { AdminConfirmDialog, AdminModal, adminActionError, executeAdminConfirmation } from './AdminConfirmDialog.tsx';
import type { AdminConfirmation } from './AdminConfirmDialog.tsx';
import type { PassportAdminTransport } from './passport-admin-transport.ts';
import { invalidPassportResponse } from './passport-users.ts';
import { BILI_MODES, BILI_MODE_LABELS, BILI_METHOD_LABELS, changeBiliMode, parseBiliAdminConfig } from './bili-auth-admin.ts';
import type { BiliAdminConfig, BiliMode } from './bili-auth-admin.ts';

const actionLabels = ['修改密码', '更换邮箱', '修改昵称', '修改头像', '解绑第三方账号'];
const requirements: Record<EmailRequirement, string> = {
  none: '无需额外验证', email: '仅邮箱验证码', passkey: '仅通行密钥',
  email_or_passkey: '邮箱或通行密钥任选', email_and_passkey: '邮箱与通行密钥双重验证',
};

type Props = { identity: AdminIdentity; controller: IdentitySystemController; policyController: EmailPolicyController;
  passportTransport: PassportAdminTransport };
export function IdentitySystemWorkspace(props: Props) {
  return canAccess(props.identity, 'identity-system', 'list') ? <IdentitySystemContent {...props} /> : null;
}
function IdentitySystemContent({ identity, controller, policyController, passportTransport }: Props) {
  const [editing, setEditing] = useState<AdminIdentityProviderConfig | null>(null);
  const [action, setAction] = useState<AdminConfirmation | null>(null);
  const [notice, setNotice] = useState('');
  const { query, result } = useList<AdminIdentityProviderConfig, AdminApiError>({ resource: 'identity-system',
    queryOptions: { retry: false }, errorNotification: false });
  const { config, emailPolicy } = result as typeof result & { config?: AdminIdentitySystemConfig; emailPolicy?: AdminEmailPolicyState };
  const canUpdate = identity.role === 'admin' && canAccess(identity, 'identity-system', IDENTITY_SYSTEM_ACTION);
  const [bili, setBili] = useState<BiliAdminConfig | null>(null);
  const [biliError, setBiliError] = useState('');
  const [biliReads, setBiliReads] = useState(0);
  useEffect(() => {
    if (!canUpdate) return;
    const abort = new AbortController();
    setBili(null); setBiliError('');
    void passportTransport.read(BILI_AUTH_PATH, parseBiliAdminConfig, abort.signal).then(value => {
      if (!abort.signal.aborted) setBili(value);
    }).catch(failure => { if (!abort.signal.aborted) setBiliError(adminActionError(failure)); });
    return () => abort.abort();
  }, [passportTransport, canUpdate, config?.revision, biliReads]);
  const currentBili = bili && bili.identityRevision === config?.revision ? bili : null;
  async function refresh() {
    const next = await query.refetch();
    if (next.error) throw next.error;
    setBiliReads(value => value + 1);
  }
  function updated(message: string) {
    setNotice(message);
    void refresh().catch(() => setNotice(`${message} 读取最新状态失败，请刷新页面。`));
  }
  async function copy(value: string) {
    try { await navigator.clipboard.writeText(value); setNotice('回调地址已复制。'); }
    catch { setNotice('无法使用剪贴板，请选中地址手动复制。'); }
  }
  return <div className="lw-passport lw-passport-stack" data-identity-system-workspace="ready">
    {notice && <p role="status">{notice}</p>}
    {query.isFetching && <p role="status">正在读取登录配置…</p>}
    {query.error && <section className="lw-card lw-passport-stack"><p role="alert">{adminActionError(query.error)}</p>
      <button type="button" className="lw-btn lw-btn--tonal" onClick={() => { void query.refetch(); }}>重新读取</button></section>}
    {!query.error && config && <section className="lw-passport-stack" aria-label="第三方登录方式">
      <h2>第三方登录方式</h2>
      <div className="lw-passport-grid">{result.data.map(provider => {
        const isBili = provider.id === 'bilibili';
        const embedded = isBili && currentBili?.mode === 'bili_auth';
        const enabled = embedded ? currentBili.enabled : provider.enabled;
        const callback = provider.callbackUrl ?? (TRUSTED_PASSPORT_ORIGIN && `${TRUSTED_PASSPORT_ORIGIN}/api/auth/callback/${provider.id}`);
        return <article key={provider.id} className="lw-card lw-passport-stack" data-identity-provider-row={provider.id}>
          <div className="lw-row"><img className="lw-passport-provider-mark" src={`/admin/${provider.id}.svg`} width={40} height={40} alt="" /><h3>{provider.name}</h3></div>
          <div className="lw-row"><span className={`lw-pill${enabled ? ' lw-pill--ok' : ''}`}>{isBili
            ? currentBili ? BILI_MODE_LABELS[currentBili.mode] : '模式待读取'
            : enabled ? '已启用' : '已停用'}</span>
            <span className="lw-pill">{embedded ? (currentBili.ready ? '内嵌验证已就绪' : '内嵌验证待配置') : provider.clientIdMasked ? '已填写应用 ID' : '尚未填写应用 ID'}</span></div>
          {!isBili && !enabled && provider.reason && <p className="lw-muted">{provider.reason}</p>}
          {embedded && <><p className="lw-muted">{currentBili.methods.map(method => BILI_METHOD_LABELS[method]).join(' / ') || '请完成机器人及验证方式配置'}</p>
            <a href="#passport/bili-auth">管理 B 站验证</a></>}
          {isBili && canUpdate && !currentBili && <div className="lw-row"><p role={biliError ? 'alert' : 'status'} className="lw-muted">{biliError || '正在读取 B 站验证模式…'}</p>
            {bili && bili.identityRevision !== config.revision || biliError ? <button type="button" className="lw-btn lw-btn--tonal" onClick={() => { void refresh().catch(error => setBiliError(adminActionError(error))); }}>重新读取</button> : null}</div>}
          {callback && (!isBili || currentBili?.mode === 'enterprise_api') && <><p><span className="lw-muted">{provider.callbackUrl ? '回调地址' : '建议回调地址'}</span><br /><code className="lw-passport-data">{callback}</code></p>
            <button type="button" className="lw-btn lw-btn--tonal" onClick={() => { void copy(callback); }}>复制回调地址</button></>}
          {canUpdate && <button type="button" className="lw-btn lw-btn--tonal" disabled={query.isFetching || (isBili && !currentBili)} onClick={() => setEditing(provider)}>配置</button>}
        </article>;
      })}</div>
    </section>}
    {!query.error && emailPolicy && <section className="lw-passport-stack" aria-label="敏感操作验证策略">
      <h2>敏感操作验证策略</h2>
      <form onSubmit={event => {
        event.preventDefault();
        const fields = new FormData(event.currentTarget);
        const patch = Object.fromEntries(EMAIL_VERIFICATION_ACTIONS.flatMap(name => {
          const value = fields.get(name) as EmailRequirement;
          return EMAIL_REQUIREMENTS.includes(value) && emailPolicy.policy[name] !== value ? [[name, value]] : [];
        }));
        if (Object.keys(patch).length === 0) { setNotice('验证策略没有变化。'); return; }
        setAction({ title: '即将更新敏感操作验证策略', description: '新策略将用于用户下次执行这些操作时的验证。', passwordRequired: true, reasonRequired: true,
          async execute(reason, credential) {
            await executeAdminConfirmation(policyController, { expectedRevision: emailPolicy.revision, patch, reason }, credential);
            policyController.clear(); updated('验证策略已保存。');
          }, async refresh() { await refresh(); policyController.clear(); }, dismiss: policyController.clear,
        });
      }} className="lw-passport-stack" key={emailPolicy.revision}>
        <div className="lw-passport-grid">{EMAIL_VERIFICATION_ACTIONS.map((name, index) => <label key={name} className="lw-card lw-passport-stack">
          <strong>{actionLabels[index]}</strong><select name={name} defaultValue={emailPolicy.policy[name]} disabled={!canUpdate || query.isFetching}>
            {EMAIL_REQUIREMENTS.map(value => <option key={value} value={value}>{requirements[value]}</option>)}
          </select></label>)}</div>
        {canUpdate && <div><button className="lw-btn" disabled={query.isFetching}>保存验证策略</button></div>}
      </form>
    </section>}
    {canUpdate && <TosPolicyCard transport={passportTransport} />}
    {editing && config && !action && (editing.id !== 'bilibili' || currentBili) && <ProviderForm key={editing.id} provider={editing}
      bili={editing.id === 'bilibili' ? currentBili ?? undefined : undefined} onClose={() => setEditing(null)} onSave={(patch, readSecret, forgetSecret, mode) => {
      const provider = editing.id;
      const expectedRevision = config.revision;
      const biliConfig = provider === 'bilibili' ? currentBili : null;
      const modeChanged = Boolean(biliConfig && mode && mode !== biliConfig.mode);
      const clear = () => { forgetSecret(); controller.clear(); };
      setAction({ title: `即将更新 ${editing.name} 登录配置`, passwordRequired: Boolean(readSecret() || Object.keys(patch).length),
        ...(modeChanged ? { description: `切换为${BILI_MODE_LABELS[mode!]}后，将撤销未完成的 B 站验证请求。` } : {}),
        async execute(_reason, credential) {
          let revision = expectedRevision;
          let partialSave = false;
          let clientSecret = readSecret();
          try {
            if (clientSecret) {
              const receipt = await executeAdminConfirmation(controller, { channel: 'secret', provider, expectedRevision: revision, clientSecret }, credential);
              forgetSecret();
              clientSecret = '';
              revision = receipt.revision;
              partialSave = true;
              controller.clear();
            }
            if (Object.keys(patch).length) {
              const receipt = await executeAdminConfirmation(controller, { channel: 'update', provider, expectedRevision: revision, patch }, credential);
              revision = receipt.revision;
              partialSave = true;
              controller.clear();
            }
            if (biliConfig && modeChanged && mode) {
              const current = await passportTransport.read(BILI_AUTH_PATH, parseBiliAdminConfig);
              if (current.identityRevision !== revision || current.mode !== biliConfig.mode || current.revision !== biliConfig.revision) {
                throw new AdminApiError(409, 'provider_mode_conflict', 'Bilibili configuration changed.');
              }
              await changeBiliMode(passportTransport, current, mode);
            }
            controller.clear(); setEditing(null); updated('登录配置已保存。');
          } catch (error) {
            if (partialSave) throw { code: 'provider_partial' };
            if (clientSecret && (error as { code?: string })?.code === 'outcome_unknown') forgetSecret();
            throw error;
          } finally { clientSecret = ''; }
        }, async refresh() { await refresh(); clear(); setEditing(null); }, dismiss: clear,
      });
    }} />}
    {action && <AdminConfirmDialog action={action} onClose={() => setAction(null)} />}
  </div>;
}

interface TosPolicy { enabled: boolean; title: string; url: string; version: string }
function parseTosPolicy(value: unknown): TosPolicy {
  if (!object(value) || typeof value.enabled !== 'boolean' || typeof value.title !== 'string'
    || typeof value.url !== 'string' || typeof value.version !== 'string'
    || (value.enabled && (!value.title.trim() || !isHttpsLink(value.url)))) invalidPassportResponse();
  return { enabled: value.enabled, title: value.title, url: value.url, version: value.version };
}

function TosPolicyCard({ transport }: { transport: PassportAdminTransport }) {
  const [policy, setPolicy] = useState<TosPolicy | null>(null);
  const [enabled, setEnabled] = useState(false);
  const [reads, setReads] = useState(0);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  useEffect(() => {
    const abort = new AbortController();
    void transport.read(PASSPORT_TOS_PATH, parseTosPolicy, abort.signal).then(value => {
      if (!abort.signal.aborted) { setPolicy(value); setEnabled(value.enabled); }
    }).catch(failure => { if (!abort.signal.aborted) setError(adminActionError(failure)); });
    return () => abort.abort();
  }, [transport, reads]);
  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!policy || busy) return;
    const fields = new FormData(event.currentTarget);
    const title = String(fields.get('title') ?? '').trim();
    const url = String(fields.get('url') ?? '').trim();
    const version = String(fields.get('version') ?? '').trim();
    setError(''); setNotice('');
    if ((enabled && !title) || ((enabled || url) && !isHttpsLink(url))) {
      setError('启用时请填写协议名称和有效的 https:// 地址。'); return;
    }
    setBusy(true);
    try {
      const saved = await transport.write(PASSPORT_TOS_PATH, 'PUT', { enabled, title, url, version }, parseTosPolicy);
      setPolicy(saved); setEnabled(saved.enabled); setNotice('用户协议设置已保存。');
    } catch (failure) { setError(adminActionError(failure)); }
    finally { setBusy(false); }
  }
  return <section className="lw-card lw-passport-stack" aria-labelledby="identity-tos-title">
    <h2 id="identity-tos-title">用户协议与注册同意（ToS）</h2>
    <p className="lw-muted">启用后，新账号必须同意协议才能注册，已有账号的登录和绑定流程保持原样。</p>
    {!policy && !error && <p role="status">正在读取用户协议设置…</p>}
    {error && <p className="lw-err" role="alert">{error}</p>}
    {notice && <p role="status">{notice}</p>}
    {!policy && error && <div><button type="button" className="lw-btn lw-btn--tonal" onClick={() => {
      setError(''); setReads(current => current + 1);
    }}>重新读取</button></div>}
    {policy && <form className="lw-passport-stack" key={JSON.stringify(policy)} onSubmit={event => { void save(event); }}>
      <label className="lw-opt lw-passport-option"><input type="checkbox" name="enabled" checked={enabled}
        onChange={event => setEnabled(event.target.checked)} disabled={busy} />启用注册同意</label>
      <label>用户协议名称<input className="lw-field" name="title" defaultValue={policy.title} maxLength={120} required={enabled} readOnly={busy} /></label>
      <label>用户协议 URL（https://）<input className="lw-field" type="url" name="url" defaultValue={policy.url}
        maxLength={512} required={enabled} readOnly={busy} /></label>
      <label>版本号<input className="lw-field" name="version" defaultValue={policy.version} maxLength={120}
        placeholder="留空自动生成" readOnly={busy} /></label>
      <div><button className="lw-btn" disabled={busy}>{busy ? '正在保存…' : '保存用户协议设置'}</button></div>
    </form>}
  </section>;
}

type ProviderPatch = { enabled?: boolean; clientId?: string; callbackUrl?: string | null; scopes?: string | null };
function ProviderForm({ provider, bili, onClose, onSave }: {
  provider: AdminIdentityProviderConfig; bili?: BiliAdminConfig; onClose(): void;
  onSave(patch: ProviderPatch, readSecret: () => string, forgetSecret: () => void, mode?: BiliMode): void;
}) {
  const secret = useRef<HTMLInputElement>(null);
  const [error, setError] = useState('');
  const [mode, setMode] = useState<BiliMode>(bili?.mode ?? 'disabled');
  const showOAuth = !bili || mode === 'enterprise_api';
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError('');
    const fields = new FormData(event.currentTarget);
    const patch: ProviderPatch = {};
    const enabled = fields.has('enabled');
    const clientId = String(fields.get('clientId') ?? '').trim();
    const callbackUrl = String(fields.get('callbackUrl') ?? '').trim() || null;
    const scopes = String(fields.get('scopes') ?? '').trim() || null;
    if (showOAuth) {
      if (callbackUrl && !callbackUrl.startsWith('https://')) { setError('回调地址须以 https:// 开头。'); return; }
      if (clientId && !/^[A-Za-z0-9._-]{1,120}$/.test(clientId)) { setError('请核对应用 ID。'); return; }
      if (scopes && !/^[A-Za-z0-9._, -]{1,200}$/.test(scopes)) { setError('请核对权限范围。'); return; }
      if (clientId) patch.clientId = clientId;
      if (callbackUrl !== provider.callbackUrl) patch.callbackUrl = callbackUrl;
      if (scopes !== provider.scopes) patch.scopes = scopes;
    }
    // Bilibili's enabled flag is a server-owned projection of active_mode.
    if (!bili && enabled !== provider.enabled) patch.enabled = enabled;
    let value = showOAuth ? secret.current?.value ?? '' : '';
    if (bili && mode === 'enterprise_api' && !bili.enterpriseReady && (!value || !(clientId || provider.clientIdMasked))) {
      setError('请填写企业 API 的应用 ID 与应用密钥。'); return;
    }
    if (bili && mode === 'bili_auth' && !bili.ready) { setError('请先完成内嵌 B 站验证配置。'); return; }
    if (!value && Object.keys(patch).length === 0 && (!bili || mode === bili.mode)) { setError('登录配置没有变化。'); return; }
    if (secret.current) secret.current.value = '';
    onSave(patch, () => value, () => { value = ''; }, bili ? mode : undefined);
  }
  return <AdminModal title={`配置 ${provider.name} 登录`} onDismiss={onClose}>
    <form className="lw-passport-stack" onSubmit={submit}>
      {bili && <fieldset className="lw-passport-stack lw-bili-mode-choices">
        <legend>B 站登录通道（互斥）</legend>
        {BILI_MODES.map(value => <label key={value} className="lw-opt lw-passport-option">
          <input type="radio" name="biliMode" value={value} checked={mode === value} onChange={() => { setMode(value); setError(''); }} />
          {BILI_MODE_LABELS[value]}</label>)}
      </fieldset>}
      {bili && mode === 'bili_auth' && <div className="lw-passport-stack">
        <p className="lw-muted">{bili.ready ? '内嵌验证已就绪。' : '请先完成验证机器人、启用方式及直播间配置。'}</p>
        <p>{bili.bot.name || '机器人待配置'} · {[...(bili.danmakuEnabled ? ['弹幕'] : []), ...(bili.dmEnabled ? ['私信'] : [])].join(' / ') || '验证方式待配置'}</p>
        {bili.danmakuEnabled && <p>{bili.room.title || bili.room.realRoomId || '直播间待解析'}</p>}
        <a href="#passport/bili-auth" onClick={onClose}>前往 B 站验证工作区</a>
      </div>}
      {showOAuth && <>
      <label>应用 ID（Client ID）<input className="lw-field" name="clientId" maxLength={120} placeholder={provider.clientIdMasked ?? undefined} autoComplete="off" /></label>
      <label>应用密钥（Client Secret）<input className="lw-field" ref={secret} type="password" autoComplete="new-password" minLength={8} maxLength={512} placeholder="留空保留现有密钥" /></label>
      <label>回调地址<input className="lw-field lw-passport-data" name="callbackUrl" type="url" defaultValue={provider.callbackUrl ?? ''} maxLength={512} /></label>
      <label>权限范围（Scopes）<input className="lw-field" name="scopes" defaultValue={provider.scopes ?? ''} maxLength={200} /></label>
      {!bili && <label className="lw-opt lw-passport-option"><input type="checkbox" name="enabled" defaultChecked={provider.enabled} />启用此登录方式</label>}
      </>}
      {error && <p role="alert" className="lw-err">{error}</p>}
      <div className="lw-row"><button type="button" className="lw-btn lw-btn--tonal" onClick={onClose}>取消</button><button className="lw-btn">保存配置</button></div>
    </form>
  </AdminModal>;
}
