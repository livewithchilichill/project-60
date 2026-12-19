import { useEffect, useRef, useState } from 'react';
import type { FormEvent } from 'react';
import { parseInlineMarkdown } from '../../shared/inline-markdown.ts';
import { AdminConfirmDialog, adminActionError } from './AdminConfirmDialog.tsx';
import { object, TRUSTED_PASSPORT_ORIGIN } from './api.ts';
import type { DashboardWorkspaceProps } from './dashboard-module.ts';
import { GALLERY_PATH } from './modules/passport-gallery/module.ts';
import type { PassportAdminTransport } from './passport-admin-transport.ts';
import { invalidPassportResponse, unsigned } from './passport-users.ts';

const accepted = ['image/png', 'image/jpeg', 'image/webp', 'image/avif'];
interface CaptionFields { caption: string; attribution: string; license: string }
interface ImageItem extends CaptionFields {
  id: string; imageUrl: string; width: number | null; height: number | null;
  enabled: boolean; sortOrder: number; updatedAt: string;
}
const metadataFields = [
  { name: 'attribution', label: '署名（第二行左，选填，支持 Markdown）', placeholder: '例如：摄影：用户名' },
  { name: 'license', label: '许可协议（第二行右，选填，支持 Markdown）', placeholder: '例如：[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)' },
] as const;

function parseItem(value: unknown): ImageItem {
  if (!object(value) || typeof value.id !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/.test(value.id)
    || typeof value.imageUrl !== 'string' || !new RegExp(`^/passport-gallery/${value.id}\\?v=[a-f0-9]{12}$`).test(value.imageUrl)
    || typeof value.caption !== 'string' || typeof value.enabled !== 'boolean' || !Number.isSafeInteger(value.sortOrder)
    || !(value.width === null || unsigned(value.width)) || !(value.height === null || unsigned(value.height))
    || typeof value.updatedAt !== 'string'
    || metadataFields.some(({ name }) => Object.hasOwn(value, name) && typeof value[name] !== 'string')) invalidPassportResponse();
  return { ...value, attribution: value.attribution ?? '', license: value.license ?? '' } as unknown as ImageItem;
}

function CaptionInputs({ busy, fields, onChange }: {
  busy: boolean; fields?: CaptionFields; onChange?(name: keyof CaptionFields, value: string): void;
}) {
  return <>
    <label>注文（选填，支持 Markdown）<textarea name="caption" className="lw-textarea" rows={2} maxLength={240}
      readOnly={busy} value={fields?.caption} onChange={onChange && (event => onChange('caption', event.target.value))} /></label>
    {metadataFields.map(({ name, label, placeholder }) => <label key={name}>{label}
      <input className="lw-field" name={name} placeholder={placeholder} maxLength={200} readOnly={busy}
        value={fields?.[name]} onChange={onChange && (event => onChange(name, event.target.value))} />
    </label>)}
  </>;
}

function inlineMarkdown(value: string) {
  return parseInlineMarkdown(value).map((node, index) => {
    if (node.kind === 'text') return node.text;
    if (node.kind === 'link') return <a key={index} href={node.href} target="_blank" rel="noopener noreferrer">{node.text}</a>;
    const Tag = node.kind;
    return <Tag key={index}>{node.text}</Tag>;
  });
}

export function PassportGalleryWorkspace({ runtime }: DashboardWorkspaceProps) {
  const api = runtime.controller as PassportAdminTransport;
  const [items, setItems] = useState<ImageItem[] | null>(null);
  const [file, setFile] = useState<File | null>(null);
  const [dragging, setDragging] = useState(false);
  const [busy, setBusy] = useState(false);
  const [loadError, setLoadError] = useState('');
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [removing, setRemoving] = useState<ImageItem | null>(null);
  const fileInput = useRef<HTMLInputElement>(null);
  const uploadForm = useRef<HTMLFormElement>(null);
  async function refresh(signal?: AbortSignal) {
    try {
      const result = await api.read(GALLERY_PATH, value => {
        if (!object(value) || !Array.isArray(value.items)) invalidPassportResponse();
        return value.items.map(parseItem);
      }, signal);
      setItems(result); setLoadError('');
    } catch (failure) { if (!signal?.aborted) setLoadError(adminActionError(failure)); throw failure; }
  }
  useEffect(() => {
    const abort = new AbortController();
    void refresh(abort.signal).catch(() => {});
    return () => abort.abort();
  }, [api]);
  function choose(value: File | null) {
    setError('');
    if (value && (!accepted.includes(value.type) || value.size > 5 * 1024 * 1024 || value.size === 0)) {
      setFile(null); if (fileInput.current) fileInput.current.value = '';
      setError('请选择 5 MB 以内的 PNG、JPG、WebP 或 AVIF 图片。'); return;
    }
    setFile(value);
  }
  async function mutate(operation: () => Promise<void>, message: string) {
    setBusy(true); setError(''); setNotice('');
    try {
      await operation(); setNotice(message);
      await refresh().catch(() => {});
    } finally { setBusy(false); }
  }
  function upload(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!file || busy) return;
    const body = new FormData(event.currentTarget);
    body.set('file', file);
    void mutate(async () => {
      await api.write(GALLERY_PATH, 'POST', body, parseItem);
      uploadForm.current?.reset(); setFile(null);
    }, '图片已上传。').catch(failure => setError(adminActionError(failure)));
  }
  return <div className="lw-passport lw-passport-stack">
    <form ref={uploadForm} className="lw-card lw-passport-stack" onSubmit={upload}>
      <h2>上传图片</h2>
      <div className="lw-passport-drop lw-passport-stack" data-dragging={dragging}
        onDragOver={event => { event.preventDefault(); if (!busy) setDragging(true); }}
        onDragLeave={() => setDragging(false)} onDrop={event => {
          event.preventDefault(); setDragging(false);
          if (busy) return;
          if (fileInput.current) fileInput.current.value = '';
          if (event.dataTransfer.files.length !== 1) { setFile(null); setError('每次上传一张图片。'); return; }
          choose(event.dataTransfer.files[0]);
        }}>
        <label>选择或拖入图片<input ref={fileInput} className="lw-field" type="file" accept={accepted.join(',')}
          disabled={busy} onChange={event => choose(event.target.files?.[0] ?? null)} /></label>
        <p className="lw-muted">PNG、JPG、WebP 或 AVIF，单张最大 5 MB。</p>
        {file && <p className="lw-passport-data">{file.name}</p>}
      </div>
      <CaptionInputs busy={busy} />
      <div><button className="lw-btn" disabled={busy || !file}>上传</button></div>
    </form>
    {busy && <p role="status">正在保存…</p>}{notice && <p role="status">{notice}</p>}
    {error && <p className="lw-err" role="alert">{error}</p>}
    {loadError && <div className="lw-row"><p className="lw-err" role="alert">{loadError}</p>
      <button type="button" className="lw-btn lw-btn--tonal" onClick={() => { void refresh().catch(() => {}); }}>重新读取</button></div>}
    {!items && !loadError && <p role="status">正在读取相册…</p>}
    {items?.length === 0 && <p>相册中还没有图片。</p>}
    {items && !loadError && <div className="lw-passport-grid">{items.map(item => <GalleryCard
      key={JSON.stringify([item.id, item.updatedAt, item.caption, item.attribution, item.license, item.sortOrder])} item={item} busy={busy}
      onRemove={() => setRemoving(item)} save={patch => {
        void mutate(async () => { await api.write(`${GALLERY_PATH}/${item.id}`, 'PATCH', patch, parseItem); }, '图片设置已保存。')
          .catch(failure => setError(adminActionError(failure)));
      }} />)}</div>}
    {removing && <AdminConfirmDialog onClose={() => setRemoving(null)} action={{ title: '即将删除这张照片',
      description: removing.caption || '照片将从登录页相册中移除。', destructive: true, refresh,
      async execute() { await mutate(async () => {
        await api.write(`${GALLERY_PATH}/${removing.id}`, 'DELETE', undefined, (_value, status) => {
          if (status !== 204) invalidPassportResponse();
        });
      }, '照片已删除。'); },
    }} />}
  </div>;
}

function GalleryCard({ item, busy, save, onRemove }: {
  item: ImageItem; busy: boolean; save(patch: Partial<CaptionFields & Pick<ImageItem, 'enabled' | 'sortOrder'>>): void; onRemove(): void;
}) {
  const [size, setSize] = useState<{ width: number; height: number }>();
  const [fields, setFields] = useState<CaptionFields>(() => ({ caption: item.caption, attribution: item.attribution, license: item.license }));
  const { caption, attribution, license } = fields;
  const width = item.width ?? size?.width;
  const height = item.height ?? size?.height;
  const alt = parseInlineMarkdown(caption).map(node => node.text).join('').trim() || '登录页照片';
  return <article className="lw-card lw-passport-stack" aria-label={alt}>
    <figure className="lw-passport-gallery-preview">
      {TRUSTED_PASSPORT_ORIGIN ? <img className="lw-passport-image" src={`${TRUSTED_PASSPORT_ORIGIN}${item.imageUrl}`}
        loading="lazy" alt={alt} onLoad={event => setSize({ width: event.currentTarget.naturalWidth, height: event.currentTarget.naturalHeight })} />
        : <p className="lw-muted">当前环境未配置照片预览地址。</p>}
      <figcaption hidden={!caption.trim() && !attribution.trim() && !license.trim()}>
        {caption.trim() && <p className="lw-passport-gallery-caption">{inlineMarkdown(caption)}</p>}
        {(attribution.trim() || license.trim()) && <div className="lw-passport-gallery-meta">
          {attribution.trim() && <span>{inlineMarkdown(attribution)}</span>}
          {license.trim() && <span className="lw-passport-gallery-license">{inlineMarkdown(license)}</span>}
        </div>}
      </figcaption>
    </figure>
    <div className="lw-row"><span className={`lw-pill${item.enabled ? ' lw-pill--ok' : ''}`}>{item.enabled ? '展示中' : '已隐藏'}</span>
      <span className="lw-passport-data">{width && height ? `${width} × ${height}` : '尺寸未知'}</span></div>
    <form className="lw-passport-stack" onSubmit={event => {
      event.preventDefault();
      const sortOrder = Number(new FormData(event.currentTarget).get('sortOrder'));
      if (Number.isSafeInteger(sortOrder) && (sortOrder !== item.sortOrder || caption !== item.caption
        || attribution !== item.attribution || license !== item.license)) save({ ...fields, sortOrder });
    }}>
      <CaptionInputs busy={busy} fields={fields} onChange={(name, value) => setFields(current => ({ ...current, [name]: value }))} />
      <label>排序序号<input className="lw-field lw-passport-data" type="number" name="sortOrder" required defaultValue={item.sortOrder} readOnly={busy} /></label>
      <div className="lw-row"><button className="lw-btn lw-btn--tonal" disabled={busy}>保存</button>
        <button type="button" className="lw-btn lw-btn--tonal" disabled={busy} onClick={() => save({ enabled: !item.enabled })}>{item.enabled ? '隐藏' : '展示'}</button>
        <button type="button" className="lw-btn lw-passport-danger" disabled={busy} onClick={onRemove}>删除</button></div>
    </form>
  </article>;
}
