import { Fragment, createElement, type ReactNode } from 'react';

// 队列 / 表单 / 时间线页面共用的骨架。颜色只走 --lw-*；Glyph 仍留在后台，因为它带站点品牌标记。
export type LwTone = '' | 'ok' | 'warn' | 'err';

function toneClass(tone: LwTone): string {
  return tone === 'ok' ? 'lw-pill--ok' : tone === 'warn' ? 'lw-pill--warn' : tone === 'err' ? 'lw-pill--err' : '';
}

export function Pill({ tone, text }: { tone: LwTone; text: string }) {
  return createElement('span', { className: `lw-pill ${toneClass(tone)}` }, text);
}

export function ViewHead({ kicker, title, action, onAction, actionDisabled = false, actionTag }: {
  kicker: string;
  title: string;
  action?: string;
  onAction?: (action: string) => void;
  actionDisabled?: boolean;
  actionTag?: string;
}) {
  return createElement('div', { className: 'lw-head' },
    createElement('div', null,
      createElement('span', { className: 'lw-mono lw-kicker' }, kicker),
      createElement('h1', { className: 'lw-title', tabIndex: -1 }, title),
    ),
    action ? createElement('button', {
      type: 'button',
      className: 'lw-btn',
      'data-page-act': action,
      disabled: actionDisabled,
      'aria-disabled': actionDisabled || undefined,
      onClick: actionDisabled ? undefined : () => onAction?.(action),
    }, action, actionTag ? createElement('span', { className: 'lw-tag' }, actionTag) : null) : null,
  );
}

export function Kpi({ label, value, sub, href, alert = false }: {
  label: string;
  value: ReactNode;
  sub?: ReactNode;
  href?: string;
  alert?: boolean;
}) {
  const className = `lw-card lw-kpi${alert ? ' lw-kpi--alert' : ''}`;
  const inner = [
    createElement('small', { key: 'label' }, label),
    createElement('b', { key: 'value' }, value),
    sub !== undefined ? createElement('small', { key: 'sub' }, sub) : null,
  ];
  if (href) return createElement('a', { className, href }, inner);
  return createElement('div', { className }, inner);
}

export function Empty({ children }: { children: ReactNode }) {
  return createElement('div', { className: 'lw-empty' }, children);
}

export function HonestCount({ fetching, error, value }: { fetching: boolean; error: unknown; value: ReactNode }) {
  if (fetching) return createElement('span', { 'aria-busy': true }, '…');
  if (error) return createElement('span', { className: 'lw-muted', 'data-count-state': 'unready' }, '—');
  return createElement(Fragment, null, value);
}

export function LwQueue({ children }: { children: ReactNode }) {
  return createElement('div', { className: 'lw-queue' }, children);
}

export function LwTimeline({ children }: { children: ReactNode }) {
  return createElement('div', { className: 'lw-timeline' }, children);
}
