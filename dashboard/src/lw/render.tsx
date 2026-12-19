// Lw/CC Dashboard 模板渲染工具（页面骨架与基础徽标）。
// 所有类名与 docs/brand/vi/dashboard/dashboard.css 一一对应；颜色/字体/圆角只引用
// lw-tokens.css 的 --lw-* 变量。React 实现，转义由 JSX 天然保证（无原始 HTML 拼接）。

import { BrandMark } from '../BrandMark.tsx';
import type { LwContextDef } from './config.ts';

export { Empty, HonestCount, Kpi, LwQueue, LwTimeline, Pill, ViewHead } from '@lwcc/console-sdk';
export type { LwTone } from '@lwcc/console-sdk';

// 上下文字形：站点用内联品牌标记（无外链），系统用 sys 字形，其余用字符字形。
export function Glyph({ context, small = false }: { context: Pick<LwContextDef, 'glyph' | 'sys' | 'mark'>; small?: boolean }) {
  const sizeClass = small ? 'lw-glyph lw-glyph--sm' : 'lw-glyph';
  if (context.mark) {
    return <span className={sizeClass}><BrandMark size={small ? 20 : 28} /></span>;
  }
  return <span className={`${sizeClass}${context.sys ? ' lw-glyph--sys' : ''}`}>{context.glyph}</span>;
}

