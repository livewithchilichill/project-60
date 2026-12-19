import { createElement, type CSSProperties, type ReactNode } from 'react';
import { isLwccPalette, type LwccPalette } from './palettes.ts';

export type ThemeRootProps = {
  palette?: LwccPalette;
  className?: string;
  style?: CSSProperties;
  children?: ReactNode;
};

/**
 * Marks a subtree as Lw/CC UI surface so Orbit → `--md-sys-*` bridge CSS applies.
 * Host apps still own palette switching (`data-palette` / `data-lw-palette`); this root
 * only scopes M3E primitives without forcing matraic dynamic color generation.
 */
export function ThemeRoot({ palette, className, style, children }: ThemeRootProps) {
  const resolved = isLwccPalette(palette) ? palette : undefined;
  const classes = ['lwcc-ui', className].filter(Boolean).join(' ');
  return createElement('div', {
    className: classes, 'data-lwcc-ui': '', 'data-lwcc-palette': resolved, style,
  }, children);
}
