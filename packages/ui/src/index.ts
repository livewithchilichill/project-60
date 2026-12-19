export {
  LWCC_PALETTES,
  LWCC_PALETTE_SEEDS,
  LWCC_PALETTE_SCHEMES,
  isLwccPalette,
  type LwccPalette,
} from './palettes.ts';

export { ThemeRoot, type ThemeRootProps } from './theme.ts';

/** Curated M3E React primitives — prefer `@lwcc/ui/<module>` for tree-shaking. */
export { M3eButton } from './button.ts';
export { M3eIconButton } from './icon-button.ts';
export { M3eCheckbox } from './checkbox.ts';
export { M3eSwitch } from './switch.ts';
export { M3eDialog } from './dialog.ts';
export { M3eTab, M3eTabPanel, M3eTabs } from './tabs.ts';
export { M3eFormField } from './form-field.ts';
export { M3eSnackbar } from './snackbar.ts';
export {
  M3eCircularProgressIndicator,
  M3eLinearProgressIndicator,
} from './progress-indicator.ts';
export { M3eDivider } from './divider.ts';
