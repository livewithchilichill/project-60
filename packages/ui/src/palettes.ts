/** Chartroom Orbit palette ids shared by main site, community, and dashboard. */
export const LWCC_PALETTES = Object.freeze(['bad-aqua', 'bon-voyage', 'ahead-flank'] as const);

export type LwccPalette = (typeof LWCC_PALETTES)[number];

/** Seed hex for optional `<M3eTheme color>` dynamic schemes (handcrafted Orbit CSS remains source of truth). */
export const LWCC_PALETTE_SEEDS = Object.freeze({
  'bad-aqua': '#0b59ad',
  'bon-voyage': '#1a5875',
  'ahead-flank': '#6bbfdc',
} as const satisfies Record<LwccPalette, string>);

export const LWCC_PALETTE_SCHEMES = Object.freeze({
  'bad-aqua': 'light',
  'bon-voyage': 'light',
  'ahead-flank': 'dark',
} as const satisfies Record<LwccPalette, 'light' | 'dark'>);

export function isLwccPalette(value: unknown): value is LwccPalette {
  return typeof value === 'string' && (LWCC_PALETTES as readonly string[]).includes(value);
}
