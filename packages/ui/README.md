# `@lwcc/ui`

Lw/CC first-party design system shell.

- **Tokens**: Chartroom Orbit (`bad-aqua` / `bon-voyage` / `ahead-flank`) live under `@lwcc/ui/tokens/*`.
- **Primitives**: Material 3 Expressive via [matraic/m3e](https://github.com/matraic/m3e) (`@m3e/web` + `@m3e/react`), re-exported under `@lwcc/ui/<module>`.
- **Theming**: Host apps own palette switching. `md-sys-bridge.css` imports `orbit.css` and the shared `--t-*` scale. The active `data-palette` / `data-lw-palette` on the document root feeds portals as well as application surfaces. Standalone components use `ThemeRoot` with `data-lwcc-palette`. Do not rely on `m3e-theme` dynamic color as the product source of truth.
- **Type scale**: edit `scripts/build-typescale.mjs` to match `DESIGN.md` §3.2, then run `npm run generate:typescale --workspace @lwcc/ui`. The package check verifies the generated file and all color, shape and typography slots used by the installed M3E version.

## Usage

```ts
import '@lwcc/ui/tokens/md-sys-bridge.css';
import { ThemeRoot } from '@lwcc/ui/theme';
import { M3eButton } from '@lwcc/ui/button';
```

Prefer subpath imports for tree-shaking. `@lwcc/ui` also re-exports the curated set. `M3eSnackbar` is an imperative service (`open` / `dismiss`), not a React element.

## Boundaries

Leaf shared UI package under `others/packages/`. May be consumed by `@lwcc/admin` and `@lwcc/hengshan-park-web`. Must not depend on contracts, edge-core, APIs, or edge-gateway. Backend packages must not depend on `@lwcc/ui`.
