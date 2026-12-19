# Third-party assets

The immutable browser assets in `src/assets/` are byte-for-byte copies from the
official pinned packages.

| File | Package source | SHA-256 |
| --- | --- | --- |
| `cap_wasm_bg.wasm` | `@cap.js/wasm@0.0.8/browser/cap_wasm_bg.wasm` | `E4F3C00246A775193661F9277CA1288CD310A6514DE166ECC2176CCD26FB06A9` |
| `browser-hashwx.wasm` | `@cap.js/wasm@0.0.8/browser/hashwx.wasm` | `B1A0DBB3EF444D3C7069E0A5E0A0273FFA4CF8FEF62CBBE43761C02F7CD6AFF5` |
| `widget.asset` | `cap-widget@0.1.65/cap.min.js` | `336936078791EB0C2B33635D64DC03852D326A0CA607E27C3949F5BC2C2F1E76` |
| `floating.asset` | `cap-widget@0.1.65/cap-floating.min.js` | `C397C219EAEB8F7B410F11BD41452D9582D6904D823169031873489F9BBAD6A0` |

The browser `hashwx.wasm` is also byte-identical to
`capjs-core@0.1.23/src/hashwx.wasm`. The server build imports the capjs-core
artifact directly through Wrangler's `CompiledWasm` rule.

All named packages are published under Apache-2.0. The copies are not modified.
