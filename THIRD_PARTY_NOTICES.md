# Third-Party Notices — project-60

Copyright 2026 zukunftsholz<br>
Copyright 2026 Poutling Network Information Centre & Live with ChiliChill Network Contributors

## ChiliChill Brand & Intellectual Property Notice / ChiliChill 品牌与知识产权声明

### English

This is an independent, non-commercial fan community project maintained by zukunftsholz for Poutling Network Information Centre & Live with ChiliChill Network, abbreviated PNIC & Lw/CC; portal: <https://nic.livewith.cc>. It is not affiliated with, sponsored by, or endorsed by the independent music duo ChiliChill — YuH and CuSummer, <https://www.chilichill-music.com> — or any of their collaborators or rights holders.

All rights in the name "ChiliChill", their musical works, visual marks, tours, live performances, and community motifs such as "厚嘴唇星人" / Poutling remain with ChiliChill and their respective rights holders. References in this repository are limited to non-commercial nominative fair use for fan community exchange and archival documentation. The Apache-2.0 license applies only to original software code in this repository and grants no trademark, publicity, or brand rights. Downstream commercial use or unrelated deployments must remove all ChiliChill-related names, marks, and references.

### 中文

本项目由 zukunftsholz 代表厚嘴唇星网络信息中心（PNIC）与 Live with ChiliChill 网群维护，简称 PNIC & Lw/CC，门户 <https://nic.livewith.cc>。这是一个独立的非商业乐迷社区项目，与独立双人音乐组合 ChiliChill（YuH 与 CuSummer，官网 <https://www.chilichill-music.com>）及其合作方没有隶属、赞助或官方背书关系。

“ChiliChill”名称、音乐作品、视觉标识、巡演与演出记录以及“厚嘴唇星人”/ Poutling 等社区概念的相关权利归 ChiliChill 与原权利人所有。本仓对这些内容的引用仅限于非商业前提下的合理使用（指示性提及与乐迷资料整理）。Apache-2.0 仅适用于本仓原创软件代码，不授予 ChiliChill 或任何第三方的商标、品牌与形象权利；任何商业复用或无关部署均须移除相关名称、标识与引用。

## Self-hosted fonts

The following fonts are distributed under the SIL Open Font License 1.1:

| Font | License text |
| --- | --- |
| Fraunces | `dashboard/src/assets/fonts/Fraunces-OFL.txt` |
| Atkinson Hyperlegible Next | `dashboard/src/assets/fonts/AtkinsonHyperlegibleNext-OFL.txt` |
| Chivo Mono | `dashboard/src/assets/fonts/ChivoMono-OFL.txt` |

## cap-service immutable browser and WebAssembly assets

`cap-service` includes byte-identical immutable assets from `@cap.js/wasm@0.0.8`, `cap-widget@0.1.65`, and `capjs-core@0.1.23`. These packages are licensed under Apache-2.0. The exact asset inventory, package sources, and SHA-256 digests are recorded in `cap-service/THIRD_PARTY_NOTICES.md`.

## bili-auth upstream bridge

`bili-auth` contains deployment artifacts for the self-hosted `icyux/bili-auth` OAuth bridge, licensed under Apache-2.0 and pinned to upstream commit `c0fe76b094be3d3a5b64b1200eaf72dc774549be` (`v0.7.3`). The local patch in `bili-auth/patches/0001-forward-oauth-state.patch` forwards the OAuth `state` parameter and is documented in `bili-auth/README.md` and `docs/OAUTH_PROVIDERS_AND_BRIDGES.md`. Public third-party instances are not used.

## OAuth provider icons

Third-party login icons are stored under `dashboard/public/icons/auth/`; sources, license notes, and digests are recorded in `dashboard/public/icons/auth/sources.json`.

- Google and Microsoft icons follow the providers' official branding guidelines and remain subject to those guidelines.
- Bilibili, QQ, WeChat, Xiaohongshu, and GitHub artwork comes from Simple Icons `16.34.0`, whose artwork is released under CC0-1.0.
- All third-party trademarks and brand rights remain with their respective owners. Apache-2.0 does not grant any trademark, brand, or logo authorization.

## Build and runtime transitive dependencies

The dependency tree contains `lightningcss` under MPL-2.0 and `sharp` / `@img/sharp-libvips-*` under LGPL-3.0-or-later. Those components remain under their own licenses; their distributed packages and license files govern their use.
