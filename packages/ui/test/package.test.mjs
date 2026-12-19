import assert from 'node:assert/strict';
import { readFileSync, statSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import * as ui from '@lwcc/ui';
import {
  LWCC_PALETTES,
  LWCC_PALETTE_SEEDS,
  LWCC_PALETTE_SCHEMES,
  isLwccPalette,
} from '../src/palettes.ts';

const root = dirname(fileURLToPath(import.meta.url));
const pkg = JSON.parse(readFileSync(join(root, '../package.json'), 'utf8'));

const primitives = {
  button: ['Button'], 'icon-button': ['IconButton'], checkbox: ['Checkbox'], switch: ['Switch'],
  dialog: ['Dialog'], tabs: ['Tabs', 'Tab', 'TabPanel'], 'form-field': ['FormField'],
  'progress-indicator': ['CircularProgressIndicator', 'LinearProgressIndicator'], divider: ['Divider'],
};

test('package identity and all curated entry points resolve', () => {
  assert.equal(pkg.name, '@lwcc/ui');
  const expected = ['.', './theme', './palettes', './snackbar', './tokens/orbit.css',
    './tokens/md-sys-bridge.css', ...Object.keys(primitives).map(name => `./${name}`)];
  assert.deepEqual(Object.keys(pkg.exports).sort(), expected.sort());
  for (const key of Object.keys(pkg.exports)) {
    const url = import.meta.resolve(pkg.name + key.slice(1));
    assert.ok(statSync(fileURLToPath(url)).isFile(), key);
  }
  assert.equal(pkg.dependencies['@m3e/web'], '2.13.10');
  assert.equal(pkg.dependencies['@m3e/react'], '2.13.10');
});

test('subpaths and the barrel render real Material elements inside ThemeRoot', async () => {
  assert.equal((await import('@lwcc/ui/theme')).ThemeRoot, ui.ThemeRoot);
  assert.equal((await import('@lwcc/ui/palettes')).LWCC_PALETTES, ui.LWCC_PALETTES);
  for (const [path, components] of Object.entries(primitives)) {
    const module = await import(`@lwcc/ui/${path}`);
    for (const name of components) {
      const component = module[`M3e${name}`];
      assert.equal(component, ui[`M3e${name}`]);
      const tag = `m3e${name.replace(/[A-Z]/g, letter => `-${letter.toLowerCase()}`)}`;
      const markup = renderToStaticMarkup(createElement(ui.ThemeRoot, { palette: 'bon-voyage' }, createElement(component)));
      assert.match(markup, /data-lwcc-palette="bon-voyage"/);
      assert.ok(markup.includes(`<${tag}></${tag}>`), markup);
    }
  }
  const { M3eSnackbar } = await import('@lwcc/ui/snackbar');
  assert.equal(ui.M3eSnackbar, M3eSnackbar);
  for (const method of ['open', 'dismiss']) assert.equal(typeof M3eSnackbar[method], 'function');
});

test('Orbit palette seeds match Chartroom product ids', () => {
  assert.deepEqual([...LWCC_PALETTES], ['bad-aqua', 'bon-voyage', 'ahead-flank']);
  assert.equal(LWCC_PALETTE_SEEDS['bad-aqua'], '#0b59ad');
  assert.equal(LWCC_PALETTE_SEEDS['bon-voyage'], '#1a5875');
  assert.equal(LWCC_PALETTE_SEEDS['ahead-flank'], '#6bbfdc');
  assert.equal(LWCC_PALETTE_SCHEMES['ahead-flank'], 'dark');
  assert.equal(isLwccPalette('bad-aqua'), true);
  assert.equal(isLwccPalette('day'), false);
  assert.equal(Object.isFrozen(LWCC_PALETTES), true);
  assert.equal(Object.isFrozen(LWCC_PALETTE_SEEDS), true);
});

test('md-sys bridge maps host tokens onto Material system colors', () => {
  const css = readFileSync(join(root, '../src/tokens/md-sys-bridge.css'), 'utf8');
  assert.match(css, /--md-sys-color-primary:/);
  assert.match(css, /--lwc-md-sys-color-primary/);
  assert.match(css, /--lw-primary/);
  assert.match(css, /--lwcc-primary/);
  assert.match(css, /--md-sys-shape-corner-large:/);
  assert.match(css, /@import '\.\/orbit\.css'/);
  const type = readFileSync(join(root, '../src/tokens/typescale.css'), 'utf8');
  const material = readFileSync(fileURLToPath(import.meta.resolve('@m3e/web/all')), 'utf8');
  const roles = new Set(material.match(/--md-sys-(?:color|shape|typescale)-[\w-]+/g));
  assert.ok(roles.size > 150, 'M3E package no longer exposes its token usage in the all entry');
  const declarations = new Set([...`${css}\n${type}`.matchAll(/(--md-sys-[\w-]+):/g)].map(m => m[1]));
  assert.deepEqual([...roles].filter(name => !declarations.has(name)), []);
});
