// Pack the six shared project-60 packages into an offline tarball directory.
// Default destination: the sibling .packed-lwcc directory next to this repo.
import { spawnSync } from 'node:child_process';
import { mkdirSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const args = process.argv.slice(2);
let out = resolve(root, '..', '.packed-lwcc');
for (let i = 0; i < args.length; i++) {
  if (args[i] === '--out') {
    const value = args[++i];
    if (!value || value.startsWith('--')) throw new Error('--out requires a directory');
    out = resolve(value);
  } else {
    throw new Error(`Unknown argument: ${args[i]}`);
  }
}
mkdirSync(out, { recursive: true });
const packages = [
  ['packages/contracts', '@lwcc/contracts'],
  ['packages/browser-ports', '@lwcc/browser-ports'],
  ['protocol', '@lwcc/identity-protocol'],
  ['packages/edge-core', '@lwcc/edge-core'],
  ['packages/ui', '@lwcc/ui'],
  ['console-sdk', '@lwcc/console-sdk'],
];
const npmCli = process.env.npm_execpath;
const tarballs = [];
for (const [workspace, name] of packages) {
  const command = npmCli ? process.execPath : (process.platform === 'win32' ? 'npm.cmd' : 'npm');
  const prefix = npmCli ? [npmCli] : [];
  const result = spawnSync(command, [...prefix, 'pack', '--workspace', workspace, '--pack-destination', out], {
    cwd: root, encoding: 'utf8', shell: !npmCli && process.platform === 'win32',
  });
  if (result.status !== 0) {
    throw new Error(`npm pack failed for ${name}:\n${result.stdout ?? ''}\n${result.stderr ?? ''}`);
  }
  const filename = result.stdout.trim().split(/\r?\n/).filter(Boolean).at(-1);
  if (!filename || !filename.endsWith('.tgz')) throw new Error(`No tarball filename emitted for ${name}`);
  tarballs.push(filename);
}
console.log(JSON.stringify({ packed: tarballs, out }));
