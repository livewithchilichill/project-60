import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import test from 'node:test';
import { configureConsoleHost, consoleHost } from '../src/host.ts';
import { parseControlInput } from '../src/control-domain.ts';
import { AdminApiError, testHost } from './test-host.mjs';

test('consoleHost fails closed before configure', () => {
  const href = new URL('../src/host.ts', import.meta.url).href;
  const source = [
    `import { consoleHost } from ${JSON.stringify(href)};`,
    'try { consoleHost(); } catch (error) {',
    '  if (error instanceof Error && error.message === "Console host is not configured.") process.exit(0);',
    '  console.error(error);',
    '  process.exit(1);',
    '}',
    'process.exit(2);',
  ].join('\n');
  const result = spawnSync(process.execPath, ['--input-type=module', '--eval', source], { encoding: 'utf8' });
  assert.equal(result.status, 0, `${result.stderr}\n${result.stdout}`);
});

test('configureConsoleHost installs AdminApiError used by control failures', () => {
  configureConsoleHost(testHost);
  assert.equal(consoleHost(), testHost);
  const thrown = new (consoleHost().AdminApiError)(403, 'forbidden', 'Control permission is required.');
  assert.ok(thrown instanceof AdminApiError);
  assert.equal(thrown.statusCode, 403);
  assert.equal(thrown.code, 'forbidden');
  assert.equal(thrown.requestId, null);
  assert.equal(thrown.diagnosticMessage, null);
  assert.throws(
    () => parseControlInput({ action: 'users:ban', targetId: 'user/ban', command: { reason: 'Evidence checked' } }, { role: 'admin' }),
    (error) => error instanceof consoleHost().AdminApiError
      && error instanceof AdminApiError
      && error.code === 'validation_failed'
      && error.statusCode === 400
      && error.requestId === null
      && error.diagnosticMessage === null
      && !/SECRET/.test(error.message),
  );
});
