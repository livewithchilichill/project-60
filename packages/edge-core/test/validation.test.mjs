import test from 'node:test';
import assert from 'node:assert/strict';
import { identifier, isIdentifier, revision, validateIdempotencyKey } from '../src/validation.ts';

test('generic validation helpers stay available from edge-core', () => {
  assert.equal(isIdentifier('post-1'), true);
  assert.equal(identifier('post-1'), 'post-1');
  assert.equal(revision(2), 2);
  assert.equal(validateIdempotencyKey('idem-key-01'), 'idem-key-01');
  assert.throws(() => identifier(''), (error) => error?.code === 'validation_failed');
});
