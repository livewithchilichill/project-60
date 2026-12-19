import assert from 'node:assert/strict';
import test from 'node:test';
import { COMMUNITY_CONTRACT_VERSION } from '@lwcc/contracts/v2';
import { SITE_FEDERATION_SCHEMA_VERSION } from '@lwcc/contracts/site-federation-v2';
import { defaultSettingsValues, validateSettingsValues } from '../src/settings-form.ts';

const schema = {
  contractVersion: COMMUNITY_CONTRACT_VERSION,
  schemaVersion: SITE_FEDERATION_SCHEMA_VERSION,
  id: 'tiny',
  revision: 1,
  fields: [
    { key: 'title', label: '标题', type: 'string', required: true, bounds: { maxLength: 4 } },
    { key: 'limit', label: '上限', type: 'number', bounds: { min: 1, max: 9 } },
    { key: 'open', label: '开启', type: 'boolean' },
    { key: 'mode', label: '模式', type: 'enum', options: [{ value: 'a', label: 'A' }, { value: 'b', label: 'B' }] },
    { key: 'token', label: '令牌', type: 'secret', required: true },
  ],
};

test('defaultSettingsValues fills each field type from the schema', () => {
  assert.deepEqual(defaultSettingsValues(schema), {
    title: '',
    limit: 1,
    open: false,
    mode: 'a',
    token: '',
  });
});

test('validateSettingsValues accepts a complete tiny payload and rejects malformed fields', () => {
  assert.deepEqual(validateSettingsValues(schema, {
    title: '好',
    limit: 3,
    open: true,
    mode: 'b',
    token: 'secret',
  }), {});
  const errors = validateSettingsValues(schema, {
    title: '   ',
    limit: 0,
    open: 'yes',
    mode: 'z',
    token: '',
  });
  assert.equal(errors.title, '此项必填。');
  assert.equal(errors.limit, '不得小于 1。');
  assert.equal(errors.open, '须为布尔值。');
  assert.equal(errors.mode, '须为给定选项之一。');
  assert.equal(errors.token, '此项必填。');
  const bounds = validateSettingsValues(schema, {
    title: '太长了啊呀',
    limit: 10,
    open: false,
    mode: 'a',
    token: 'x',
  });
  assert.equal(bounds.title, '长度不得超过 4 个字符。');
  assert.equal(bounds.limit, '不得大于 9。');
  assert.equal(bounds.open, undefined);
});
