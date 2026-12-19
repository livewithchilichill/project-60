import { createElement, type ChangeEvent, type FormEvent, type ReactNode } from 'react';
import type { SettingsField, SettingsSchema } from '@lwcc/contracts/site-federation-v2';

// SITE-FEDERATION §2.3：通用设置渲染器地基。schema→表单（数据驱动配置面），骑既有
// begin→step-up→custom({handle}) 管线提交。本组件只负责按冻结 SettingsSchema 渲染有界
// 字段并收集值；具体命令映射由编译期获准适配器（CommandStrategy）承担——不是通用插件
// 引擎，不加载动态代码/URL。secret 字段以密码框渲染，值只存在于表单态，绝不回显到
// 快照、回执或任何展示文本。

export type SettingsValue = string | number | boolean;
export type SettingsValues = Record<string, SettingsValue>;

export function defaultSettingsValues(schema: SettingsSchema): SettingsValues {
  const values: SettingsValues = {};
  for (const field of schema.fields) {
    values[field.key] = field.type === 'boolean' ? false
      : field.type === 'number' ? (field.bounds?.min ?? 0)
        : field.type === 'enum' ? (field.options?.[0]?.value ?? '')
          : '';
  }
  return values;
}

export function validateSettingsValues(schema: SettingsSchema, values: SettingsValues): Record<string, string> {
  const errors: Record<string, string> = {};
  for (const field of schema.fields) {
    const value = values[field.key];
    if (field.type === 'boolean') {
      if (typeof value !== 'boolean') errors[field.key] = '须为布尔值。';
      continue;
    }
    if (field.type === 'number') {
      if (typeof value !== 'number' || !Number.isFinite(value)) { errors[field.key] = '须为数字。'; continue; }
      if (field.bounds?.min !== undefined && value < field.bounds.min) errors[field.key] = `不得小于 ${field.bounds.min}。`;
      if (field.bounds?.max !== undefined && value > field.bounds.max) errors[field.key] = `不得大于 ${field.bounds.max}。`;
      continue;
    }
    const text = typeof value === 'string' ? value : '';
    if (field.required === true && text.trim() === '') { errors[field.key] = '此项必填。'; continue; }
    if (field.bounds?.maxLength !== undefined && [...text].length > field.bounds.maxLength) {
      errors[field.key] = `长度不得超过 ${field.bounds.maxLength} 个字符。`;
    }
    if (field.type === 'enum' && !(field.options ?? []).some(option => option.value === text)) {
      errors[field.key] = '须为给定选项之一。';
    }
  }
  return errors;
}

function fieldInput(
  field: SettingsField,
  value: SettingsValue,
  locked: boolean,
  onChange: (key: string, value: SettingsValue) => void,
): ReactNode {
  const id = `settings-field-${field.key}`;
  const common = { id, disabled: locked, 'data-settings-field': field.key, 'data-settings-type': field.type };
  if (field.type === 'boolean') {
    return createElement('label', { className: 'checkbox-inline', key: field.key },
      createElement('input', {
        ...common,
        className: 'sw',
        type: 'checkbox',
        checked: value === true,
        onChange: (event: ChangeEvent<HTMLInputElement>) => onChange(field.key, event.target.checked),
      }),
      createElement('span', null, field.label, field.required === true ? ' *' : ''),
    );
  }
  if (field.type === 'enum') {
    return createElement('div', { key: field.key },
      createElement('label', { htmlFor: id }, field.label, field.required === true ? ' *' : ''),
      createElement('select', {
        ...common,
        value: typeof value === 'string' ? value : '',
        onChange: (event: ChangeEvent<HTMLSelectElement>) => onChange(field.key, event.target.value),
      }, (field.options ?? []).map(option => createElement('option', { key: option.value, value: option.value }, option.label))),
    );
  }
  if (field.type === 'number') {
    return createElement('div', { key: field.key },
      createElement('label', { htmlFor: id }, field.label, field.required === true ? ' *' : ''),
      createElement('input', {
        ...common,
        type: 'number',
        value: typeof value === 'number' ? value : '',
        min: field.bounds?.min,
        max: field.bounds?.max,
        onChange: (event: ChangeEvent<HTMLInputElement>) => onChange(field.key, event.target.value === '' ? '' : Number(event.target.value)),
      }),
    );
  }
  const masked = field.type === 'secret' || field.redact === true;
  return createElement('div', { key: field.key },
    createElement('label', { htmlFor: id }, field.label, field.required === true ? ' *' : ''),
    createElement('input', {
      ...common,
      type: masked ? 'password' : 'text',
      autoComplete: masked ? 'new-password' : 'off',
      maxLength: field.bounds?.maxLength,
      value: typeof value === 'string' ? value : '',
      onChange: (event: ChangeEvent<HTMLInputElement>) => onChange(field.key, event.target.value),
    }),
    field.type === 'secret'
      ? createElement('p', { className: 'fine-print', 'data-settings-secret-notice': field.key }, 'secret 经服务端受管通道写入，提交后不回显。')
      : null,
  );
}

export function SettingsForm({ schema, values, onChange, onSubmit, locked = false, errors = {}, submitLabel = '确认变更并准备二次验证' }: {
  schema: SettingsSchema;
  values: SettingsValues;
  onChange: (key: string, value: SettingsValue) => void;
  onSubmit: () => void;
  locked?: boolean;
  errors?: Record<string, string>;
  submitLabel?: string;
}) {
  return createElement('form', {
    className: 'review-form settings-form',
    'data-settings-schema': schema.id,
    'data-settings-revision': schema.revision,
    onSubmit: (event: FormEvent<HTMLFormElement>) => { event.preventDefault(); onSubmit(); },
  },
  schema.fields.map(field => createElement('div', { key: field.key, 'data-settings-field-wrap': field.key },
    fieldInput(field, values[field.key], locked, onChange),
    errors[field.key]
      ? createElement('p', { className: 'review-error', role: 'alert', 'data-settings-error': field.key }, errors[field.key])
      : null,
  )),
  createElement('div', { className: 'actions' },
    createElement('button', { type: 'submit', className: 'button primary', disabled: locked, 'data-settings-submit': true }, submitLabel),
  ));
}
