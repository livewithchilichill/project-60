import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

test('principal and subject-state export the identity protocol surface', () => {
  const principal = readFileSync(fileURLToPath(new URL('../src/principal.ts', import.meta.url)), 'utf8');
  const subject = readFileSync(fileURLToPath(new URL('../src/subject-state.ts', import.meta.url)), 'utf8');
  assert.match(principal, /export interface Principal/);
  assert.match(principal, /export interface StepUpBinding/);
  assert.match(principal, /export interface StepUpRepository/);
  assert.doesNotMatch(principal, /postTarget|performanceExists|reportTarget|appealTarget/);
  assert.match(subject, /export interface AuthorizationSnapshot/);
  assert.match(subject, /export interface SubjectState/);
});
