import test from 'node:test';
import assert from 'node:assert/strict';
import {
  REPORTS_SCHEMA_VERSION,
  REPORT_ENDPOINTS,
  REPORT_REASONS,
  REPORT_EVIDENCE_LIMITS,
  REPORT_CASE_STATES,
  REPORT_TRIAGE_ACTIONS,
  INITIAL_REPORT_RATE_POLICY,
  parseSubmitReportCommand,
  parseReportTarget,
  parseTriageReportCommand,
  parseReportDuplicateOpenError,
  parseReportOperationLookup,
} from '@lwcc/contracts/reports-v2';

test('reports-v2 constants are frozen and versioned', () => {
  assert.equal(REPORTS_SCHEMA_VERSION, 'lwcc.reports.v1');
  assert.deepEqual([...REPORT_REASONS], ['spam', 'harassment', 'hate', 'violence', 'sexual', 'misinformation', 'other']);
  assert.equal(REPORT_EVIDENCE_LIMITS.noteCodePoints, 500);
  assert.deepEqual([...REPORT_CASE_STATES], ['received', 'triaging', 'resolved', 'dismissed']);
  assert.deepEqual([...REPORT_TRIAGE_ACTIONS], ['start_triage', 'resolve', 'dismiss']);
  assert.equal(INITIAL_REPORT_RATE_POLICY.revision, 1);
  assert.equal(INITIAL_REPORT_RATE_POLICY.windowSeconds, 60);
  assert.equal(INITIAL_REPORT_RATE_POLICY.limits.submit, 5);
  assert.equal(REPORT_ENDPOINTS.reportPost, '/api/community/posts/:postId/reports');
  assert.equal(REPORT_ENDPOINTS.reportComment, '/api/community/comments/:commentId/reports');
  assert.throws(() => { REPORT_REASONS.push('x'); });
});

test('parseSubmitReportCommand accepts a minimal valid command', () => {
  const parsed = parseSubmitReportCommand({ reason: 'spam', expectedRatePolicyRevision: 1 });
  assert.deepEqual(parsed, { reason: 'spam', expectedRatePolicyRevision: 1 });
});

test('parseSubmitReportCommand accepts evidence note within limit', () => {
  const parsed = parseSubmitReportCommand({ reason: 'harassment', evidence: { note: '具体说明' }, expectedRatePolicyRevision: 2 });
  assert.deepEqual(parsed, { reason: 'harassment', evidence: { note: '具体说明' }, expectedRatePolicyRevision: 2 });
});

test('parseSubmitReportCommand requires evidence for other', () => {
  assert.equal(parseSubmitReportCommand({ reason: 'other', expectedRatePolicyRevision: 1 }), null);
  const ok = parseSubmitReportCommand({ reason: 'other', evidence: { note: '说明' }, expectedRatePolicyRevision: 1 });
  assert.equal(ok.reason, 'other');
});

test('parseSubmitReportCommand rejects unknown reason and bad revision', () => {
  assert.equal(parseSubmitReportCommand({ reason: 'bogus', expectedRatePolicyRevision: 1 }), null);
  assert.equal(parseSubmitReportCommand({ reason: 'spam', expectedRatePolicyRevision: 0 }), null);
  assert.equal(parseSubmitReportCommand({ reason: 'spam', expectedRatePolicyRevision: 1.5 }), null);
  assert.equal(parseSubmitReportCommand({ reason: 'spam', expectedRatePolicyRevision: '1' }), null);
});

test('parseSubmitReportCommand rejects oversized or non-NFC evidence', () => {
  const long = 'a'.repeat(501);
  assert.equal(parseSubmitReportCommand({ reason: 'spam', evidence: { note: long }, expectedRatePolicyRevision: 1 }), null);
  const boundary = 'a'.repeat(500);
  assert.ok(parseSubmitReportCommand({ reason: 'spam', evidence: { note: boundary }, expectedRatePolicyRevision: 1 }));
  // non-NFC: combining sequence that normalizes differently
  assert.equal(parseSubmitReportCommand({ reason: 'spam', evidence: { note: 'e\u0301' }, expectedRatePolicyRevision: 1 }), null);
  assert.equal(parseSubmitReportCommand({ reason: 'spam', evidence: { note: 123 }, expectedRatePolicyRevision: 1 }), null);
});

test('parseSubmitReportCommand rejects empty or NUL-bearing note (P2-1 align D1 CHECK)', () => {
  assert.equal(parseSubmitReportCommand({ reason: 'other', evidence: { note: '' }, expectedRatePolicyRevision: 1 }), null);
  assert.equal(parseSubmitReportCommand({ reason: 'spam', evidence: { note: '' }, expectedRatePolicyRevision: 1 }), null);
  assert.equal(parseSubmitReportCommand({ reason: 'other', evidence: { note: 'a\u0000b' }, expectedRatePolicyRevision: 1 }), null);
  assert.equal(parseSubmitReportCommand({ reason: 'spam', evidence: { note: '\u0000' }, expectedRatePolicyRevision: 1 }), null);
  const ok = parseSubmitReportCommand({ reason: 'other', evidence: { note: '有效说明' }, expectedRatePolicyRevision: 1 });
  assert.equal(ok.reason, 'other');
});

test('parseSubmitReportCommand rejects extra fields and wrong shapes', () => {
  assert.equal(parseSubmitReportCommand({ reason: 'spam', expectedRatePolicyRevision: 1, extra: 1 }), null);
  assert.equal(parseSubmitReportCommand({ reason: 'spam', expectedRatePolicyRevision: 1, evidence: { note: 'x', extra: 1 } }), null);
  assert.equal(parseSubmitReportCommand(null), null);
  assert.equal(parseSubmitReportCommand([]), null);
  assert.equal(parseSubmitReportCommand('spam'), null);
});

test('parseReportTarget accepts post and comment, rejects malformed', () => {
  assert.deepEqual(parseReportTarget({ kind: 'post', postId: 'post-1' }), { kind: 'post', postId: 'post-1' });
  assert.deepEqual(parseReportTarget({ kind: 'comment', commentId: 'comment-1' }), { kind: 'comment', commentId: 'comment-1' });
  assert.equal(parseReportTarget({ kind: 'post', postId: 'post-1', extra: 1 }), null);
  assert.equal(parseReportTarget({ kind: 'comment', postId: 'post-1' }), null);
  assert.equal(parseReportTarget({ kind: 'user', userId: 'u-1' }), null);
  assert.equal(parseReportTarget({ kind: 'post', postId: 'bad id!' }), null);
  assert.equal(parseReportTarget(null), null);
});

test('parseTriageReportCommand accepts valid transitions', () => {
  const parsed = parseTriageReportCommand({ action: 'resolve', expectedContentRevision: 1, expectedStateRevision: 2 });
  assert.deepEqual(parsed, { action: 'resolve', expectedContentRevision: 1, expectedStateRevision: 2 });
  const withNote = parseTriageReportCommand({ action: 'dismiss', expectedContentRevision: 0, expectedStateRevision: 0, note: '理由' });
  assert.equal(withNote.note, '理由');
});

test('parseTriageReportCommand rejects bad action, revisions, note, extras', () => {
  assert.equal(parseTriageReportCommand({ action: 'hide', expectedContentRevision: 1, expectedStateRevision: 2 }), null);
  assert.equal(parseTriageReportCommand({ action: 'resolve', expectedContentRevision: -1, expectedStateRevision: 2 }), null);
  assert.equal(parseTriageReportCommand({ action: 'resolve', expectedContentRevision: 1, expectedStateRevision: 1.5 }), null);
  assert.equal(parseTriageReportCommand({ action: 'resolve', expectedContentRevision: 1, expectedStateRevision: 2, note: 'a'.repeat(501) }), null);
  assert.equal(parseTriageReportCommand({ action: 'resolve', expectedContentRevision: 1, expectedStateRevision: 2, extra: 1 }), null);
  assert.equal(parseTriageReportCommand(null), null);
});

test('parseReportDuplicateOpenError accepts open-case reference, rejects rest', () => {
  const ok = parseReportDuplicateOpenError({ code: 'duplicate_open', reportId: 'report-1', state: 'received', requestId: 'req-1' });
  assert.deepEqual(ok, { code: 'duplicate_open', reportId: 'report-1', state: 'received', requestId: 'req-1' });
  assert.equal(parseReportDuplicateOpenError({ code: 'duplicate_open', reportId: 'report-1', state: 'triaging', requestId: 'req-1' }).state, 'triaging');
  assert.equal(parseReportDuplicateOpenError({ code: 'duplicate_open', reportId: 'report-1', state: 'resolved', requestId: 'req-1' }), null);
  assert.equal(parseReportDuplicateOpenError({ code: 'duplicate_open', reportId: 'report-1', state: 'dismissed', requestId: 'req-1' }), null);
  assert.equal(parseReportDuplicateOpenError({ code: 'other', reportId: 'report-1', state: 'received', requestId: 'req-1' }), null);
  assert.equal(parseReportDuplicateOpenError({ code: 'duplicate_open', reportId: 'bad id!', state: 'received', requestId: 'req-1' }), null);
  assert.equal(parseReportDuplicateOpenError({ code: 'duplicate_open', reportId: 'report-1', state: 'received', requestId: 'req-1', extra: 1 }), null);
  assert.equal(parseReportDuplicateOpenError(null), null);
});

test('parseReportOperationLookup accepts reports:triage target, rejects rest', () => {
  assert.deepEqual(parseReportOperationLookup({ action: 'reports:triage', targetId: 'report-1' }), { action: 'reports:triage', targetId: 'report-1' });
  assert.equal(parseReportOperationLookup({ action: 'posts:approve', targetId: 'report-1' }), null);
  assert.equal(parseReportOperationLookup({ action: 'reports:triage', targetId: 'bad id!' }), null);
  assert.equal(parseReportOperationLookup({ action: 'reports:triage', targetId: 'report-1', extra: 1 }), null);
  assert.equal(parseReportOperationLookup(null), null);
});