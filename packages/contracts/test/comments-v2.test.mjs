import test from 'node:test';
import assert from 'node:assert/strict';
import * as legacy from '../src/index.ts';
import * as v2 from '../src/v2.ts';
import {
  COMMENTS_SCHEMA_VERSION, COMMUNITY_CONTRACT_HEADER, COMMUNITY_CONTRACT_VERSION, COMMENT_READ_ENDPOINTS,
  COMMENT_TEXT_LIMITS, COMMENT_PAGE_LIMITS, acceptsCommentsContract, isCommentCursor, parseCommentPageQuery,
  decodeCommentPageParameters, parsePublicPost, parseCommentCounts, parsePublicRootComment, parsePublicReplyComment,
  parsePostDetail, parseCommentRootPage, parseCommentReplyPage,
} from '@lwcc/contracts/comments-v2';

const snapshotAt = '2026-11-02T00:00:00.000Z';
const createdAt = '2026-11-01T00:00:00.000Z';
const firstPublishedAt = '2026-11-01T01:00:00.000Z';
const version = { contractVersion: COMMUNITY_CONTRACT_VERSION, schemaVersion: COMMENTS_SCHEMA_VERSION, snapshotAt };
const author = { id: 'author-1', displayName: '现场听众' };
const cover = { schemaVersion: 1, template: 'moon-note', templateVersion: 1, fontVersion: 1, palette: 'night-ink',
  title: '每到夜里', subtitle: null, align: 'start', aspect: '4:5', seed: 'cover-1' };
const image = { id: 'image-1', kind: 'image', previewUrl: '/media/image.webp', width: 1200, height: 800, alt: '' };
const motion = { id: 'motion-1', kind: 'motion', posterUrl: '/media/poster.webp', playbackUrl: 'https://media.example/clip',
  width: 1200, height: 800, durationMs: 3000 };
const youtube = { id: 'video-1', kind: 'external_video', provider: 'youtube', videoId: 'dQw4w9WgXcQ', title: '' };
const bilibili = { id: 'video-2', kind: 'external_video', provider: 'bilibili', videoId: 'BV1xx411c7mD', title: '现场' };
const post = { id: 'post-1', performanceId: 'performance-1', cityId: 'city-1', author, body: '一段现场手记', cover,
  attachments: [image, motion, youtube, bilibili], publishedAt: createdAt, revision: 1, commentCount: 3 };
const root = { state: 'visible', id: 'root-1', postId: post.id, threadRootId: null, replyTargetId: null,
  createdAt, firstPublishedAt, author, body: '今晚的现场', revision: 1, visibleReplyCount: 2 };
const reply = { state: 'visible', id: 'reply-1', postId: post.id, threadRootId: root.id, replyTargetId: null,
  createdAt, firstPublishedAt, author, body: '一起唱', revision: 2 };
const rootContext = { postId: post.id, snapshotAt };
const replyContext = { ...rootContext, rootId: root.id };
const rootsContext = { postId: post.id, limit: 20 };
const repliesContext = { ...rootsContext, rootId: root.id };
const detail = { ...version, post, counts: { visibleCommentCount: 3, threadCount: 1 } };
const rootsPage = { ...version, postId: post.id, counts: detail.counts, items: [root], nextCursor: null };
const repliesPage = { ...version, postId: post.id, rootId: root.id, visibleReplyCount: 2, items: [reply], nextCursor: null };
const clone = value => structuredClone(value);
const tombstone = value => {
  const { author: _author, body: _body, revision: _revision, ...rest } = value;
  return { ...rest, state: 'tombstone', deletedAt: '2026-11-03T00:00:00.000Z' };
};
const readDetail = value => parsePostDetail(value, { postId: post.id });
const readRoots = value => parseCommentRootPage(value, rootsContext);
const readReplies = value => parseCommentReplyPage(value, repliesContext);

test('S3-L1 exports a separate explicit v2 wire without changing v1/v2 entrypoints', () => {
  assert.equal(legacy.COMMUNITY_CONTRACT_VERSION, 'lwcc.community.v1');
  assert.equal(v2.COMMUNITY_CONTRACT_VERSION, 'lwcc.community.v2');
  assert.equal(COMMUNITY_CONTRACT_HEADER, 'X-LWCC-Contract-Version');
  assert.equal(COMMENTS_SCHEMA_VERSION, 'lwcc.comments.read.v1');
  assert.equal(COMMENT_TEXT_LIMITS.bodyCharacters, 2000);
  assert.deepEqual(COMMENT_PAGE_LIMITS, { default: 20, maximum: 50, cursorCharacters: 512 });
  assert.deepEqual(COMMENT_READ_ENDPOINTS, { postDetail: '/api/community/posts/:id', roots: '/api/community/posts/:id/comments', replies: '/api/community/comments/:rootId/replies' });
  assert.equal(Object.isFrozen(COMMENT_TEXT_LIMITS), true);
  assert.equal(Object.isFrozen(COMMENT_PAGE_LIMITS), true);
  assert.equal(Object.isFrozen(COMMENT_READ_ENDPOINTS), true);
  assert.equal('parsePostDetail' in legacy, false);
  assert.equal('parsePostDetail' in v2, false);
});
for (const header of [null, undefined, '', 'lwcc.community.v1', 'lwcc.community.v3', COMMENTS_SCHEMA_VERSION, ' lwcc.community.v2', 'lwcc.community.v2, lwcc.community.v2']) {
  test('S3-L1 rejects absent/unsupported header ' + String(header), () => assert.equal(acceptsCommentsContract(header), false));
}
test('S3-L1 accepts only the explicit v2 wire header', () => assert.equal(acceptsCommentsContract(COMMUNITY_CONTRACT_VERSION), true));
for (const [name, input, parser] of [['detail', detail, readDetail], ['roots', rootsPage, readRoots], ['replies', repliesPage, readReplies]]) {
  test('S3-L1 decodes ' + name + ' and deep-copies nested data', () => {
    const value = clone(input); const parsed = parser(value);
    assert.deepEqual(parsed, input); assert.notEqual(parsed, value);
    if (name === 'detail') { value.post.author.displayName = 'changed'; value.post.attachments[0].alt = 'changed'; }
    else value.items[0].body = 'changed';
    assert.deepEqual(parsed, input);
  });
  for (const [field, bad] of [['contractVersion', 'lwcc.community.v1'], ['contractVersion', undefined], ['schemaVersion', 'lwcc.comments.read.v2'], ['schemaVersion', null], ['snapshotAt', '2026-02-30T00:00:00.000Z'], ['snapshotAt', '2026-11-02T00:00:00Z']]) {
    test('S3-L1 rejects ' + name + ' malformed ' + field + ' ' + String(bad), () => assert.equal(parser({ ...input, [field]: bad }), null));
  }
  for (const field of Object.keys(input)) {
    test('S3-L1 requires ' + name + ' field ' + field, () => { const value = clone(input); delete value[field]; assert.equal(parser(value), null); });
  }
  for (const field of ['role', 'cookie', 'signature', 'contentRevision', 'stateRevision', 'csrfToken', 'authorName', 'unknown']) {
    test('S3-L1 rejects ' + name + ' extra field ' + field, () => assert.equal(parser({ ...input, [field]: 'private' }), null));
  }
}
test('S3-L1 accepts a canonical public post and a media-only post without inventing a body', () => {
  assert.deepEqual(parsePublicPost(post), post);
  assert.notEqual(parsePublicPost(post).attachments, post.attachments);
  assert.ok(parsePublicPost({ ...post, body: '', cover: null }));
  assert.ok(parsePublicPost({ ...post, body: '😀'.repeat(5000), attachments: [], cover: null }));
  assert.equal(parsePublicPost({ ...post, body: '😀'.repeat(5001) }), null);
  assert.ok(parsePublicPost({ ...post, author: { ...author, displayName: '😀'.repeat(64) } }));
  assert.equal(parsePublicPost({ ...post, author: { ...author, displayName: 'a'.repeat(65) } }), null);
});
for (const [field, value] of [['id', 'bad.id'], ['cityId', '城市'], ['performanceId', ''], ['revision', 0], ['commentCount', -1], ['revision', Number.MAX_SAFE_INTEGER + 1], ['commentCount', 0.5], ['body', 'e\u0301'], ['body', '\ud800'], ['body', '\u0000'], ['publishedAt', '2026-11-01T00:00:00+00:00']]) {
  test('S3-L1 rejects public post ' + field + ' ' + String(value), () => assert.equal(parsePublicPost({ ...post, [field]: value }), null));
}
test('S3-L1 public post is exact through author, cover and attachments', () => {
  for (const field of Object.keys(post)) { const value = clone(post); delete value[field]; assert.equal(parsePublicPost(value), null); }
  assert.equal(parsePublicPost({ ...post, status: 'published' }), null);
  assert.equal(parsePublicPost({ ...post, author: { ...author, role: 'admin' } }), null);
  assert.equal(parsePublicPost({ ...post, author: { ...author, displayName: '' } }), null);
  assert.equal(parsePublicPost({ ...post, cover: { ...cover, html: '<script>' } }), null);
  assert.equal(parsePublicPost({ ...post, attachments: [{ ...image, storageKey: 'private' }] }), null);
  assert.equal(parsePublicPost({ ...post, attachments: [image, image] }), null);
  assert.ok(parsePublicPost({ ...post, attachments: Array.from({ length: 20 }, (_, i) => ({ ...image, id: 'image-' + i })) }));
  assert.equal(parsePublicPost({ ...post, attachments: Array.from({ length: 21 }, (_, i) => ({ ...image, id: 'image-' + i })) }), null);
});
for (const [field, value] of [['schemaVersion', 2], ['templateVersion', 2], ['fontVersion', 2], ['template', 'arbitrary'], ['palette', 'arbitrary'], ['align', 'end'], ['aspect', '16:9'], ['seed', '.bad'], ['seed', 'a'.repeat(97)], ['title', ''], ['title', 'a'.repeat(49)], ['title', 'line\nline'], ['subtitle', 'a'.repeat(97)], ['subtitle', '\t'], ['title', 'e\u0301']]) {
  test('S3-L1 rejects uncontrolled cover ' + field + ' ' + String(value), () => assert.equal(parsePublicPost({ ...post, cover: { ...cover, [field]: value } }), null));
}
for (const url of ['/media/x', '/media/x?width=2#frame', 'https://example.com/x', 'https://example.com:443/x']) {
  test('S3-L1 accepts safe media URL ' + url, () => assert.ok(parsePublicPost({ ...post, attachments: [{ ...image, previewUrl: url }] })));
}
for (const url of ['', '//example.com/x', 'http://example.com/x', 'javascript:alert(1)', 'data:image/png,x', 'https://u@example.com/x', 'https://u:p@example.com/x', 'https://example.com:444/x', '/media/a b', '/media/\\host', '/media/\u0000', '/media/\u007f', '/media/\ud800', 'https://', '/'.repeat(4097)]) {
  test('S3-L1 rejects unsafe media URL ' + JSON.stringify(url.slice(0, 80)), () => {
    assert.equal(parsePublicPost({ ...post, attachments: [{ ...image, previewUrl: url }] }), null);
    assert.equal(parsePublicPost({ ...post, attachments: [{ ...motion, playbackUrl: url }] }), null);
    assert.equal(parsePublicPost({ ...post, attachments: [{ ...motion, posterUrl: url }] }), null);
  });
}
for (const [base, field, value] of [[image, 'width', 0], [image, 'height', 32769], [image, 'width', 1.5], [image, 'alt', 'a'.repeat(1001)], [motion, 'durationMs', 0], [motion, 'durationMs', 3001], [youtube, 'videoId', 'short'], [youtube, 'provider', 'unknown'], [bilibili, 'videoId', 'av0'], [bilibili, 'title', 'a'.repeat(1001)]]) {
  test('S3-L1 rejects attachment ' + base.kind + '/' + field + '/' + String(value).slice(0, 20), () => assert.equal(parsePublicPost({ ...post, attachments: [{ ...base, [field]: value }] }), null));
}
test('S3-L1 preserves accepted cover variants and Bilibili av IDs', () => {
  for (const template of ['moon-note', 'moon-orbit', 'tour-ticket']) for (const palette of ['cream-moss', 'night-ink', 'chili-rust']) {
    assert.ok(parsePublicPost({ ...post, cover: { ...cover, template, palette, subtitle: '', align: 'center', aspect: '1:1' } }));
  }
  assert.ok(parsePublicPost({ ...post, attachments: [{ ...bilibili, videoId: 'av1' }] }));
});
test('S3-L1 binds detail route, publication snapshot and authoritative counts', () => {
  assert.equal(parsePostDetail(detail, { postId: 'other' }), null);
  assert.equal(parsePostDetail(detail, { postId: post.id, role: 'admin' }), null);
  assert.equal(readDetail({ ...detail, post: { ...post, publishedAt: '2026-11-03T00:00:00.000Z' } }), null);
  assert.equal(readDetail({ ...detail, counts: { visibleCommentCount: 2, threadCount: 1 } }), null);
});
for (const count of [{ visibleCommentCount: 0, threadCount: 0 }, { visibleCommentCount: 3, threadCount: 1 }, { visibleCommentCount: 2, threadCount: 1 }, { visibleCommentCount: Number.MAX_SAFE_INTEGER, threadCount: 1 }]) {
  test('S3-L1 accepts counts ' + JSON.stringify(count), () => assert.deepEqual(parseCommentCounts(count), count));
}
for (const count of [{ visibleCommentCount: 0, threadCount: 1 }, { visibleCommentCount: 1, threadCount: 0 }, { visibleCommentCount: 1, threadCount: 2 }, { visibleCommentCount: -1, threadCount: 0 }, { visibleCommentCount: 1.5, threadCount: 1 }, { visibleCommentCount: Number.MAX_SAFE_INTEGER + 1, threadCount: 1 }, { visibleCommentCount: 1, threadCount: Infinity }, { visibleCommentCount: 1, threadCount: NaN }, { visibleCommentCount: 1 }, { visibleCommentCount: 1, threadCount: 1, hiddenCount: 1 }]) {
  test('S3-L1 rejects incoherent counts ' + JSON.stringify(count), () => assert.equal(parseCommentCounts(count), null));
}
test('S3-L1 visible roots and replies carry only the public revision', () => {
  assert.deepEqual(parsePublicRootComment(root, rootContext), root);
  assert.deepEqual(parsePublicReplyComment(reply, replyContext), reply);
  for (const field of ['contentRevision', 'stateRevision', 'publicRevision', 'pendingBody', 'quote', 'quotedAuthor']) {
    assert.equal(parsePublicRootComment({ ...root, [field]: 99 }, rootContext), null);
    assert.equal(parsePublicReplyComment({ ...reply, [field]: 99 }, replyContext), null);
  }
  assert.equal(parsePublicRootComment({ ...root, revision: 0 }, rootContext), null);
});
test('S3-L1 tombstones omit all prior content and may have deletion time after asOf', () => {
  assert.deepEqual(parsePublicRootComment(tombstone(root), rootContext), tombstone(root));
  assert.deepEqual(parsePublicReplyComment(tombstone(reply), replyContext), tombstone(reply));
  assert.ok(readRoots({ ...rootsPage, counts: { visibleCommentCount: 2, threadCount: 1 }, items: [tombstone(root)] }));
  assert.equal(parsePublicRootComment({ ...tombstone(root), visibleReplyCount: 0 }, rootContext), null);
  for (const field of ['author', 'body', 'revision', 'quote', 'contentRevision']) {
    assert.equal(parsePublicRootComment({ ...tombstone(root), [field]: root[field] ?? 'old' }, rootContext), null);
    assert.equal(parsePublicReplyComment({ ...tombstone(reply), [field]: reply[field] ?? 'old' }, replyContext), null);
  }
  assert.equal(parsePublicReplyComment({ ...tombstone(reply), deletedAt: createdAt }, replyContext), null);
});
for (const value of ['😀'.repeat(2000), 'é', '  留下现场感受  ', '行一\n行二\r\n\t尾']) {
  test('S3-L1 accepts and preserves comment text ' + JSON.stringify(value.slice(0, 20)), () => {
    const input = { ...reply, body: value }; const parsed = parsePublicReplyComment(input, replyContext);
    assert.equal(parsed.body, value);
  });
}
for (const value of ['', ' \t\r\n ', '😀'.repeat(2001), 'e\u0301', '\ud800', '\udfff', '\u0000', '\u0008', '\u000b', '\u000c', '\u001f', '\u007f']) {
  test('S3-L1 rejects invalid comment text ' + JSON.stringify(value.slice(0, 20)), () => assert.equal(parsePublicReplyComment({ ...reply, body: value }, replyContext), null));
}
test('S3-L1 binds root/reply lanes and route IDs without guessing target ACL from an opaque ID', () => {
  for (const patch of [{ postId: 'other' }, { threadRootId: root.id }, { replyTargetId: reply.id }]) assert.equal(parsePublicRootComment({ ...root, ...patch }, rootContext), null);
  for (const patch of [{ postId: 'other' }, { threadRootId: null }, { threadRootId: 'other' }, { id: root.id }, { replyTargetId: reply.id }, { replyTargetId: 'bad.id' }]) assert.equal(parsePublicReplyComment({ ...reply, ...patch }, replyContext), null);
  assert.ok(parsePublicReplyComment({ ...reply, replyTargetId: root.id }, replyContext));
  assert.ok(parsePublicReplyComment({ ...reply, replyTargetId: 'opaque-same-thread-target' }, replyContext));
  assert.equal(parsePublicReplyComment(reply, { ...replyContext, rootId: 'other' }), null);
  assert.equal(parsePublicRootComment(root, { ...rootContext, role: 'admin' }), null);
});
for (const patch of [{ createdAt: firstPublishedAt, firstPublishedAt: createdAt }, { firstPublishedAt: '2026-11-03T00:00:00.000Z' }, { createdAt: '2026-11-03T00:00:00.000Z' }, { firstPublishedAt: '2026-11-01T01:00:00Z' }, { createdAt: '2026-02-30T00:00:00.000Z' }]) {
  test('S3-L1 rejects incoherent comment times ' + JSON.stringify(patch), () => assert.equal(parsePublicReplyComment({ ...reply, ...patch }, replyContext), null));
}
test('S3-L1 applies ASCII/BINARY time and ID order independently to roots and replies', () => {
  const rootA = { ...root, id: 'root-A', visibleReplyCount: 0 }; const rootZ = { ...rootA, id: 'root-Z' };
  const counts = { visibleCommentCount: 2, threadCount: 2 };
  assert.ok(readRoots({ ...rootsPage, counts, items: [rootZ, rootA] }));
  assert.equal(readRoots({ ...rootsPage, counts, items: [rootA, rootZ] }), null);
  assert.equal(readRoots({ ...rootsPage, counts, items: [rootZ, rootZ] }), null);
  const earlier = { ...rootA, id: 'root-0', createdAt: '2026-10-31T00:00:00.000Z' };
  assert.ok(readRoots({ ...rootsPage, counts, items: [rootZ, earlier] }));
  assert.equal(readRoots({ ...rootsPage, counts, items: [earlier, rootZ] }), null);
  const replyA = { ...reply, id: 'reply-A' }; const replyZ = { ...replyA, id: 'reply-Z' };
  assert.ok(readReplies({ ...repliesPage, items: [replyA, replyZ] }));
  assert.equal(readReplies({ ...repliesPage, items: [replyZ, replyA] }), null);
  assert.equal(readReplies({ ...repliesPage, items: [replyZ, replyZ] }), null);
  const late = { ...replyZ, createdAt: firstPublishedAt };
  assert.ok(readReplies({ ...repliesPage, items: [replyA, late] }));
  assert.equal(readReplies({ ...repliesPage, items: [late, replyA] }), null);
});
test('S3-L1 validates page bounds, snapshot continuation, counts and empty metadata', () => {
  assert.ok(readRoots({ ...rootsPage, counts: { visibleCommentCount: 0, threadCount: 0 }, items: [] }));
  assert.ok(readReplies({ ...repliesPage, visibleReplyCount: 0, items: [tombstone(reply)] }));
  assert.equal(readRoots({ ...rootsPage, counts: { visibleCommentCount: 0, threadCount: 0 } }), null);
  assert.equal(readRoots({ ...rootsPage, counts: { visibleCommentCount: 1, threadCount: 1 } }), null);
  assert.equal(readReplies({ ...repliesPage, visibleReplyCount: 0 }), null);
  assert.equal(parseCommentRootPage(rootsPage, { ...rootsContext, snapshotAt: createdAt }), null);
  assert.equal(parseCommentReplyPage(repliesPage, { ...repliesContext, snapshotAt: createdAt }), null);
  assert.ok(parseCommentRootPage(rootsPage, { ...rootsContext, snapshotAt }));
  assert.ok(parseCommentReplyPage(repliesPage, { ...repliesContext, snapshotAt }));
  assert.equal(parseCommentRootPage(rootsPage, { ...rootsContext, limit: 0 }), null);
  assert.equal(parseCommentReplyPage(repliesPage, { ...repliesContext, limit: 51 }), null);
  assert.equal(parseCommentRootPage(rootsPage, { ...rootsContext, postId: 'other' }), null);
  assert.equal(parseCommentReplyPage(repliesPage, { ...repliesContext, rootId: 'other' }), null);
  assert.equal(readRoots({ ...rootsPage, items: [], nextCursor: 'cursor' }), null);
  assert.equal(readReplies({ ...repliesPage, items: [], nextCursor: 'cursor' }), null);
  const two = { ...repliesPage, items: [reply, { ...reply, id: 'reply-2' }] };
  assert.equal(parseCommentReplyPage(two, { ...repliesContext, limit: 1 }), null);
  assert.equal(readRoots(repliesPage), null); assert.equal(readReplies(rootsPage), null);
});
for (const cursor of ['a', 'ABC_xyz-123', 'a'.repeat(512)]) {
  test('S3-L1 accepts opaque bounded cursor ' + cursor.slice(0, 20), () => {
    assert.equal(isCommentCursor(cursor), true);
    assert.ok(readRoots({ ...rootsPage, nextCursor: cursor }));
    assert.ok(readReplies({ ...repliesPage, nextCursor: cursor }));
  });
}
for (const cursor of ['', 'x\ny', 'x\n', 'x\r', 'x\u2028', 'x\u2029', 'x=', 'x/y', 'x+y', 'x.y', 'a'.repeat(513), 1, null, undefined]) {
  test('S3-L1 rejects invalid cursor ' + JSON.stringify(cursor)?.slice(0, 30), () => {
    assert.equal(isCommentCursor(cursor), false);
    if (cursor !== null) assert.equal(readRoots({ ...rootsPage, nextCursor: cursor }), null);
  });
}
test('S3-L1 query decoder has exact bounded values and rejects duplicate/unknown parameters', () => {
  assert.deepEqual(decodeCommentPageParameters([]), { cursor: null, limit: 20 });
  assert.deepEqual(decodeCommentPageParameters([['limit', '50'], ['cursor', 'opaque']]), { cursor: 'opaque', limit: 50 });
  for (const pairs of [[['limit', '0']], [['limit', '51']], [['limit', '01']], [['limit', '1.0']], [['limit', '+1']], [['limit', ' 1']], [['limit', '1\n']], [['limit', '1e1']], [['cursor', '']], [['cursor', 'one'], ['cursor', 'two']], [['limit', '1'], ['limit', '2']], [['rootId', 'root-1']], [['scope', 'all']], [['constructor', 'x']]]) {
    assert.equal(decodeCommentPageParameters(pairs), null);
  }
  assert.equal(parseCommentPageQuery({ cursor: null, limit: 1, q: 'search' }), null);
  assert.equal(parseCommentPageQuery({ cursor: null, limit: Number.NaN }), null);
});
test('S3-L1 identifiers, seeds and video IDs reject every trailing line terminator', () => {
  assert.ok(parsePublicPost({ ...post, id: 'a'.repeat(128) }));
  assert.equal(parsePublicPost({ ...post, id: 'a'.repeat(129) }), null);
  for (const suffix of ['\n', '\r', '\u2028', '\u2029']) {
    assert.equal(parsePublicPost({ ...post, id: post.id + suffix }), null);
    assert.equal(parsePublicPost({ ...post, author: { ...author, id: author.id + suffix } }), null);
    assert.equal(parsePublicPost({ ...post, cover: { ...cover, seed: cover.seed + suffix } }), null);
    assert.equal(parsePublicPost({ ...post, attachments: [{ ...youtube, videoId: youtube.videoId + suffix }] }), null);
    assert.equal(parsePublicPost({ ...post, attachments: [{ ...bilibili, videoId: bilibili.videoId + suffix }] }), null);
    assert.equal(parsePublicReplyComment({ ...reply, id: reply.id + suffix }, replyContext), null);
    assert.equal(parsePublicReplyComment({ ...reply, replyTargetId: root.id + suffix }, replyContext), null);
  }
});
test('S3-L1 comment text rejects the full forbidden C0 and DEL set', () => {
  for (const code of [...Array.from({ length: 32 }, (_, index) => index), 127]) {
    const body = 'before' + String.fromCharCode(code) + 'after';
    assert.equal(parsePublicReplyComment({ ...reply, body }, replyContext) !== null, [9, 10, 13].includes(code), 'code ' + code);
  }
});
test('S3-L1 pages support fifty rows while enforcing each requested limit', () => {
  const roots = Array.from({ length: 50 }, (_, index) => ({ ...root, id: 'root-' + String(99 - index), visibleReplyCount: 0 }));
  const page = { ...rootsPage, counts: { visibleCommentCount: 50, threadCount: 50 }, items: roots, nextCursor: 'opaque' };
  assert.ok(parseCommentRootPage(page, { ...rootsContext, limit: 50 }));
  assert.equal(readRoots(page), null);
  const replies = Array.from({ length: 50 }, (_, index) => ({ ...reply, id: 'reply-' + String(10 + index) }));
  const page2 = { ...repliesPage, visibleReplyCount: 50, items: replies };
  assert.ok(parseCommentReplyPage(page2, { ...repliesContext, limit: 50 }));
  assert.equal(readReplies(page2), null);
});
test('S3-L1 exact parsers reject accessors without executing them', () => {
  let invoked = 0;
  const accessor = (value, key) => Object.defineProperty(clone(value), key, { get() { invoked++; throw new Error('must not execute'); }, enumerable: true });
  assert.equal(readDetail(accessor(detail, 'post')), null);
  assert.equal(parsePublicPost({ ...post, author: accessor(author, 'displayName') }), null);
  assert.equal(readReplies({ ...repliesPage, items: [accessor(reply, 'body')] }), null);
  const items = [reply]; Object.defineProperty(items, 0, { get() { invoked++; throw new Error('must not execute'); }, enumerable: true });
  assert.equal(readReplies({ ...repliesPage, items }), null);
  assert.equal(invoked, 0);
});
test('S3-L1 exact parsers reject symbols, custom prototypes, pollution and sparse/extended arrays', () => {
  const symbol = { ...detail, [Symbol('secret')]: true }; assert.equal(readDetail(symbol), null);
  assert.equal(readDetail(Object.assign(Object.create({ role: 'admin' }), detail)), null);
  class Detail { constructor() { Object.assign(this, detail); } }
  assert.equal(readDetail(new Detail()), null);
  assert.ok(readDetail(Object.assign(Object.create(null), detail)));
  for (const key of ['__proto__', 'prototype', 'constructor']) {
    const input = clone(detail); Object.defineProperty(input, key, { value: 'private', enumerable: true }); assert.equal(readDetail(input), null);
  }
  const sparse = new Array(1); assert.equal(readReplies({ ...repliesPage, items: sparse }), null);
  const extended = [reply]; extended.extra = true; assert.equal(readReplies({ ...repliesPage, items: extended }), null);
  const symbolic = [reply]; symbolic[Symbol('secret')] = true; assert.equal(readReplies({ ...repliesPage, items: symbolic }), null);
  const inherited = [reply]; Object.setPrototypeOf(inherited, null); assert.equal(readReplies({ ...repliesPage, items: inherited }), null);
  const nonEnumerable = clone(detail); Object.defineProperty(nonEnumerable, 'counts', { value: detail.counts, enumerable: false }); assert.equal(readDetail(nonEnumerable), null);
  const cyclic = clone(detail); cyclic.post.author = cyclic; assert.equal(readDetail(cyclic), null);
  assert.equal(readDetail(new Proxy(detail, { getPrototypeOf() { throw new Error('hostile proxy'); } })), null);
});
test('S3-L1-R1 snapshots descriptors without consulting state-changing Proxy get traps', () => {
  let bodyReads = 0; let toJsonReads = 0;
  const unstable = new Proxy({ ...post, body: 'safe' }, { get(target, key, receiver) {
    if (key === 'body' && ++bodyReads > 1) return Object.defineProperty({}, 'toJSON', { get() {
      toJsonReads++; return () => 'bad\u0000body';
    } });
    return Reflect.get(target, key, receiver);
  } });
  const result = parsePublicPost(unstable);
  assert.equal(result.body, 'safe'); assert.equal(bodyReads, 0); assert.equal(toJsonReads, 0);
  assert.notEqual(result, unstable);
  const descriptorProxy = new Proxy(post, { getOwnPropertyDescriptor(target, key) {
    if (key === 'body') return { value: Object.defineProperty({}, 'toJSON', { get() { toJsonReads++; throw new Error('never execute'); }, enumerable: true }), enumerable: true, configurable: true, writable: true };
    return Object.getOwnPropertyDescriptor(target, key);
  } });
  assert.equal(parsePublicPost(descriptorProxy), null); assert.equal(toJsonReads, 0);
});
for (const prototype of [Object.prototype, Array.prototype]) {
  test('S3-L1-R1 rejects inherited toJSON hooks without invoking them on ' + (prototype === Object.prototype ? 'Object' : 'Array'), () => {
    const previous = Object.getOwnPropertyDescriptor(prototype, 'toJSON');
    let calls = 0; let result;
    try {
      Object.defineProperty(prototype, 'toJSON', { get() { calls++; return () => ({ polluted: 'output' }); }, configurable: true });
      result = parsePublicPost(post);
    } finally {
      if (previous) Object.defineProperty(prototype, 'toJSON', previous);
      else Reflect.deleteProperty(prototype, 'toJSON');
    }
    assert.equal(result, null); assert.equal(calls, 0);
  });
}
test('S3-L1-R1 plain copy has bounded work and isolates context descriptors too', () => {
  const nested = {}; let current = nested;
  for (let index = 0; index < 10; index++) { current.next = {}; current = current.next; }
  assert.equal(readDetail({ ...detail, unknown: nested }), null);
  const wide = { ...detail, unknown: Array.from({ length: 50 }, () => Array.from({ length: 50 }, () => 0)) };
  assert.equal(readDetail(wide), null);
  let calls = 0;
  const context = Object.defineProperty({}, 'postId', { get() { calls++; return post.id; }, enumerable: true });
  assert.equal(parsePostDetail(detail, context), null); assert.equal(calls, 0);
  const result = parseCommentReplyPage({ ...repliesPage, items: [tombstone(reply)] }, repliesContext);
  assert.deepEqual(result.items, [tombstone(reply)]);
});
for (const field of ['title', 'subtitle']) for (const separator of ['\u2028', '\u2029']) {
  test('S3-L1-R1 rejects Unicode line/paragraph separator in cover ' + field + '/' + separator.charCodeAt(0), () => {
    assert.equal(parsePublicPost({ ...post, cover: { ...cover, [field]: 'line' + separator + 'two' } }), null);
  });
}
test('S3-L1-R1 single-line cover accepts Unicode codepoint limits without truncation', () => {
  const input = { ...post, cover: { ...cover, title: '😀'.repeat(48), subtitle: 'é'.repeat(96) } };
  assert.deepEqual(parsePublicPost(input), input);
  assert.equal(parsePublicPost({ ...post, cover: { ...cover, title: '😀'.repeat(49) } }), null);
  assert.equal(parsePublicPost({ ...post, cover: { ...cover, subtitle: 'é'.repeat(97) } }), null);
});
