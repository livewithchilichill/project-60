// Standalone project-60 schema coupling gate: production source must not
// reference first-station schema or business helpers.
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const skipDirs = new Set(['node_modules', 'dist', 'coverage', 'test', '__fixtures__', '__browser__', '.wrangler', 'tmp', '.vitest']);
const extensions = new Set(['.ts', '.tsx', '.js', '.mjs', '.cjs', '.sql', '.css']);
const token = name => new RegExp(`(?<![\\w$])${name}(?![\\w$])`, 'i');
const SHARED_BOTH_DOMAIN_TABLES = new Set([
  'content_safety_policies', 'content_safety_rules', 'content_safety_assessments',
  'content_safety_jobs', 'content_safety_review_holds',
]);
const SHARED_IDENTITY_BASELINE = 'api/migrations/0001_identity_baseline.sql';

function isApprovedSharedBaselineDdl(rule, line) {
  const ident = String(rule).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const quoted = `["\`]?${ident}["\`]?`;
  return new RegExp(`^CREATE TABLE (?:IF NOT EXISTS )?${quoted}(?:\\s|\\()`).test(line)
    || new RegExp(`^INSERT INTO ${quoted}(?:\\s|\\()`).test(line)
    || (line.startsWith('CREATE INDEX ') || line.startsWith('CREATE UNIQUE INDEX '))
      && new RegExp(`\\bON\\s+${quoted}(?:\\s|\\()`).test(line)
    || /^\s+ON\s+/.test(line) && new RegExp(`^\\s+ON\\s+${quoted}(?:\\s|\\()`).test(line);
}
const project60Rules = [
  ['posts', token('posts')], ['post_revisions', token('post_revisions')],
  ['performances', token('performances')], ['performance_ugc_policies', token('performance_ugc_policies')],
  ['community_moderation_policy', token('community_moderation_policy')],
  ['community_post_states', token('community_post_states')], ['community_post_flags', token('community_post_flags')],
  ['community_post_operations', token('community_post_operations')],
  ['community_moderation_operations', token('community_moderation_operations')],
  ['community_moderation_audit', token('community_moderation_audit')],
  ['community_moderation_batches', token('community_moderation_batches')],
  ['community_content_outbox', token('community_content_outbox')],
  ['community_comments', token('community_comments')], ['community_reports', token('community_reports')],
  ['community_appeals', token('community_appeals')], ['media_assets', token('media_assets')],
  ['live_photo_assets', token('live_photo_assets')], ['motion_quota_ledger', token('motion_quota_ledger')],
  ['content_safety_policies', token('content_safety_policies')], ['content_safety_rules', token('content_safety_rules')],
  ['content_safety_assessments', token('content_safety_assessments')], ['content_safety_jobs', token('content_safety_jobs')],
  ['content_safety_review_holds', token('content_safety_review_holds')],
];
const edgeCoreRules = [
  ['performances', token('performances')], ['performance_ugc_policies', token('performance_ugc_policies')],
  ['posts', token('posts')], ['media_assets', token('media_assets')], ['live_photo_assets', token('live_photo_assets')],
  ['community_comments', token('community_comments')], ['community_reports', token('community_reports')],
  ['community_appeals', token('community_appeals')],
];
const roots = [
  ['api', project60Rules], ['dashboard', project60Rules], ['console-sdk', project60Rules],
  ['protocol', project60Rules], ['cap-service', project60Rules], ['bili-auth', project60Rules],
  ['shared', project60Rules], ['packages/edge-core', edgeCoreRules],
];

function* files(directory, dir) {
  if (!existsSync(join(directory, dir))) return;
  for (const entry of readdirSync(join(directory, dir), { withFileTypes: true })) {
    const file = `${dir}/${entry.name}`;
    if (entry.isDirectory()) {
      if (!skipDirs.has(entry.name)) yield* files(directory, file);
    } else if (extensions.has(entry.name.slice(entry.name.lastIndexOf('.'))) && !/\.(?:test|spec)\./.test(entry.name)) {
      yield file;
    }
  }
}

export function scanSchemaCoupling(directory = root) {
  const hits = [];
  for (const [dir, rules] of roots) {
    for (const file of files(directory, dir)) {
      const lines = readFileSync(join(directory, file), 'utf8').split(/\r?\n/);
      lines.forEach((text, index) => {
        for (const [rule, pattern] of rules) {
          if (!pattern.test(text)) continue;
          if (file === SHARED_IDENTITY_BASELINE && SHARED_BOTH_DOMAIN_TABLES.has(rule)
            && isApprovedSharedBaselineDdl(rule, text)) continue;
          hits.push({ file, line: index + 1, rule });
        }
      });
    }
  }
  return hits;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const hits = scanSchemaCoupling();
  if (hits.length) {
    console.error(`SCHEMA COUPLING CHECK FAILED:\n  - ${hits.map(h => `${h.file}:${h.line} ${h.rule}`).join('\n  - ')}`);
    process.exitCode = 1;
  } else {
    console.log(JSON.stringify({ coupling: 'PASS', hits: 0, violations: 0 }));
  }
}
