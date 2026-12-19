import {
  CONTENT_SAFETY_MAX_TEXT_LENGTH,
  CONTENT_SAFETY_RULE_LIMIT,
  CONTENT_SAFETY_SCENES,
  ruleMatcher,
  stronger,
  unconfiguredContentSafetyProvider,
  validContentSafetySceneScope,
  type ContentSafetyDecision,
  type ContentSafetyJobInput,
  type ContentSafetyMediaRequest,
  type ContentSafetyPort,
  type ContentSafetyPolicyRow,
  type ContentSafetyReadiness,
  type ContentSafetyRuleRow,
  type ContentSafetyScene,
  type ContentSafetyTarget,
  type ContentSafetyTextRequest,
  type ContentSafetyVerdict,
} from '@lwcc/identity-protocol/content-safety-rules';
import { fail } from './errors.ts';

export {
  CONTENT_SAFETY_FALLBACKS,
  CONTENT_SAFETY_PROVIDERS,
  CONTENT_SAFETY_RULE_KINDS,
  CONTENT_SAFETY_RULE_LIMIT,
  unconfiguredContentSafetyProvider,
  validContentSafetyPattern,
  validContentSafetySceneScope,
  type ContentSafetyPolicyRow,
  type ContentSafetyRuleRow,
} from '@lwcc/identity-protocol/content-safety-rules';

const TABLES = ['content_safety_policies', 'content_safety_rules', 'content_safety_assessments',
  'content_safety_jobs', 'content_safety_review_holds'];
type Primary = D1DatabaseSession;

async function digest(bytes: Uint8Array): Promise<string> {
  const buffer = bytes.buffer instanceof ArrayBuffer ? new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength) : bytes.slice();
  return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', buffer)), byte => byte.toString(16).padStart(2, '0')).join('');
}

export interface ContentSafetyServiceOptions {
  now?: () => number;
  // LOCAL_ONLY pre-0037 fixtures can exercise their existing write paths.
  allowMissingSchema?: boolean;
  // Split-domain workers declare the scenes owned by their D1. Omitted keeps
  // the legacy combined-database behavior (all seven scenes).
  scenes?: readonly ContentSafetyScene[];
}

export class LocalBaselineContentSafetyAdapter implements ContentSafetyPort {
  private readonly db: D1Database;
  private readonly options: ContentSafetyServiceOptions;
  private readonly scenes: readonly ContentSafetyScene[];

  constructor(db: D1Database, options: ContentSafetyServiceOptions = {}) {
    this.db = db;
    this.options = options;
    if (options.scenes !== undefined) {
      if (!Array.isArray(options.scenes) || options.scenes.length === 0
        || new Set(options.scenes).size !== options.scenes.length
        || options.scenes.some(scene => !CONTENT_SAFETY_SCENES.includes(scene))) {
        throw new Error('Invalid content safety scenes');
      }
      this.scenes = [...options.scenes];
    } else {
      this.scenes = CONTENT_SAFETY_SCENES;
    }
  }

  private timestamp(): string {
    return new Date((this.options.now ?? Date.now)()).toISOString();
  }

  private async schemaStatus(primary: Primary) {
    const schema = await primary.prepare(`SELECT count(*) AS present FROM sqlite_master
      WHERE type='table' AND name IN (${TABLES.map(() => '?').join(',')})`)
      .bind(...TABLES).first<{ present: number }>();
    return schema?.present ?? -1;
  }

  async getReadiness(): Promise<ContentSafetyReadiness> {
    try {
      const primary = this.db.withSession('first-primary');
      const count = await this.schemaStatus(primary);
      const policies = count === TABLES.length
        ? await primary.prepare(`SELECT count(*) AS total FROM content_safety_policies
          WHERE scene IN (${this.scenes.map(() => '?').join(',')})`).bind(...this.scenes).first<number>('total') : 0;
      return policies === this.scenes.length
        ? { localBaseline: 'ready', ...unconfiguredContentSafetyProvider }
        : { localBaseline: 'not_ready', localReason: 'schema_missing', ...unconfiguredContentSafetyProvider };
    } catch {
      return { localBaseline: 'not_ready', localReason: 'database_unavailable', ...unconfiguredContentSafetyProvider };
    }
  }

  async screenText(request: ContentSafetyTextRequest): Promise<ContentSafetyVerdict> {
    const text = request.text.normalize('NFKC').toLowerCase();
    return this.screen(request, await digest(new TextEncoder().encode(request.text)), 'text', text);
  }

  async screenMedia(request: ContentSafetyMediaRequest): Promise<ContentSafetyVerdict> {
    const hash = await digest(request.bytes);
    return this.screen(request, hash, 'media', hash);
  }

  private async screen(target: ContentSafetyTarget, contentSha256: string, kind: 'text' | 'media', value: string): Promise<ContentSafetyVerdict> {
    if (!this.scenes.includes(target.scene)) fail('service_unavailable');
    const primary = this.db.withSession('first-primary');
    let policy: ContentSafetyPolicyRow | null;
    try {
      policy = await primary.prepare('SELECT * FROM content_safety_policies WHERE scene=?').bind(target.scene).first<ContentSafetyPolicyRow>();
    } catch (error) {
      if (this.options.allowMissingSchema && /no such table:\s*(?:main\.)?content_safety_policies\b/i.test(String(error))
          && await this.schemaStatus(primary) === 0) {
        return { decision: 'allow', riskScore: 0, provider: 'unavailable', labels: ['schema_missing'],
          contentSha256, policyVersion: 'v1', assessmentId: null };
      }
      throw error;
    }
    if (!policy || policy.review_threshold >= policy.block_threshold) fail('service_unavailable');
    let decision: ContentSafetyDecision = 'allow';
    let provider: ContentSafetyVerdict['provider'] = 'policy_disabled';
    const labels = new Set<string>();
    if (policy.enabled === 1) {
      const rules = await primary.prepare(`SELECT * FROM content_safety_rules
        WHERE enabled=1 AND (scene_scope='*' OR instr(',' || scene_scope || ',', ',' || ? || ',') > 0)
        AND ${kind === 'text' ? "kind IN ('keyword','regex')" : "kind='media_sha256'"}
        ORDER BY id LIMIT ?`).bind(target.scene, CONTENT_SAFETY_RULE_LIMIT + 1).all<ContentSafetyRuleRow>();
      let incomplete = rules.results.length > CONTENT_SAFETY_RULE_LIMIT || (kind === 'text' && value.length > CONTENT_SAFETY_MAX_TEXT_LENGTH);
      if (!incomplete) {
        for (const rule of rules.results) {
          const match = ruleMatcher(rule.kind, rule.pattern);
          if (!match || !validContentSafetySceneScope(rule.scene_scope)) { incomplete = true; continue; }
          if (!match(value)) continue;
          decision = stronger(decision, rule.action);
          if (rule.label) labels.add(rule.label);
        }
      }
      provider = policy.provider_mode === 'external_unconfigured' ? 'provider_unconfigured'
        : incomplete ? 'unavailable' : 'local_baseline';
      if (provider !== 'local_baseline') {
        const fallback: ContentSafetyDecision = policy.fallback_mode === 'fail_closed' ? 'block'
          : policy.fallback_mode === 'force_review' ? 'review' : 'allow';
        decision = stronger(decision, fallback);
        if (incomplete) labels.add('local_baseline_incomplete');
        if (provider === 'provider_unconfigured') labels.add(provider);
      }
    }
    const riskScore = decision === 'block' ? policy.block_threshold : decision === 'review' ? policy.review_threshold : 0;
    const assessmentId = crypto.randomUUID();
    const policyVersion = policy.updated_at ? `v1:${policy.updated_at}` : 'v1';
    await primary.prepare(`INSERT INTO content_safety_assessments
      (id,scene,target_kind,target_id,target_revision,content_sha256,decision,risk_score,labels_json,provider,policy_version,created_at)
      VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`).bind(assessmentId, target.scene, target.targetKind, target.targetId, target.targetRevision ?? null,
      contentSha256, decision, riskScore, JSON.stringify([...labels]), provider, policyVersion, this.timestamp()).run();
    return { decision, riskScore, labels: [...labels], provider, contentSha256, policyVersion, assessmentId };
  }

  async enqueueDeepScan(input: ContentSafetyJobInput): Promise<{ id: string; status: 'queued' }> {
    if (!this.scenes.includes(input.scene)) fail('service_unavailable');
    const id = crypto.randomUUID();
    const at = this.timestamp();
    const payload = JSON.stringify(input.payload ?? {});
    if (payload.length > 4096) fail('validation_failed');
    await this.db.prepare(`INSERT INTO content_safety_jobs
      (id,scene,target_kind,target_id,target_revision,payload_json,status,created_at,updated_at)
      VALUES(?,?,?,?,?,?,'queued',?,?)`).bind(id, input.scene, input.targetKind, input.targetId, input.targetRevision ?? null, payload, at, at).run();
    return { id, status: 'queued' };
  }
}

export function createContentSafetyService(db: D1Database, options?: ContentSafetyServiceOptions): ContentSafetyPort {
  return new LocalBaselineContentSafetyAdapter(db, options);
}

export function requireContentSafetyAllowed(verdict: ContentSafetyVerdict | undefined): void {
  if (verdict?.decision === 'block') fail('content_safety_blocked');
  if (verdict?.decision === 'review') fail('content_safety_review_required');
}
