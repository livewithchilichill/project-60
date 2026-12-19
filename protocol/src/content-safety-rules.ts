export const CONTENT_SAFETY_SCENES = [
  'post', 'post_edit', 'comment', 'media', 'profile', 'avatar', 'report_appeal',
] as const;
export type ContentSafetyScene = typeof CONTENT_SAFETY_SCENES[number];
export type ContentSafetyDecision = 'allow' | 'review' | 'block';

export const CONTENT_SAFETY_RULE_KINDS = ['keyword', 'regex', 'media_sha256'] as const;
export const CONTENT_SAFETY_FALLBACKS = ['force_review', 'fail_closed', 'fail_open'] as const;
export const CONTENT_SAFETY_PROVIDERS = ['local_baseline', 'external_unconfigured'] as const;
export const CONTENT_SAFETY_RULE_LIMIT = 128;
export const CONTENT_SAFETY_MAX_PATTERN_LENGTH = 128;
export const CONTENT_SAFETY_MAX_TEXT_LENGTH = 16_384;

export const IDENTITY_CONTENT_SAFETY_SCENES = ['profile', 'avatar'] as const;
export const COMMUNITY_CONTENT_SAFETY_SCENES = [
  'post', 'post_edit', 'comment', 'media', 'report_appeal',
] as const;

export interface ContentSafetyTarget {
  scene: ContentSafetyScene;
  targetKind: string;
  targetId: string;
  targetRevision?: number;
}

export interface ContentSafetyTextRequest extends ContentSafetyTarget {
  text: string;
}

export interface ContentSafetyMediaRequest extends ContentSafetyTarget {
  bytes: Uint8Array;
}

export interface ContentSafetyVerdict {
  decision: ContentSafetyDecision;
  contentSha256: string;
  riskScore: number;
  labels: readonly string[];
  provider: 'local_baseline' | 'provider_unconfigured' | 'policy_disabled' | 'unavailable';
  policyVersion: string;
  assessmentId: string | null;
}

export interface ContentSafetyReadiness {
  localBaseline: 'ready' | 'not_ready';
  localReason?: 'schema_missing' | 'database_unavailable' | 'database_binding_missing';
  externalProvider: 'unconfigured';
  externalReason: 'provider_unconfigured';
}

export interface ContentSafetyJobInput extends ContentSafetyTarget {
  payload?: Readonly<Record<string, string | number | boolean | null>>;
}

export interface ContentSafetyPort {
  screenText(request: ContentSafetyTextRequest): Promise<ContentSafetyVerdict>;
  screenMedia(request: ContentSafetyMediaRequest): Promise<ContentSafetyVerdict>;
  enqueueDeepScan(input: ContentSafetyJobInput): Promise<{ id: string; status: 'queued' }>;
  getReadiness(): Promise<ContentSafetyReadiness>;
}

export interface ContentSafetyPolicyRow {
  scene: ContentSafetyScene;
  enabled: number;
  block_threshold: number;
  review_threshold: number;
  fallback_mode: typeof CONTENT_SAFETY_FALLBACKS[number];
  provider_mode: typeof CONTENT_SAFETY_PROVIDERS[number];
  updated_at: string;
  updated_by: string | null;
}

export interface ContentSafetyRuleRow {
  id: string;
  kind: typeof CONTENT_SAFETY_RULE_KINDS[number];
  pattern: string;
  action: Exclude<ContentSafetyDecision, 'allow'>;
  scene_scope: string;
  label: string;
  enabled: number;
  created_at: string;
  updated_at: string;
}

export const unconfiguredContentSafetyProvider = {
  externalProvider: 'unconfigured' as const,
  externalReason: 'provider_unconfigured' as const,
};

const severity = { allow: 0, review: 1, block: 2 } as const;

export function stronger(a: ContentSafetyDecision, b: ContentSafetyDecision): ContentSafetyDecision {
  return severity[a] >= severity[b] ? a : b;
}

export function validContentSafetySceneScope(scope: string): boolean {
  if (scope === '*') return true;
  const scenes = scope.split(',');
  return scenes.length === new Set(scenes).size
    && scenes.every((scene) => CONTENT_SAFETY_SCENES.some((candidate) => candidate === scene));
}

// Allow only flat branches over single-character atoms. Each branch may have
// one variable-length repetition, bounded for unanchored searches.
export function compileSafeRegex(pattern: string): RegExp | null {
  let branchStart = 0;
  let atoms = 0;
  let anchor = false;
  let canRepeat = false;
  let variable = false;
  for (let i = 0; i < pattern.length; i++) {
    const char = pattern[i]!;
    if (char === '|') {
      if (!atoms) return null;
      branchStart = i + 1;
      atoms = 0;
      anchor = canRepeat = variable = false;
    } else if (char === '^' || char === '$') {
      if (char === '^' && i !== branchStart || char === '$' && i + 1 !== pattern.length && pattern[i + 1] !== '|') {
        return null;
      }
      if (char === '^') anchor = true;
      canRepeat = false;
    } else if ('?+*{'.includes(char)) {
      if (!canRepeat) return null;
      let varies = true;
      if (char === '{') {
        const match = /^\{(\d{1,2})(?:,(\d{1,2}))?\}/.exec(pattern.slice(i));
        if (!match) return null;
        const min = Number(match[1]);
        const max = Number(match[2] ?? min);
        if (max > 32 || max < min) return null;
        varies = max !== min;
        i += match[0].length - 1;
      } else if (char !== '?' && !anchor) return null;
      if (varies && variable) return null;
      variable ||= varies;
      canRepeat = false;
    } else if (char === '\\') {
      const escaped = pattern[++i];
      if (!escaped || !'dDsSwWbBtrnfv\\^$.*+?()[]{}|/-'.includes(escaped)) return null;
      canRepeat = escaped !== 'b' && escaped !== 'B';
      if (canRepeat) atoms++;
    } else if (char === '[') {
      let end = i + 1;
      for (; end < pattern.length && pattern[end] !== ']'; end++) {
        if (pattern[end] === '\\') {
          if (!'dDsSwWtrnfv\\[]-/^'.includes(pattern[++end] ?? '\0')) return null;
        }
      }
      if (end === pattern.length) return null;
      i = end;
      atoms++;
      canRepeat = true;
    } else {
      if ('()]}'.includes(char)) return null;
      atoms++;
      canRepeat = true;
      if ((pattern.codePointAt(i) ?? 0) > 0xffff) i++;
    }
  }
  if (!atoms) return null;
  try { return new RegExp(pattern, 'iu'); } catch { return null; }
}

export function ruleMatcher(
  kind: ContentSafetyRuleRow['kind'],
  pattern: string,
): ((value: string) => boolean) | null {
  if (pattern.length > CONTENT_SAFETY_MAX_PATTERN_LENGTH || !pattern.trim() || /[\p{Cc}\p{Cs}]/u.test(pattern)) {
    return null;
  }
  if (kind === 'keyword') {
    const keyword = pattern.normalize('NFKC').toLowerCase();
    return (value) => value.includes(keyword);
  }
  if (kind === 'media_sha256') {
    if (!/^[a-f\d]{64}$/i.test(pattern)) return null;
    const hash = pattern.toLowerCase();
    return (value) => value === hash;
  }
  if (kind !== 'regex') return null;
  const regex = compileSafeRegex(pattern.normalize('NFKC'));
  return regex && ((value) => regex.test(value));
}

export function validContentSafetyPattern(kind: ContentSafetyRuleRow['kind'], pattern: string): boolean {
  return ruleMatcher(kind, pattern) !== null;
}
