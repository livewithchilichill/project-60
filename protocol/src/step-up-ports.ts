import type { StepUpRepository } from './principal.ts';

/**
 * Step-up repository view consumed by the shared authorization middleware.
 * Site consumers may expose local target lookups for credential issuance-time
 * target existence checks without leaking site storage into the identity port.
 */
export type SiteAwareStepUpRepository = StepUpRepository & {
  postTarget?(id: string): Promise<{ id: string; authorId: string; performanceId: string } | null>;
  performanceExists?(id: string): Promise<boolean>;
  reportTarget?(id: string): Promise<{ reportId: string; performanceId: string } | null>;
  appealTarget?(id: string): Promise<{
    appealId: string;
    performanceId: string;
    authorId: string;
    appellantId: string;
    decisionKind: 'rejected' | 'hidden';
  } | null>;
  mediaTaskTarget?(id: string): Promise<{ taskId: string; assetId: string } | null>;
  mediaTaskExists?(id: string): Promise<boolean>;
};
