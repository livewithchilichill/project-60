import { createReviewController } from '@lwcc/console-sdk';
import type { ReviewController } from '@lwcc/console-sdk';
import type {
  IdentitySystemCommandInput,
  IdentitySystemTransport,
  PreparedIdentitySystemCommand,
} from './identity-system-transport.ts';
import type { AdminIdentitySystemReceipt } from '@lwcc/contracts/identity-v2';

export type IdentitySystemController =
  ReviewController<IdentitySystemCommandInput, PreparedIdentitySystemCommand, AdminIdentitySystemReceipt>;

export function createIdentitySystemController(
  transport: IdentitySystemTransport,
  options: { now?: () => number } = {},
): IdentitySystemController {
  return createReviewController<IdentitySystemCommandInput, PreparedIdentitySystemCommand, AdminIdentitySystemReceipt>(
    transport,
    {
      ...options,
      // The controller snapshot never retains the secret channel plaintext: the retained
      // input is a redacted copy (clientSecret: null) while the unredacted capture only
      // reaches the transport for dispatch.
      redactInput: (input) => input.channel === 'secret'
        ? { channel: 'secret', provider: input.provider, expectedRevision: input.expectedRevision, clientSecret: null }
        : input,
    },
  );
}
