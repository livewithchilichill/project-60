import { configureConsoleHost } from '@lwcc/console-sdk';
import { AdminApiError } from './api.ts';
import { canAccess, readCapabilities } from './authorization.ts';
import { continuityHeaders } from './session.ts';

configureConsoleHost({
  AdminApiError,
  canAccess,
  readCapabilities,
  continuityHeaders,
});
