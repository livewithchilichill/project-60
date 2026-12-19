import { generateChallenge, setHashwxModule, validateChallenge } from 'capjs-core';
import type {
  ChallengeResult,
  GenerateChallengeOptions,
  ValidateChallengeBody,
  ValidateChallengeOptions,
  ValidateChallengeResult,
} from 'capjs-core';
import hashwxModule from 'capjs-core/hashwx.wasm';
import type { ChallengeConfig } from './types.ts';

// Set the CompiledWasm module before HashWX initializes. This avoids the
// package's conditional runtime loader and pins server-side verification to
// the exact capjs-core artifact.
setHashwxModule(hashwxModule as WebAssembly.Module);

export async function createChallenge(
  secret: string,
  scope: string,
  config: ChallengeConfig,
): Promise<ChallengeResult> {
  const protocols: GenerateChallengeOptions['protocols'] = config.instrumentation
    ? [config.protocol, 'instrumentation']
    : [config.protocol];
  const options: GenerateChallengeOptions = {
    format: 2,
    protocols,
    scope,
    expiresMs: 10 * 60 * 1000,
    // The package's higher levels require native Node build tools.
    instrumentation: config.instrumentation
      ? { blockAutomatedBrowsers: config.blockAutomatedBrowsers, obfuscationLevel: 3 }
      : false,
  };
  if (config.protocol === 'hashwx') {
    options.hashwxDifficulty = config.difficulty;
  } else {
    options.challengeDifficulty = config.difficulty;
  }
  return generateChallenge(secret, options);
}

export async function redeemChallenge(
  secret: string,
  body: ValidateChallengeBody,
  options: ValidateChallengeOptions,
): Promise<ValidateChallengeResult> {
  return validateChallenge(secret, body, options);
}

export type { ChallengeResult, ValidateChallengeBody, ValidateChallengeResult };
