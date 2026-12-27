/**
 * Where a contribution batch was built: on a user's machine, in CI, inside
 * a test run, or on one of the project's own machines.
 *
 * The marker is one of four words. It is read from the names of
 * environment variables that are set, never from their content beyond
 * "set or not": no host name, job id or repository name goes into it.
 *
 * It is a label and nothing more. No code here or in the rest of the
 * package reads it to decide whether a batch is built, queued or sent, and
 * a receiver must not treat it as proof of anything: any process can set
 * the variables it is read from.
 */

import type { ContributionOrigin } from './types.js';

/** The values `origin` may hold. */
export const CONTRIBUTION_ORIGINS: readonly ContributionOrigin[] = Object.freeze([
  'user',
  'ci',
  'test',
  'own',
] as const);

/**
 * Whether `origin` is part of a batch.
 *
 * Off: `buildBatch` does not add the key and `toWire` leaves it out of the
 * request body, whatever batch a caller hands to `submitBatch`. The service
 * that receives a batch is not part of this repository and may refuse a key
 * it does not know, so this stays `false` until that service is known to
 * accept `origin`. Turning it on is the only change needed to send the key.
 */
export const SEND_ORIGIN: boolean = false;

/**
 * The variable that marks one of the project's own machines or pipelines
 * when it holds `1`. This package only reads it; whoever runs such a
 * machine or pipeline is the one to set it.
 */
export const OWN_MACHINE_ENV_VAR = 'OPENA2A_OWN_MACHINE';

/**
 * CI markers that count by being set, copied from `@opena2a/telemetry`'s
 * `CI_VENDOR_ENV_VARS` (packages/telemetry/src/config.ts). `CI` and
 * `CONTINUOUS_INTEGRATION` are read as well, as that package reads them.
 *
 * Copied, not imported: this package has no runtime dependency and the
 * telemetry package is ESM while this one emits CommonJS. A test holds the
 * two lists equal.
 */
export const CI_VENDOR_ENV_VARS: readonly string[] = Object.freeze([
  'GITHUB_ACTIONS',
  'GITLAB_CI',
  'CIRCLECI',
  'TRAVIS',
  'JENKINS_URL',
  'BUILDKITE',
  'DRONE',
  'TEAMCITY_VERSION',
  'TF_BUILD',
  'CODEBUILD_BUILD_ID',
  'APPVEYOR',
  'BITBUCKET_BUILD_NUMBER',
  'HEROKU_TEST_RUN_ID',
  'SEMAPHORE',
  'WOODPECKER_CI',
  'NETLIFY',
  'VERCEL',
  'CF_PAGES',
]);

/**
 * Variables a test runner sets in every process it runs tests in, copied
 * from `@opena2a/telemetry`'s `TEST_RUNNER_ENV_VARS`. A test holds the two
 * lists equal.
 */
export const TEST_RUNNER_ENV_VARS: readonly string[] = Object.freeze([
  'VITEST',
  'JEST_WORKER_ID',
  'NODE_TEST_CONTEXT',
]);

/** Set, and not one of the spellings of "off" (`CI=false` is not CI). */
function isSet(value: string | undefined): boolean {
  if (value === undefined) return false;
  const lower = value.trim().toLowerCase();
  if (lower === '') return false;
  return lower !== '0' && lower !== 'false' && lower !== 'no';
}

/**
 * The origin of a batch built in `env` (this process's environment when
 * omitted). The first that applies:
 *
 *   `own`   `OPENA2A_OWN_MACHINE` is `1`. Read first, because a pipeline
 *           that holds it has CI variables set as well.
 *   `ci`    `CI`, `CONTINUOUS_INTEGRATION` or a variable in
 *           `CI_VENDOR_ENV_VARS` is set.
 *   `test`  a variable in `TEST_RUNNER_ENV_VARS` is set.
 *   `user`  none of the above.
 */
export function detectOrigin(env: NodeJS.ProcessEnv = process.env): ContributionOrigin {
  if (env[OWN_MACHINE_ENV_VAR]?.trim() === '1') return 'own';
  if (isSet(env.CI) || isSet(env.CONTINUOUS_INTEGRATION)) return 'ci';
  if (CI_VENDOR_ENV_VARS.some((key) => isSet(env[key]))) return 'ci';
  if (TEST_RUNNER_ENV_VARS.some((key) => isSet(env[key]))) return 'test';
  return 'user';
}
