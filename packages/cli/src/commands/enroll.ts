/**
 * enroll / enroll status / unenroll
 *
 * `opena2a enroll --server <url>` registers this machine with an
 * organization's AIM server. From then on the commands that read scan policy
 * take it from that server before the repository file (see
 * ../policy/enrollment.ts for the precedence rule) and print which source
 * governed the run.
 *
 * The organization enrolment token is read from OPENA2A_ENROLL_TOKEN or from
 * a hidden prompt. There is no option that takes it: a command-line argument
 * is visible to every process on the machine and lands in shell history.
 */

import { resolveServerUrl } from '../util/server-url.js';
import { getVersion } from '../util/version.js';
import {
  ENROLL_TOKEN_ENV,
  EnrollmentError,
  describePolicy,
  enrollMachine,
  loadCachedPolicy,
  notifyUnenroll,
  readEnrollment,
  removeLocalEnrollment,
  resolvePolicy,
  unreadableEnrollmentMessage,
  type Enrollment,
  type ResolvedPolicy,
} from '../policy/enrollment.js';
import { describeScanScope } from '../policy/scan-scope.js';
import type { ProjectConfig } from '@opena2a/shared';

/** With --ci, a policy-reading command exits with this when the machine cannot run under its organization's policy. */
export const POLICY_EXIT_CODE = 7;

export interface EnrollOptions {
  action?: string;
  server?: string;
  name?: string;
  ci?: boolean;
  format?: string;
  json?: boolean;
}

function fail(isJson: boolean, error: string, message: string): number {
  if (isJson) console.log(JSON.stringify({ error, message }));
  else console.error(message);
  return 1;
}

async function readToken(options: EnrollOptions, serverUrl: string): Promise<string | null> {
  const fromEnv = process.env[ENROLL_TOKEN_ENV]?.trim();
  if (fromEnv) return fromEnv;
  if (options.ci || !process.stdin.isTTY || !process.stderr.isTTY) return null;
  try {
    const { password } = await import('@inquirer/prompts');
    // The prompt is drawn on stderr, so stdout carries only the result.
    const typed = await password({ message: `Organization enrolment token for ${serverUrl}:`, mask: true }, { output: process.stderr });
    return typed.trim() || null;
  } catch {
    return null;
  }
}

function organizationOf(enrollment: Enrollment): string {
  return enrollment.organizationName
    ? `${enrollment.organizationName} (${enrollment.organizationId})`
    : enrollment.organizationId;
}

function keyStore(enrollment: Enrollment): string {
  return enrollment.keyRef.startsWith('keychain:') ? 'OS keychain' : `file ${enrollment.keyRef.slice('file:'.length)} (mode 0600)`;
}

export async function enroll(options: EnrollOptions): Promise<number> {
  const isJson = options.json === true || options.format === 'json';
  if (options.action === 'status') return enrollStatus(isJson);
  if (options.action !== undefined) {
    return fail(isJson, 'unknown_action', `Unknown action "${options.action}". Use: opena2a enroll --server <url>, or opena2a enroll status.`);
  }

  const serverInput = options.server?.trim();
  if (!serverInput) {
    return fail(isJson, 'server_required', 'A server is required: opena2a enroll --server <url>. To see the current enrolment: opena2a enroll status.');
  }
  const serverUrl = resolveServerUrl(serverInput);

  const stored = readEnrollment();
  // Enrolling over a file that cannot be read would leave the server with a
  // machine record nobody can sign for; the person removes it first.
  if (stored.state === 'unreadable') return fail(isJson, 'enrollment_unreadable', unreadableEnrollmentMessage(stored));
  const existing = stored.state === 'enrolled' ? stored.enrollment : null;
  if (existing) {
    if (existing.serverUrl !== serverUrl) {
      return fail(
        isJson,
        'enrolled_elsewhere',
        `This machine is enrolled with ${existing.serverUrl}. Run "opena2a unenroll" before enrolling with ${serverUrl}.`,
      );
    }
    if (isJson) {
      console.log(JSON.stringify({ status: 'already_enrolled', serverUrl, organizationId: existing.organizationId, machineId: existing.machineId }));
    } else {
      console.log(`Already enrolled with ${serverUrl} as machine ${existing.machineId}.`);
    }
    return 0;
  }

  const token = await readToken(options, serverUrl);
  if (!token) {
    return fail(
      isJson,
      'token_required',
      `No enrolment token: set ${ENROLL_TOKEN_ENV} to your organization's enrolment token, or run this in a terminal without --ci to be asked for it.`,
    );
  }

  let enrollment: Enrollment;
  try {
    enrollment = await enrollMachine({ serverUrl, token, name: options.name?.trim() || undefined, cliVersion: getVersion() });
  } catch (error) {
    if (error instanceof EnrollmentError) return fail(isJson, error.code, error.message);
    return fail(isJson, 'enrollment_failed', `Enrolment failed: ${error instanceof Error ? error.message : String(error)}`);
  }

  // The first policy read: it shows at once which policy governs this machine.
  const policy = await resolvePolicy();
  if (isJson) {
    console.log(JSON.stringify({
      status: 'enrolled',
      serverUrl,
      organizationId: enrollment.organizationId,
      ...(enrollment.organizationName ? { organizationName: enrollment.organizationName } : {}),
      machineId: enrollment.machineId,
      keyStorage: enrollment.keyRef.startsWith('keychain:') ? 'keychain' : 'file',
      policy: { source: policy.source, version: policy.version ?? null, sha256: policy.sha256 },
    }));
  } else {
    console.log(`Enrolled with ${serverUrl}.`);
    console.log(`  Organization:  ${organizationOf(enrollment)}`);
    console.log(`  Machine id:    ${enrollment.machineId}`);
    console.log(`  Machine key:   ${keyStore(enrollment)}`);
    for (const line of describePolicy(policy)) console.log(`  ${line}`);
  }
  return 0;
}

function enrollStatus(isJson: boolean): number {
  const stored = readEnrollment();
  // Not "Not enrolled": the machine was enrolled, and its policy runs say the same.
  if (stored.state === 'unreadable') return fail(isJson, 'enrollment_unreadable', unreadableEnrollmentMessage(stored));
  const enrollment = stored.state === 'enrolled' ? stored.enrollment : null;
  if (!enrollment) {
    if (isJson) console.log(JSON.stringify({ enrolled: false }));
    else console.log('Not enrolled. Run "opena2a enroll --server <url>" to enrol this machine with your organization\'s AIM server.');
    return 0;
  }
  const cached = loadCachedPolicy(enrollment);
  if (isJson) {
    console.log(JSON.stringify({
      enrolled: true,
      serverUrl: enrollment.serverUrl,
      organizationId: enrollment.organizationId,
      ...(enrollment.organizationName ? { organizationName: enrollment.organizationName } : {}),
      machineId: enrollment.machineId,
      keyStorage: enrollment.keyRef.startsWith('keychain:') ? 'keychain' : 'file',
      publicKeyFingerprint: enrollment.publicKeyFingerprint,
      enrolledAt: enrollment.enrolledAt,
      policy: cached ? { version: cached.version, sha256: cached.sha256, lastRead: cached.fetchedAt } : null,
    }));
    return 0;
  }
  console.log(`Server:         ${enrollment.serverUrl}`);
  console.log(`Organization:   ${organizationOf(enrollment)}`);
  console.log(`Machine id:     ${enrollment.machineId}`);
  console.log(`Machine key:    ${keyStore(enrollment)}`);
  console.log(`Enrolled:       ${enrollment.enrolledAt}`);
  if (cached) {
    console.log(`Policy version: ${cached.version || '(not stated)'}`);
    console.log(`Policy hash:    sha256:${cached.sha256}`);
    console.log(`Last read:      ${cached.fetchedAt}`);
  } else {
    console.log('Policy:         none read from the server yet');
  }
  return 0;
}

export async function unenroll(options: { format?: string; json?: boolean }): Promise<number> {
  const isJson = options.json === true || options.format === 'json';
  const stored = readEnrollment();
  const enrollment = stored.state === 'enrolled' ? stored.enrollment : null;
  if (!enrollment) {
    try {
      // A file that cannot be read is still an enrolment to clear.
      removeLocalEnrollment(null);
    } catch (error) {
      return fail(isJson, 'remove_failed', `The enrolment could not be removed: ${error instanceof Error ? error.message : String(error)}`);
    }
    if (stored.state === 'unreadable') {
      // Without the file there is no machine id to name and no key to sign with.
      if (isJson) {
        console.log(JSON.stringify({ status: 'unenrolled', serverNotified: false, serverError: `the enrolment file could not be read (${stored.reason})` }));
      } else {
        console.log(`The enrolment file could not be read (${stored.reason}). It was removed from this machine with the cached policy.`);
        console.log('The server could not be told and still lists this machine: ask an administrator to remove it. A machine key kept in the OS keychain was not removed.');
        console.log('Scan policy is read from the repository file again.');
      }
      return 0;
    }
    if (isJson) console.log(JSON.stringify({ status: 'not_enrolled' }));
    else console.log('Not enrolled.');
    return 0;
  }

  // The server is told first, while the key that signs the request still exists.
  const notTold = await notifyUnenroll(enrollment);
  try {
    removeLocalEnrollment(enrollment);
  } catch (error) {
    return fail(isJson, 'remove_failed', `The enrolment could not be removed: ${error instanceof Error ? error.message : String(error)}`);
  }

  if (isJson) {
    console.log(JSON.stringify({
      status: 'unenrolled',
      serverUrl: enrollment.serverUrl,
      machineId: enrollment.machineId,
      serverNotified: notTold === null,
      ...(notTold === null ? {} : { serverError: notTold }),
    }));
  } else {
    console.log(`Unenrolled from ${enrollment.serverUrl}. The enrolment, the cached policy and the machine key were removed from this machine.`);
    if (notTold === null) {
      console.log(`The server was told: machine ${enrollment.machineId} is no longer registered.`);
    } else {
      console.log(`The server could not be told (${notTold}). It still lists machine ${enrollment.machineId}: ask an administrator to remove it.`);
    }
    console.log('Scan policy is read from the repository file again.');
  }
  return 0;
}

export interface AnnounceOptions {
  directory?: string;
  ci?: boolean;
  json?: boolean;
}

/**
 * Run before a command that reads scan policy. On a machine that is not
 * enrolled it prints nothing and returns 0. On an enrolled machine it prints
 * the governing source and its hash as the first lines of output (on stderr
 * under --json, so stdout stays one JSON document) and, with --ci, returns
 * POLICY_EXIT_CODE when the machine is suspended or removed, has no policy
 * from its server, or has an enrolment file that cannot be read: the caller
 * stops before the command runs.
 */
export async function announcePolicy(options: AnnounceOptions): Promise<number> {
  return (await governPolicy(options)).code;
}

/** What governPolicy() hands the command that is about to run. */
export interface GovernedRun {
  /** 0, or POLICY_EXIT_CODE: the caller stops before the command runs. */
  code: number;
  /** The policy that governs the run and its source; null on a machine that is not enrolled. */
  resolved: ResolvedPolicy | null;
}

/**
 * announcePolicy(), together with the policy it announced. The command takes
 * `resolved.policy` and applies it, so the source the first line names is
 * the policy the run is held to.
 */
export async function governPolicy(options: AnnounceOptions): Promise<GovernedRun> {
  // Only a machine with no enrolment file is "not enrolled": one whose file
  // cannot be read goes on, and resolvePolicy() states the problem.
  if (readEnrollment().state === 'none') return { code: 0, resolved: null };
  const policy = await resolvePolicy({ directory: options.directory });
  const print = options.json ? console.error : console.log;
  for (const line of describePolicy(policy)) print(line);
  if (policy.problem && options.ci) {
    console.error(`${policy.problem} Stopping, because --ci was given.`);
    return { code: POLICY_EXIT_CODE, resolved: policy };
  }
  // What the policy just named limits this run to, when it sets a scope.
  const scope = describeScanScope(policy.policy);
  if (scope) print(scope);
  return { code: 0, resolved: policy };
}

/** What a command that reads scan policy is called with, as far as its policy goes. */
export interface PolicyRunOptions {
  /**
   * The policy the caller already resolved for this run with governPolicy()
   * (null: the machine is not enrolled). Undefined: nobody resolved it.
   */
  policy?: ProjectConfig | null;
  /** The directory the command scans. */
  targetDir?: string;
  ci?: boolean;
  format?: string;
}

/**
 * The first step of every command that reads scan policy: init, review and
 * protect each call it before anything else, so no route to them runs
 * without it. The routes are the subcommand typed in full (index.ts, whose
 * pre-action step resolves the policy and hands it over), and guided mode
 * and a natural-language match (index.ts to dispatchCommand in router.ts,
 * which hand over nothing).
 *
 * Handed a policy, it returns that policy: its source line is already
 * printed. Handed none, it resolves the policy here with governPolicy(),
 * which prints the source line, tells a suspended or removed machine so, and
 * returns POLICY_EXIT_CODE under --ci when the machine cannot run under its
 * organization's policy. A code other than 0 is the command's exit status:
 * it stops before it reads a file.
 */
export async function policyForRun(options: PolicyRunOptions): Promise<{ code: number; policy: ProjectConfig | null }> {
  if (options.policy !== undefined) return { code: 0, policy: options.policy };
  const { code, resolved } = await governPolicy({
    directory: options.targetDir,
    ci: options.ci === true,
    json: options.format === 'json',
  });
  return { code, policy: resolved?.policy ?? null };
}
