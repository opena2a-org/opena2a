/**
 * Machine enrolment with an organization's AIM server, and the one rule that
 * decides which scan policy governs a run.
 *
 * Nothing here is specific to one tool: the module reads the user home, the
 * repository policy file and the server, and returns the policy with the
 * source it came from. A scanner can call `resolvePolicy()` and print
 * `describePolicy()` exactly as the CLI does.
 *
 * Precedence, in order; the first that applies governs the run:
 *   1. Enrolled and the server answers with a policy whose SHA-256 matches
 *      its body: that policy. It is saved as the last policy fetched.
 *   2. Enrolled and the server cannot be reached, answers with an error, or
 *      sends a policy that fails its hash or its schema: the last policy
 *      fetched, with its age stated. A refused answer never replaces it.
 *   3. Enrolled and the server says the organization has set no policy
 *      (HTTP 204): the repository policy file.
 *   4. Not enrolled: the repository policy file.
 *   5. No repository policy file: the tool's built-in defaults.
 * A server policy replaces the repository file whole; the two are not merged.
 * When an enrolled machine has no server policy to use (2 with nothing
 * fetched yet, a suspended or removed machine, or an enrolment file that is
 * there and cannot be read), the result says so in `problem`: the caller prints it and decides whether to stop. It is never
 * reported as a plain repository or default source.
 *
 * Stored under the user home (`~/.opena2a/enrollment/`, or under
 * `OPENA2A_HOME`), apart from the telemetry settings: turning telemetry off
 * changes nothing here.
 *   enrollment.json  server, organization, machine id, key reference
 *   policy.json      the last policy fetched, its version, hash and read time
 *   machine-key      the private key, mode 0600, only when no OS keychain
 *                    is available
 */

import { createHash, createPrivateKey, generateKeyPairSync, sign as signBytes } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { hostname } from 'node:os';
import { join } from 'node:path';
import { getUserConfigDir, loadProjectConfig, projectConfigSchema, type ProjectConfig } from '@opena2a/shared';
import { getKeychain } from '../util/keychain.js';

/** The environment variable the organization enrolment token is read from. */
export const ENROLL_TOKEN_ENV = 'OPENA2A_ENROLL_TOKEN';

const REQUEST_TIMEOUT_MS = 10_000;

export interface Enrollment {
  version: 1;
  serverUrl: string;
  organizationId: string;
  organizationName?: string;
  machineId: string;
  /** Where the private key is kept: `keychain:<service>/<account>` or `file:<path>`. Never the key. */
  keyRef: string;
  /** SHA-256 of the public key, hex: lets a person match this machine to the server's record. */
  publicKeyFingerprint: string;
  enrolledAt: string;
}

/** The last policy fetched from the server, as stored. */
export interface CachedPolicy {
  serverUrl: string;
  machineId: string;
  version: string;
  /** SHA-256 of `body`, hex. */
  sha256: string;
  /** The policy document exactly as the server sent it. */
  body: string;
  /** When the server last answered with this policy. */
  fetchedAt: string;
}

/** What is sent to the server at enrolment: these fields and no others. */
export interface EnrollRequestBody {
  publicKey: string;
  keyAlgorithm: 'ed25519';
  name: string;
  platform: string;
  arch: string;
  cliVersion: string;
}

export class EnrollmentError extends Error {
  constructor(
    readonly code: string,
    message: string,
  ) {
    super(message);
    this.name = 'EnrollmentError';
  }
}

// ---------------------------------------------------------------------------
// Local store
// ---------------------------------------------------------------------------

export function enrollmentDir(): string {
  return join(getUserConfigDir(), 'enrollment');
}

export function enrollmentPath(): string {
  return join(enrollmentDir(), 'enrollment.json');
}

function policyCachePath(): string {
  return join(enrollmentDir(), 'policy.json');
}

function keyFilePath(): string {
  return join(enrollmentDir(), 'machine-key');
}

function isString(value: unknown): value is string {
  return typeof value === 'string' && value.length > 0;
}

/**
 * What the enrolment file says about this machine. `unreadable` is a file
 * that is there and cannot be used (no permission, not JSON, a required
 * field missing): the machine was enrolled, so it is never treated as one
 * that was not.
 */
export type EnrollmentState =
  | { state: 'none' }
  | { state: 'enrolled'; enrollment: Enrollment }
  | { state: 'unreadable'; path: string; reason: string };

export function readEnrollment(): EnrollmentState {
  const path = enrollmentPath();
  let raw: string;
  try {
    raw = readFileSync(path, 'utf-8');
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    // Only a file that is not there means "not enrolled".
    if (code === 'ENOENT' || code === 'ENOTDIR') return { state: 'none' };
    return { state: 'unreadable', path, reason: code ?? (error instanceof Error ? error.message : String(error)) };
  }
  let parsed: Partial<Enrollment>;
  try {
    const value: unknown = JSON.parse(raw);
    if (!value || typeof value !== 'object') throw new Error('not an object');
    parsed = value as Partial<Enrollment>;
  } catch {
    return { state: 'unreadable', path, reason: 'it is not a JSON object' };
  }
  if (!isString(parsed.serverUrl) || !isString(parsed.machineId) || !isString(parsed.keyRef)) {
    return { state: 'unreadable', path, reason: 'it lacks the server, the machine id or the key reference' };
  }
  return {
    state: 'enrolled',
    enrollment: {
      version: 1,
      serverUrl: parsed.serverUrl,
      organizationId: isString(parsed.organizationId) ? parsed.organizationId : '',
      ...(isString(parsed.organizationName) ? { organizationName: parsed.organizationName } : {}),
      machineId: parsed.machineId,
      keyRef: parsed.keyRef,
      publicKeyFingerprint: isString(parsed.publicKeyFingerprint) ? parsed.publicKeyFingerprint : '',
      enrolledAt: isString(parsed.enrolledAt) ? parsed.enrolledAt : '',
    },
  };
}

/**
 * The stored enrolment, or null. Null does not tell "not enrolled" from "the
 * file cannot be read": a caller that decides which policy governs, or that
 * reports whether the machine is enrolled, uses `readEnrollment()`.
 */
export function loadEnrollment(): Enrollment | null {
  const read = readEnrollment();
  return read.state === 'enrolled' ? read.enrollment : null;
}

/** One sentence for a person: the enrolment file is there and cannot be used. */
export function unreadableEnrollmentMessage(read: { path: string; reason: string }): string {
  return `This machine's enrolment cannot be read: ${read.path} (${read.reason}). Run "opena2a unenroll", then enrol again.`;
}

function writePrivate(path: string, content: string): void {
  mkdirSync(enrollmentDir(), { recursive: true, mode: 0o700 });
  writeFileSync(path, content, { encoding: 'utf-8', mode: 0o600 });
}

/**
 * Keeps the private key in the OS keychain the CLI's login tokens use; where
 * there is none (or the write fails), in a 0600 file under the user home.
 * Returns the reference stored in enrollment.json.
 */
function storePrivateKey(serverUrl: string, privateKey: string): string {
  const keychain = getKeychain();
  if (keychain.isAvailable()) {
    try {
      keychain.setSecret(serverUrl, 'machine-key', privateKey);
      return `keychain:opena2a-cli/${serverUrl}:machine-key`;
    } catch {
      // Locked or refused: the file below is the fallback.
    }
  }
  writePrivate(keyFilePath(), privateKey + '\n');
  return `file:${keyFilePath()}`;
}

function readPrivateKey(enrollment: Enrollment): string | null {
  if (enrollment.keyRef.startsWith('keychain:')) {
    return getKeychain().getSecret(enrollment.serverUrl, 'machine-key');
  }
  try {
    return readFileSync(enrollment.keyRef.slice('file:'.length), 'utf-8').trim() || null;
  } catch {
    return null;
  }
}

function deletePrivateKey(enrollment: Enrollment): void {
  if (enrollment.keyRef.startsWith('keychain:')) {
    try {
      getKeychain().deleteSecret(enrollment.serverUrl, 'machine-key');
    } catch {
      // Already gone.
    }
  }
}

/** The last policy fetched for this enrolment, or null. One that no longer matches its hash is not used. */
export function loadCachedPolicy(enrollment: Enrollment): CachedPolicy | null {
  try {
    const parsed = JSON.parse(readFileSync(policyCachePath(), 'utf-8')) as Partial<CachedPolicy>;
    if (!isString(parsed.body) || !isString(parsed.sha256) || !isString(parsed.fetchedAt)) return null;
    if (parsed.serverUrl !== enrollment.serverUrl || parsed.machineId !== enrollment.machineId) return null;
    if (sha256Hex(parsed.body) !== parsed.sha256) return null;
    return {
      serverUrl: enrollment.serverUrl,
      machineId: enrollment.machineId,
      version: isString(parsed.version) ? parsed.version : '',
      sha256: parsed.sha256,
      body: parsed.body,
      fetchedAt: parsed.fetchedAt,
    };
  } catch {
    return null;
  }
}

/** Removes the enrolment, the cached policy and the private key from this machine. */
export function removeLocalEnrollment(enrollment: Enrollment | null): void {
  if (enrollment) deletePrivateKey(enrollment);
  rmSync(enrollmentDir(), { recursive: true, force: true });
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

export function sha256Hex(text: string): string {
  return createHash('sha256').update(text, 'utf-8').digest('hex');
}

/**
 * An enrolment server must be reached over HTTPS; plain HTTP is accepted for
 * a loopback address only, since the enrolment token travels in the request.
 */
export function assertEnrollmentTransport(serverUrl: string): void {
  let url: URL;
  try {
    url = new URL(serverUrl);
  } catch {
    throw new EnrollmentError('invalid_server', `"${serverUrl}" is not a URL.`);
  }
  if (url.protocol === 'https:') return;
  const loopback = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
  if (url.protocol === 'http:' && loopback) return;
  throw new EnrollmentError(
    'insecure_server',
    `Refusing to enrol over ${url.protocol}//: use an https:// URL (plain http is accepted for localhost only).`,
  );
}

async function request(url: string, init: RequestInit): Promise<Response> {
  return fetch(url, {
    ...init,
    // A redirect would carry the token or the signature to another host.
    redirect: 'error',
    signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
  });
}

async function readJson(response: Response): Promise<Record<string, unknown>> {
  try {
    const parsed: unknown = JSON.parse(await response.text());
    return parsed && typeof parsed === 'object' ? (parsed as Record<string, unknown>) : {};
  } catch {
    return {};
  }
}

/** The server's words, cut to one printable line: they are shown to the user. */
function printable(value: unknown, fallback: string): string {
  if (typeof value !== 'string') return fallback;
  const clean = value.replace(/[\x00-\x1f\x7f-\x9f]+/g, ' ').trim().slice(0, 300);
  return clean || fallback;
}

function reasonOf(error: unknown): string {
  if (error instanceof Error) {
    const cause = (error as { cause?: { code?: string; message?: string } }).cause;
    if (error.name === 'TimeoutError') return `no answer within ${REQUEST_TIMEOUT_MS / 1000} seconds`;
    return cause?.code ?? cause?.message ?? error.message;
  }
  return String(error);
}

/**
 * The headers that prove a request comes from the enrolled machine: its id,
 * the time, and an Ed25519 signature by the machine key over
 * "<METHOD>\n<path>\n<time>".
 */
function signedHeaders(enrollment: Enrollment, method: string, path: string): Record<string, string> {
  const stored = readPrivateKey(enrollment);
  if (!stored) {
    throw new EnrollmentError('key_missing', `The machine key (${enrollment.keyRef.split(':')[0]}) is missing. Run "opena2a unenroll", then enrol again.`);
  }
  const key = createPrivateKey({ key: Buffer.from(stored, 'base64'), format: 'der', type: 'pkcs8' });
  const timestamp = new Date().toISOString();
  const signature = signBytes(null, Buffer.from(`${method}\n${path}\n${timestamp}`, 'utf-8'), key).toString('base64');
  return {
    'X-OpenA2A-Machine-Id': enrollment.machineId,
    'X-OpenA2A-Timestamp': timestamp,
    'X-OpenA2A-Signature': signature,
  };
}

export interface EnrollInput {
  serverUrl: string;
  token: string;
  /** The label the server shows for this machine; the host name when not given. */
  name?: string;
  cliVersion: string;
}

/**
 * Makes a key pair, registers the public key with the server and stores the
 * enrolment. The token is sent once, in the Authorization header, and is not
 * stored.
 */
export async function enrollMachine(input: EnrollInput): Promise<Enrollment> {
  assertEnrollmentTransport(input.serverUrl);
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const publicDer = publicKey.export({ format: 'der', type: 'spki' });
  const body: EnrollRequestBody = {
    publicKey: publicDer.toString('base64'),
    keyAlgorithm: 'ed25519',
    name: (input.name ?? hostname()).slice(0, 255),
    platform: process.platform,
    arch: process.arch,
    cliVersion: input.cliVersion,
  };

  let response: Response;
  try {
    response = await request(`${input.serverUrl}/api/v1/machines/enroll`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${input.token}` },
      body: JSON.stringify(body),
    });
  } catch (error) {
    throw new EnrollmentError('server_unreachable', `Cannot reach ${input.serverUrl} (${reasonOf(error)}).`);
  }
  const answer = await readJson(response);
  if (!response.ok) {
    const said = printable(answer.reason ?? answer.message ?? answer.error, `HTTP ${response.status}`);
    throw new EnrollmentError('enrollment_refused', `${input.serverUrl} refused the enrolment: ${said}`);
  }
  if (!isString(answer.machineId) || !isString(answer.organizationId)) {
    throw new EnrollmentError('bad_answer', `${input.serverUrl} answered without a machine id and an organization id.`);
  }

  const enrollment: Enrollment = {
    version: 1,
    serverUrl: input.serverUrl,
    organizationId: printable(answer.organizationId, ''),
    ...(isString(answer.organizationName) ? { organizationName: printable(answer.organizationName, '') } : {}),
    machineId: printable(answer.machineId, ''),
    keyRef: '',
    publicKeyFingerprint: createHash('sha256').update(publicDer).digest('hex'),
    enrolledAt: new Date().toISOString(),
  };
  // A cached policy from an earlier enrolment does not belong to this one.
  rmSync(policyCachePath(), { force: true });
  enrollment.keyRef = storePrivateKey(
    input.serverUrl,
    privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64'),
  );
  writePrivate(enrollmentPath(), JSON.stringify(enrollment, null, 2) + '\n');
  return enrollment;
}

/** Tells the server this machine is leaving. Returns why it could not, or null when it was told. */
export async function notifyUnenroll(enrollment: Enrollment): Promise<string | null> {
  const path = `/api/v1/machines/${encodeURIComponent(enrollment.machineId)}`;
  try {
    const response = await request(`${enrollment.serverUrl}${path}`, {
      method: 'DELETE',
      headers: signedHeaders(enrollment, 'DELETE', path),
    });
    // 404 and 410: the server no longer lists the machine, which is the wanted end state.
    if (response.ok || response.status === 404 || response.status === 410) return null;
    const answer = await readJson(response);
    return printable(answer.reason ?? answer.message ?? answer.error, `HTTP ${response.status}`);
  } catch (error) {
    return reasonOf(error);
  }
}

type FetchOutcome =
  | { kind: 'policy'; cached: CachedPolicy; policy: ProjectConfig }
  | { kind: 'no-policy' }
  | { kind: 'standing'; standing: 'suspended' | 'removed'; reason: string }
  | { kind: 'refused'; reason: string }
  | { kind: 'unreachable'; reason: string };

function parsePolicyBody(body: string): ProjectConfig | null {
  try {
    return projectConfigSchema.parse(JSON.parse(body));
  } catch {
    return null;
  }
}

/**
 * One policy read. The server answers 200 with
 * `{ version, sha256, body }`, where `body` is the policy document as a JSON
 * string and `sha256` is the hex SHA-256 of that string's UTF-8 bytes.
 */
async function fetchPolicy(enrollment: Enrollment): Promise<FetchOutcome> {
  const path = `/api/v1/machines/${encodeURIComponent(enrollment.machineId)}/policy`;
  let response: Response;
  try {
    response = await request(`${enrollment.serverUrl}${path}`, {
      method: 'GET',
      headers: { Accept: 'application/json', ...signedHeaders(enrollment, 'GET', path) },
    });
  } catch (error) {
    if (error instanceof EnrollmentError) return { kind: 'refused', reason: error.message };
    return { kind: 'unreachable', reason: `cannot reach ${enrollment.serverUrl} (${reasonOf(error)})` };
  }

  if (response.status === 204) return { kind: 'no-policy' };
  const answer = await readJson(response);
  if (!response.ok) {
    const error = typeof answer.error === 'string' ? answer.error : '';
    if (error === 'machine_suspended' || error === 'machine_removed' || response.status === 410) {
      return {
        kind: 'standing',
        standing: error === 'machine_suspended' ? 'suspended' : 'removed',
        reason: printable(answer.reason, 'the server gave no reason'),
      };
    }
    const said = printable(answer.message ?? answer.error, '');
    return { kind: 'unreachable', reason: `${enrollment.serverUrl} answered HTTP ${response.status}${said ? ` (${said})` : ''}` };
  }

  const stated = typeof answer.sha256 === 'string' ? answer.sha256.toLowerCase().replace(/^sha256:/, '') : '';
  if (typeof answer.body !== 'string' || !/^[0-9a-f]{64}$/.test(stated)) {
    return { kind: 'refused', reason: 'the answer carries no policy body with a SHA-256' };
  }
  const actual = sha256Hex(answer.body);
  if (actual !== stated) {
    return {
      kind: 'refused',
      reason: `its body hashes to sha256:${actual} but the server stated sha256:${stated}`,
    };
  }
  const policy = parsePolicyBody(answer.body);
  if (!policy) return { kind: 'refused', reason: 'its body is not a valid policy document' };

  const cached: CachedPolicy = {
    serverUrl: enrollment.serverUrl,
    machineId: enrollment.machineId,
    version: printable(typeof answer.version === 'number' ? String(answer.version) : answer.version, ''),
    sha256: actual,
    body: answer.body,
    fetchedAt: new Date().toISOString(),
  };
  return { kind: 'policy', cached, policy };
}

// ---------------------------------------------------------------------------
// The precedence rule
// ---------------------------------------------------------------------------

export type PolicySource = 'server' | 'server-cache' | 'repository' | 'none';

export interface ResolvedPolicy {
  source: PolicySource;
  /** The governing policy; null when the tool's built-in defaults apply. */
  policy: ProjectConfig | null;
  /** SHA-256 of the governing document, hex: the server's body, or the policy as parsed from the repository file. */
  sha256: string | null;
  enrolled: boolean;
  serverUrl?: string;
  organization?: string;
  machineId?: string;
  /** Server policy version, when the source is the server or its cached copy. */
  version?: string;
  /** When the governing server policy was last read from the server. */
  fetchedAt?: string;
  /** Age of the cached copy in milliseconds, when the source is `server-cache`. */
  ageMs?: number;
  /** Why the server's answer of this run was not used, when it was not. */
  serverNote?: string;
  /** Set when the enrolment file is there and cannot be read: the server could not be asked at all. */
  enrollmentNote?: string;
  /** Set when the server says this machine is suspended or removed. */
  standing?: { state: 'suspended' | 'removed'; reason: string };
  /**
   * Set when an enrolled machine runs without a policy its server vouches
   * for now or vouched for earlier with the machine in good standing: the
   * machine is suspended or removed, the server gave no usable answer and
   * nothing was fetched before, or the enrolment file cannot be read. A
   * caller in CI mode stops on it.
   */
  problem?: string;
}

function repositoryPolicy(directory: string): Pick<ResolvedPolicy, 'source' | 'policy' | 'sha256'> {
  const policy = loadProjectConfig(directory);
  if (!policy) return { source: 'none', policy: null, sha256: null };
  return { source: 'repository', policy, sha256: sha256Hex(JSON.stringify(policy)) };
}

export interface ResolvePolicyOptions {
  /** The directory whose repository policy file is second in line. Defaults to the working directory. */
  directory?: string;
  /** For tests: the time used to state a cached policy's age. */
  now?: () => number;
}

/** Applies the precedence rule at the top of this file. Never throws. */
export async function resolvePolicy(options: ResolvePolicyOptions = {}): Promise<ResolvedPolicy> {
  const directory = options.directory ?? process.cwd();
  const read = readEnrollment();
  if (read.state === 'none') return { ...repositoryPolicy(directory), enrolled: false };
  if (read.state === 'unreadable') {
    // An enrolled machine whose enrolment cannot be read: the server cannot
    // be asked, and the cached policy cannot be matched to an enrolment. The
    // repository file is named as the source, with the problem beside it.
    return {
      ...repositoryPolicy(directory),
      enrolled: true,
      enrollmentNote: `${read.path} cannot be read (${read.reason})`,
      problem: unreadableEnrollmentMessage(read),
    };
  }
  const enrollment = read.enrollment;

  const base = {
    enrolled: true,
    serverUrl: enrollment.serverUrl,
    organization: enrollment.organizationName ?? enrollment.organizationId,
    machineId: enrollment.machineId,
  };
  let outcome: FetchOutcome;
  try {
    outcome = await fetchPolicy(enrollment);
  } catch (error) {
    outcome = { kind: 'refused', reason: reasonOf(error) };
  }

  if (outcome.kind === 'policy') {
    try {
      writePrivate(policyCachePath(), JSON.stringify(outcome.cached, null, 2) + '\n');
    } catch {
      // The policy still governs this run; only the offline copy is missing.
    }
    return {
      ...base,
      source: 'server',
      policy: outcome.policy,
      sha256: outcome.cached.sha256,
      version: outcome.cached.version,
      fetchedAt: outcome.cached.fetchedAt,
    };
  }
  if (outcome.kind === 'no-policy') {
    return { ...base, ...repositoryPolicy(directory), serverNote: 'the organization has set no policy' };
  }

  const serverNote =
    outcome.kind === 'standing'
      ? `the server says this machine is ${outcome.standing}: ${outcome.reason}`
      : outcome.kind === 'refused'
        ? `the policy the server sent was refused: ${outcome.reason}`
        : outcome.reason;
  const standing = outcome.kind === 'standing' ? { state: outcome.standing, reason: outcome.reason } : undefined;
  const standingProblem = standing
    ? sentence(`This machine is ${standing.state} at ${enrollment.serverUrl}: ${standing.reason}`)
    : undefined;

  const cached = loadCachedPolicy(enrollment);
  const cachedPolicy = cached ? parsePolicyBody(cached.body) : null;
  if (cached && cachedPolicy) {
    const now = options.now?.() ?? Date.now();
    return {
      ...base,
      source: 'server-cache',
      policy: cachedPolicy,
      sha256: cached.sha256,
      version: cached.version,
      fetchedAt: cached.fetchedAt,
      ageMs: Math.max(0, now - new Date(cached.fetchedAt).getTime()),
      serverNote,
      ...(standing ? { standing, problem: standingProblem } : {}),
    };
  }
  return {
    ...base,
    ...repositoryPolicy(directory),
    serverNote,
    ...(standing ? { standing } : {}),
    problem: standingProblem ?? sentence(`No policy from ${enrollment.serverUrl} is available, and none was fetched earlier: ${serverNote}`),
  };
}

/** Ends a line with a full stop unless it already ends a sentence. */
function sentence(text: string): string {
  return /[.!?]$/.test(text) ? text : `${text}.`;
}

/** "3 minutes", "2 hours", "5 days": the age of a cached policy, rounded down. */
export function formatAge(ms: number): string {
  const units: Array<[number, string]> = [
    [86_400_000, 'day'],
    [3_600_000, 'hour'],
    [60_000, 'minute'],
    [1000, 'second'],
  ];
  for (const [size, name] of units) {
    const count = Math.floor(ms / size);
    if (count >= 1) return `${count} ${name}${count === 1 ? '' : 's'}`;
  }
  return 'less than a second';
}

/**
 * The lines a tool prints before its own output. The first names the source
 * that governs the run and its hash; the rest say what the server answered
 * when its answer was not used.
 */
export function describePolicy(resolved: ResolvedPolicy): string[] {
  const hash = resolved.sha256 ? `sha256:${resolved.sha256}` : '';
  const version = resolved.version ? `version ${resolved.version}, ` : '';
  const lines: string[] = [];
  switch (resolved.source) {
    case 'server':
      lines.push(`Policy: server ${resolved.serverUrl}, ${version}${hash}`);
      break;
    case 'server-cache':
      lines.push(
        `Policy: last policy fetched from ${resolved.serverUrl}, read ${formatAge(resolved.ageMs ?? 0)} ago (${resolved.fetchedAt}), ${version}${hash}`,
      );
      break;
    case 'repository':
      lines.push(`Policy: repository file, ${hash}`);
      break;
    default:
      lines.push('Policy: none (no server policy and no repository file; built-in defaults)');
  }
  if (resolved.serverNote) {
    lines.push(sentence(`  Server answer: ${resolved.serverNote}`));
  }
  if (resolved.enrollmentNote) {
    lines.push(sentence(`  Enrolment: ${resolved.enrollmentNote}`));
  }
  if (resolved.problem && resolved.source !== 'server-cache' && !resolved.standing) {
    lines.push(`  This run is not governed by the organization's policy.`);
  }
  return lines;
}
