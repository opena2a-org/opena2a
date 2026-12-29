import * as fs from 'fs';
import * as path from 'path';
import * as crypto from 'crypto';
import { StringDecoder } from 'string_decoder';
import type {
  AuditEvent,
  AuditEventInput,
  AuditReadOptions,
  AuditVerifyFailure,
  AuditVerifyResult,
} from './types';
import { sign as signBytes, verify as verifyBytes } from './crypto';
import { getSecretKey, readIdentity } from './identity';

const AUDIT_FILE = 'audit.jsonl';

/** Set `p` to `mode`; best-effort, since some platforms (Windows) do not support it. */
function tightenMode(p: string, mode: number): void {
  try {
    fs.chmodSync(p, mode);
  } catch {
    // chmod is unsupported or not permitted here; the creating modes still apply
  }
}

/** Append `data` to `filePath`, created 0o600 and tightened to 0o600 if it already existed looser. */
function appendOwnerOnly(filePath: string, data: string): void {
  const fd = fs.openSync(filePath, 'a', 0o600);
  try {
    try {
      fs.fchmodSync(fd, 0o600);
    } catch {
      // chmod is unsupported or not permitted here; the creating mode still applies
    }
    fs.writeFileSync(fd, data, 'utf-8');
  } finally {
    fs.closeSync(fd);
  }
}

/** Whether `err` says that the file or directory is not there. */
function isMissing(err: unknown): boolean {
  return (err as NodeJS.ErrnoException | null)?.code === 'ENOENT';
}

/** The error for something on disk that is there and cannot be read; it keeps the `code` of `err`. */
function unreadable(what: string, err: unknown): NodeJS.ErrnoException {
  const cause = err as NodeJS.ErrnoException | null;
  const error: NodeJS.ErrnoException = new Error(`${what} cannot be read: ${cause?.message ?? String(err)}`);
  if (cause?.code) error.code = cause.code;
  return error;
}

/**
 * Open `filePath` to read it. Returns null only when the file is not there.
 * Every other failure throws, so that no caller takes a file it could not
 * open for one that does not exist: the writer would start the chain again
 * in the middle of a log, and the check would pass over lines it never read.
 */
function openToRead(filePath: string): number | null {
  try {
    return fs.openSync(filePath, 'r');
  } catch (err) {
    if (isMissing(err)) return null;
    throw unreadable(`${path.basename(filePath)} in ${path.dirname(filePath)}`, err);
  }
}

/** `prevHash` of the first line of a log that has no line before it. */
const CHAIN_START = '0'.repeat(64);

/** Every lock file is named `audit.lock.<process id>.<random>`; no name is used twice. */
const LOCK_PREFIX = 'audit.lock';
/** A lock file older than this was left by a writer that stopped before removing it. */
const LOCK_STALE_MS = 10_000;
/** How long a writer waits for the lock before it gives up. */
const LOCK_WAIT_MS = 30_000;
/** `code` of the error of a writer that gave up waiting for the lock. */
const LOCK_HELD = 'EAUDITLOCKHELD';
/**
 * The errors after which verifyAuditLog reads the log without the lock: the
 * directory takes no lock file (it is read-only), or the wait for the lock
 * ran out. The result then says so in `notes`.
 */
const READ_WITHOUT_LOCK = new Set(['EACCES', 'EPERM', 'EROFS', LOCK_HELD]);

function sha256Hex(bytes: Uint8Array): string {
  return crypto.createHash('sha256').update(bytes).digest('hex');
}

/** Block this thread for `ms` milliseconds. */
function sleepMs(ms: number): void {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

/** The names of the lock files now in `dataDir`. */
function lockFileNames(dataDir: string): string[] {
  return fs.readdirSync(dataDir).filter((name) => name === LOCK_PREFIX || name.startsWith(`${LOCK_PREFIX}.`));
}

/** Remove one lock file; a file that is gone or cannot be removed is left as it is. */
function removeLockFile(dataDir: string, name: string): void {
  try {
    fs.unlinkSync(path.join(dataDir, name));
  } catch {
    // Already gone, or not removable here. One that stays is passed over by
    // later writers once it is older than LOCK_STALE_MS.
  }
}

/**
 * Try once to take the audit lock of `dataDir`. Returns the function that
 * releases it, or null when another writer holds it or is taking it.
 *
 * A writer holds the lock when three steps succeed in this order:
 *
 *   1. it lists the lock files, and each one is older than LOCK_STALE_MS,
 *      so each was left by a writer that stopped;
 *   2. it creates a lock file of its own, under a name no other file has;
 *   3. it lists the lock files again and finds its own and, besides it,
 *      only files it saw in step 1.
 *
 * Two writers cannot both pass step 3. Of two that hold the lock, one did
 * its second listing later, while the other's file was already there. That
 * file is in its second listing, so it must have been in its first, where
 * the file of a writer at work is not old enough to pass step 1.
 *
 * No step removes a file that may belong to another writer at work. A writer
 * removes its own file, by a name only it uses, and, once it holds the lock,
 * the old files of step 1. So no order of steps among writers that find the
 * same old lock file lets one of them remove the lock of another.
 *
 * This rests on one rule: a writer is done within LOCK_STALE_MS of creating
 * its lock file. logEvent and verifyAuditLog hold the lock for one short
 * read and write.
 */
function tryAuditLock(dataDir: string): (() => void) | null {
  // Step 1
  const old = new Set<string>();
  for (const name of lockFileNames(dataDir)) {
    let mtimeMs: number;
    try {
      mtimeMs = fs.statSync(path.join(dataDir, name)).mtimeMs;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') continue; // removed since the listing
      throw err;
    }
    if (Date.now() - mtimeMs <= LOCK_STALE_MS) return null;
    old.add(name);
  }

  // Step 2
  const mine = `${LOCK_PREFIX}.${process.pid}.${crypto.randomBytes(8).toString('hex')}`;
  fs.closeSync(fs.openSync(path.join(dataDir, mine), 'wx', 0o600));

  // Step 3
  let names: string[];
  try {
    names = lockFileNames(dataDir);
  } catch (err) {
    removeLockFile(dataDir, mine);
    throw err;
  }
  if (!names.includes(mine) || names.some((name) => name !== mine && !old.has(name))) {
    removeLockFile(dataDir, mine);
    return null;
  }

  for (const name of old) removeLockFile(dataDir, name);
  return () => removeLockFile(dataDir, mine);
}

/**
 * Take the audit lock of `dataDir` and return the function that releases it.
 *
 * One writer holds the lock at a time, across processes; see tryAuditLock.
 * A writer that does not get the lock within LOCK_WAIT_MS gives up with an
 * error whose `code` is LOCK_HELD. Every try that fails comes to that check
 * before the next one, and an error from the file system (a directory that
 * cannot hold a lock file, for example) ends the wait at once and is thrown
 * as it is.
 */
function acquireAuditLock(dataDir: string): () => void {
  const deadline = Date.now() + LOCK_WAIT_MS;
  for (let tries = 1; ; tries++) {
    const release = tryAuditLock(dataDir);
    if (release) return release;

    if (Date.now() > deadline) {
      const error: NodeJS.ErrnoException = new Error(
        `Could not lock the audit log in ${dataDir}: another writer holds the lock`,
      );
      error.code = LOCK_HELD;
      throw error;
    }
    // Wait a random time that grows with the tries, so that writers that
    // came at the same moment do not keep meeting.
    sleepMs(1 + Math.floor(Math.random() * Math.min(32, 4 * tries)));
  }
}

/** The bytes of the last non-empty line of `filePath`, or null when it has none. */
function readLastLine(filePath: string): Buffer | null {
  const fd = openToRead(filePath);
  if (fd === null) return null;
  try {
    const CHUNK = 64 * 1024;
    let pos = fs.fstatSync(fd).size;
    let tail: Buffer = Buffer.alloc(0);
    while (pos > 0) {
      const size = Math.min(CHUNK, pos);
      pos -= size;
      const chunk = Buffer.alloc(size);
      fs.readSync(fd, chunk, 0, size, pos);
      tail = Buffer.concat([chunk, tail]);

      // Drop the newlines after the last line, then look for the one before it
      let end = tail.length;
      while (end > 0 && tail[end - 1] === 0x0a) end--;
      if (end === 0) {
        tail = Buffer.alloc(0);
        continue;
      }
      const lineStart = tail.lastIndexOf(0x0a, end - 1);
      if (lineStart !== -1) return tail.subarray(lineStart + 1, end);
      if (pos === 0) return tail.subarray(0, end);
    }
    return null;
  } finally {
    fs.closeSync(fd);
  }
}

/** Rotated logs in `dataDir`, oldest first. Their names carry the time of rotation. */
function rotatedLogs(dataDir: string): string[] {
  let names: string[];
  try {
    names = fs.readdirSync(dataDir);
  } catch (err) {
    if (isMissing(err)) return [];
    throw unreadable(`The audit log directory ${dataDir}`, err);
  }
  return names.filter((f) => /^audit\.jsonl\.\d+\./.test(f)).sort();
}

/** `seq` and hash to continue the chain from, given the bytes of the line before. */
function chainAfter(previous: Buffer | null): { seq: number; prevHash: string } {
  if (!previous) return { seq: 1, prevHash: CHAIN_START };
  let seq = 1;
  try {
    const parsed = JSON.parse(previous.toString('utf-8')) as { seq?: unknown };
    if (typeof parsed.seq === 'number' && Number.isSafeInteger(parsed.seq) && parsed.seq > 0) {
      seq = parsed.seq + 1;
    }
  } catch {
    // The line before is not JSON; it is still hashed, and the count starts again
  }
  return { seq, prevHash: sha256Hex(previous) };
}

/** Whether `filePath` has content that does not end with a line end. */
function endsWithoutNewline(filePath: string): boolean {
  const fd = openToRead(filePath);
  if (fd === null) return false;
  try {
    const size = fs.fstatSync(fd).size;
    if (size === 0) return false;
    const last = Buffer.alloc(1);
    fs.readSync(fd, last, 0, 1, size - 1);
    return last[0] !== 0x0a;
  } finally {
    fs.closeSync(fd);
  }
}

/**
 * Append an audit event to the JSON-lines log.
 *
 * Each line is linked to the one before it: `seq` counts the lines, and
 * `prevHash` is the SHA-256 of the bytes of the previous line. When the
 * directory holds the agent's identity, the line also carries `sig`, the
 * agent's Ed25519 signature over the line without `sig`. Reading the last
 * line and appending the new one happen under one lock, so two processes
 * that write to the same log keep one chain.
 *
 * A log that is there and cannot be read throws, and no line is added: the
 * new line would not be linked to the last one.
 */
export function logEvent(dataDir: string, event: AuditEventInput): AuditEvent {
  const fullEvent: AuditEvent = {
    timestamp: new Date().toISOString(),
    ...event,
  };
  // The chain fields are set here, never taken from the caller
  delete fullEvent.seq;
  delete fullEvent.prevHash;
  delete fullEvent.sig;

  // Enforce per-field size limits to prevent DoS via oversized fields
  const MAX_FIELD_SIZE = 4096;
  if (fullEvent.plugin.length > MAX_FIELD_SIZE) fullEvent.plugin = fullEvent.plugin.slice(0, MAX_FIELD_SIZE);
  if (fullEvent.action.length > MAX_FIELD_SIZE) fullEvent.action = fullEvent.action.slice(0, MAX_FIELD_SIZE);
  if (fullEvent.target.length > MAX_FIELD_SIZE) fullEvent.target = fullEvent.target.slice(0, MAX_FIELD_SIZE);

  // Enforce per-event size limit (1MB) to prevent DoS via oversized metadata
  const MAX_EVENT_SIZE = 1024 * 1024;
  if (JSON.stringify(fullEvent).length > MAX_EVENT_SIZE) {
    fullEvent.metadata = { _truncated: true, _reason: 'Event exceeded 1MB size limit' };
  }

  // The log records what agents did, so it is the owner's alone: the
  // directory is created 0o700 and the file 0o600, by the calls that create
  // them, whatever the mode of the directory above. A directory or log left
  // looser by an earlier version is tightened to the same modes on every write.
  fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  tightenMode(dataDir, 0o700);
  const filePath = path.join(dataDir, AUDIT_FILE);

  const release = acquireAuditLock(dataDir);
  try {
    // The line the new one links to. Read before any rotation, so the first
    // line of a new file carries the hash of the last line of the old one.
    let previous = readLastLine(filePath);
    const needsNewline = endsWithoutNewline(filePath);

    // Rotate if audit log exceeds 50MB, keep last 5 rotated logs
    const MAX_AUDIT_SIZE = 50 * 1024 * 1024;
    const MAX_ROTATED_LOGS = 5;
    let rotated = false;
    try {
      const stat = fs.statSync(filePath);
      if (stat.size > MAX_AUDIT_SIZE) {
        const suffix = `${Date.now()}.${process.pid}.${crypto.randomBytes(4).toString('hex')}`;
        const rotatedPath = `${filePath}.${suffix}`;
        try {
          fs.renameSync(filePath, rotatedPath);
          rotated = true;
        } catch {
          // The log stays where it is and the new line is appended to it
        }

        // Clean up old rotated logs beyond the retention limit
        try {
          const dir = path.dirname(filePath);
          const base = path.basename(filePath);
          const old = fs.readdirSync(dir)
            .filter((f: string) => f.startsWith(base + '.') && f !== base)
            .sort()
            .reverse();
          for (const name of old.slice(MAX_ROTATED_LOGS)) {
            try {
              fs.unlinkSync(path.join(dir, name));
            } catch {
              // Individual file deletion is best-effort
            }
          }
        } catch {
          // Cleanup is best-effort
        }
      }
    } catch {
      // File doesn't exist yet — will be created by the append below
    }

    // An empty or missing log continues from the newest rotated file, if any
    if (!previous) {
      const older = rotatedLogs(dataDir);
      if (older.length > 0) previous = readLastLine(path.join(dataDir, older[older.length - 1]));
    }

    const link = chainAfter(previous);
    fullEvent.seq = link.seq;
    fullEvent.prevHash = link.prevHash;

    // The signature covers the line as written without `sig`; `sig` is then
    // added as the last field of the same line.
    const unsigned = JSON.stringify(fullEvent);
    let line = unsigned;
    const secretKey = getSecretKey(dataDir);
    if (secretKey) {
      try {
        const sig = Buffer.from(signBytes(Buffer.from(unsigned, 'utf-8'), secretKey)).toString('base64');
        line = `${unsigned.slice(0, -1)},"sig":${JSON.stringify(sig)}}`;
        fullEvent.sig = sig;
      } catch {
        // The stored key cannot sign; the line is written chained and unsigned
      }
    }

    appendOwnerOnly(filePath, (needsNewline && !rotated ? '\n' : '') + line + '\n');
  } finally {
    release();
  }

  return fullEvent;
}

/** Where and why a line failed; `seq` is given when the line carries one. */
function failure(file: string, line: number, seq: unknown, reason: string): AuditVerifyFailure {
  const at: AuditVerifyFailure = { file, line, reason };
  if (typeof seq === 'number') at.seq = seq;
  return at;
}

/**
 * Check the chain and the signatures of the audit log in `dataDir`.
 *
 * The rotated files that are still there are read oldest first, then
 * audit.jsonl. Checking stops at the first line that fails, which is returned
 * in `failure` with its file, its position in that file and the `seq` it
 * carries. A line fails when it is not JSON, when its `prevHash` is not the
 * SHA-256 of the line before it, when its `seq` is not one more than the line
 * before it, or when its `sig` is not the agent's signature over the line
 * without `sig`.
 *
 * A chained line without `sig` is accepted only as a line written before the
 * agent had a key: it fails when a signed line comes before it, and, when
 * `dataDir` holds a key, when it is dated after the key was created or one of
 * the two dates cannot be read. Lines accepted this way are counted in
 * `unsigned`.
 *
 * Lines without `seq` and `prevHash` at the start of the log were written
 * before the chain began; they are counted in `beforeChain` and fail only when
 * they follow a chained line. When the oldest file's first chained line refers
 * to a file that is gone, the log is checked from that line on and
 * `predecessorMissing` is true.
 *
 * Only what is not there is passed over: a directory, a log file or an
 * identity file that does not exist. One that is there and cannot be read
 * throws, so no result is given for a log that was not read. When the
 * directory takes no lock file, or the wait for the writers' lock runs out,
 * the log is read without the lock and `notes` says so.
 */
export function verifyAuditLog(dataDir: string): AuditVerifyResult {
  const result: AuditVerifyResult = {
    ok: true,
    lines: 0,
    signed: 0,
    unsigned: 0,
    beforeChain: 0,
    predecessorMissing: false,
    notes: [],
  };
  try {
    fs.statSync(dataDir);
  } catch (err) {
    if (isMissing(err)) return result; // no directory, so no log yet
    throw unreadable(`The audit log directory ${dataDir}`, err);
  }

  // Open every file and note its size under the writers' lock, so no line is
  // half written and no file is renamed between the listing and the open. The
  // files are then read one at a time, each up to the size noted here.
  const files: Array<{ file: string; fd: number; size: number }> = [];
  try {
    let release: (() => void) | null = null;
    try {
      release = acquireAuditLock(dataDir);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException | null)?.code;
      if (code === undefined || !READ_WITHOUT_LOCK.has(code)) throw err;
      result.notes.push(
        `read without the writers' lock (${code}); a write going on at the same time can show as a line that fails or as a file that is gone`,
      );
    }
    try {
      for (const file of [...rotatedLogs(dataDir), AUDIT_FILE]) {
        // null: audit.jsonl does not exist yet, or a rotated file was removed
        // since the listing. A file that is there and cannot be opened throws.
        const fd = openToRead(path.join(dataDir, file));
        if (fd === null) continue;
        files.push({ file, fd, size: 0 });
        try {
          files[files.length - 1].size = fs.fstatSync(fd).size;
        } catch (err) {
          throw unreadable(`${file} in ${dataDir}`, err);
        }
      }
    } finally {
      release?.();
    }

    return verifyFiles(dataDir, files, result);
  } finally {
    for (const { fd } of files) {
      try {
        fs.closeSync(fd);
      } catch {
        // Nothing more to do with this file
      }
    }
  }
}

/** The first `size` bytes of the open file `fd`. */
function readBytes(fd: number, size: number): Buffer {
  const bytes = Buffer.alloc(size);
  let done = 0;
  while (done < size) {
    const read = fs.readSync(fd, bytes, done, size - done, done);
    if (read === 0) break;
    done += read;
  }
  return bytes.subarray(0, done);
}

/** Walk the lines of the open `files` in order; fills in and returns `result`. */
function verifyFiles(
  dataDir: string,
  files: Array<{ file: string; fd: number; size: number }>,
  result: AuditVerifyResult,
): AuditVerifyResult {
  // null only when the directory holds no identity file; one that is there
  // and cannot be read throws, so lines are never checked as if no key existed
  const identity = readIdentity(dataDir);
  const keyCreatedAt = identity && typeof identity.createdAt === 'string' ? Date.parse(identity.createdAt) : NaN;

  let previousHash: string | null = null; // hash of the line before, across files
  let previousSeq: number | null = null; // its seq, when it is a chained line
  let sawChained = false;
  let sawSigned = false;

  const fail = (at: AuditVerifyFailure): AuditVerifyResult => {
    result.ok = false;
    result.failure = at;
    addNotes(result);
    return result;
  };

  for (const { file, fd, size } of files) {
    const bytes = readBytes(fd, size);
    let firstOfFile = true;
    let lineNumber = 0;
    let start = 0;
    while (start < bytes.length) {
      let end = bytes.indexOf(0x0a, start);
      if (end === -1) end = bytes.length;
      const raw = bytes.subarray(start, end);
      start = end + 1;
      lineNumber++;
      if (raw.length === 0) continue;
      result.lines++;

      const text = raw.toString('utf-8');
      let record: Record<string, unknown>;
      try {
        const parsed: unknown = JSON.parse(text);
        if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) throw new Error('not an object');
        record = parsed as Record<string, unknown>;
      } catch {
        return fail(failure(file, lineNumber, undefined, 'the line is not a JSON object'));
      }

      const { seq, prevHash, sig } = record;
      const chained = seq !== undefined || prevHash !== undefined || sig !== undefined;

      if (!chained) {
        if (sawChained) {
          return fail(failure(file, lineNumber, undefined, 'the line has no seq and prevHash, but follows a line that has them'));
        }
        result.beforeChain++;
      } else {
        if (typeof seq !== 'number' || !Number.isSafeInteger(seq) || seq < 1) {
          return fail(failure(file, lineNumber, undefined, 'seq is missing or is not a positive whole number'));
        }
        if (typeof prevHash !== 'string' || !/^[0-9a-f]{64}$/.test(prevHash)) {
          return fail(failure(file, lineNumber, seq, 'prevHash is missing or is not a SHA-256 in hex'));
        }

        if (previousHash === null) {
          // The first line there is to read. It either starts the chain, or
          // continues from a file that is no longer there.
          if (seq !== 1 || prevHash !== CHAIN_START) {
            result.predecessorMissing = true;
            result.notes.push(`${file}: the file before it is gone; checked from its own first line (seq ${seq})`);
          }
        } else {
          if (prevHash !== previousHash) {
            const before = firstOfFile ? 'the last line of the file before it' : 'the line before it';
            return fail(failure(file, lineNumber, seq, `prevHash is not the SHA-256 of ${before}`));
          }
          const expected: number = previousSeq === null ? 1 : previousSeq + 1;
          if (seq !== expected) {
            return fail(failure(file, lineNumber, seq, `seq is ${seq} where ${expected} comes next`));
          }
        }

        if (sig !== undefined) {
          // `sig` is the last field of the line; the bytes before it, closed
          // with "}", are what was signed.
          const match = /^(.*),"sig":"([A-Za-z0-9+/]+={0,2})"\}$/s.exec(text);
          if (typeof sig !== 'string' || !match || match[2] !== sig) {
            return fail(failure(file, lineNumber, seq, 'sig is not the last field of the line, so the signed bytes cannot be told'));
          }
          if (!identity) {
            return fail(failure(file, lineNumber, seq, 'the line is signed, but the directory holds no agent key to check it with'));
          }
          let valid = false;
          try {
            valid = verifyBytes(Buffer.from(`${match[1]}}`, 'utf-8'), Buffer.from(sig, 'base64'), identity.publicKey);
          } catch {
            valid = false;
          }
          if (!valid) {
            return fail(failure(file, lineNumber, seq, 'sig is not the agent key\'s signature over the line'));
          }
          result.signed++;
          sawSigned = true;
        } else {
          if (sawSigned) {
            return fail(failure(file, lineNumber, seq, 'the line has no sig, but follows a signed line'));
          }
          if (identity) {
            // The directory holds a key, so the line passes only when both
            // dates can be read and the line is the older one
            const writtenAt = typeof record.timestamp === 'string' ? Date.parse(record.timestamp) : NaN;
            if (!Number.isFinite(keyCreatedAt) || !Number.isFinite(writtenAt)) {
              return fail(failure(file, lineNumber, seq, 'the line has no sig, and its date or the date the agent key was created cannot be read'));
            }
            if (writtenAt > keyCreatedAt) {
              return fail(failure(file, lineNumber, seq, 'the line has no sig, but is dated after the agent key was created'));
            }
          }
          result.unsigned++;
        }
        sawChained = true;
      }

      previousHash = sha256Hex(raw);
      previousSeq = chained ? (seq as number) : null;
      firstOfFile = false;
    }
  }

  addNotes(result);
  return result;
}

/** Say in words what the counts of `result` mean. */
function addNotes(result: AuditVerifyResult): void {
  if (result.beforeChain > 0) {
    result.notes.push(`${result.beforeChain} line(s) written before the chain began: no seq, prevHash or sig to check`);
  }
  if (result.unsigned > 0) {
    result.notes.push(`${result.unsigned} chained line(s) without sig; no signed line comes before them`);
  }
}

/** Read audit events from the JSON-lines log */
export function readAuditLog(
  dataDir: string,
  options?: AuditReadOptions
): AuditEvent[] {
  const filePath = path.join(dataDir, AUDIT_FILE);
  if (!fs.existsSync(filePath)) {
    return [];
  }

  const raw = fs.readFileSync(filePath, 'utf-8');
  const lines = raw.trim().split('\n').filter(Boolean);

  let events: AuditEvent[] = lines.map((line) => JSON.parse(line) as AuditEvent);

  if (options?.since) {
    const sinceDate = new Date(options.since).getTime();
    events = events.filter((e) => new Date(e.timestamp).getTime() > sinceDate);
  }

  if (options?.limit && options.limit > 0) {
    // Return the most recent N events
    events = events.slice(-options.limit);
  }

  return events;
}

/** Check if the audit log exists and has entries */
export function hasAuditLog(dataDir: string): boolean {
  const filePath = path.join(dataDir, AUDIT_FILE);
  if (!fs.existsSync(filePath)) return false;
  const stat = fs.statSync(filePath);
  return stat.size > 0;
}

/** Whether one line of the log is an identity's `identity_created` event. A line that is not JSON is not. */
function isIdentityCreatedLine(line: string): boolean {
  try {
    const parsed: unknown = JSON.parse(line);
    return typeof parsed === 'object' && parsed !== null && (parsed as { type?: unknown }).type === 'identity_created';
  } catch {
    return false;
  }
}

/**
 * Whether the audit log holds an event other than `identity_created`, the event that
 * createIdentity appends by itself. That one says an identity exists, which the trust score
 * counts under its own factor; the audit-log factor is for a log that records what the agent
 * does. The log is read in pieces and the reading stops at the first such event, which in a
 * log in use is its first or second line.
 */
export function hasLoggedActivity(dataDir: string): boolean {
  let fd: number;
  try {
    fd = fs.openSync(path.join(dataDir, AUDIT_FILE), 'r');
  } catch {
    return false;
  }
  try {
    const decoder = new StringDecoder('utf8');
    const chunk = Buffer.alloc(64 * 1024);
    let pending = '';
    for (;;) {
      const read = fs.readSync(fd, chunk, 0, chunk.length, null);
      if (read === 0) break;
      const lines = (pending + decoder.write(chunk.subarray(0, read))).split('\n');
      pending = lines.pop() ?? '';
      if (lines.some((line) => line.trim() !== '' && !isIdentityCreatedLine(line))) return true;
    }
    pending += decoder.end();
    return pending.trim() !== '' && !isIdentityCreatedLine(pending);
  } catch {
    return false;
  } finally {
    fs.closeSync(fd);
  }
}
