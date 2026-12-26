import * as fs from 'fs';
import * as path from 'path';
import * as crypto from 'crypto';
import { StringDecoder } from 'string_decoder';
import type { AuditEvent, AuditEventInput, AuditReadOptions } from './types';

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

/** Append an audit event to the JSON-lines log */
export function logEvent(dataDir: string, event: AuditEventInput): AuditEvent {
  const fullEvent: AuditEvent = {
    timestamp: new Date().toISOString(),
    ...event,
  };

  // Enforce per-field size limits to prevent DoS via oversized fields
  const MAX_FIELD_SIZE = 4096;
  if (fullEvent.plugin.length > MAX_FIELD_SIZE) fullEvent.plugin = fullEvent.plugin.slice(0, MAX_FIELD_SIZE);
  if (fullEvent.action.length > MAX_FIELD_SIZE) fullEvent.action = fullEvent.action.slice(0, MAX_FIELD_SIZE);
  if (fullEvent.target.length > MAX_FIELD_SIZE) fullEvent.target = fullEvent.target.slice(0, MAX_FIELD_SIZE);

  // Enforce per-event size limit (1MB) to prevent DoS via oversized metadata
  const MAX_EVENT_SIZE = 1024 * 1024;
  let serialized = JSON.stringify(fullEvent);
  if (serialized.length > MAX_EVENT_SIZE) {
    fullEvent.metadata = { _truncated: true, _reason: 'Event exceeded 1MB size limit' };
    serialized = JSON.stringify(fullEvent);
  }

  // The log records what agents did, so it is the owner's alone: the
  // directory is created 0o700 and the file 0o600, by the calls that create
  // them, whatever the mode of the directory above. A directory or log left
  // looser by an earlier version is tightened to the same modes on every write.
  fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  tightenMode(dataDir, 0o700);
  const filePath = path.join(dataDir, AUDIT_FILE);

  // Rotate if audit log exceeds 50MB, keep last 5 rotated logs
  const MAX_AUDIT_SIZE = 50 * 1024 * 1024;
  const MAX_ROTATED_LOGS = 5;
  try {
    const stat = fs.statSync(filePath);
    if (stat.size > MAX_AUDIT_SIZE) {
      const suffix = `${Date.now()}.${process.pid}.${crypto.randomBytes(4).toString('hex')}`;
      const rotatedPath = `${filePath}.${suffix}`;
      try {
        fs.renameSync(filePath, rotatedPath);
      } catch {
        // Another process may have already rotated — safe to continue
      }

      // Clean up old rotated logs beyond the retention limit
      try {
        const dir = path.dirname(filePath);
        const base = path.basename(filePath);
        const rotated = fs.readdirSync(dir)
          .filter((f: string) => f.startsWith(base + '.') && f !== base)
          .sort()
          .reverse();
        for (const old of rotated.slice(MAX_ROTATED_LOGS)) {
          try {
            fs.unlinkSync(path.join(dir, old));
          } catch {
            // Individual file deletion is best-effort
          }
        }
      } catch {
        // Cleanup is best-effort
      }
    }
  } catch {
    // File doesn't exist yet — will be created by appendFileSync
  }

  appendOwnerOnly(filePath, serialized + '\n');

  return fullEvent;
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
