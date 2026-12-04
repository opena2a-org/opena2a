/**
 * Witness of a running ARP monitor, and the age of the last ARP event.
 *
 * An events file only says that a monitor ran at some point; it stays on disk
 * after the monitor stops. `opena2a runtime start` therefore writes a witness
 * file (.opena2a/arp/monitor.pid) naming its pid and host once monitoring has
 * started, touches it while it runs, and removes it when it stops. Status
 * says "monitoring" only when that file names a process on this host that is
 * still alive and the file was touched recently, so a witness left behind by
 * a killed monitor (whose pid the system may since have reused) is not
 * mistaken for a live one.
 */

import { hostname } from 'node:os';
import { join } from 'node:path';
import {
  closeSync,
  fstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  readSync,
  renameSync,
  rmSync,
  statSync,
  utimesSync,
  writeFileSync,
} from 'node:fs';

/** Directory ARP writes into, relative to the project. */
export function arpDir(projectDir: string): string {
  return join(projectDir, '.opena2a', 'arp');
}

/** The ARP events file of a project. */
export function arpEventsPath(projectDir: string): string {
  return join(arpDir(projectDir), 'events.jsonl');
}

/** The monitor witness file of a project. */
export function arpMonitorPath(projectDir: string): string {
  return join(arpDir(projectDir), 'monitor.pid');
}

/** How often a running monitor touches its witness. */
export const MONITOR_HEARTBEAT_MS = 10_000;

/**
 * A witness not touched for this long is not a live monitor, whatever its
 * pid: the monitor that wrote it stopped touching it, so it is gone or hung.
 */
export const MONITOR_STALE_MS = 6 * MONITOR_HEARTBEAT_MS;

export interface MonitorWitness {
  pid: number;
  host: string;
  startedAt: number;
}

function processAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    // EPERM means the process exists but belongs to another user.
    return (err as NodeJS.ErrnoException).code === 'EPERM';
  }
}

function readWitness(path: string): MonitorWitness | null {
  try {
    const parsed: unknown = JSON.parse(readFileSync(path, 'utf-8'));
    if (parsed === null || typeof parsed !== 'object') return null;
    const w = parsed as Partial<MonitorWitness>;
    if (typeof w.pid !== 'number' || typeof w.host !== 'string') return null;
    return { pid: w.pid, host: w.host, startedAt: typeof w.startedAt === 'number' ? w.startedAt : 0 };
  } catch {
    return null;
  }
}

/**
 * The witness of a monitor running for `projectDir` now, or null: the file
 * names this host and a live process, and was touched within
 * MONITOR_STALE_MS.
 */
export function liveMonitor(projectDir: string, now: number = Date.now()): MonitorWitness | null {
  const path = arpMonitorPath(projectDir);
  let mtimeMs: number;
  try {
    const st = statSync(path);
    if (!st.isFile()) return null;
    mtimeMs = st.mtimeMs;
  } catch {
    return null;
  }
  if (now - mtimeMs > MONITOR_STALE_MS) return null;
  const witness = readWitness(path);
  if (witness === null) return null;
  if (witness.host !== hostname()) return null;
  if (!processAlive(witness.pid)) return null;
  return witness;
}

/**
 * Record this process as the running monitor for `projectDir`, and keep the
 * record fresh. Returns the function that removes it, which removes the file
 * only while it still names this process, so it never deletes the witness of
 * a monitor started after this one.
 */
export function writeMonitorWitness(projectDir: string): () => void {
  const dir = arpDir(projectDir);
  const path = arpMonitorPath(projectDir);
  const self: MonitorWitness = { pid: process.pid, host: hostname(), startedAt: Date.now() };
  mkdirSync(dir, { recursive: true });
  // Write a temporary file and rename it over the witness, so a reader never
  // sees a half-written record and a symlink at the path is replaced, not
  // followed.
  const tmp = `${path}.${process.pid}.tmp`;
  writeFileSync(tmp, JSON.stringify(self) + '\n', { mode: 0o600 });
  renameSync(tmp, path);

  const ours = (): boolean => {
    const w = readWitness(path);
    return w !== null && w.pid === self.pid && w.host === self.host;
  };

  const timer = setInterval(() => {
    if (!ours()) return;
    try {
      const t = new Date();
      utimesSync(path, t, t);
    } catch { /* removed meanwhile */ }
  }, MONITOR_HEARTBEAT_MS);
  timer.unref();

  let released = false;
  const release = (): void => {
    if (released) return;
    released = true;
    clearInterval(timer);
    process.removeListener('exit', release);
    if (ours()) rmSync(path, { force: true });
  };
  process.on('exit', release);
  return release;
}

/** How many bytes of the events file's end are read to find the last event. */
const TAIL_BYTES = 64 * 1024;

/**
 * When the last event in an ARP events file happened, in ms since the epoch,
 * or null when the file cannot be read. Taken from the last event's
 * `timestamp`; the file's modification time when that is missing, does not
 * parse, or lies in the future.
 */
export function lastEventTime(eventsPath: string, now: number = Date.now()): number | null {
  let fd: number;
  try {
    fd = openSync(eventsPath, 'r');
  } catch {
    return null;
  }
  try {
    const st = fstatSync(fd);
    const length = Math.min(st.size, TAIL_BYTES);
    const buf = Buffer.alloc(length);
    readSync(fd, buf, 0, length, st.size - length);
    const lines = buf.toString('utf-8').split('\n').map(l => l.trim()).filter(l => l.length > 0);
    const last = lines[lines.length - 1];
    if (last !== undefined) {
      try {
        const event: unknown = JSON.parse(last);
        const ts = event !== null && typeof event === 'object'
          ? (event as { timestamp?: unknown }).timestamp
          : undefined;
        const t = typeof ts === 'string' || typeof ts === 'number' ? new Date(ts).getTime() : NaN;
        if (Number.isFinite(t) && t <= now) return t;
      } catch { /* fall back to mtime */ }
    }
    return st.mtimeMs;
  } catch {
    return null;
  } finally {
    closeSync(fd);
  }
}

/** A duration as its largest whole unit: `45s`, `12m`, `5h`, `3d`. */
export function formatAge(ms: number): string {
  const s = Math.max(0, Math.floor(ms / 1000));
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h`;
  return `${Math.floor(h / 24)}d`;
}
