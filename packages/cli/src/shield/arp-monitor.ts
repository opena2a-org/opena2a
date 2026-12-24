/**
 * The witness of a running ARP monitor.
 *
 * An events file says a monitor ran once; it says nothing about now. The
 * process that runs the monitor (`opena2a runtime start`) therefore writes
 * `monitor.json` beside the events it records, rewrites it on a short
 * interval while it runs, and removes it when it stops. A reader counts a
 * monitor as running only when that file names a process alive on this
 * host and was written recently: a monitor that was killed leaves the file
 * behind, and its process id may later belong to an unrelated program, so
 * neither the file nor the process id is enough on its own.
 */

import {
  closeSync, existsSync, fstatSync, mkdirSync, openSync, readFileSync, readSync,
  renameSync, rmSync, statSync, writeFileSync,
} from 'node:fs';
import { hostname } from 'node:os';
import { join } from 'node:path';

export const ARP_MONITOR_FILE = 'monitor.json';
export const ARP_EVENTS_FILE = 'events.jsonl';

/** How often a running monitor rewrites its witness. */
export const ARP_MONITOR_HEARTBEAT_MS = 5_000;

/** A witness not rewritten for this long is not a running monitor. */
export const ARP_MONITOR_STALE_MS = 30_000;

/** Only the end of the events file is read to find the last event. */
const TAIL_BYTES = 64 * 1024;

export interface ArpMonitorWitness {
  pid: number;
  host: string;
  startedAt: string;
}

/** Where a monitor started in `baseDir` records its events, by default. */
export function arpDataDir(baseDir: string = process.cwd()): string {
  return join(baseDir, '.opena2a', 'arp');
}

function processAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    // EPERM: the process exists and belongs to another user.
    return (err as NodeJS.ErrnoException).code === 'EPERM';
  }
}

function readWitness(file: string): ArpMonitorWitness | null {
  try {
    const parsed: unknown = JSON.parse(readFileSync(file, 'utf-8'));
    if (typeof parsed !== 'object' || parsed === null) return null;
    const { pid, host, startedAt } = parsed as Record<string, unknown>;
    if (typeof pid !== 'number' || !Number.isInteger(pid) || pid <= 0) return null;
    if (typeof host !== 'string' || typeof startedAt !== 'string') return null;
    return { pid, host, startedAt };
  } catch {
    return null;
  }
}

/**
 * The monitor running on `dataDir` right now, or null. Null whenever that
 * cannot be shown: no witness, one that does not parse, one from another
 * host, one whose process has exited, one no longer being rewritten.
 */
export function liveArpMonitor(dataDir: string, now: number = Date.now()): ArpMonitorWitness | null {
  const file = join(dataDir, ARP_MONITOR_FILE);
  const witness = readWitness(file);
  if (witness === null) return null;
  if (witness.host !== hostname()) return null;
  if (!processAlive(witness.pid)) return null;
  try {
    if (now - statSync(file).mtimeMs > ARP_MONITOR_STALE_MS) return null;
  } catch {
    return null;
  }
  return witness;
}

/**
 * Write this process's witness in `dataDir` and keep it fresh. The returned
 * `stop` ends the rewriting and removes the witness if it is still this
 * process's. Failing to write is not an error for the caller: the monitor
 * runs either way, and readers then report that none was shown to be running.
 */
export function startArpMonitorWitness(dataDir: string): { stop: () => void } {
  const file = join(dataDir, ARP_MONITOR_FILE);
  const witness: ArpMonitorWitness = {
    pid: process.pid,
    host: hostname(),
    startedAt: new Date().toISOString(),
  };
  const write = (): void => {
    try {
      mkdirSync(dataDir, { recursive: true });
      const tmp = `${file}.${process.pid}.tmp`;
      writeFileSync(tmp, JSON.stringify(witness) + '\n', { encoding: 'utf-8', mode: 0o600 });
      renameSync(tmp, file);
    } catch { /* see above */ }
  };
  write();
  const timer = setInterval(write, ARP_MONITOR_HEARTBEAT_MS);
  // The monitors keep the process alive; this timer alone must not.
  timer.unref();

  let stopped = false;
  const stop = (): void => {
    if (stopped) return;
    stopped = true;
    clearInterval(timer);
    process.removeListener('exit', stop);
    const current = readWitness(file);
    if (current !== null && current.pid === witness.pid && current.host === witness.host) {
      try { rmSync(file, { force: true }); } catch { /* ok */ }
    }
  };
  process.once('exit', stop);
  return { stop };
}

/**
 * When the last event in an ARP events file was recorded, in epoch
 * milliseconds: the timestamp of its last line, or the file's modification
 * time when that line carries none. Null when the file is missing, cannot be
 * read, or holds no event.
 */
export function lastArpEventTime(eventsPath: string): number | null {
  if (!existsSync(eventsPath)) return null;
  let fd: number;
  try {
    fd = openSync(eventsPath, 'r');
  } catch {
    return null;
  }
  try {
    const stat = fstatSync(fd);
    const length = Math.min(stat.size, TAIL_BYTES);
    const buf = Buffer.alloc(length);
    const read = readSync(fd, buf, 0, length, stat.size - length);
    const lastLine = buf.subarray(0, read).toString('utf-8').split('\n').filter(l => l.trim() !== '').pop();
    if (lastLine === undefined) return null;
    try {
      const event: unknown = JSON.parse(lastLine);
      const stamp = typeof event === 'object' && event !== null
        ? (event as Record<string, unknown>).timestamp
        : undefined;
      const time = typeof stamp === 'string' || typeof stamp === 'number' ? new Date(stamp).getTime() : NaN;
      if (Number.isFinite(time)) return time;
    } catch { /* fall through to the modification time */ }
    return stat.mtimeMs;
  } catch {
    return null;
  } finally {
    closeSync(fd);
  }
}

/** An age in its largest whole unit: `40s`, `12m`, `3h`, `5d`. */
export function formatAge(ms: number): string {
  const seconds = Math.max(0, Math.floor(ms / 1000));
  if (seconds < 60) return `${seconds}s`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m`;
  const hours = Math.floor(minutes / 60);
  if (hours < 48) return `${hours}h`;
  return `${Math.floor(hours / 24)}d`;
}
