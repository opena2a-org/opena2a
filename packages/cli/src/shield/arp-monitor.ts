/**
 * The witness a running ARP monitor leaves in its project, and the reading of
 * it that `shield status` and `opena2a status` use.
 *
 * `opena2a runtime start` writes `.opena2a/arp/monitor.pid` naming its own
 * process while it monitors and removes it when it stops. A monitor counts as
 * running only when that file names a process that is alive. An events file
 * is a record of what a monitor once saw, not proof that one runs now: it
 * stays after the monitor exits, so status used to print "monitoring" for a
 * project whose monitor stopped long ago.
 */

import { closeSync, existsSync, fstatSync, lstatSync, mkdirSync, openSync, readFileSync, readSync, unlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

/** Project-relative directory ARP writes its events and witness into. */
const ARP_DIR = ['.opena2a', 'arp'] as const;

/** The largest witness file read; a real one is a few dozen bytes. */
const MAX_WITNESS_BYTES = 4096;

/** How much of the end of the events file is read to find the last event. */
const EVENTS_TAIL_BYTES = 64 * 1024;

export function arpEventsPath(projectDir: string): string {
  return join(projectDir, ...ARP_DIR, 'events.jsonl');
}

export function arpMonitorPidPath(projectDir: string): string {
  return join(projectDir, ...ARP_DIR, 'monitor.pid');
}

/** Whether a process with this id exists (signal 0 checks, sends nothing). */
function processAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    // EPERM: the process exists but belongs to another user.
    return (err as NodeJS.ErrnoException | null)?.code === 'EPERM';
  }
}

/**
 * The pid named by the project's monitor witness, when that file is a regular
 * file naming a live process; otherwise null. A pid that is not a positive
 * integer is refused: 0 and negative ids name process groups, not a monitor.
 */
export function liveMonitorPid(projectDir: string): number | null {
  const pidPath = arpMonitorPidPath(projectDir);
  try {
    const st = lstatSync(pidPath);
    if (!st.isFile() || st.size > MAX_WITNESS_BYTES) return null;
    const raw = readFileSync(pidPath, 'utf-8').trim();
    let pid: unknown;
    try {
      pid = (JSON.parse(raw) as { pid?: unknown } | null)?.pid;
    } catch {
      pid = Number(raw);
    }
    if (typeof pid !== 'number' || !Number.isSafeInteger(pid) || pid <= 0) return null;
    return processAlive(pid) ? pid : null;
  } catch {
    return null;
  }
}

/**
 * Record this process as the project's running monitor. Returns a function
 * that removes the witness, and removes it only while it still names this
 * process, so a monitor that stops does not erase a newer one's witness.
 */
export function writeMonitorWitness(projectDir: string): () => void {
  const pidPath = arpMonitorPidPath(projectDir);
  mkdirSync(join(projectDir, ...ARP_DIR), { recursive: true });
  writeFileSync(
    pidPath,
    JSON.stringify({ pid: process.pid, startedAt: new Date().toISOString() }) + '\n',
    { mode: 0o600 },
  );
  let removed = false;
  return () => {
    if (removed) return;
    removed = true;
    try {
      const current = (JSON.parse(readFileSync(pidPath, 'utf-8')) as { pid?: unknown } | null)?.pid;
      if (current === process.pid) unlinkSync(pidPath);
    } catch { /* already gone or replaced */ }
  };
}

/**
 * When the last event in the events file happened: its `timestamp` (or `ts`)
 * when the last line carries one that parses, else the file's modification
 * time. Null when there is no events file.
 */
export function lastEventTime(projectDir: string): Date | null {
  const eventsPath = arpEventsPath(projectDir);
  if (!existsSync(eventsPath)) return null;
  let fd: number | null = null;
  try {
    fd = openSync(eventsPath, 'r');
    const st = fstatSync(fd);
    if (!st.isFile()) return null;
    const length = Math.min(st.size, EVENTS_TAIL_BYTES);
    const buf = Buffer.alloc(length);
    readSync(fd, buf, 0, length, st.size - length);
    const lines = buf.toString('utf-8').split('\n').map(l => l.trim()).filter(Boolean);
    const last = lines[lines.length - 1];
    if (last) {
      try {
        const event = JSON.parse(last) as Record<string, unknown> | null;
        const stamp = event?.timestamp ?? event?.ts;
        if (typeof stamp === 'string' || typeof stamp === 'number') {
          const t = new Date(stamp);
          if (!Number.isNaN(t.getTime())) return t;
        }
      } catch { /* fall back to mtime */ }
    }
    return st.mtime;
  } catch {
    return null;
  } finally {
    if (fd !== null) {
      try { closeSync(fd); } catch { /* ok */ }
    }
  }
}

/** `3 minutes ago`, `2 days ago`, `6 years ago`; `just now` under a minute. */
export function formatAge(then: Date, now: Date = new Date()): string {
  const seconds = Math.max(0, Math.floor((now.getTime() - then.getTime()) / 1000));
  const units: Array<[string, number]> = [
    ['year', 365 * 24 * 3600],
    ['month', 30 * 24 * 3600],
    ['day', 24 * 3600],
    ['hour', 3600],
    ['minute', 60],
  ];
  for (const [unit, size] of units) {
    const n = Math.floor(seconds / size);
    if (n >= 1) return `${n} ${unit}${n === 1 ? '' : 's'} ago`;
  }
  return 'just now';
}
