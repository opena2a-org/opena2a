/**
 * `status` says the Runtime Guard (ARP) is monitoring only while a monitor
 * runs, not because an events file exists.
 *
 * It used to print "monitoring" whenever .opena2a/arp/events.jsonl existed,
 * which stays on disk long after the monitor that wrote it stopped. Now
 * "monitoring" needs the witness `runtime start` writes (its pid alive on
 * this host, touched recently); otherwise status says events were recorded,
 * no monitor runs, and how long ago the last event was.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { spawnSync } from 'node:child_process';
import { tmpdir, hostname } from 'node:os';

let _mockHomeDir = '';

vi.mock('node:os', async (importOriginal) => {
  const actual = await importOriginal<typeof import('node:os')>();
  return { ...actual, homedir: () => _mockHomeDir };
});

const { getShieldStatus, formatStatus } = await import('../../src/shield/status.js');
const {
  arpMonitorPath, writeMonitorWitness, MONITOR_STALE_MS, formatAge,
} = await import('../../src/shield/arp-monitor.js');

const DAY = 24 * 60 * 60 * 1000;

let tempHome: string;
let projectDir: string;

beforeEach(() => {
  tempHome = fs.mkdtempSync(path.join(tmpdir(), 'shield-status-arp-home-'));
  projectDir = fs.realpathSync(fs.mkdtempSync(path.join(tmpdir(), 'shield-status-arp-project-')));
  _mockHomeDir = tempHome;
  vi.spyOn(process, 'cwd').mockReturnValue(projectDir);
});

afterEach(() => {
  vi.restoreAllMocks();
  fs.rmSync(tempHome, { recursive: true, force: true });
  fs.rmSync(projectDir, { recursive: true, force: true });
});

function writeEvents(lastEventAt: number): void {
  const dir = path.join(projectDir, '.opena2a', 'arp');
  fs.mkdirSync(dir, { recursive: true });
  const events = [
    { timestamp: new Date(lastEventAt - 60_000).toISOString(), severity: 'info', message: 'Monitor started' },
    { timestamp: new Date(lastEventAt).toISOString(), severity: 'info', message: 'process spawned' },
  ];
  const file = path.join(dir, 'events.jsonl');
  fs.writeFileSync(file, events.map(e => JSON.stringify(e)).join('\n') + '\n');
  const t = new Date(lastEventAt);
  fs.utimesSync(file, t, t);
}

function writeWitness(pid: number, host = hostname(), touchedAt = Date.now()): void {
  const file = arpMonitorPath(projectDir);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, JSON.stringify({ pid, host, startedAt: touchedAt }) + '\n');
  const t = new Date(touchedAt);
  fs.utimesSync(file, t, t);
}

function arp() {
  const status = getShieldStatus(projectDir);
  const tool = status.tools.find(t => t.name === 'Runtime Guard (ARP)')!;
  const line = formatStatus(status, 'text').split('\n').find(l => l.includes('Runtime Guard (ARP)'))!;
  return { tool, line };
}

/** A pid that belonged to a process which has exited. */
function deadPid(): number {
  const r = spawnSync(process.execPath, ['-e', '']);
  return r.pid!;
}

describe('status: Runtime Guard (ARP)', () => {
  it('an old events file with no monitor running is not "monitoring"', () => {
    writeEvents(Date.now() - 3 * DAY);
    const { tool, line } = arp();
    expect(tool.active).toBe(false);
    expect(tool.keyMetric).toBe('events recorded, no monitor running (last event 3d ago)');
    expect(line).toContain('events recorded, no monitor running (last event 3d ago)');
    expect(line).not.toMatch(/\bmonitoring\b/);
  });

  it('a live monitor witness is "monitoring"', () => {
    writeEvents(Date.now() - 3 * DAY);
    writeWitness(process.pid);
    const { tool, line } = arp();
    expect(tool.active).toBe(true);
    expect(tool.keyMetric).toBe('monitoring');
    expect(line).toMatch(/ACTIVE\s+Runtime Guard \(ARP\)\s+monitoring$/);
  });

  it('a witness whose process has exited is not "monitoring"', () => {
    writeEvents(Date.now() - 2 * 60 * 60 * 1000);
    writeWitness(deadPid());
    const { tool } = arp();
    expect(tool.active).toBe(false);
    expect(tool.keyMetric).toBe('events recorded, no monitor running (last event 2h ago)');
  });

  it('a witness no longer touched is not "monitoring", even if its pid is alive', () => {
    writeEvents(Date.now() - 3 * DAY);
    writeWitness(process.pid, hostname(), Date.now() - MONITOR_STALE_MS - 60_000);
    expect(arp().tool.keyMetric).toBe('events recorded, no monitor running (last event 3d ago)');
  });

  it('a witness from another host is not "monitoring"', () => {
    writeEvents(Date.now() - 3 * DAY);
    writeWitness(process.pid, `${hostname()}-elsewhere`);
    expect(arp().tool.active).toBe(false);
  });

  it('with neither events nor a monitor, reports the configuration', () => {
    expect(arp().tool.keyMetric).toBe('not configured');
    fs.writeFileSync(path.join(projectDir, '.arp.yaml'), 'monitors: {}\n');
    expect(arp().tool.keyMetric).toBe('configured');
  });

  it('recommends starting a configured guard that is not running', () => {
    fs.writeFileSync(path.join(projectDir, '.arp.yaml'), 'monitors: {}\n');
    writeEvents(Date.now() - 3 * DAY);
    const text = formatStatus(getShieldStatus(projectDir), 'text');
    expect(text).toMatch(/Runtime Guard \(ARP\)\s+runtime monitoring\s+opena2a runtime start/);
  });
});

describe('monitor witness', () => {
  it('is written by the running monitor and removed when it stops', () => {
    writeEvents(Date.now() - 3 * DAY);
    const release = writeMonitorWitness(projectDir);
    try {
      expect(arp().tool.keyMetric).toBe('monitoring');
    } finally {
      release();
    }
    expect(fs.existsSync(arpMonitorPath(projectDir))).toBe(false);
    expect(arp().tool.keyMetric).toBe('events recorded, no monitor running (last event 3d ago)');
  });

  it('is not removed by a monitor it no longer names', () => {
    const release = writeMonitorWitness(projectDir);
    const other = deadPid();
    writeWitness(other);
    release();
    expect(fs.existsSync(arpMonitorPath(projectDir))).toBe(true);
  });
});

describe('formatAge', () => {
  it('uses the largest whole unit', () => {
    expect(formatAge(45_000)).toBe('45s');
    expect(formatAge(12 * 60_000)).toBe('12m');
    expect(formatAge(5 * 60 * 60_000)).toBe('5h');
    expect(formatAge(3 * DAY + 1000)).toBe('3d');
    expect(formatAge(-5)).toBe('0s');
  });
});
