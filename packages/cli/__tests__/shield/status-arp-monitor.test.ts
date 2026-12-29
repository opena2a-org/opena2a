/**
 * `status` says "monitoring" for Runtime Guard (ARP) only while a monitor runs.
 *
 * It used to say so whenever `.opena2a/arp/events.jsonl` existed, so a
 * project whose monitor stopped last month still read as monitored. The
 * monitor (`opena2a runtime start`) now keeps a witness beside its events:
 * `monitor.json`, naming its process, rewritten while it runs and removed
 * when it stops. Status reads that. Events with no live witness are reported
 * as what they are: recorded once, with their age, and no monitor running.
 *
 * No process is started here: the live monitor is this test process, and the
 * exited one is a process id no system hands out.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { hostname, tmpdir } from 'node:os';

let _mockHomeDir = '';

vi.mock('node:os', async (importOriginal) => {
  const actual = await importOriginal<typeof import('node:os')>();
  return { ...actual, homedir: () => _mockHomeDir };
});

/** Stands in for the engine: `runtime start` needs only these members. */
const fakeEngine = { started: 0, stopped: 0, dataDir: '' };

vi.mock('hackmyagent/arp', () => ({
  loadConfig: () => ({ agentName: 'demo' }),
  AgentRuntimeProtection: class {
    config = { dataDir: fakeEngine.dataDir };
    async start(): Promise<void> { fakeEngine.started++; }
    async stop(): Promise<void> { fakeEngine.stopped++; }
    getStatus(): { monitors: unknown[] } { return { monitors: [] }; }
  },
}));

const { getShieldStatus, formatStatus } = await import('../../src/shield/status.js');
const {
  ARP_MONITOR_FILE, ARP_MONITOR_STALE_MS, formatAge, lastArpEventTime, liveArpMonitor, startArpMonitorWitness,
} = await import('../../src/shield/arp-monitor.js');
const { runtime } = await import('../../src/commands/runtime.js');

/** Above every platform's process id ceiling, so never a running process. */
const NO_SUCH_PID = 2 ** 31 - 2;

const DAY_MS = 24 * 60 * 60 * 1000;

let tempHome: string;
let projectDir: string;
let arpDir: string;

beforeEach(() => {
  tempHome = fs.mkdtempSync(path.join(tmpdir(), 'status-arp-monitor-home-'));
  projectDir = fs.mkdtempSync(path.join(tmpdir(), 'status-arp-monitor-project-'));
  arpDir = path.join(projectDir, '.opena2a', 'arp');
  _mockHomeDir = tempHome;
  vi.spyOn(process, 'cwd').mockReturnValue(projectDir);
});

afterEach(() => {
  vi.restoreAllMocks();
  fs.rmSync(tempHome, { recursive: true, force: true });
  fs.rmSync(projectDir, { recursive: true, force: true });
});

function writeEvents(lastEventAgeMs: number): void {
  fs.mkdirSync(arpDir, { recursive: true });
  const at = (ageMs: number) => new Date(Date.now() - ageMs).toISOString();
  const lines = [
    { timestamp: at(lastEventAgeMs + 60_000), severity: 'info', message: 'Monitor started' },
    { timestamp: at(lastEventAgeMs), severity: 'high', message: 'Suspicious network request' },
  ];
  fs.writeFileSync(path.join(arpDir, 'events.jsonl'), lines.map(l => JSON.stringify(l)).join('\n') + '\n');
}

function writeWitness(pid: number, host: string = hostname()): string {
  fs.mkdirSync(arpDir, { recursive: true });
  const file = path.join(arpDir, ARP_MONITOR_FILE);
  fs.writeFileSync(file, JSON.stringify({ pid, host, startedAt: new Date().toISOString() }) + '\n');
  return file;
}

function arpTool() {
  const status = getShieldStatus(projectDir);
  const tool = status.tools.find(t => t.name === 'Runtime Guard (ARP)')!;
  const line = formatStatus(status, 'text').split('\n').find(l => l.includes('Runtime Guard (ARP)'))!;
  return { status, tool, line };
}

describe('status: Runtime Guard (ARP)', () => {
  it('an old events file with no monitor running is not "monitoring"', () => {
    writeEvents(3 * DAY_MS);

    const { tool, line } = arpTool();

    expect(tool.active).toBe(false);
    expect(tool.keyMetric).toBe('events recorded, no monitor running (last event 3d ago)');
    expect(line).toContain('Runtime Guard (ARP)    events recorded, no monitor running (last event 3d ago)');
    expect(line).not.toContain('ACTIVE');
    expect(line).not.toMatch(/\)\s+monitoring/);
  });

  it('a live monitor witness is "monitoring"', () => {
    writeEvents(3 * DAY_MS);
    writeWitness(process.pid);

    const { tool, line } = arpTool();

    expect(tool.active).toBe(true);
    expect(tool.keyMetric).toBe('monitoring');
    expect(line).toMatch(/^\s+ACTIVE\s+Runtime Guard \(ARP\)\s+monitoring$/);
  });

  it('a live monitor that has recorded nothing yet is "monitoring"', () => {
    writeWitness(process.pid);

    expect(arpTool().tool).toMatchObject({ active: true, keyMetric: 'monitoring' });
  });

  it('a witness whose process has exited is not "monitoring"', () => {
    writeEvents(2 * 60 * 60 * 1000);
    writeWitness(NO_SUCH_PID);

    const { tool } = arpTool();

    expect(tool.active).toBe(false);
    expect(tool.keyMetric).toBe('events recorded, no monitor running (last event 2h ago)');
  });

  it('a witness no longer rewritten is not "monitoring", even if its pid is alive', () => {
    writeEvents(3 * DAY_MS);
    const file = writeWitness(process.pid);
    const old = new Date(Date.now() - ARP_MONITOR_STALE_MS - 60_000);
    fs.utimesSync(file, old, old);

    const { tool } = arpTool();

    expect(tool.active).toBe(false);
    expect(tool.keyMetric).toContain('no monitor running');
  });

  it('a witness from another host, or one that does not parse, is not "monitoring"', () => {
    writeEvents(3 * DAY_MS);

    writeWitness(process.pid, `${hostname()}-elsewhere`);
    expect(arpTool().tool.active).toBe(false);

    fs.writeFileSync(path.join(arpDir, ARP_MONITOR_FILE), '{"pid":');
    expect(arpTool().tool.active).toBe(false);

    fs.writeFileSync(path.join(arpDir, ARP_MONITOR_FILE), JSON.stringify({ pid: -1, host: hostname(), startedAt: '' }));
    expect(arpTool().tool.active).toBe(false);
  });

  it('with neither events nor a monitor, reports the configuration', () => {
    expect(arpTool().tool).toMatchObject({ installed: false, active: false, keyMetric: 'not configured' });

    fs.writeFileSync(path.join(projectDir, 'arp.yaml'), 'agentName: demo\n');
    expect(arpTool().tool).toMatchObject({ installed: true, active: false, keyMetric: 'configured' });

    // An events file that holds no event is not a record of monitoring.
    fs.mkdirSync(arpDir, { recursive: true });
    fs.writeFileSync(path.join(arpDir, 'events.jsonl'), '');
    expect(arpTool().tool.keyMetric).toBe('configured');
  });

  it('recommends starting a configured guard that is not running', () => {
    writeEvents(3 * DAY_MS);
    const inactiveLine = () => formatStatus(arpTool().status, 'text')
      .split('\n').find(l => l.includes('runtime monitoring'))!;

    expect(inactiveLine()).toContain('opena2a runtime init');

    fs.writeFileSync(path.join(projectDir, 'arp.yaml'), 'agentName: demo\n');
    expect(inactiveLine()).toContain('opena2a runtime start');
    expect(inactiveLine()).not.toContain('runtime init');
  });
});

describe('the last event of an ARP events file', () => {
  it('is the timestamp of the last line, whatever the file was touched since', () => {
    writeEvents(5 * DAY_MS);
    const file = path.join(arpDir, 'events.jsonl');

    const time = lastArpEventTime(file)!;

    expect(Math.abs(Date.now() - 5 * DAY_MS - time)).toBeLessThan(60_000);
  });

  it('falls back to when the file was last written for a line with no timestamp', () => {
    fs.mkdirSync(arpDir, { recursive: true });
    const file = path.join(arpDir, 'events.jsonl');
    fs.writeFileSync(file, '{"message":"no time"}\nnot json\n');
    const written = new Date(Date.now() - 4 * DAY_MS);
    fs.utimesSync(file, written, written);

    expect(Math.abs(written.getTime() - lastArpEventTime(file)!)).toBeLessThan(2_000);
    expect(arpTool().tool.keyMetric).toBe('events recorded, no monitor running (last event 4d ago)');
  });

  it('is null for a missing file', () => {
    expect(lastArpEventTime(path.join(arpDir, 'events.jsonl'))).toBeNull();
  });

  it('prints an age in its largest whole unit', () => {
    expect(formatAge(-5_000)).toBe('0s');
    expect(formatAge(40_000)).toBe('40s');
    expect(formatAge(12 * 60_000)).toBe('12m');
    expect(formatAge(3 * 60 * 60_000)).toBe('3h');
    expect(formatAge(47 * 60 * 60_000)).toBe('47h');
    expect(formatAge(5 * DAY_MS)).toBe('5d');
  });
});

describe('the monitor witness', () => {
  it('is written by the running monitor and removed when it stops', () => {
    const witness = startArpMonitorWitness(arpDir);
    try {
      expect(liveArpMonitor(arpDir)).toMatchObject({ pid: process.pid, host: hostname() });
      expect(arpTool().tool.keyMetric).toBe('monitoring');
    } finally {
      witness.stop();
    }

    expect(fs.existsSync(path.join(arpDir, ARP_MONITOR_FILE))).toBe(false);
    expect(liveArpMonitor(arpDir)).toBeNull();
  });

  it('is rewritten while the monitor runs', () => {
    vi.useFakeTimers();
    try {
      const witness = startArpMonitorWitness(arpDir);
      try {
        const file = path.join(arpDir, ARP_MONITOR_FILE);
        fs.rmSync(file);
        vi.advanceTimersByTime(ARP_MONITOR_STALE_MS / 2);
        expect(fs.existsSync(file)).toBe(true);
      } finally {
        witness.stop();
      }
    } finally {
      vi.useRealTimers();
    }
  });

  it('is left alone on stop when another monitor has taken it over', () => {
    const witness = startArpMonitorWitness(arpDir);
    const file = writeWitness(NO_SUCH_PID);

    witness.stop();

    expect(fs.existsSync(file)).toBe(true);
  });

  it('`runtime start` keeps one beside its events until it is interrupted', async () => {
    fs.writeFileSync(path.join(projectDir, 'arp.yaml'), 'agentName: demo\n');
    fakeEngine.dataDir = arpDir;
    vi.spyOn(process.stdout, 'write').mockImplementation(() => true);
    const before = new Set(process.listeners('SIGINT'));

    const done = runtime({ subcommand: 'start', targetDir: projectDir, format: 'json' });
    let interrupt: (() => void) | undefined;
    try {
      await vi.waitFor(() => {
        interrupt = process.listeners('SIGINT').find(l => !before.has(l)) as (() => void) | undefined;
        expect(interrupt).toBeDefined();
      });

      expect(fakeEngine.started).toBe(1);
      expect(liveArpMonitor(arpDir)).toMatchObject({ pid: process.pid });
      expect(arpTool().tool.keyMetric).toBe('monitoring');
    } finally {
      // What Ctrl+C runs, called directly: no signal is sent to this process.
      interrupt?.();
      for (const signal of ['SIGINT', 'SIGTERM'] as const) {
        for (const l of process.listeners(signal)) {
          if (l === interrupt) process.removeListener(signal, l);
        }
      }
    }

    expect(await done).toBe(0);
    expect(fakeEngine.stopped).toBe(1);
    expect(liveArpMonitor(arpDir)).toBeNull();
    expect(arpTool().tool.keyMetric).toBe('configured');
  });
});
