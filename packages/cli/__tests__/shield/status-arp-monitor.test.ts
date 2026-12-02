/**
 * `shield status` says Runtime Guard (ARP) is "monitoring" only when a live
 * monitor's witness names a running process.
 *
 * It used to print "monitoring" whenever .opena2a/arp/events.jsonl existed,
 * and read that file (and the ARP config) from the directory the command
 * started in rather than the one `--dir` named. An events file outlives the
 * monitor that wrote it, so a project whose monitor stopped years ago was
 * reported as monitored. Now an events file without a live monitor reads
 * "events recorded, no monitor running" with the age of the last event.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { tmpdir } from 'node:os';
import { spawnSync } from 'node:child_process';

let _mockHomeDir = '';

vi.mock('node:os', async (importOriginal) => {
  const actual = await importOriginal<typeof import('node:os')>();
  return { ...actual, homedir: () => _mockHomeDir };
});

const { getShieldStatus } = await import('../../src/shield/status.js');
const { shield } = await import('../../src/commands/shield.js');
const { writeMonitorWitness, formatAge } = await import('../../src/shield/arp-monitor.js');

let tempHome: string;
let projectDir: string;

beforeEach(() => {
  tempHome = fs.mkdtempSync(path.join(tmpdir(), 'shield-status-arp-home-'));
  projectDir = fs.mkdtempSync(path.join(tmpdir(), 'shield-status-arp-project-'));
  _mockHomeDir = tempHome;
  fs.writeFileSync(path.join(projectDir, 'arp.yaml'), 'monitor: {}\n');
});

afterEach(() => {
  vi.restoreAllMocks();
  fs.rmSync(tempHome, { recursive: true, force: true });
  fs.rmSync(projectDir, { recursive: true, force: true });
});

function writeOldEvents(): void {
  const dir = path.join(projectDir, '.opena2a', 'arp');
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'events.jsonl'), '{"ts":"2020-01-01T00:00:00Z"}\n');
}

function writePid(pid: number): void {
  const dir = path.join(projectDir, '.opena2a', 'arp');
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'monitor.pid'), JSON.stringify({ pid }) + '\n');
}

async function statusText(dir: string): Promise<string> {
  let out = '';
  vi.spyOn(process.stdout, 'write').mockImplementation((chunk: unknown) => {
    out += String(chunk);
    return true;
  });
  try {
    await shield({ subcommand: 'status', format: 'text', dir });
    return out;
  } finally {
    vi.mocked(process.stdout.write).mockRestore();
  }
}

function arpLine(out: string): string {
  return out.split('\n').find(l => l.includes('Runtime Guard (ARP)')) ?? '';
}

/** A pid that named a process which has since exited. */
function deadPid(): number {
  const child = spawnSync(process.execPath, ['-e', ''], { stdio: 'ignore' });
  expect(child.pid).toBeGreaterThan(0);
  return child.pid as number;
}

describe('Runtime Guard (ARP) in shield status', () => {
  it('an old events file with no monitor reads "no monitor running" with the age', async () => {
    writeOldEvents();
    const out = await statusText(projectDir);
    const line = arpLine(out);
    expect(line).toMatch(/events recorded, no monitor running \(last event \d+ years ago\)/);
    expect(out).not.toContain('Runtime Guard (ARP)    monitoring');

    const arp = getShieldStatus(projectDir).tools.find(t => t.name === 'Runtime Guard (ARP)');
    expect(arp?.active).toBe(false);
  });

  it('a witness naming a process that has exited is not a running monitor', async () => {
    writeOldEvents();
    writePid(deadPid());
    expect(arpLine(await statusText(projectDir))).toContain('no monitor running');
  });

  it('a witness naming a live process reads "monitoring"', async () => {
    writeOldEvents();
    writePid(process.pid);
    const out = await statusText(projectDir);
    expect(arpLine(out)).toMatch(/ACTIVE\s+Runtime Guard \(ARP\)\s+monitoring$/);
  });

  it('the witness runtime start writes is read, and removed when it stops', async () => {
    const remove = writeMonitorWitness(projectDir);
    expect(arpLine(await statusText(projectDir))).toMatch(/monitoring$/);
    remove();
    expect(fs.existsSync(path.join(projectDir, '.opena2a', 'arp', 'monitor.pid'))).toBe(false);
    expect(arpLine(await statusText(projectDir))).toMatch(/configured$/);
  });

  it('a pid that is not a positive integer is refused', async () => {
    writeOldEvents();
    for (const pid of [0, -1, 1.5]) {
      writePid(pid);
      expect(arpLine(await statusText(projectDir))).toContain('no monitor running');
    }
  });

  it('reads the --dir project, not the directory the command started in', async () => {
    writeOldEvents();
    const elsewhere = fs.mkdtempSync(path.join(tmpdir(), 'shield-status-arp-cwd-'));
    const cwd = process.cwd();
    try {
      process.chdir(elsewhere);
      expect(arpLine(await statusText(projectDir))).toContain('no monitor running');
    } finally {
      process.chdir(cwd);
      fs.rmSync(elsewhere, { recursive: true, force: true });
    }
  });

  it('formats ages', () => {
    const now = new Date('2026-01-01T00:00:00Z');
    expect(formatAge(new Date('2025-12-31T23:59:30Z'), now)).toBe('just now');
    expect(formatAge(new Date('2025-12-31T23:59:00Z'), now)).toBe('1 minute ago');
    expect(formatAge(new Date('2025-12-31T21:00:00Z'), now)).toBe('3 hours ago');
    expect(formatAge(new Date('2020-01-01T00:00:00Z'), now)).toBe('6 years ago');
  });
});
