/**
 * `unusableTargetDir` refuses a directory that can be listed and not entered.
 *
 * Listing a directory needs its read bit; opening anything inside needs the
 * search bit too. A mode 444 directory passed the `statSync` and `readdirSync`
 * probes, so `benchmark` scanned nothing inside it and `harden-soul` went on
 * to generate for a directory it could not enter. The third probe,
 * `accessSync(dir, R_OK | X_OK)`, refuses it as "could not be read".
 *
 * The mode cases are skipped on win32, which has no search bit, and for root,
 * which passes every access check. The same holds for a process that is not
 * root and carries CAP_DAC_OVERRIDE: there the mode cases fail, and the
 * refusal does not apply to that process either.
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { refuseUnusableTarget, unusableTargetDir } from '../../src/util/refused-target.js';

const modeIsNotEnforced = process.platform === 'win32' || process.getuid?.() === 0;

let tmp: string;

beforeEach(() => {
  tmp = mkdtempSync(join(tmpdir(), 'refused-target-'));
});

afterEach(() => {
  rmSync(tmp, { recursive: true, force: true });
});

/** A directory holding one file, set to `mode`. */
function dirWithMode(name: string, mode: number): string {
  const dir = join(tmp, name);
  mkdirSync(dir);
  writeFileSync(join(dir, 'SOUL.md'), '# Agent\n');
  chmodSync(dir, mode);
  return dir;
}

async function captureStderr<T>(fn: () => Promise<T>): Promise<{ value: T; stderr: string; stdout: string }> {
  const err: string[] = [];
  const out: string[] = [];
  const origStderr = process.stderr.write;
  const origStdout = process.stdout.write;
  process.stderr.write = ((chunk: unknown) => { err.push(String(chunk)); return true; }) as typeof process.stderr.write;
  process.stdout.write = ((chunk: unknown) => { out.push(String(chunk)); return true; }) as typeof process.stdout.write;
  try {
    const value = await fn();
    return { value, stderr: err.join(''), stdout: out.join('') };
  } finally {
    process.stderr.write = origStderr;
    process.stdout.write = origStdout;
  }
}

describe('unusableTargetDir', () => {
  it.skipIf(modeIsNotEnforced)('unusableTargetDir returns could not be read for a mode 444 directory', () => {
    const dir = dirWithMode('listed-not-entered', 0o444);
    try {
      expect(unusableTargetDir(dir)).toBe('could not be read');
    } finally {
      chmodSync(dir, 0o755);
    }
  });

  it('unusableTargetDir returns null for a mode 755 directory', () => {
    const dir = dirWithMode('usable', 0o755);
    expect(unusableTargetDir(dir)).toBeNull();
  });

  it.skipIf(modeIsNotEnforced)('returns null for a mode 555 directory, which is read-only and can be entered', () => {
    const dir = dirWithMode('read-only', 0o555);
    try {
      expect(unusableTargetDir(dir)).toBeNull();
    } finally {
      chmodSync(dir, 0o755);
    }
  });

  it.skipIf(modeIsNotEnforced)('still returns could not be read for a mode 000 directory', () => {
    const dir = dirWithMode('locked', 0o000);
    try {
      expect(unusableTargetDir(dir)).toBe('could not be read');
    } finally {
      chmodSync(dir, 0o755);
    }
  });

  it.skipIf(modeIsNotEnforced)('returns could not be read for a mode 111 directory, which can be entered and not listed', () => {
    const dir = dirWithMode('entered-not-listed', 0o111);
    try {
      expect(unusableTargetDir(dir)).toBe('could not be read');
    } finally {
      chmodSync(dir, 0o755);
    }
  });

  it('still returns does not exist for a missing path', () => {
    expect(unusableTargetDir(join(tmp, 'missing'))).toBe('does not exist');
  });

  it('still returns is not a directory for a file', () => {
    const file = join(tmp, 'file.txt');
    writeFileSync(file, 'text\n');
    expect(unusableTargetDir(file)).toBe('is not a directory');
  });
});

describe('refuseUnusableTarget on a mode 444 directory', () => {
  it.skipIf(modeIsNotEnforced).each([
    ['benchmark', 'nothing was scanned'],
    ['harden-soul', 'nothing was written'],
  ])('prints the could-not-be-read refusal for %s and returns the problem', async (command, outcome) => {
    const dir = dirWithMode('listed-not-entered', 0o444);
    try {
      const r = await captureStderr(() => refuseUnusableTarget(command, dir, outcome));
      expect(r.value).toBe('could not be read');
      expect(r.stderr).toBe(
        `opena2a ${command}: ${dir} could not be read, so ${outcome}.\n`
        + `  Verify: ls -ld ${dir}\n`,
      );
      expect(r.stdout).toBe('');
    } finally {
      chmodSync(dir, 0o755);
    }
  });

  it('prints nothing and returns null for a mode 755 directory', async () => {
    const dir = dirWithMode('usable', 0o755);
    const r = await captureStderr(() => refuseUnusableTarget('benchmark', dir, 'nothing was scanned'));
    expect(r.value).toBeNull();
    expect(r.stderr).toBe('');
    expect(r.stdout).toBe('');
  });
});
