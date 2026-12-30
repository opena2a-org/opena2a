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
 *
 * The probes look at the target resolved, the path the refusal prints. With a
 * directory `ab` and no `missing`, the file system does not find
 * `missing/../ab` while `resolve` makes it `ab`: probed as given and printed
 * resolved, the refusal read `<tmp>/ab does not exist` beside an `ab` that
 * exists. An empty target resolved to the current directory and was reported
 * as that directory not existing; it is reported as empty before any probe.
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { join, sep } from 'node:path';
import { tmpdir } from 'node:os';
import { checkedTarget, refusedTarget, refuseUnusableTarget, unusableTargetDir } from '../../src/util/refused-target.js';

const modeIsNotEnforced = process.platform === 'win32' || process.getuid?.() === 0;
/** win32 drops `missing/..` itself before it looks the path up, so the two readings agree there. */
const systemNormalisesDotDot = process.platform === 'win32';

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

/**
 * `<tmp>/missing/../ab`, written out: `join` would fold it to `<tmp>/ab`, and
 * the point is the target as a user types it.
 */
function throughMissing(name: string): string {
  return `${tmp}${sep}missing${sep}..${sep}${name}`;
}

/** Run `fn` with `dir` as the current directory. */
async function inDir<T>(dir: string, fn: () => T | Promise<T>): Promise<T> {
  const cwd = process.cwd();
  process.chdir(dir);
  try {
    return await fn();
  } finally {
    process.chdir(cwd);
  }
}

describe('the probes look at the resolved target', () => {
  it.skipIf(systemNormalisesDotDot)('premise: the file system does not find missing/../ab beside an existing ab', () => {
    mkdirSync(join(tmp, 'ab'));
    expect(existsSync(join(tmp, 'ab'))).toBe(true);
    expect(existsSync(throughMissing('ab'))).toBe(false);
  });

  it('checkedTarget resolves missing/../ab to ab and is unchanged when applied again', () => {
    const checked = checkedTarget(throughMissing('ab'));
    expect(checked).toBe(join(tmp, 'ab'));
    expect(checkedTarget(checked)).toBe(checked);
  });

  it('unusableTargetDir returns null for missing/../ab beside an existing ab', () => {
    mkdirSync(join(tmp, 'ab'));
    expect(unusableTargetDir(throughMissing('ab'))).toBeNull();
  });

  it('refuseUnusableTarget prints nothing and returns null for missing/../ab beside an existing ab', async () => {
    mkdirSync(join(tmp, 'ab'));
    const r = await captureStderr(() => refuseUnusableTarget('benchmark', throughMissing('ab'), 'nothing was scanned'));
    expect(r.value).toBeNull();
    expect(r.stderr).toBe('');
    expect(r.stdout).toBe('');
  });

  it('a relative missing/../ab beside an existing ab is accepted from its directory', async () => {
    mkdirSync(join(tmp, 'ab'));
    const r = await inDir(tmp, () =>
      captureStderr(() => refuseUnusableTarget('harden-soul', `missing${sep}..${sep}ab`, 'nothing was written')));
    expect(r.value).toBeNull();
    expect(r.stderr).toBe('');
  });

  it('missing/../ab with no ab is refused as does not exist, and both lines name ab', async () => {
    const ab = join(tmp, 'ab');
    expect(unusableTargetDir(throughMissing('ab'))).toBe('does not exist');
    const r = await captureStderr(() => refuseUnusableTarget('benchmark', throughMissing('ab'), 'nothing was scanned'));
    expect(r.value).toBe('does not exist');
    expect(r.stderr).toBe(
      `opena2a benchmark: ${ab} does not exist, so nothing was scanned.\n`
      + `  Verify: ls -ld ${ab}\n`,
    );
  });

  it('missing/../ab beside a file ab is refused as not a directory, the kind of the path named', async () => {
    const ab = join(tmp, 'ab');
    writeFileSync(ab, 'text\n');
    expect(unusableTargetDir(throughMissing('ab'))).toBe('is not a directory');
    const r = await captureStderr(() => refuseUnusableTarget('harden-soul', throughMissing('ab'), 'nothing was written'));
    expect(r.value).toBe('is not a directory');
    expect(r.stderr).toBe(
      `opena2a harden-soul: ${ab} is not a directory, so nothing was written.\n`
      + `  Verify: ls -ld ${ab}\n`,
    );
  });

  it('a file named with a trailing slash is refused as not a directory', async () => {
    const file = join(tmp, 'afile');
    writeFileSync(file, 'text\n');
    expect(unusableTargetDir(`${file}${sep}`)).toBe('is not a directory');
    const r = await captureStderr(() => refuseUnusableTarget('benchmark', `${file}${sep}`, 'nothing was scanned'));
    expect(r.stderr).toBe(
      `opena2a benchmark: ${file} is not a directory, so nothing was scanned.\n`
      + `  Verify: ls -ld ${file}\n`,
    );
  });

  it('refusedTarget names the resolved path for missing/../ab', async () => {
    const ab = join(tmp, 'ab');
    expect(await refusedTarget(throughMissing('ab'))).toEqual({ shown: ab, operand: ab });
  });
});

describe('an empty target', () => {
  it('unusableTargetDir returns is empty, in a current directory that can be used', async () => {
    const dir = dirWithMode('usable', 0o755);
    await inDir(dir, () => {
      expect(unusableTargetDir('.')).toBeNull();
      expect(unusableTargetDir('')).toBe('is empty');
    });
  });

  it('checkedTarget keeps it empty', () => {
    expect(checkedTarget('')).toBe('');
  });

  it("refusedTarget shows it as '' and not as the current directory", async () => {
    expect(await refusedTarget('')).toEqual({ shown: "''", operand: "''" });
  });

  it.each([
    ['benchmark', 'nothing was scanned'],
    ['harden-soul', 'nothing was written'],
  ])('is refused as empty for %s, and the current directory is not named', async (command, outcome) => {
    const dir = dirWithMode('usable', 0o755);
    const r = await inDir(dir, () => captureStderr(() => refuseUnusableTarget(command, '', outcome)));
    expect(r.value).toBe('is empty');
    expect(r.stderr).toBe(
      `opena2a ${command}: the target is empty (''), so ${outcome}.\n`
      + `  Name a directory, or . for the current one: opena2a ${command} .\n`,
    );
    expect(r.stderr).not.toContain(dir);
    expect(r.stderr).not.toContain(realpathSync(dir));
    expect(r.stderr).not.toContain('does not exist');
    expect(r.stdout).toBe('');
  });
});
