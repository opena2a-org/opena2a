/**
 * `harden-soul` on a target that cannot hold a governance file must not claim
 * a write.
 *
 * The scanner does not fail on a missing directory, so a mistyped path printed
 * `Governance written to: SOUL.md` and exited 0 over a write that never
 * happened. A target that does not exist, is not a directory or cannot be read
 * is refused before any generation, --dry-run included, with exit 2 and the
 * reason on stderr; stdout stays empty in every format.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { tmpdir } from 'node:os';

const mockHardenSoul = vi.hoisted(() => vi.fn());
vi.mock('hackmyagent', () => ({
  SoulScanner: class {
    scanSoul = vi.fn();
    hardenSoul = mockHardenSoul;
  },
}));

const { hardenSoul } = await import('../../src/commands/soul.js');

async function capture(fn: () => Promise<number>): Promise<{ exitCode: number; stdout: string; stderr: string }> {
  const out: string[] = [];
  const err: string[] = [];
  const origStdout = process.stdout.write;
  const origStderr = process.stderr.write;
  process.stdout.write = ((chunk: any) => { out.push(String(chunk)); return true; }) as any;
  process.stderr.write = ((chunk: any) => { err.push(String(chunk)); return true; }) as any;
  try {
    const exitCode = await fn();
    return { exitCode, stdout: out.join(''), stderr: err.join('') };
  } finally {
    process.stdout.write = origStdout;
    process.stderr.write = origStderr;
  }
}

let tmp: string;

beforeEach(() => {
  tmp = fs.mkdtempSync(path.join(tmpdir(), 'harden-soul-target-'));
  mockHardenSoul.mockReset();
  mockHardenSoul.mockResolvedValue({
    file: 'SOUL.md',
    sectionsAdded: ['Trust Hierarchy'],
    controlsAdded: 3,
    dryRun: false,
    content: 'x',
    existedBefore: false,
  });
});

afterEach(() => {
  fs.rmSync(tmp, { recursive: true, force: true });
});

describe('harden-soul refuses a target it cannot write to', () => {
  it('a missing directory exits 2 with the reason on stderr and nothing on stdout', async () => {
    const target = path.join(tmp, 'does-not-exist');
    const r = await capture(() => hardenSoul({ targetDir: target }));

    expect(r.exitCode).toBe(2);
    expect(r.stderr).toBe(
      `opena2a harden-soul: ${target} does not exist, so nothing was written.\n`
      + `  Verify: ls -ld ${target}\n`,
    );
    expect(r.stdout).toBe('');
    expect(mockHardenSoul).not.toHaveBeenCalled();
    expect(fs.existsSync(target)).toBe(false);
  });

  it('--dry-run on a missing directory is refused the same way', async () => {
    const target = path.join(tmp, 'does-not-exist');
    const r = await capture(() => hardenSoul({ targetDir: target, dryRun: true }));

    expect(r.exitCode).toBe(2);
    expect(r.stderr).toContain(`opena2a harden-soul: ${target} does not exist, so nothing was written.\n`);
    expect(r.stdout).toBe('');
    expect(mockHardenSoul).not.toHaveBeenCalled();
  });

  it('a relative missing target is shown resolved', async () => {
    const cwd = process.cwd();
    process.chdir(tmp);
    try {
      const r = await capture(() => hardenSoul({ targetDir: 'typo-dir' }));
      expect(r.exitCode).toBe(2);
      const shown = path.join(process.cwd(), 'typo-dir');
      expect(r.stderr).toContain(`opena2a harden-soul: ${shown} does not exist, so nothing was written.\n`);
    } finally {
      process.chdir(cwd);
    }
  });

  it('a file exits 2 with the not-a-directory line', async () => {
    const target = path.join(tmp, 'afile');
    fs.writeFileSync(target, 'not a directory\n');
    const r = await capture(() => hardenSoul({ targetDir: target }));

    expect(r.exitCode).toBe(2);
    expect(r.stderr).toBe(
      `opena2a harden-soul: ${target} is not a directory, so nothing was written.\n`
      + `  Verify: ls -ld ${target}\n`,
    );
    expect(r.stdout).toBe('');
    expect(mockHardenSoul).not.toHaveBeenCalled();
    expect(fs.readFileSync(target, 'utf8')).toBe('not a directory\n');
  });

  it.skipIf(process.platform === 'win32' || process.getuid?.() === 0)(
    'an unreadable directory exits 2 with the could-not-be-read line',
    async () => {
      const target = path.join(tmp, 'locked');
      fs.mkdirSync(target);
      fs.chmodSync(target, 0o000);
      try {
        const r = await capture(() => hardenSoul({ targetDir: target }));
        expect(r.exitCode).toBe(2);
        expect(r.stderr).toBe(
          `opena2a harden-soul: ${target} could not be read, so nothing was written.\n`
          + `  Verify: ls -ld ${target}\n`,
        );
        expect(r.stdout).toBe('');
        expect(mockHardenSoul).not.toHaveBeenCalled();
      } finally {
        fs.chmodSync(target, 0o700);
      }
    },
  );

  // Mode 444 lists and cannot be entered: readdir succeeds, so only the
  // search-permission probe refuses it.
  it.skipIf(process.platform === 'win32' || process.getuid?.() === 0)(
    'a directory without search permission exits 2 with the could-not-be-read line, --dry-run included',
    async () => {
      const target = path.join(tmp, 'listed-not-entered');
      fs.mkdirSync(target);
      fs.writeFileSync(path.join(target, 'SOUL.md'), '# Agent\n');
      fs.chmodSync(target, 0o444);
      try {
        for (const options of [{ targetDir: target }, { targetDir: target, dryRun: true }, { targetDir: target, format: 'json' }]) {
          const r = await capture(() => hardenSoul(options));
          expect(r.exitCode).toBe(2);
          expect(r.stderr).toBe(
            `opena2a harden-soul: ${target} could not be read, so nothing was written.\n`
            + `  Verify: ls -ld ${target}\n`,
          );
          expect(r.stdout).toBe('');
        }
        expect(mockHardenSoul).not.toHaveBeenCalled();
      } finally {
        fs.chmodSync(target, 0o700);
      }
    },
  );

  it('quotes a target that needs it, the same on both lines', async () => {
    const target = path.join(tmp, 'my dir');
    const r = await capture(() => hardenSoul({ targetDir: target }));

    expect(r.exitCode).toBe(2);
    expect(r.stderr).toBe(
      `opena2a harden-soul: '${target}' does not exist, so nothing was written.\n`
      + `  Verify: ls -ld '${target}'\n`,
    );
  });

  it('escapes a control character in the target and gives Verify the <dir> placeholder', async () => {
    const target = path.join(tmp, 'my dir\x1b[31mx');
    const r = await capture(() => hardenSoul({ targetDir: target }));

    expect(r.exitCode).toBe(2);
    expect(r.stderr).not.toContain('\x1b');
    expect(r.stderr).toBe(
      `opena2a harden-soul: $'${tmp}/my dir\\e[31mx' does not exist, so nothing was written.\n`
      + '  Verify: ls -ld <dir>\n',
    );
  });

  it('--format json writes no document on stdout', async () => {
    const target = path.join(tmp, 'does-not-exist');
    const r = await capture(() => hardenSoul({ targetDir: target, format: 'json' }));

    expect(r.exitCode).toBe(2);
    expect(r.stdout).toBe('');
    expect(r.stderr).toContain(`opena2a harden-soul: ${target} does not exist, so nothing was written.\n`);
    expect(mockHardenSoul).not.toHaveBeenCalled();
  });

  it('an unknown --tier is still reported first, with exit 1', async () => {
    const target = path.join(tmp, 'does-not-exist');
    const r = await capture(() => hardenSoul({ targetDir: target, tier: 'NOPE' }));

    expect(r.exitCode).toBe(1);
    expect(r.stderr).toContain('unknown tier');
  });

  it('positive control: an existing directory is hardened as before', async () => {
    const r = await capture(() => hardenSoul({ targetDir: tmp }));

    expect(mockHardenSoul).toHaveBeenCalledTimes(1);
    expect(mockHardenSoul.mock.calls[0][0]).toBe(tmp);
    expect(r.exitCode).toBe(0);
    expect(r.stdout).toContain('Governance written to: SOUL.md');
    expect(r.stderr).toBe('');
  });
});

describe('harden-soul writes under the path its target check looked at', () => {
  it('missing/../ab beside an existing ab is hardened as ab', async () => {
    const ab = path.join(tmp, 'ab');
    fs.mkdirSync(ab);
    const given = `${tmp}${path.sep}missing${path.sep}..${path.sep}ab`;
    const r = await capture(() => hardenSoul({ targetDir: given }));

    expect(r.stderr).toBe('');
    expect(r.exitCode).toBe(0);
    expect(mockHardenSoul).toHaveBeenCalledTimes(1);
    expect(mockHardenSoul.mock.calls[0][0]).toBe(ab);
  });

  it('missing/../ab with no ab is refused, and the refusal names ab', async () => {
    const ab = path.join(tmp, 'ab');
    const given = `${tmp}${path.sep}missing${path.sep}..${path.sep}ab`;
    const r = await capture(() => hardenSoul({ targetDir: given }));

    expect(r.exitCode).toBe(2);
    expect(r.stderr).toBe(
      `opena2a harden-soul: ${ab} does not exist, so nothing was written.\n`
      + `  Verify: ls -ld ${ab}\n`,
    );
    expect(mockHardenSoul).not.toHaveBeenCalled();
  });

  it.each([[false], [true]])('an empty target exits 2 as empty (dryRun %s), and nothing is written in the current directory', async (dryRun) => {
    const cwd = process.cwd();
    process.chdir(tmp);
    try {
      const r = await capture(() => hardenSoul({ targetDir: '', dryRun }));

      expect(r.exitCode).toBe(2);
      expect(r.stderr).toBe(
        "opena2a harden-soul: the target is empty (''), so nothing was written.\n"
        + '  Name a directory, or . for the current one: opena2a harden-soul .\n',
      );
      expect(r.stdout).toBe('');
      expect(mockHardenSoul).not.toHaveBeenCalled();
      expect(fs.readdirSync(tmp)).toEqual([]);
    } finally {
      process.chdir(cwd);
    }
  });
});
