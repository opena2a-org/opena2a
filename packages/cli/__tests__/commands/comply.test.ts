import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import * as os from 'node:os';
import { Readable } from 'node:stream';
import { runComply, maskValue, MAX_INPUT_BYTES } from '../../src/commands/comply.js';

function captureStdout(fn: () => Promise<number>): Promise<{ exitCode: number; output: string }> {
  const chunks: string[] = [];
  const origWrite = process.stdout.write;
  process.stdout.write = ((chunk: unknown) => {
    chunks.push(String(chunk));
    return true;
  }) as typeof process.stdout.write;
  return fn()
    .then((exitCode) => {
      process.stdout.write = origWrite;
      return { exitCode, output: chunks.join('') };
    })
    .catch((err) => {
      process.stdout.write = origWrite;
      throw err;
    });
}

function captureStderr(fn: () => Promise<number>): Promise<{ exitCode: number; output: string }> {
  const chunks: string[] = [];
  const origWrite = process.stderr.write;
  process.stderr.write = ((chunk: unknown) => {
    chunks.push(String(chunk));
    return true;
  }) as typeof process.stderr.write;
  return fn()
    .then((exitCode) => {
      process.stderr.write = origWrite;
      return { exitCode, output: chunks.join('') };
    })
    .catch((err) => {
      process.stderr.write = origWrite;
      throw err;
    });
}

const SSN = '123-45-6789';

describe('comply command', () => {
  let tmpDir: string;

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'comply-test-'));
  });
  afterEach(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  function writeFile(name: string, content: string): string {
    const p = path.join(tmpDir, name);
    fs.writeFileSync(p, content);
    return p;
  }

  it('returns CLEAN (exit 0) for benign content and shows the observation block', async () => {
    const file = writeFile('clean.txt', 'hello world, nothing sensitive here');
    const { exitCode, output } = await captureStdout(() => runComply({ files: [file] }));
    expect(exitCode).toBe(0);
    expect(output).toContain('CLEAN');
    // Even a zero-finding verdict states which layers ran.
    expect(output).toContain('regex');
    expect(output).toContain('Verdict: CLEAN');
  });

  it('flags PII (exit 1) and NEVER prints the raw secret', async () => {
    const file = writeFile('pii.txt', `My SSN is ${SSN}`);
    const { exitCode, output } = await captureStdout(() => runComply({ files: [file] }));
    expect(exitCode).toBe(1);
    expect(output).toContain('VIOLATION');
    expect(output).toContain('SSN');
    // The full secret must never reach stdout.
    expect(output).not.toContain(SSN);
    // Mask-integrity bound (H2): no run of 4+ consecutive digits from the SSN
    // survives masking. The raw value is `123456789` once dashes are dropped;
    // any 4-digit window appearing would mean the mask revealed too much.
    const digits = SSN.replace(/-/g, '');
    for (let i = 0; i + 4 <= digits.length; i++) {
      expect(output).not.toContain(digits.slice(i, i + 4));
    }
  });

  it('emits valid JSON with masked values and no raw secret', async () => {
    const file = writeFile('pii.txt', `SSN ${SSN}`);
    const { exitCode, output } = await captureStdout(() =>
      runComply({ files: [file], format: 'json' }),
    );
    expect(exitCode).toBe(1);
    const parsed = JSON.parse(output);
    expect(Array.isArray(parsed)).toBe(true);
    expect(parsed[0].verdict).toBe('VIOLATION');
    expect(parsed[0].findings.length).toBeGreaterThan(0);
    expect(parsed[0].findings[0].type).toBe('SSN');
    expect(output).not.toContain(SSN);
    // masked form is present
    expect(parsed[0].findings[0].maskedValue).toContain('•');
  });

  it('--quiet prints only the verdict line', async () => {
    const file = writeFile('pii.txt', `SSN ${SSN}`);
    const { exitCode, output } = await captureStdout(() =>
      runComply({ files: [file], quiet: true }),
    );
    expect(exitCode).toBe(1);
    expect(output.trim()).toBe('VIOLATION');
  });

  it('returns usage error (exit 2) for an unreadable path', async () => {
    const { exitCode, output } = await captureStderr(() =>
      runComply({ files: [path.join(tmpDir, 'nope.txt')] }),
    );
    expect(exitCode).toBe(2);
    expect(output).toContain('cannot read');
  });

  it('aggregates the worst verdict across multiple files', async () => {
    const clean = writeFile('a.txt', 'all good here');
    const dirty = writeFile('b.txt', `card 4111 1111 1111 1111`);
    const { exitCode, output } = await captureStdout(() =>
      runComply({ files: [clean, dirty], quiet: true }),
    );
    expect(exitCode).toBe(1);
    expect(['VIOLATION', 'DENY']).toContain(output.trim());
  });

  it('fails closed (exit 2) on an oversize file rather than OOM-reading it', async () => {
    // Just over the cap; assert it errors out instead of reading the whole file.
    const big = path.join(tmpDir, 'big.txt');
    fs.writeFileSync(big, Buffer.alloc(MAX_INPUT_BYTES + 1, 0x61));
    const { exitCode, output } = await captureStderr(() => runComply({ files: [big] }));
    expect(exitCode).toBe(2);
    expect(output).toContain('limit');
  });
});

/** Run fn with stdout and stderr both captured. */
async function captureBoth(
  fn: () => Promise<number>,
): Promise<{ exitCode: number; stdout: string; stderr: string }> {
  let stderr = '';
  const { exitCode, output } = await captureStdout(async () => {
    const r = await captureStderr(fn);
    stderr = r.output;
    return r.exitCode;
  });
  return { exitCode, stdout: output, stderr };
}

/**
 * Stand in a piped (non-TTY) stdin carrying `content`, in-process: no child
 * is spawned, so this file stays out of the child-process audit.
 */
function pipeStdin(content: string): void {
  const stream = Readable.from(content.length === 0 ? [] : [Buffer.from(content)]) as Readable & {
    isTTY?: boolean;
  };
  stream.isTTY = false;
  vi.spyOn(process, 'stdin', 'get').mockReturnValue(stream as unknown as typeof process.stdin);
}

describe('comply with an input of 0 bytes', () => {
  let tmpDir: string;

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'comply-empty-test-'));
  });
  afterEach(() => {
    vi.restoreAllMocks();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  function writeFile(name: string, content: string): string {
    const p = path.join(tmpDir, name);
    fs.writeFileSync(p, content);
    return p;
  }

  const modes: [string, { format?: string; quiet?: boolean }][] = [
    ['report', {}],
    ['--quiet', { quiet: true }],
    ['--json', { format: 'json' }],
  ];

  for (const [mode, opts] of modes) {
    it(`empty stdin exits 2 with 'no input' on stderr and nothing on stdout (${mode})`, async () => {
      pipeStdin('');
      const r = await captureBoth(() => runComply({ files: [], ...opts }));
      expect(r.exitCode).toBe(2);
      expect(r.stderr).toContain('no input');
      expect(r.stdout).toBe('');
    });

    it(`'-' naming an empty stdin exits 2 (${mode})`, async () => {
      pipeStdin('');
      const r = await captureBoth(() => runComply({ files: ['-'], ...opts }));
      expect(r.exitCode).toBe(2);
      expect(r.stderr).toContain('no input');
      expect(r.stdout).toBe('');
    });

    it(`one empty file exits 2 with 'no input' on stderr and nothing on stdout (${mode})`, async () => {
      const empty = writeFile('empty.txt', '');
      const r = await captureBoth(() => runComply({ files: [empty], ...opts }));
      expect(r.exitCode).toBe(2);
      expect(r.stderr).toContain('no input');
      expect(r.stdout).toBe('');
    });

    it(`every file empty exits 2 (${mode})`, async () => {
      const a = writeFile('a.txt', '');
      const b = writeFile('b.txt', '');
      const r = await captureBoth(() => runComply({ files: [a, b], ...opts }));
      expect(r.exitCode).toBe(2);
      expect(r.stderr).toContain('no input');
      expect(r.stdout).toBe('');
    });

    it(`empty files plus empty stdin exit 2 (${mode})`, async () => {
      pipeStdin('');
      const a = writeFile('a.txt', '');
      const r = await captureBoth(() => runComply({ files: [a, '-'], ...opts }));
      expect(r.exitCode).toBe(2);
      expect(r.stderr).toContain('no input');
      expect(r.stdout).toBe('');
    });
  }

  it('non-empty stdin is still classified', async () => {
    pipeStdin(`My SSN is ${SSN}`);
    const r = await captureBoth(() => runComply({ files: [], quiet: true }));
    expect(r.exitCode).toBe(1);
    expect(r.stdout.trim()).toBe('VIOLATION');
  });

  it('mixed: lists the empty file as EMPTY and a clean file decides exit 0', async () => {
    const empty = writeFile('empty.txt', '');
    const clean = writeFile('clean.txt', 'hello world, nothing sensitive here');
    const r = await captureBoth(() => runComply({ files: [empty, clean] }));
    expect(r.exitCode).toBe(0);
    expect(r.stderr).toBe('');
    expect(r.stdout).toMatch(/EMPTY\s+\S*empty\.txt/);
    expect(r.stdout).toContain('0 bytes, nothing to classify');
    expect(r.stdout).toContain('Verdict: CLEAN');
  });

  it('mixed: a violating file decides exit 1, counting only the classified inputs', async () => {
    const empty = writeFile('empty.txt', '');
    const dirty = writeFile('dirty.txt', `My SSN is ${SSN}`);
    const r = await captureBoth(() => runComply({ files: [empty, dirty] }));
    expect(r.exitCode).toBe(1);
    expect(r.stdout).toContain('EMPTY');
    expect(r.stdout).toContain('0 bytes, nothing to classify');
    expect(r.stdout).toContain('Verdict: VIOLATION');
    expect(r.stdout).toContain('across 1 input.');
    expect(r.stdout).not.toContain(SSN);
  });

  it('mixed --quiet prints the verdict of the non-empty inputs', async () => {
    const empty = writeFile('empty.txt', '');
    const clean = writeFile('clean.txt', 'all good here');
    const r = await captureBoth(() => runComply({ files: [empty, clean], quiet: true }));
    expect(r.exitCode).toBe(0);
    expect(r.stdout.trim()).toBe('CLEAN');
  });

  it('mixed --json marks the empty input EMPTY with 0 bytes and no findings', async () => {
    pipeStdin('');
    const dirty = writeFile('dirty.txt', `SSN ${SSN}`);
    const r = await captureBoth(() => runComply({ files: [dirty, '-'], format: 'json' }));
    expect(r.exitCode).toBe(1);
    const parsed = JSON.parse(r.stdout);
    expect(parsed).toHaveLength(2);
    expect(parsed[0].verdict).toBe('VIOLATION');
    expect(parsed[1]).toMatchObject({ source: '(stdin)', verdict: 'EMPTY', bytes: 0, findings: [] });
  });
});

describe('maskValue', () => {
  it('masks short values (<= 8 chars) ENTIRELY — a fixed head would leak most of a short secret', () => {
    expect(maskValue('')).toBe('•');
    expect(maskValue('ab')).toBe('••');
    expect(maskValue('hunter2')).toBe('•••••••'); // 7 chars, fully masked
    expect(maskValue('password')).toBe('••••••••'); // 8 chars, fully masked
    // A short secret must not surface any of its characters.
    expect(maskValue('sk-12345')).not.toMatch(/[a-z0-9]/i);
  });

  it('reveals at most a 3-char head + 2-char tail for longer values, never the middle', () => {
    const secret = 'sk-1234567890abcdef'; // 19 chars
    const masked = maskValue(secret);
    expect(masked.startsWith('sk-')).toBe(true);
    expect(masked.endsWith('ef')).toBe(true);
    expect(masked).not.toBe(secret);
    // The middle is fully hidden.
    expect(masked).not.toContain('1234');
    expect(masked).not.toContain('7890ab');
    // Revealed (non-bullet) characters are a small fraction of the value.
    const revealed = masked.replace(/•/g, '').length;
    expect(revealed).toBeLessThanOrEqual(5);
  });
});
