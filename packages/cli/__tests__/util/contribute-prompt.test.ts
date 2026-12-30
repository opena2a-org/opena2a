// The prompt that offers sharing is the consent text of @opena2a/cli-ui.
//
// It said "Share scan summaries" while turning sharing on also publishes each
// finding of a scan and makes a token on the device, and it named neither the
// other two tools the setting covers nor what the user gets. The prompt now
// prints the one text docs/commands.md shows, on the same terms as before:
// after three scans, at most once in 30 days, never in machine-readable
// output, and with sharing left off.

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import * as os from 'node:os';
// Under vitest the CommonJS package's `default` export arrives with its
// functions undefined, which loadShared would pick over the named exports.
// Hand it the named exports alone, as the built CLI sees them.
vi.mock('@opena2a/shared', async (importOriginal) => {
  const { default: _default, ...named } = await importOriginal<Record<string, unknown>>();
  return named;
});

import { getScanCount, isContributeEnabled, setContributeEnabled, shouldPromptContribute } from '@opena2a/shared';
import { recordScanAndMaybePrompt, readContributeChoice } from '../../src/util/report-submission.js';

const STRIP_ANSI = /\x1b\[[0-9;]*m/g;

/**
 * A config file with no scan counted and no choice saved. Each test starts
 * from one: with no file at all, @opena2a/shared hands out its defaults
 * object itself, so a count or a choice set in one test would carry into
 * the next test of this process.
 */
function seedConfig(home: string): void {
  fs.writeFileSync(
    path.join(home, 'config.json'),
    JSON.stringify({ version: 1, telemetry: { scanCount: 0, contributePromptDismissedAt: null } }),
  );
}

describe('the prompt that offers sharing', () => {
  let tempHome: string;
  let prevHome: string | undefined;
  let ttyDescriptor: PropertyDescriptor | undefined;

  beforeEach(() => {
    tempHome = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-contribute-prompt-'));
    prevHome = process.env.OPENA2A_HOME;
    process.env.OPENA2A_HOME = tempHome;
    seedConfig(tempHome);
    ttyDescriptor = Object.getOwnPropertyDescriptor(process.stdout, 'isTTY');
    Object.defineProperty(process.stdout, 'isTTY', { value: true, configurable: true, writable: true });
  });

  afterEach(() => {
    if (ttyDescriptor) Object.defineProperty(process.stdout, 'isTTY', ttyDescriptor);
    else delete (process.stdout as { isTTY?: boolean }).isTTY;
    if (prevHome === undefined) delete process.env.OPENA2A_HOME;
    else process.env.OPENA2A_HOME = prevHome;
    fs.rmSync(tempHome, { recursive: true, force: true });
  });

  /** What one counted scan writes to stderr, colours removed. */
  async function scan(opts: { machineReadable?: boolean } = {}): Promise<string> {
    const stderr: string[] = [];
    const origErr = process.stderr.write;
    process.stderr.write = ((chunk: unknown) => { stderr.push(String(chunk)); return true; }) as typeof process.stderr.write;
    try {
      await recordScanAndMaybePrompt(opts);
    } finally {
      process.stderr.write = origErr;
    }
    return stderr.join('').replace(STRIP_ANSI, '');
  }

  it('prints the consent text of @opena2a/cli-ui, line for line, on the third scan', async () => {
    const { contributionConsentLines } = await import('@opena2a/cli-ui');
    expect(await scan()).toBe('');
    expect(await scan()).toBe('');

    const shown = await scan();
    const expected = contributionConsentLines({ command: 'opena2a' })
      .map((line) => (line === '' ? '' : `  ${line}`))
      .join('\n');
    expect(shown).toBe(`\n${expected}\n\n`);
  });

  it('names the token, the three tools and what the user gets', async () => {
    await scan();
    await scan();
    const shown = await scan();
    const read = shown.replace(/\s+/g, ' ');

    expect(read).toContain('a token made on this device');
    expect(read).toContain('carries the same token, so the Registry can link them to each other.');
    for (const tool of ['opena2a-cli', 'hackmyagent', 'ai-trust']) expect(read, tool).toContain(tool);
    expect(shown.split('\n').some((line) => line.startsWith('  What you get: '))).toBe(true);
    expect(read).toContain('the findings: the id of the check, the same id as its name, its severity');
    expect(read).toContain('Turn on: opena2a config contribute on');
    expect(read).toContain('Turn off: opena2a config contribute off');
  });

  it('is shown once: the next scans print nothing, and sharing stays off', async () => {
    await scan();
    await scan();
    expect(await scan()).not.toBe('');

    expect(await scan()).toBe('');
    expect(await scan()).toBe('');
    expect(getScanCount()).toBe(5);
    expect(shouldPromptContribute()).toBe(false);
    expect(isContributeEnabled()).toBe(false);
    expect(await readContributeChoice()).toBe(false);
  });

  it('is shown again once the last one is more than 30 days old', async () => {
    await scan();
    await scan();
    expect(await scan()).not.toBe('');

    const configPath = path.join(tempHome, 'config.json');
    const config = JSON.parse(fs.readFileSync(configPath, 'utf-8'));
    const day = 24 * 60 * 60 * 1000;
    config.telemetry.contributePromptDismissedAt = new Date(Date.now() - 29 * day).toISOString();
    fs.writeFileSync(configPath, JSON.stringify(config));
    expect(await scan()).toBe('');

    config.telemetry.scanCount = getScanCount();
    config.telemetry.contributePromptDismissedAt = new Date(Date.now() - 31 * day).toISOString();
    fs.writeFileSync(configPath, JSON.stringify(config));
    expect(await scan()).toContain('What you get: ');
  });

  it('is not printed in machine-readable output or while sharing is on', async () => {
    await scan();
    await scan();
    expect(await scan({ machineReadable: true })).toBe('');
    expect(shouldPromptContribute()).toBe(true);

    setContributeEnabled(true);
    expect(await scan()).toBe('');
    expect(await readContributeChoice()).toBe(true);
  });
});

describe('readContributeChoice', () => {
  let tempHome: string;
  let prevHome: string | undefined;

  beforeEach(() => {
    tempHome = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-contribute-choice-'));
    prevHome = process.env.OPENA2A_HOME;
    process.env.OPENA2A_HOME = tempHome;
  });

  afterEach(() => {
    if (prevHome === undefined) delete process.env.OPENA2A_HOME;
    else process.env.OPENA2A_HOME = prevHome;
    fs.rmSync(tempHome, { recursive: true, force: true });
  });

  it('is undefined when no config file exists, and reading creates none', async () => {
    expect(await readContributeChoice()).toBeUndefined();
    expect(fs.readdirSync(tempHome)).toEqual([]);
  });

  it('is undefined when the file holds no choice or cannot be parsed', async () => {
    fs.writeFileSync(path.join(tempHome, 'config.json'), JSON.stringify({ version: 1 }));
    expect(await readContributeChoice()).toBeUndefined();
    fs.writeFileSync(path.join(tempHome, 'config.json'), '{ not json');
    expect(await readContributeChoice()).toBeUndefined();
  });

  it('is the saved value once a choice is saved', async () => {
    seedConfig(tempHome);
    expect(await readContributeChoice()).toBeUndefined();
    setContributeEnabled(true);
    expect(await readContributeChoice()).toBe(true);
    setContributeEnabled(false);
    expect(await readContributeChoice()).toBe(false);
  });
});
