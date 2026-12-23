/**
 * A Registry trust answer in words.
 *
 * `detect --registry`, `mcp audit`, `mcp verify` and `verify` printed a trust
 * answer as a bare number in one colour: a blocked package read `trust: 5` in
 * cyan, and one the Registry lists and never scanned read `0 / 100` in red.
 * The answer is now the level's name beside its number in the tone `check`
 * gives it, and the names are read from @opena2a/cli-ui, the package the
 * check block is rendered from, so this file holds no table of its own.
 */
import { describe, it, expect, vi, afterEach } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { renderCheckBlock, trustLevelLabel, NO_SCAN_RESULT_SHORT_TEXT } from '@opena2a/cli-ui';
import {
  TRUST_NEXT_STEP_HELP,
  TRUST_NEXT_STEP_USAGE,
  TRUST_NOT_IN_REGISTRY,
  describeTrustAnswer,
  loadTrustWords,
  paintTrust,
  trustAdviceLine,
  trustNextStep,
} from '../../src/util/trust-answer.js';

const words = await loadTrustWords();

/** The check block's verdict line for a registry verdict, which is what `check` prints. */
function checkVerdict(verdict: string, trustLevel: number): { text: string; tone: string } {
  return renderCheckBlock({ name: 'pkg', trustLevel, trustScore: 0, verdict }).verdict;
}

describe('a trust answer is its level in words', () => {
  it('names every level with the word the check block uses, beside its number', () => {
    for (const level of [0, 1, 3, 4]) {
      const view = describeTrustAnswer(words, { trustLevel: level });
      expect(view.levelName).toBe(trustLevelLabel(level));
      expect(view.label).toBe(`${trustLevelLabel(level)} (level ${level} of 4)`);
    }
    expect(describeTrustAnswer(words, { trustLevel: 0 }).label).toBe('Blocked (level 0 of 4)');
    expect(describeTrustAnswer(words, { trustLevel: 1 }).label).toBe('Warning (level 1 of 4)');
    expect(describeTrustAnswer(words, { trustLevel: 3 }).label).toBe('Scanned (level 3 of 4)');
    expect(describeTrustAnswer(words, { trustLevel: 4 }).label).toBe('Verified (level 4 of 4)');
  });

  it('gives Blocked and Warning the tone and the sentence `check` gives them', () => {
    const blocked = describeTrustAnswer(words, { trustLevel: 0, verdict: 'blocked' });
    expect(blocked).toMatchObject({ needsAction: true, tone: 'critical', advice: checkVerdict('blocked', 0).text });
    expect(blocked.tone).toBe(checkVerdict('blocked', 0).tone);

    const warning = describeTrustAnswer(words, { trustLevel: 1, verdict: 'warning' });
    expect(warning).toMatchObject({ needsAction: true, tone: 'warning', advice: checkVerdict('warning', 1).text });
    expect(warning.tone).toBe(checkVerdict('warning', 1).tone);
  });

  it('gives a scanned or verified answer the good tone and nothing to do', () => {
    for (const level of [3, 4]) {
      expect(describeTrustAnswer(words, { trustLevel: level, verdict: 'passed' })).toMatchObject({
        needsAction: false,
        scanned: true,
        tone: 'good',
        advice: null,
      });
    }
  });

  it('shows a listed, never-scanned package as not scanned, in no colour of a result', () => {
    const listed = describeTrustAnswer(words, { trustLevel: 2, verdict: 'listed' });
    expect(listed.label).toBe(`${NO_SCAN_RESULT_SHORT_TEXT} (Listed, level 2 of 4)`);
    expect(listed.label).toContain('not scanned');
    expect(listed).toMatchObject({ scanned: false, needsAction: false, tone: 'dim', advice: null });
  });

  it('shows an answer as Blocked or Warning when its verdict says so, whatever its number', () => {
    expect(describeTrustAnswer(words, { trustLevel: 3, verdict: 'blocked' }).label).toBe('Blocked (level 0 of 4)');
    expect(describeTrustAnswer(words, { trustLevel: 3, verdict: 'failed' }).label).toBe('Blocked (level 0 of 4)');
    expect(describeTrustAnswer(words, { trustLevel: 4, verdict: 'warnings' }).label).toBe('Warning (level 1 of 4)');
    expect(describeTrustAnswer(words, { verdict: 'blocked' }).label).toBe('Blocked (level 0 of 4)');
    // A passing verdict never lifts a low number, and never lowers a Verified one.
    expect(describeTrustAnswer(words, { trustLevel: 0, verdict: 'passed' }).label).toBe('Blocked (level 0 of 4)');
    expect(describeTrustAnswer(words, { trustLevel: 4, verdict: 'passed' }).label).toBe('Verified (level 4 of 4)');
  });

  // The registry answers a name it has no record of with level 0 and the
  // verdict "unknown"; the client marks that answer `found: false`.
  it('reads an answer without a record as not in registry, never as the level beside it', () => {
    for (const input of [
      { found: false, trustLevel: 0, verdict: 'unknown' },
      { found: false, trustLevel: 0, verdict: 'blocked' },
      { found: false, trustLevel: 3, verdict: 'passed' },
      { found: false },
    ]) {
      const view = describeTrustAnswer(words, input);
      expect(view).toEqual({
        inRegistry: false,
        level: null,
        levelName: null,
        scanned: false,
        needsAction: false,
        label: 'not in registry',
        tone: 'dim',
        advice: null,
      });
      expect(view.label).toBe(TRUST_NOT_IN_REGISTRY);
      expect(trustAdviceLine(view, 'pkg')).toBeNull();
    }
    // The same level with a record is the level it says.
    expect(describeTrustAnswer(words, { found: true, trustLevel: 0, verdict: 'blocked' })).toMatchObject({
      inRegistry: true,
      label: 'Blocked (level 0 of 4)',
      tone: 'critical',
    });
    expect(describeTrustAnswer(words, { trustLevel: 0 }).inRegistry).toBe(true);
  });

  it('says so when the answer names no level, and asks for nothing', () => {
    for (const input of [{}, { verdict: 'trusted' }, { trustLevel: 7 }, { trustLevel: 2.5 }, { trustLevel: '0' }]) {
      const view = describeTrustAnswer(words, input);
      expect(view).toMatchObject({ level: null, levelName: null, needsAction: false, tone: 'dim', advice: null });
      expect(view.label).toBe('level not given by the registry');
    }
  });
});

describe('the next step of a Blocked or Warning answer', () => {
  it('is one command: `opena2a check` with the package name', () => {
    expect(trustNextStep('@scope/pkg')).toBe('opena2a check @scope/pkg');
    expect(trustNextStep('pkg')).toBe(TRUST_NEXT_STEP_USAGE.replace('<package>', 'pkg'));
    expect(TRUST_NEXT_STEP_HELP).toContain(`$ ${TRUST_NEXT_STEP_USAGE}`);
  });

  it('writes a name that is not of npm form as one shell word', () => {
    expect(trustNextStep('pkg; rm -rf ~')).toBe(`opena2a check 'pkg; rm -rf ~'`);
    expect(trustNextStep('$(id)')).toBe(`opena2a check '$(id)'`);
    expect(trustNextStep('$&')).toBe(`opena2a check '$&'`);
  });

  it('follows a Blocked and a Warning answer, and no other', () => {
    const line = (trustLevel: number) => trustAdviceLine(describeTrustAnswer(words, { trustLevel }), 'pkg');
    expect(line(0)).toBe(`${checkVerdict('blocked', 0).text}. Next: opena2a check pkg`);
    expect(line(1)).toBe(`${checkVerdict('warning', 1).text}. Next: opena2a check pkg`);
    expect(line(2)).toBeNull();
    expect(line(3)).toBeNull();
    expect(line(4)).toBeNull();
    expect(trustAdviceLine(describeTrustAnswer(words, { trustLevel: 0 }), null)).toBeNull();
  });
});

describe('the colour of a trust answer', () => {
  const stdout = process.stdout as { isTTY?: boolean };
  const savedTty = stdout.isTTY;
  const savedNoColor = process.env.NO_COLOR;

  afterEach(() => {
    stdout.isTTY = savedTty;
    if (savedNoColor === undefined) delete process.env.NO_COLOR;
    else process.env.NO_COLOR = savedNoColor;
    vi.resetModules();
  });

  it('is red for Blocked and yellow for Warning on a terminal, never cyan and never plain', async () => {
    stdout.isTTY = true;
    delete process.env.NO_COLOR;
    vi.resetModules();
    const fresh = await import('../../src/util/trust-answer.js');

    const blocked = fresh.describeTrustAnswer(words, { trustLevel: 0 });
    const warning = fresh.describeTrustAnswer(words, { trustLevel: 1 });
    const listed = fresh.describeTrustAnswer(words, { trustLevel: 2 });
    expect(fresh.paintTrust(blocked.tone, blocked.label)).toBe('\x1b[31mBlocked (level 0 of 4)\x1b[39m');
    expect(fresh.paintTrust(warning.tone, warning.label)).toBe('\x1b[33mWarning (level 1 of 4)\x1b[39m');
    // Not scanned is dim: neither the red of Blocked nor the yellow of Warning.
    expect(fresh.paintTrust(listed.tone, listed.label)).toBe('\x1b[2mnot scanned (Listed, level 2 of 4)\x1b[22m');
  });

  it('adds nothing where colour is off', () => {
    expect(paintTrust('critical', 'Blocked (level 0 of 4)')).toBe('Blocked (level 0 of 4)');
  });
});

describe('the words are not written a second time', () => {
  it('the level names appear nowhere in the source of the presenter or of the three commands', () => {
    const src = path.join(__dirname, '..', '..', 'src');
    const names = [0, 1, 2, 3, 4].map((level) => trustLevelLabel(level));
    // A quoted level name on its own is an entry of a table of words.
    const table = new RegExp(`['"\`](?:${names.join('|')})['"\`]`);
    for (const file of ['util/trust-answer.ts', 'commands/mcp-audit.ts', 'commands/verify.ts']) {
      expect(table.test(fs.readFileSync(path.join(src, file), 'utf-8')), file).toBe(false);
    }
  });
});
