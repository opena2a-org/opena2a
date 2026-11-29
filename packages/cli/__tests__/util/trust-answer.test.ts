/**
 * One wording of a registry trust answer for detect --registry, mcp audit,
 * mcp verify and verify: the level's word from @opena2a/cli-ui (the source
 * `check` renders from) beside its number, a red or yellow tone for Blocked
 * and Warning with a next step, and a listed, never-scanned package as
 * "not scanned" in no colour of a bad result.
 */
import { describe, it, expect } from 'vitest';
import { trustLevelLabel } from '@opena2a/cli-ui';
import {
  describeTrustAnswer,
  loadTrustWords,
  trustNextStep,
  TRUST_NEXT_STEP_HELP,
} from '../../src/util/trust-answer.js';

describe('describeTrustAnswer', () => {
  it('takes each word from cli-ui, the source check uses', async () => {
    const words = await loadTrustWords();
    for (const level of [0, 1, 2, 3, 4]) {
      const view = describeTrustAnswer({ trustLevel: level }, words);
      expect(view.word).toBe(trustLevelLabel(level));
      expect(view.text.startsWith(`${trustLevelLabel(level)} (level ${level} of 4)`)).toBe(true);
    }
  });

  it('gives Blocked a critical tone and a next step', async () => {
    const view = describeTrustAnswer({ trustLevel: 0, verdict: 'blocked' }, await loadTrustWords());
    expect(view).toMatchObject({ word: 'Blocked', text: 'Blocked (level 0 of 4), do not use', tone: 'critical', needsAction: true });
  });

  it('gives Warning a warning tone and a next step', async () => {
    const view = describeTrustAnswer({ trustLevel: 1, verdict: 'warnings' }, await loadTrustWords());
    expect(view).toMatchObject({ word: 'Warning', text: 'Warning (level 1 of 4), review before use', tone: 'warning', needsAction: true });
  });

  it('reads a blocked verdict as Blocked whatever the level says', async () => {
    const view = describeTrustAnswer({ trustLevel: 3, verdict: 'blocked' }, await loadTrustWords());
    expect(view.word).toBe('Blocked');
    expect(view.tone).toBe('critical');
  });

  it('shows a listed record as not scanned, in a neutral tone, even beside a level of 0', async () => {
    const words = await loadTrustWords();
    for (const trustLevel of [2, 0, undefined]) {
      const view = describeTrustAnswer({ trustLevel, verdict: 'listed' }, words);
      expect(view).toMatchObject({ word: 'Listed', text: 'Listed (level 2 of 4), not scanned', tone: 'neutral', notScanned: true, needsAction: false });
    }
  });

  it('does not read a missing level as Blocked', async () => {
    const view = describeTrustAnswer({ verdict: 'unknown' }, await loadTrustWords());
    expect(view).toMatchObject({ level: null, word: 'Unknown', tone: 'neutral', needsAction: false });
  });
});

describe('trustNextStep', () => {
  it('is the command --help names, with the package in place of <package>', () => {
    expect(trustNextStep('@scope/pkg')).toBe(TRUST_NEXT_STEP_HELP.replace('<package>', '@scope/pkg'));
    expect(trustNextStep('express')).toBe('opena2a check express');
  });

  it('quotes a name that is not a plain npm name', () => {
    expect(trustNextStep("a b;$(x)'")).toBe(`opena2a check 'a b;$(x)'\\'''`);
  });
});
