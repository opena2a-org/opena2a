/**
 * The CLI turns usage events off under DO_NOT_TRACK itself, so the result
 * does not depend on whether the installed usage SDK knows that variable.
 *
 * The stand-in SDK below knows only what every SDK version knows, the
 * variable OPENA2A_TELEMETRY. It reads the environment object handed to it,
 * keeps its state in memory, opens no file and has no sender: no case here
 * sends an event or touches the real configuration.
 */
import { describe, expect, it } from 'vitest';

import { doNotTrack, startUsageTelemetry } from '../../src/util/usage-gate.js';

interface StandInStatus {
  enabled: boolean;
  suppressedBy?: 'ci' | 'do-not-track' | 'env-opt-out' | 'test-runner' | 'ephemeral-home';
  configPath: string;
  policyURL: string;
  installId: string | null;
}

const OPTIONS = { tool: 'opena2a-cli', version: '0.0.0-test' };

function isOffValue(value: string | undefined): boolean {
  if (value === undefined) return false;
  return ['off', '0', 'false', 'no'].includes(value.toLowerCase());
}

/**
 * An SDK that has never heard of DO_NOT_TRACK. `init` notes the value of
 * OPENA2A_TELEMETRY at the time of the call and turns its session on unless
 * that value is an off value. `setOptOut` saves the choice and copies it
 * onto the running session without reading the environment.
 */
function standInSdk(env: NodeJS.ProcessEnv, failInit = false) {
  const seenByInit: Array<string | undefined> = [];
  let savedChoice = true;
  let sessionOn = false;

  const status = (): StandInStatus => ({
    enabled: sessionOn,
    configPath: '/stand-in/telemetry.json',
    policyURL: 'https://opena2a.org/telemetry',
    installId: sessionOn ? 'stand-in-install-id' : null,
  });

  return {
    seenByInit,
    savedChoice: () => savedChoice,
    /** Whether the SDK would send the next event. */
    wouldSend: () => sessionOn,
    async init(_options: typeof OPTIONS): Promise<void> {
      seenByInit.push(env.OPENA2A_TELEMETRY);
      if (failInit) throw new Error('init failed');
      sessionOn = savedChoice && !isOffValue(env.OPENA2A_TELEMETRY);
    },
    status,
    setOptOut(enabled: boolean): StandInStatus {
      savedChoice = enabled;
      sessionOn = enabled;
      return status();
    },
  };
}

/** Lets a start of the SDK that `setOptOut` began run to its end. */
async function settle(): Promise<void> {
  await new Promise<void>((done) => setImmediate(done));
}

describe('doNotTrack', () => {
  it.each(['1', 'true', 'yes', 'on', ' 1 ', 'anything'])('is true for %j', (value) => {
    expect(doNotTrack({ DO_NOT_TRACK: value })).toBe(true);
  });

  it.each(['', '   ', '0', 'false', 'no', 'FALSE', ' No '])('is false for %j', (value) => {
    expect(doNotTrack({ DO_NOT_TRACK: value })).toBe(false);
  });

  it('is false when the variable is unset', () => {
    expect(doNotTrack({})).toBe(false);
  });
});

describe('startUsageTelemetry with DO_NOT_TRACK=1', () => {
  it('starts the SDK with OPENA2A_TELEMETRY=off and leaves the variable unset afterwards', async () => {
    const env: NodeJS.ProcessEnv = { DO_NOT_TRACK: '1' };
    const sdk = standInSdk(env);

    const usage = await startUsageTelemetry(sdk, OPTIONS, env);

    expect(sdk.seenByInit).toEqual(['off']);
    expect('OPENA2A_TELEMETRY' in env).toBe(false);
    expect(env.DO_NOT_TRACK).toBe('1');
    expect(sdk.wouldSend()).toBe(false);
    expect(usage.status()).toEqual({
      enabled: false,
      suppressedBy: 'do-not-track',
      configPath: '/stand-in/telemetry.json',
      policyURL: 'https://opena2a.org/telemetry',
      installId: null,
    });
  });

  it('does the same with OPENA2A_TELEMETRY=on set beside it, and puts "on" back', async () => {
    const env: NodeJS.ProcessEnv = { DO_NOT_TRACK: '1', OPENA2A_TELEMETRY: 'on' };
    const sdk = standInSdk(env);

    const usage = await startUsageTelemetry(sdk, OPTIONS, env);

    expect(sdk.seenByInit).toEqual(['off']);
    expect(env.OPENA2A_TELEMETRY).toBe('on');
    expect(sdk.wouldSend()).toBe(false);
    expect(usage.status()).toMatchObject({ enabled: false, suppressedBy: 'do-not-track' });
  });

  it('puts the old value back when init throws', async () => {
    const env: NodeJS.ProcessEnv = { DO_NOT_TRACK: '1', OPENA2A_TELEMETRY: 'on' };
    const sdk = standInSdk(env, true);

    await expect(startUsageTelemetry(sdk, OPTIONS, env)).rejects.toThrow('init failed');

    expect(sdk.seenByInit).toEqual(['off']);
    expect(env.OPENA2A_TELEMETRY).toBe('on');
  });

  it('leaves the variable unset when init throws and it was unset before', async () => {
    const env: NodeJS.ProcessEnv = { DO_NOT_TRACK: '1' };
    const sdk = standInSdk(env, true);

    await expect(startUsageTelemetry(sdk, OPTIONS, env)).rejects.toThrow('init failed');

    expect('OPENA2A_TELEMETRY' in env).toBe(false);
  });

  it('saves the choice of setOptOut(true), reports off, and keeps the SDK from sending', async () => {
    const env: NodeJS.ProcessEnv = { DO_NOT_TRACK: '1', OPENA2A_TELEMETRY: 'on' };
    const sdk = standInSdk(env);
    const usage = await startUsageTelemetry(sdk, OPTIONS, env);

    const reported = usage.setOptOut(true);

    expect(reported).toMatchObject({ enabled: false, suppressedBy: 'do-not-track' });
    expect(sdk.savedChoice()).toBe(true);
    // The stand-in's setOptOut turned its session on; the gate started the
    // SDK again with the off value before handing control back.
    expect(sdk.seenByInit).toEqual(['off', 'off']);
    expect(sdk.wouldSend()).toBe(false);
    expect(usage.status()).toMatchObject({ enabled: false, suppressedBy: 'do-not-track' });

    await settle();
    expect(env.OPENA2A_TELEMETRY).toBe('on');
    expect(sdk.wouldSend()).toBe(false);
  });

  it('puts the variable back once, after two setOptOut calls in a row', async () => {
    const env: NodeJS.ProcessEnv = { DO_NOT_TRACK: '1' };
    const sdk = standInSdk(env);
    const usage = await startUsageTelemetry(sdk, OPTIONS, env);

    usage.setOptOut(true);
    usage.setOptOut(false);
    usage.setOptOut(true);

    await settle();
    expect('OPENA2A_TELEMETRY' in env).toBe(false);
    expect(sdk.savedChoice()).toBe(true);
    expect(sdk.wouldSend()).toBe(false);
  });

  it('saves the choice of setOptOut(false) and reports off', async () => {
    const env: NodeJS.ProcessEnv = { DO_NOT_TRACK: '1' };
    const sdk = standInSdk(env);
    const usage = await startUsageTelemetry(sdk, OPTIONS, env);

    expect(usage.setOptOut(false)).toMatchObject({ enabled: false, suppressedBy: 'do-not-track' });
    expect(sdk.savedChoice()).toBe(false);

    await settle();
    expect('OPENA2A_TELEMETRY' in env).toBe(false);
  });
});

describe('startUsageTelemetry without DO_NOT_TRACK', () => {
  const NOT_SET: Array<[string, NodeJS.ProcessEnv]> = [
    ['unset', {}],
    ['empty', { DO_NOT_TRACK: '' }],
    ['0', { DO_NOT_TRACK: '0' }],
    ['false', { DO_NOT_TRACK: 'false' }],
    ['no', { DO_NOT_TRACK: 'no' }],
  ];

  it.each(NOT_SET)('DO_NOT_TRACK %s: init sees no OPENA2A_TELEMETRY and the status is the SDK\'s own', async (_label, base) => {
    const env: NodeJS.ProcessEnv = { ...base };
    const sdk = standInSdk(env);

    const usage = await startUsageTelemetry(sdk, OPTIONS, env);

    expect(sdk.seenByInit).toEqual([undefined]);
    expect('OPENA2A_TELEMETRY' in env).toBe(false);
    expect(usage.status).toBe(sdk.status);
    expect(usage.setOptOut).toBe(sdk.setOptOut);
    expect(usage.status()).toEqual({
      enabled: true,
      configPath: '/stand-in/telemetry.json',
      policyURL: 'https://opena2a.org/telemetry',
      installId: 'stand-in-install-id',
    });
  });

  it.each(NOT_SET)('DO_NOT_TRACK %s: init sees the caller\'s OPENA2A_TELEMETRY=off and the status is the SDK\'s own', async (_label, base) => {
    const env: NodeJS.ProcessEnv = { ...base, OPENA2A_TELEMETRY: 'off' };
    const sdk = standInSdk(env);

    const usage = await startUsageTelemetry(sdk, OPTIONS, env);

    expect(sdk.seenByInit).toEqual(['off']);
    expect(env.OPENA2A_TELEMETRY).toBe('off');
    expect(usage.status).toBe(sdk.status);
    // The stand-in gives no reason, and the gate adds none of its own.
    expect(usage.status()).toEqual({
      enabled: false,
      configPath: '/stand-in/telemetry.json',
      policyURL: 'https://opena2a.org/telemetry',
      installId: null,
    });
  });

  it.each(NOT_SET)('DO_NOT_TRACK %s: init sees the caller\'s OPENA2A_TELEMETRY=on', async (_label, base) => {
    const env: NodeJS.ProcessEnv = { ...base, OPENA2A_TELEMETRY: 'on' };
    const sdk = standInSdk(env);

    const usage = await startUsageTelemetry(sdk, OPTIONS, env);

    expect(sdk.seenByInit).toEqual(['on']);
    expect(env.OPENA2A_TELEMETRY).toBe('on');
    expect(usage.status()).toMatchObject({ enabled: true });
    expect(usage.status().suppressedBy).toBeUndefined();
  });
});
