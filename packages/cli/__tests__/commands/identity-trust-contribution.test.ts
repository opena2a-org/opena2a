import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

// `identity trust` sent every user's trust factors to the Registry under the
// one package name `agent-trust`, each factor that was not active as a
// finding numbered by its position. That name is no package another user can
// look up, so with sharing turned on the command now builds no report and
// sends nothing. The run is still counted toward the prompt that offers
// sharing.

const submission = vi.hoisted(() => ({
  recordScanAndMaybePrompt: vi.fn(async () => undefined),
  isContributeEnabled: vi.fn(async () => true),
  getRegistryUrl: vi.fn(async () => 'https://api.oa2a.org'),
  submitScanReport: vi.fn(async () => true),
}));

vi.mock('../../src/util/report-submission.js', () => ({
  recordScanAndMaybePrompt: submission.recordScanAndMaybePrompt,
  isContributeEnabled: submission.isContributeEnabled,
  getRegistryUrl: submission.getRegistryUrl,
  submitScanReport: submission.submitScanReport,
}));

vi.mock('../../src/util/identity-auth-lookup.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../src/util/identity-auth-lookup.js')>();
  return { ...actual, storedServerUrl: () => undefined };
});

vi.mock('@opena2a/aim-core', () => ({
  AIMCore: class {
    getIdentity(): object { return { agentId: 'agent-1' }; }
    calculateTrust(): object {
      return { score: 40, grade: 'D', factors: { secretsManaged: 0, configSigned: 1 } };
    }
  },
}));

const { identity } = await import('../../src/commands/identity.js');

let dir: string;

beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-identity-trust-'));
  for (const fn of Object.values(submission)) fn.mockClear();
  vi.spyOn(process.stdout, 'write').mockImplementation(() => true);
  vi.spyOn(process.stderr, 'write').mockImplementation(() => true);
});

afterEach(() => {
  vi.restoreAllMocks();
  fs.rmSync(dir, { recursive: true, force: true });
});

describe('identity trust with sharing turned on', () => {
  it('sends no report, though a trust factor is not active', async () => {
    const code = await identity({ subcommand: 'trust', dir });

    expect(code).toBe(0);
    expect(submission.submitScanReport).not.toHaveBeenCalled();
  });

  it('counts the run toward the prompt that offers sharing', async () => {
    await identity({ subcommand: 'trust', dir });

    expect(submission.recordScanAndMaybePrompt).toHaveBeenCalledTimes(1);
  });
});
