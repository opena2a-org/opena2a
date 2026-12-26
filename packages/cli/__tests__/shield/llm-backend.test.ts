import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { tmpdir } from 'node:os';

// ---------------------------------------------------------------------------
// Mock node:os so that homedir() returns our temp directory.
// ---------------------------------------------------------------------------

let _mockHomeDir = '';

vi.mock('node:os', async (importOriginal) => {
  const actual = await importOriginal<typeof import('node:os')>();
  return {
    ...actual,
    homedir: () => _mockHomeDir,
  };
});

// Mock @opena2a/shared for LLM consent checks. The stored choice is
// `_llmEnabled`; `_sharedState` makes the stored choice unreadable in one of
// three ways. A cell that sets `_sharedState` registers the factory again,
// resets the modules and imports the backend afresh, so the shared package is
// loaded again in that state.
let _llmEnabled = true;
let _sharedState: 'loads' | 'does-not-load' | 'function-missing' | 'function-throws' = 'loads';

function sharedPackage(): Record<string, unknown> {
  if (_sharedState === 'does-not-load') {
    throw new Error('the shared package does not load');
  }
  if (_sharedState === 'function-missing') {
    return { setLlmEnabled: (v: boolean) => { _llmEnabled = v; } };
  }
  return {
    isLlmEnabled: () => {
      if (_sharedState === 'function-throws') throw new Error('the stored choice cannot be read');
      return _llmEnabled;
    },
    setLlmEnabled: (v: boolean) => { _llmEnabled = v; },
  };
}

vi.mock('@opena2a/shared', () => sharedPackage());

// Mock the PATH lookup for Claude Code CLI detection: the backend finds
// `claude` with programOnPath, which starts nothing, so whether the model CLI
// is "installed" is this value and never the test machine's PATH.
let _claudePath: string | null = '/usr/local/bin/claude';
let _execFileResult: string | null = null;
// Every program start the backend asks for, answered or refused, by command.
let _programStarts: string[] = [];

vi.mock('../../src/util/program-on-path.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../src/util/program-on-path.js')>();
  return {
    ...actual,
    programOnPath: (name: string, env?: NodeJS.ProcessEnv) =>
      name === 'claude' ? _claudePath : actual.programOnPath(name, env),
  };
});

// Mock node:child_process for the Claude Code CLI call. No program is ever
// started from this file: a model CLI start, by bare name or by any path, is
// answered here, and any other start fails the test.
vi.mock('node:child_process', async (importOriginal) => {
  const actual = await importOriginal<typeof import('node:child_process')>();
  return {
    ...actual,
    execFileSync: (cmd: string, _args?: string[], _opts?: unknown) => {
      _programStarts.push(cmd);
      // Handle 'claude' CLI calls (used by callClaudeCode)
      if (cmd === 'claude' || cmd.endsWith('/claude')) {
        if (_execFileResult === null) throw new Error('command failed');
        return _execFileResult;
      }
      throw new Error(`unexpected program start in llm-backend.test.ts: ${cmd}`);
    },
  };
});

// Import after mocks
const {
  isClaudeCodeAvailable,
  detectBackend,
  callClaudeCode,
  callLlm,
} = await import('../../src/shield/llm-backend.js');

/**
 * The backend module imported afresh, with the stored choice unreadable in
 * the way named: the shared package is loaded again by the fresh module.
 */
async function backendWithUnreadableConsent(
  state: 'does-not-load' | 'function-missing' | 'function-throws',
): Promise<typeof import('../../src/shield/llm-backend.js')> {
  _sharedState = state;
  vi.doMock('@opena2a/shared', () => sharedPackage());
  vi.resetModules();
  return import('../../src/shield/llm-backend.js');
}

/** A fetch that records every request and answers none. */
function refuseRequests(): ReturnType<typeof vi.fn> {
  const requests = vi.fn(async () => {
    throw new Error('unexpected request in llm-backend.test.ts');
  });
  vi.stubGlobal('fetch', requests);
  return requests;
}

// ---------------------------------------------------------------------------
// Temp directory setup
// ---------------------------------------------------------------------------

let tempDir: string;
let savedEnv: Record<string, string | undefined>;

beforeEach(() => {
  tempDir = fs.mkdtempSync(path.join(tmpdir(), 'shield-backend-test-'));
  _mockHomeDir = tempDir;
  _llmEnabled = true;
  _sharedState = 'loads';
  _claudePath = '/usr/local/bin/claude';
  _execFileResult = null;
  _programStarts = [];
  savedEnv = {
    ANTHROPIC_API_KEY: process.env.ANTHROPIC_API_KEY,
    CLAUDECODE: process.env.CLAUDECODE,
  };
  delete process.env.CLAUDECODE;
  process.env.ANTHROPIC_API_KEY = 'test-key-for-unit-tests';
});

afterEach(() => {
  if (_sharedState !== 'loads') {
    // Put the readable stored choice back for the cells that follow.
    _sharedState = 'loads';
    vi.doMock('@opena2a/shared', () => sharedPackage());
    vi.resetModules();
  }
  vi.unstubAllGlobals();
  fs.rmSync(tempDir, { recursive: true, force: true });
  for (const [k, v] of Object.entries(savedEnv)) {
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
});

// ===========================================================================
// 1. isClaudeCodeAvailable
// ===========================================================================

describe('isClaudeCodeAvailable', () => {
  it('returns true when claude is available and not nested', () => {
    _claudePath = '/usr/local/bin/claude';
    delete process.env.CLAUDECODE;
    expect(isClaudeCodeAvailable()).toBe(true);
  });

  it('returns false when claude binary is not found', () => {
    _claudePath = null;
    expect(isClaudeCodeAvailable()).toBe(false);
  });

  it('returns false when CLAUDECODE is set (nesting prevention)', () => {
    _claudePath = '/usr/local/bin/claude';
    process.env.CLAUDECODE = '1';
    expect(isClaudeCodeAvailable()).toBe(false);
  });
});

// ===========================================================================
// 2. detectBackend
// ===========================================================================

describe('detectBackend', () => {
  // The stored consent is read first. The four cells: consent off or
  // unreadable answers 'none' whichever backend is there; consent on answers
  // the model CLI first, then the API key.
  it('answers none when consent is off and the model CLI is available', async () => {
    _llmEnabled = false;
    _claudePath = '/usr/local/bin/claude';
    delete process.env.CLAUDECODE;

    const result = await detectBackend();
    expect(result.backend).toBe('none');
    expect(result.apiKey).toBeUndefined();
  });

  it('answers none when the shared package does not load, the model CLI is not available and an API key is set', async () => {
    _claudePath = null;
    process.env.ANTHROPIC_API_KEY = 'sk-test';
    const fresh = await backendWithUnreadableConsent('does-not-load');

    const result = await fresh.detectBackend();
    expect(result.backend).toBe('none');
    expect(result.apiKey).toBeUndefined();
  });

  it('answers claude-code when consent is on and the model CLI is available', async () => {
    _llmEnabled = true;
    _claudePath = '/usr/local/bin/claude';
    delete process.env.CLAUDECODE;

    const result = await detectBackend();
    expect(result.backend).toBe('claude-code');
    expect(result.apiKey).toBeUndefined();
  });

  it('answers api when consent is on, the model CLI is not available and an API key is set', async () => {
    _claudePath = null;
    process.env.ANTHROPIC_API_KEY = 'sk-test';
    _llmEnabled = true;

    const result = await detectBackend();
    expect(result.backend).toBe('api');
    expect(result.apiKey).toBe('sk-test');
  });

  it.each([
    ['the shared package does not load', 'does-not-load'],
    ['the shared package has no isLlmEnabled', 'function-missing'],
    ['isLlmEnabled throws', 'function-throws'],
  ] as const)('answers none when %s, with the model CLI available and an API key set', async (_label, state) => {
    _llmEnabled = true;
    _claudePath = '/usr/local/bin/claude';
    delete process.env.CLAUDECODE;
    process.env.ANTHROPIC_API_KEY = 'sk-test';
    const fresh = await backendWithUnreadableConsent(state);

    const result = await fresh.detectBackend();
    expect(result.backend).toBe('none');
    expect(result.apiKey).toBeUndefined();
  });

  it('answers none when the stored choice is not the boolean true', async () => {
    (_llmEnabled as unknown) = 'yes';
    _claudePath = '/usr/local/bin/claude';
    process.env.ANTHROPIC_API_KEY = 'sk-test';

    const result = await detectBackend();
    expect(result.backend).toBe('none');
  });

  it('falls back to api when nested in Claude Code, with consent on', async () => {
    _claudePath = '/usr/local/bin/claude';
    process.env.CLAUDECODE = '1';
    process.env.ANTHROPIC_API_KEY = 'sk-test';
    _llmEnabled = true;

    const result = await detectBackend();
    expect(result.backend).toBe('api');
    expect(result.apiKey).toBe('sk-test');
  });

  it('returns none when consent is on and no backend is available', async () => {
    _llmEnabled = true;
    _claudePath = null;
    delete process.env.ANTHROPIC_API_KEY;

    const result = await detectBackend();
    expect(result.backend).toBe('none');
  });

  it('returns none when API key exists but LLM disabled', async () => {
    _claudePath = null;
    process.env.ANTHROPIC_API_KEY = 'sk-test';
    _llmEnabled = false;

    const result = await detectBackend();
    expect(result.backend).toBe('none');
  });
});

// ===========================================================================
// 3. callClaudeCode
// ===========================================================================

describe('callClaudeCode', () => {
  it('returns parsed response on success', () => {
    _execFileResult = JSON.stringify({
      result: '{"severity": "low", "explanation": "benign"}',
      cost_usd: 0.001,
      duration_ms: 500,
      num_turns: 1,
    });

    const result = callClaudeCode('system prompt', 'user prompt', 200);
    expect(result).not.toBeNull();
    expect(result!.text).toBe('{"severity": "low", "explanation": "benign"}');
    expect(result!.backend).toBe('claude-code');
    expect(result!.inputTokens).toBeGreaterThan(0);
    expect(result!.outputTokens).toBeGreaterThan(0);
  });

  it('returns null when command fails', () => {
    _execFileResult = null; // will throw

    const result = callClaudeCode('system', 'user', 200);
    expect(result).toBeNull();
  });

  it('returns null when result is empty', () => {
    _execFileResult = JSON.stringify({ result: '' });

    const result = callClaudeCode('system', 'user', 200);
    expect(result).toBeNull();
  });

  it('estimates tokens from text length', () => {
    const longSystem = 'a'.repeat(400);
    const longUser = 'b'.repeat(400);
    _execFileResult = JSON.stringify({ result: 'c'.repeat(200) });

    const result = callClaudeCode(longSystem, longUser, 200);
    expect(result).not.toBeNull();
    // ~200 chars / 4 = ~50 tokens for input, ~50 for output
    expect(result!.inputTokens).toBe(200); // (400+400)/4 = 200
    expect(result!.outputTokens).toBe(50); // 200/4 = 50
  });
});

// ===========================================================================
// 4. callLlm routing
// ===========================================================================

describe('callLlm', () => {
  it('returns null when no backend available', async () => {
    _claudePath = null;
    delete process.env.ANTHROPIC_API_KEY;

    const result = await callLlm('system', 'user', 200);
    expect(result).toBeNull();
  });

  // Consent off: nothing is started and nothing is requested, with both
  // backends there to be chosen. The model CLI stub would answer if started.
  it.each([
    ['the model CLI available and an API key set', '/usr/local/bin/claude'],
    ['the model CLI not available and an API key set', null],
  ])('starts no process and makes no request when consent is off, with %s', async (_label, claudePath) => {
    _llmEnabled = false;
    _claudePath = claudePath;
    delete process.env.CLAUDECODE;
    process.env.ANTHROPIC_API_KEY = 'sk-test';
    _execFileResult = JSON.stringify({ result: '{"answer": "test"}' });
    const requests = refuseRequests();

    const result = await callLlm('system', 'user', 200);

    expect(result).toBeNull();
    expect(_programStarts).toEqual([]);
    expect(requests).not.toHaveBeenCalled();
  });

  it('starts no process and makes no request when the shared package does not load', async () => {
    _claudePath = '/usr/local/bin/claude';
    delete process.env.CLAUDECODE;
    process.env.ANTHROPIC_API_KEY = 'sk-test';
    _execFileResult = JSON.stringify({ result: '{"answer": "test"}' });
    const requests = refuseRequests();
    const fresh = await backendWithUnreadableConsent('does-not-load');

    const result = await fresh.callLlm('system', 'user', 200);

    expect(result).toBeNull();
    expect(_programStarts).toEqual([]);
    expect(requests).not.toHaveBeenCalled();
  });

  it('routes to claude-code when consent is on and the model CLI is available', async () => {
    _llmEnabled = true;
    _claudePath = '/usr/local/bin/claude';
    delete process.env.CLAUDECODE;
    _execFileResult = JSON.stringify({ result: '{"answer": "test"}' });
    const requests = refuseRequests();

    const result = await callLlm('system', 'user', 200);
    expect(result).not.toBeNull();
    expect(result!.backend).toBe('claude-code');
    expect(result!.text).toBe('{"answer": "test"}');
    expect(_programStarts).toEqual(['/usr/local/bin/claude']);
    expect(requests).not.toHaveBeenCalled();
  });

  it('routes to api when consent is on and claude-code unavailable', async () => {
    _claudePath = null;
    process.env.ANTHROPIC_API_KEY = 'sk-test';
    _llmEnabled = true;

    // Mock fetch for API calls: the one request is answered here.
    const requests = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({
        content: [{ type: 'text', text: '{"result": "api"}' }],
        usage: { input_tokens: 50, output_tokens: 30 },
      }),
    });
    vi.stubGlobal('fetch', requests);

    const result = await callLlm('system', 'user', 200);
    expect(result).not.toBeNull();
    expect(result!.backend).toBe('api');
    expect(result!.text).toBe('{"result": "api"}');
    expect(requests).toHaveBeenCalledTimes(1);
    expect(_programStarts).toEqual([]);
  });
});
