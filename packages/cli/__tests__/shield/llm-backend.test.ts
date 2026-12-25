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

// Mock @opena2a/shared for LLM consent checks
let _llmEnabled = true;
let _consentReads = 0;

const sharedMock = () => ({
  isLlmEnabled: () => { _consentReads += 1; return _llmEnabled; },
  setLlmEnabled: (v: boolean) => { _llmEnabled = v; },
});

vi.mock('@opena2a/shared', () => sharedMock());

// Mock the PATH lookup for Claude Code CLI detection: the backend finds
// `claude` with programOnPath, which starts nothing, so whether the model CLI
// is "installed" is this value and never the test machine's PATH.
let _claudePath: string | null = '/usr/local/bin/claude';
let _execFileResult: string | null = null;
let _backendLookups = 0;
let _programStarts: string[] = [];

vi.mock('../../src/util/program-on-path.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../src/util/program-on-path.js')>();
  return {
    ...actual,
    programOnPath: (name: string, env?: NodeJS.ProcessEnv) => {
      if (name !== 'claude') return actual.programOnPath(name, env);
      _backendLookups += 1;
      return _claudePath;
    },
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

// ---------------------------------------------------------------------------
// Temp directory setup
// ---------------------------------------------------------------------------

let tempDir: string;
let savedEnv: Record<string, string | undefined>;

beforeEach(() => {
  tempDir = fs.mkdtempSync(path.join(tmpdir(), 'shield-backend-test-'));
  _mockHomeDir = tempDir;
  _llmEnabled = true;
  _claudePath = '/usr/local/bin/claude';
  _execFileResult = null;
  _consentReads = 0;
  _backendLookups = 0;
  _programStarts = [];
  savedEnv = {
    ANTHROPIC_API_KEY: process.env.ANTHROPIC_API_KEY,
    CLAUDECODE: process.env.CLAUDECODE,
  };
  delete process.env.CLAUDECODE;
  process.env.ANTHROPIC_API_KEY = 'test-key-for-unit-tests';
});

afterEach(() => {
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
  it('prefers claude-code when consent is on and it is available', async () => {
    _claudePath = '/usr/local/bin/claude';
    delete process.env.CLAUDECODE;
    _llmEnabled = true;

    const result = await detectBackend();
    expect(result.backend).toBe('claude-code');
    expect(result.apiKey).toBeUndefined();
  });

  it('falls back to api when claude-code unavailable', async () => {
    _claudePath = null;
    process.env.ANTHROPIC_API_KEY = 'sk-test';
    _llmEnabled = true;

    const result = await detectBackend();
    expect(result.backend).toBe('api');
    expect(result.apiKey).toBe('sk-test');
  });

  it('falls back to api when nested in Claude Code', async () => {
    _claudePath = '/usr/local/bin/claude';
    process.env.CLAUDECODE = '1';
    process.env.ANTHROPIC_API_KEY = 'sk-test';
    _llmEnabled = true;

    const result = await detectBackend();
    expect(result.backend).toBe('api');
    expect(result.apiKey).toBe('sk-test');
  });

  it('returns none when no backend available', async () => {
    _claudePath = null;
    delete process.env.ANTHROPIC_API_KEY;
    _llmEnabled = true;

    const result = await detectBackend();
    expect(result.backend).toBe('none');
  });

  it('returns none when API key exists but LLM disabled', async () => {
    _claudePath = null;
    process.env.ANTHROPIC_API_KEY = 'sk-test';
    _llmEnabled = false;

    expect(await detectBackend()).toEqual({ backend: 'none' });
  });

  it('returns none when claude-code is available but consent is off', async () => {
    _claudePath = '/usr/local/bin/claude';
    _llmEnabled = false;

    expect(await detectBackend()).toEqual({ backend: 'none' });
  });

  it('reads consent once, and looks for no backend when it is off', async () => {
    _llmEnabled = false;
    await detectBackend();
    expect(_consentReads).toBe(1);
    expect(_backendLookups).toBe(0);

    // Control: with consent on, the lookup is made and is counted.
    _llmEnabled = true;
    _consentReads = 0;
    await detectBackend();
    expect(_consentReads).toBe(1);
    expect(_backendLookups).toBe(1);
  });
});

describe('detectBackend when the stored consent cannot be read', () => {
  // The backend loads @opena2a/shared at each call, so a new mock and a
  // cleared module cache change what its next call gets.
  function replaceShared(factory: () => Record<string, unknown>): void {
    vi.resetModules();
    vi.doMock('@opena2a/shared', factory);
  }

  afterEach(() => replaceShared(sharedMock));

  const unreadable: [string, () => Record<string, unknown>][] = [
    ['the shared package does not load', () => { throw new Error('cannot load'); }],
    ['the function is missing', () => ({ default: {} })],
    ['the function throws', () => ({ isLlmEnabled: () => { throw new Error('cannot read'); } })],
  ];

  it.each(unreadable)('returns none with an API key set: %s', async (_label, factory) => {
    replaceShared(factory);
    _claudePath = null;
    process.env.ANTHROPIC_API_KEY = 'sk-test';

    expect(await detectBackend()).toEqual({ backend: 'none' });
  });

  it.each(unreadable)('returns none with claude-code available: %s', async (_label, factory) => {
    replaceShared(factory);
    _claudePath = '/usr/local/bin/claude';

    expect(await detectBackend()).toEqual({ backend: 'none' });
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
  it.each([
    ['claude-code is available', '/usr/local/bin/claude'],
    ['only an API key is set', null],
  ])('starts no process and makes no request when consent is off and %s', async (_label, claudePath) => {
    _claudePath = claudePath;
    _execFileResult = JSON.stringify({ result: '{"answer": "test"}' });
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({ content: [{ type: 'text', text: '{"result": "api"}' }] }),
    });
    vi.stubGlobal('fetch', fetchMock);
    try {
      _llmEnabled = false;
      expect(await callLlm('system', 'user', 200)).toBeNull();
      expect(_programStarts).toEqual([]);
      expect(fetchMock).not.toHaveBeenCalled();

      // Control: the same call with consent on is seen by one of the two.
      _llmEnabled = true;
      expect(await callLlm('system', 'user', 200)).not.toBeNull();
      expect(_programStarts.length + fetchMock.mock.calls.length).toBe(1);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it('returns null when no backend available', async () => {
    _claudePath = null;
    delete process.env.ANTHROPIC_API_KEY;

    const result = await callLlm('system', 'user', 200);
    expect(result).toBeNull();
  });

  it('routes to claude-code when available', async () => {
    _claudePath = '/usr/local/bin/claude';
    delete process.env.CLAUDECODE;
    _execFileResult = JSON.stringify({ result: '{"answer": "test"}' });

    const result = await callLlm('system', 'user', 200);
    expect(result).not.toBeNull();
    expect(result!.backend).toBe('claude-code');
    expect(result!.text).toBe('{"answer": "test"}');
  });

  it('routes to api when claude-code unavailable', async () => {
    _claudePath = null;
    process.env.ANTHROPIC_API_KEY = 'sk-test';
    _llmEnabled = true;

    // Mock fetch for API calls
    const originalFetch = globalThis.fetch;
    globalThis.fetch = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({
        content: [{ type: 'text', text: '{"result": "api"}' }],
        usage: { input_tokens: 50, output_tokens: 30 },
      }),
    });

    const result = await callLlm('system', 'user', 200);
    expect(result).not.toBeNull();
    expect(result!.backend).toBe('api');
    expect(result!.text).toBe('{"result": "api"}');

    globalThis.fetch = originalFetch;
  });
});
