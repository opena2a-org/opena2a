// Shield LLM Backend Abstraction
//
// Stored consent comes first. detectBackend reads the stored choice
// (isLlmEnabled of @opena2a/shared, off by default) once, before it looks for
// any backend. When the choice is off, or cannot be read (the shared package
// does not load, the function is missing, it throws), the answer is 'none':
// callLlm then starts no program and makes no request.
//
// Two backends, looked for in this order once the stored choice is on:
//   1. Claude Code CLI (first, no API key required): detects `claude` binary
//      and uses `claude --print` for completions.
//   2. Anthropic API (second): uses ANTHROPIC_API_KEY for direct API calls.
//
// Nesting prevention: if $CLAUDECODE is set, we're already inside a Claude
// Code session and spawning `claude --print` would nest. Fall back to API.
//
// The `claude` binary is looked up only in PATH's absolute directories and
// started by that absolute path, in an empty working directory made for the
// call: a program reachable only through an empty or relative PATH entry,
// resolved against the directory the command was started in, is never chosen
// as the backend and never started.

import { execFileSync } from 'node:child_process';
import type { LlmBackend, LlmResponse } from './types.js';
import { childEnv } from '../adapters/registry.js';
import { absolutePathDirs, programOnPath, withEmptyWorkDir } from '../util/program-on-path.js';

const CLAUDE_CODE_TIMEOUT_MS = 30_000;

// Approximate tokens from text length (used when Claude Code doesn't report exact counts)
function estimateTokens(text: string): number {
  // ~4 chars per token is a reasonable approximation
  return Math.ceil(text.length / 4);
}

/**
 * Check if the Claude Code CLI binary is available and safe to call.
 *
 * Returns false if:
 *   - no absolute PATH directory holds an executable `claude` (an empty or
 *     relative PATH entry is not searched)
 *   - $CLAUDECODE is set (nesting prevention)
 *
 * A lookup only: no program is started to find `claude`, so no discovery
 * step sees ANTHROPIC_API_KEY (#246).
 */
export function isClaudeCodeAvailable(): boolean {
  // Nesting prevention: if CLAUDECODE env var is set, we're already
  // inside a Claude Code session. Don't spawn another.
  if (process.env.CLAUDECODE) {
    return false;
  }

  return programOnPath('claude') !== null;
}

/**
 * Read the stored consent for model-assisted analysis.
 *
 * True only when isLlmEnabled of @opena2a/shared answers true. False when the
 * stored choice is off and when it cannot be read: the shared package does
 * not load, it has no isLlmEnabled, or isLlmEnabled throws.
 */
async function isConsentStored(): Promise<boolean> {
  try {
    const shared = await import('@opena2a/shared');
    const mod = 'default' in shared ? (shared as Record<string, unknown>).default : shared;
    const config = mod as { isLlmEnabled?: () => unknown } | null | undefined;
    if (typeof config?.isLlmEnabled !== 'function') return false;
    return config.isLlmEnabled() === true;
  } catch {
    return false;
  }
}

/**
 * Detect which LLM backend is available.
 *
 * The stored consent is read first, once. Off or unreadable: 'none', and no
 * backend is looked for.
 *
 * With consent on, priority:
 *   1. Claude Code CLI (no API key needed)
 *   2. Anthropic API (requires ANTHROPIC_API_KEY)
 *   3. None
 */
export async function detectBackend(): Promise<{ backend: LlmBackend; apiKey?: string }> {
  // Consent first: nothing is looked for without it.
  if (!(await isConsentStored())) {
    return { backend: 'none' };
  }

  // 1. Try Claude Code CLI
  if (isClaudeCodeAvailable()) {
    return { backend: 'claude-code' };
  }

  // 2. Try Anthropic API
  const apiKey = process.env.ANTHROPIC_API_KEY;
  if (apiKey) {
    return { backend: 'api', apiKey };
  }

  return { backend: 'none' };
}

/**
 * Call the Claude Code CLI as an LLM backend.
 *
 * Uses `claude --print` with JSON output format and Haiku model
 * for cost-efficient, fast completions. `claude` is started by the absolute
 * path found in PATH's absolute directories, with PATH narrowed to those
 * directories, in an empty working directory made for the call (the prompt is
 * an argument; the call reads no project directory). Returns null, starting
 * nothing, when no absolute PATH directory holds `claude` or no working
 * directory can be made.
 */
export function callClaudeCode(
  systemPrompt: string,
  userPrompt: string,
  _maxTokens: number,
): LlmResponse | null {
  const claudePath = programOnPath('claude');
  if (claudePath === null) return null;

  return withEmptyWorkDir('opena2a-shield-llm-', (workDir) => {
    if (workDir.path === null) return null;
    try {
      const result = execFileSync(claudePath, [
        '--print',
        '--output-format', 'json',
        '--model', 'haiku',
        '--max-turns', '1',
        '--no-session-persistence',
        '--system-prompt', systemPrompt,
        userPrompt,
      ], {
        encoding: 'utf-8',
        timeout: CLAUDE_CODE_TIMEOUT_MS,
        stdio: ['pipe', 'pipe', 'pipe'],
        cwd: workDir.path,
        // The `claude` contract (CHILD_ENV_CONTRACTS.claude): model credentials
        // and endpoint selection, not the operator's whole environment (#246).
        // PATH alone is replaced, by its absolute directories.
        env: childEnv('claude', { set: { PATH: absolutePathDirs() } }),
      });

      // Parse JSON output from claude --print --output-format json
      const parsed = JSON.parse(result) as {
        result?: string;
        cost_usd?: number;
        duration_ms?: number;
        num_turns?: number;
      };

      const text = parsed.result ?? '';
      if (!text) return null;

      return {
        text,
        inputTokens: estimateTokens(systemPrompt + userPrompt),
        outputTokens: estimateTokens(text),
        backend: 'claude-code',
      };
    } catch {
      return null;
    }
  });
}

/**
 * Unified LLM call interface.
 *
 * Routes to Claude Code CLI or Anthropic API based on detected backend.
 * Returns null if no backend is available or the call fails.
 */
export async function callLlm(
  systemPrompt: string,
  userPrompt: string,
  maxTokens: number,
): Promise<LlmResponse | null> {
  const { backend, apiKey } = await detectBackend();

  if (backend === 'none') return null;

  if (backend === 'claude-code') {
    return callClaudeCode(systemPrompt, userPrompt, maxTokens);
  }

  // API backend -- use callHaiku (imported lazily to avoid circular deps)
  if (backend === 'api' && apiKey) {
    const { callHaiku } = await import('./llm.js');
    const result = await callHaiku(systemPrompt, userPrompt, maxTokens, apiKey);
    if (!result) return null;
    return {
      text: result.text,
      inputTokens: result.inputTokens,
      outputTokens: result.outputTokens,
      backend: 'api',
    };
  }

  return null;
}
