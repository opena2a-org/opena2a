import { describe, it, expect } from 'vitest';
import * as path from 'node:path';

import {
  ASSISTANTS,
  SHARED_PROJECT_MCP_CONFIGS,
  assistants,
  homeMcpConfigs,
  mcpServerMap,
  projectMcpConfigPaths,
  projectMcpConfigs,
} from '../../src/util/assistants.js';
import { MCP_CONFIG_FILES } from '../../src/util/ai-config.js';
import { GUARD_FILES } from '../../src/commands/guard.js';
import { _internals as mcpAudit } from '../../src/commands/mcp-audit.js';
import { detectAgent } from '../../src/shield/session.js';
import type { SessionSignal } from '../../src/shield/types.js';

describe('the assistant table', () => {
  it('holds one record per id, each with every field', () => {
    const ids = ASSISTANTS.map(a => a.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const a of ASSISTANTS) {
      expect(a.name, a.id).toBeTruthy();
      expect(a.source, a.id).toBeTruthy();
      for (const list of [a.processPatterns, a.envSignals, a.instructionFiles, a.projectMcpConfigs, a.homeMcpConfigs, a.settingsFiles]) {
        expect(Array.isArray(list), a.id).toBe(true);
      }
      for (const ref of [...a.projectMcpConfigs, ...a.homeMcpConfigs]) {
        expect(ref.path, a.id).toBeTruthy();
        expect(ref.key, a.id).toBeTruthy();
        expect(ref.format, a.id).toBe('json');
      }
    }
  });

  it('keeps every project MCP path the commands read before the table, and adds the editor file', () => {
    expect(projectMcpConfigPaths()).toEqual([
      'mcp.json', '.mcp.json', '.mcp/config.json', '.claude/settings.json', '.cursor/mcp.json', '.vscode/mcp.json',
    ]);
    expect(projectMcpConfigs().find(c => c.path === '.vscode/mcp.json')?.key).toBe('servers');
    expect(SHARED_PROJECT_MCP_CONFIGS.map(c => c.path)).toEqual(['mcp.json', '.mcp.json', '.mcp/config.json']);
  });

  it('keeps every home MCP path the commands read before the table', () => {
    const shown = homeMcpConfigs('/home/u').map(c => c.display);
    for (const carried of [
      '~/.claude/mcp_servers.json',
      '~/.claude/.mcp.json',
      '~/.claude/settings.json',
      '~/.cursor/mcp.json',
      '~/.config/windsurf/mcp.json',
      '~/.vscode/globalStorage/saoudrizwan.claude-dev/mcp_servers.json',
    ]) {
      expect(shown, carried).toContain(carried);
    }
    expect(homeMcpConfigs('/home/u').find(c => c.display === '~/.cursor/mcp.json')?.filePath)
      .toBe(path.join('/home/u', '.cursor', 'mcp.json'));
  });

  it('lists a config under %APPDATA% only when that variable is set', () => {
    const saved = process.env.APPDATA;
    try {
      delete process.env.APPDATA;
      expect(homeMcpConfigs('/home/u').some(c => c.base === 'appdata')).toBe(false);
      process.env.APPDATA = path.join('/appdata');
      const win = homeMcpConfigs('/home/u').filter(c => c.base === 'appdata');
      expect(win.map(c => c.filePath)).toEqual([path.join('/appdata', 'Claude', 'claude_desktop_config.json')]);
    } finally {
      if (saved === undefined) delete process.env.APPDATA;
      else process.env.APPDATA = saved;
    }
  });

  it('does not list the editor as an assistant', () => {
    expect(assistants().map(a => a.id)).not.toContain('vscode');
    expect(ASSISTANTS.map(a => a.id)).toContain('vscode');
  });
});

describe('lists derived from the assistant table', () => {
  it('init, guard and mcp audit read the same project MCP files', () => {
    const paths = projectMcpConfigPaths();
    expect(MCP_CONFIG_FILES).toEqual(paths);
    expect(GUARD_FILES.slice(0, paths.length)).toEqual(paths);
    const audited = mcpAudit.getConfigSources('/proj').map(s => s.filePath);
    for (const p of paths) expect(audited, p).toContain(path.join('/proj', p));
  });
});

describe('mcpServerMap', () => {
  it('reads the map under the given key only, unless the file may be a bare map', () => {
    const servers = { a: { command: 'x' } };
    expect(mcpServerMap({ servers }, { key: 'servers' })).toEqual(servers);
    expect(mcpServerMap({ servers }, { key: 'mcpServers' })).toBeNull();
    expect(mcpServerMap({ servers }, { key: 'mcpServers', bareMap: true })).toEqual(servers);
    expect(mcpServerMap(servers, { key: 'mcpServers', bareMap: true })).toEqual(servers);
    expect(mcpServerMap(servers, { key: 'mcpServers' })).toBeNull();
    expect(mcpServerMap([], { key: 'mcpServers', bareMap: true })).toBeNull();
    expect(mcpServerMap(null, { key: 'mcpServers', bareMap: true })).toBeNull();
  });
});

describe('session attribution from the assistant table', () => {
  const env = (name: string, value: string, confidence: number): SessionSignal =>
    ({ type: 'env', name, value, confidence }) as SessionSignal;

  it('attributes a session with only VSCODE_PID to vscode', () => {
    expect(detectAgent([env('VSCODE_PID', '123', 0.7)])?.agent).toBe('vscode');
  });

  it('attributes it to an assistant only when a signal for that assistant is present', () => {
    expect(detectAgent([env('VSCODE_PID', '123', 0.7), env('CLAUDE_CODE', '1', 0.95)])?.agent).toBe('claude-code');
    expect(detectAgent([env('VSCODE_PID', '123', 0.7), env('CURSOR', '1', 0.9)])?.agent).toBe('cursor');
    expect(detectAgent([env('VSCODE_PID', '123', 0.7), env('TERM_PROGRAM', 'vscode', 0.3)])?.agent).toBe('vscode');
  });

  it('never attributes a session to an assistant that has no session signal', () => {
    const withSignal = ASSISTANTS.filter(a => a.envSignals.some(s => s.sessionConfidence !== undefined)).map(a => a.id);
    expect(withSignal).toEqual(['claude-code', 'cursor', 'aider', 'vscode']);
  });
});
