/**
 * The one assistant table (src/util/assistants.ts) and what `detect`,
 * `mcp audit` and `shield` read through it.
 *
 * Every test runs against a temporary home: os.homedir() reads $HOME on POSIX,
 * so no developer config is read.
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import * as os from 'node:os';

// No test reaches the network: the audit runs with --ci, and a lookup that is
// sent anyway fails here.
vi.mock('@opena2a/registry-client', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@opena2a/registry-client')>();
  return {
    ...actual,
    RegistryClient: class {
      checkTrust(): Promise<never> {
        return Promise.reject(new Error('no lookup is sent in this test'));
      }
    },
  };
});

import { scanMcpServers, scanAiConfigs, scanProcesses } from '../../src/commands/detect.js';
import { mcpCommand, _internals } from '../../src/commands/mcp-audit.js';
import { GUARD_FILES } from '../../src/commands/guard.js';
import { MCP_CONFIG_FILES } from '../../src/util/ai-config.js';
import { detectEnvironment } from '../../src/shield/detect.js';
import {
  ASSISTANTS,
  PROJECT_MCP_CONFIG_PATHS,
  homeMcpConfigSites,
  projectMcpConfigSites,
} from '../../src/util/assistants.js';

const DESKTOP_CONFIG = 'Library/Application Support/Claude/claude_desktop_config.json';

let home: string;
let project: string;
const saved: Record<string, string | undefined> = {};
/** Every variable the table names as a signal, so the runner's own session is not detected. */
const SIGNAL_NAMES = [...new Set(ASSISTANTS.flatMap(a => a.envSignals.map(e => e.name)))];

function writeJson(root: string, rel: string, value: unknown): void {
  const file = path.join(root, rel);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, JSON.stringify(value));
}

async function audit(format: 'json' | 'text'): Promise<string> {
  const chunks: string[] = [];
  const spy = vi.spyOn(process.stdout, 'write').mockImplementation(((chunk: unknown) => {
    chunks.push(String(chunk));
    return true;
  }) as typeof process.stdout.write);
  try {
    const code = await mcpCommand({ subcommand: 'audit', targetDir: project, ci: true, format });
    expect(code).toBe(0);
  } finally {
    spy.mockRestore();
  }
  return chunks.join('').replace(/\x1b\[[0-9;]*m/g, '');
}

async function auditedServers(): Promise<{ name: string; sourceFile: string; sourceLabel: string }[]> {
  return JSON.parse(await audit('json')).servers;
}

beforeEach(() => {
  home = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-table-home-')));
  project = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-table-project-')));
  for (const name of ['HOME', 'OPENA2A_HOME', ...SIGNAL_NAMES]) saved[name] = process.env[name];
  for (const name of SIGNAL_NAMES) delete process.env[name];
  process.env.HOME = home;
  process.env.OPENA2A_HOME = path.join(home, '.opena2a');
});

afterEach(() => {
  for (const [name, value] of Object.entries(saved)) {
    if (value === undefined) delete process.env[name];
    else process.env[name] = value;
  }
  fs.rmSync(home, { recursive: true, force: true });
  fs.rmSync(project, { recursive: true, force: true });
});

describe('the assistant table', () => {
  it('has one record per id, and every MCP config names a path, a key and a format', () => {
    const ids = ASSISTANTS.map(a => a.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const site of [...homeMcpConfigSites(), ...projectMcpConfigSites()]) {
      expect(site.path).not.toBe('');
      expect(site.key).not.toBe('');
      expect(site.format).toBe('json');
    }
    for (const a of ASSISTANTS) expect(a.source, a.id).not.toBe('');
  });

  it('keeps the paths the replaced lists had', () => {
    expect(PROJECT_MCP_CONFIG_PATHS.slice(0, 5)).toEqual([
      'mcp.json', '.mcp.json', '.mcp/config.json', '.claude/settings.json', '.cursor/mcp.json',
    ]);
    const homePaths = homeMcpConfigSites().map(s => s.path);
    for (const kept of [
      '.claude/mcp_servers.json', '.claude/.mcp.json', '.cursor/mcp.json', '.config/windsurf/mcp.json',
      '.vscode/globalStorage/saoudrizwan.claude-dev/mcp_servers.json', '.claude/settings.json',
    ]) {
      expect(homePaths, kept).toContain(kept);
    }
  });

  it('is the list guard, the hygiene scan and the process scan read', () => {
    for (const rel of PROJECT_MCP_CONFIG_PATHS) {
      expect(GUARD_FILES, rel).toContain(rel);
      expect(MCP_CONFIG_FILES, rel).toContain(rel);
    }
    const ps = 'user  4242  0.0  0.1  1  1 ??  S  10:00AM  0:00.10 /Applications/Cursor.app/Contents/MacOS/Cursor';
    expect(scanProcesses(ps).map(a => a.name)).toEqual(['Cursor']);
  });
});

describe('detect reads the table', () => {
  it('lists a server from a Claude Desktop config in the home directory', () => {
    writeJson(home, DESKTOP_CONFIG, { mcpServers: { deskfs: { command: 'npx', args: ['-y', 'some-fs-server'] } } });

    const server = scanMcpServers(project).find(s => s.name === 'deskfs');

    expect(server).toBeDefined();
    expect(server!.source).toBe('Claude Desktop');
  });

  it('does not take the settings beside the servers as servers', () => {
    writeJson(home, DESKTOP_CONFIG, { preferences: { theme: 'dark' }, globalShortcut: { key: 'x' } });
    writeJson(home, '.claude.json', { projects: { '/some/dir': { allowedTools: [] } }, mcpServers: { userfs: { command: 'npx' } } });

    const names = scanMcpServers(project).map(s => s.name);

    expect(names).toEqual(['userfs']);
  });

  it('keeps the source labels of the configs it already read', () => {
    writeJson(home, '.cursor/mcp.json', { mcpServers: { a: { command: 'npx' } } });
    writeJson(home, '.claude/.mcp.json', { mcpServers: { b: { command: 'npx' } } });
    writeJson(project, '.mcp.json', { mcpServers: { c: { command: 'npx' } } });

    const sources = Object.fromEntries(scanMcpServers(project).map(s => [s.name, s.source]));

    expect(sources).toEqual({ a: 'Cursor (global)', b: 'Claude Code (global)', c: '.mcp.json (project)' });
  });

  it('reads .vscode/mcp.json under its own key', () => {
    writeJson(project, '.vscode/mcp.json', { servers: { ws: { command: 'npx' } }, inputs: [] });

    expect(scanMcpServers(project).map(s => `${s.name} from ${s.source}`)).toEqual(['ws from .vscode/mcp.json (project)']);
  });

  it('names the assistant an instruction file belongs to', () => {
    fs.writeFileSync(path.join(project, '.cursorrules'), 'rules\n');
    fs.writeFileSync(path.join(project, '.clinerules'), 'rules\n');

    expect(scanAiConfigs(project).map(c => `${c.file}: ${c.tool}`)).toEqual(['.cursorrules: Cursor', '.clinerules: Cline']);
  });
});

describe('mcp audit reads every config of the table', () => {
  it('lists a server from a Claude Desktop config in the home directory', async () => {
    writeJson(home, DESKTOP_CONFIG, { mcpServers: { deskfs: { command: 'npx', args: ['-y', 'some-fs-server'] } } });

    const servers = await auditedServers();

    expect(servers.map(s => s.name)).toEqual(['deskfs']);
    expect(servers[0].sourceLabel).toBe('Claude Desktop');
    expect(servers[0].sourceFile).toBe(path.join(home, DESKTOP_CONFIG));
  });

  it('lists a server from a project .cursor/mcp.json', async () => {
    writeJson(project, '.cursor/mcp.json', { mcpServers: { curfs: { command: 'npx', args: ['some-server'] } } });

    const servers = await auditedServers();

    expect(servers.map(s => s.name)).toEqual(['curfs']);
    expect(servers[0].sourceFile).toBe(path.join(project, '.cursor', 'mcp.json'));
  });

  it('lists a server from a project .vscode/mcp.json, which keeps its servers under `servers`', async () => {
    writeJson(project, '.vscode/mcp.json', { servers: { ws: { command: 'npx', args: ['some-server'] } } });

    const servers = await auditedServers();

    expect(servers.map(s => s.name)).toEqual(['ws']);
    expect(servers[0].sourceLabel).toBe('project-local (.vscode/)');
  });

  it('keeps the labels of the configs it already read', () => {
    const labels = Object.fromEntries(_internals.getConfigSources(project).map(s => [s.filePath, s.label]));

    expect(labels[path.join(home, '.claude', 'mcp_servers.json')]).toBe('Claude Code');
    expect(labels[path.join(home, '.cursor', 'mcp.json')]).toBe('Cursor');
    expect(labels[path.join(home, '.config', 'windsurf', 'mcp.json')]).toBe('Windsurf');
    expect(labels[path.join(project, 'mcp.json')]).toBe('project-local');
    expect(labels[path.join(project, '.mcp.json')]).toBe('project-local');
    expect(labels[path.join(project, '.mcp', 'config.json')]).toBe('project-local (.mcp/)');
  });

  it('prints, in the no-config hint, only paths the command reads', async () => {
    const out = await audit('text');
    const read = _internals.getConfigSources(project);
    const readHome = read.filter(s => s.scope === 'home').map(s => s.filePath.replace(home, '~'));
    const readProject = read.filter(s => s.scope === 'project').map(s => s.ref.path);

    const hint = out.slice(out.indexOf('Next Steps'), out.indexOf('Full command list'));
    const named = hint.match(/[~.][\w./ -]*\.json/g) ?? [];

    expect(named.length).toBeGreaterThanOrEqual(1);
    for (const p of named) {
      expect([...readHome, ...readProject], `the hint names ${p}`).toContain(p);
    }
    expect(hint).not.toContain('~/.claude/mcp.json');

    // The "Checked locations" list is the same list, whole.
    const checked = out.slice(out.indexOf('Checked locations:'), out.indexOf('Next Steps'));
    for (const source of read) expect(checked).toContain(source.filePath);
  });
});

describe('shield reads the table', () => {
  it('detects Cursor, and no other assistant, in a project that has only .cursorrules', () => {
    fs.writeFileSync(path.join(project, '.cursorrules'), 'rules\n');

    const scan = detectEnvironment(project);

    expect(scan.assistants.map(a => a.name)).toEqual(['Cursor']);
    expect(scan.assistants[0].method).toBe('config');
  });

  it('reads each MCP config under its own key', () => {
    writeJson(project, '.vscode/mcp.json', { servers: { ws: { command: 'npx', args: ['some-server'] } } });
    writeJson(project, '.cursor/mcp.json', { mcpServers: { curfs: { command: 'npx' } } });
    writeJson(home, DESKTOP_CONFIG, { mcpServers: { deskfs: { command: 'npx' } } });

    const found = detectEnvironment(project).mcpServers.map(s => `${s.name} from ${s.source}`);

    expect(found).toEqual([
      'curfs from .cursor/mcp.json',
      'ws from .vscode/mcp.json',
      `deskfs from ~/${DESKTOP_CONFIG}`,
    ]);
  });
});
