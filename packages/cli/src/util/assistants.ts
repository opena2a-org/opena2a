/**
 * One table of the AI coding assistants this CLI knows, and the lists the
 * commands derive from it.
 *
 * `detect`, `mcp audit`, `shield`, `init`, `guard` and `protect` each kept
 * their own copy of some of these paths, and the copies had drifted apart: a
 * config file one command read, another did not. Every such list is now a
 * function of ASSISTANTS (and SHARED_PROJECT_MCP_CONFIGS, the project files
 * that belong to no single assistant).
 *
 * Where a fact comes from is stated in each record's `source`:
 *  - "carried over" means the value was already in this repository before the
 *    table existed and is copied as it was. It has NOT been checked against the
 *    product's documentation here.
 *  - A documentation page is named with the date it was read when a value was
 *    confirmed from it. Pages were read from the documentation's source
 *    repository on GitHub.
 * A fact that could be neither carried over nor confirmed is left out; the
 * notes on each record say which.
 */

import * as os from 'node:os';
import * as path from 'node:path';

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

/** One file that lists MCP servers. */
export interface McpConfigRef {
  /** Relative to the project root (project configs) or to `base` (home configs). */
  path: string;
  /** The top-level key that holds the server map. */
  key: string;
  format: 'json';
  /**
   * The file may also be the server map itself, or hold it under `mcpServers`
   * or `servers`. Set for the files the commands already read that way.
   */
  bareMap?: boolean;
  /** Home configs only. `appdata`: under %APPDATA%, read only when it is set. Default: the home directory. */
  base?: 'home' | 'appdata';
}

/** An environment variable whose presence says an assistant is running. */
export interface EnvSignal {
  name: string;
  /** When set, the variable must equal this (compared without case). */
  equals?: string;
  /**
   * How strongly the signal says a terminal session belongs to this record.
   * A signal without it is used for `shield`'s list of assistants only, and
   * no session is attributed on it.
   */
  sessionConfidence?: number;
}

export interface AssistantRecord {
  /** Stable id; a Shield session is attributed to it by this value. */
  id: string;
  /** The name shown in output. */
  name: string;
  /** `assistant`: an AI coding assistant. `editor`: a host a session can run in, never listed as an assistant. */
  kind: 'assistant' | 'editor';
  /** Matched against `ps` lines by `detect`. */
  processPatterns: RegExp[];
  envSignals: EnvSignal[];
  /** Project files that hold the assistant's instructions; `shield init` and `protect` add their section to the first. */
  instructionFiles: string[];
  projectMcpConfigs: McpConfigRef[];
  homeMcpConfigs: McpConfigRef[];
  /** Project files or folders that hold the assistant's settings. */
  settingsFiles: string[];
  /** Project files the assistant leaves behind that are not settings. */
  sessionFiles?: string[];
  /** Folders under the home directory whose presence says the assistant is installed. */
  homeConfigDirs?: string[];
  /** Project paths `init` reports when git does not ignore them. */
  ignoreCheckPaths?: { path: string; isDir: boolean }[];
  /** Where the facts in this record come from. */
  source: string;
}

// ---------------------------------------------------------------------------
// The table
// ---------------------------------------------------------------------------

const CARRIED = 'carried over';

/**
 * Project MCP files that belong to no single assistant. `.mcp.json` at the
 * project root is read by more than one (the editor's MCP configuration
 * reference names it as the shared workspace file with a top-level
 * `mcpServers` object: microsoft/vscode-docs,
 * docs/agents/reference/mcp-configuration.md, read 2026-12-27). `mcp.json`
 * and `.mcp/config.json` are carried over.
 */
export const SHARED_PROJECT_MCP_CONFIGS: McpConfigRef[] = [
  { path: 'mcp.json', key: 'mcpServers', format: 'json', bareMap: true },
  { path: '.mcp.json', key: 'mcpServers', format: 'json', bareMap: true },
  { path: '.mcp/config.json', key: 'mcpServers', format: 'json', bareMap: true },
];

/** The project file a hint points to: the one more than one assistant reads. */
export const HINT_PROJECT_MCP_CONFIG: McpConfigRef = SHARED_PROJECT_MCP_CONFIGS[1];

export const ASSISTANTS: AssistantRecord[] = [
  {
    id: 'claude-code',
    name: 'Claude Code',
    kind: 'assistant',
    processPatterns: [/@anthropic-ai\/claude-code/i, /\bclaude\s*$/im, /\bclaude\s+/i],
    envSignals: [
      { name: 'CLAUDE_CODE', sessionConfidence: 0.95 },
      { name: 'TERM_PROGRAM', equals: 'claude', sessionConfidence: 0.9 },
    ],
    instructionFiles: ['CLAUDE.md'],
    projectMcpConfigs: [{ path: '.claude/settings.json', key: 'mcpServers', format: 'json' }],
    homeMcpConfigs: [
      { path: '.claude/mcp_servers.json', key: 'mcpServers', format: 'json', bareMap: true },
      { path: '.claude/.mcp.json', key: 'mcpServers', format: 'json', bareMap: true },
      { path: '.claude/settings.json', key: 'mcpServers', format: 'json' },
    ],
    settingsFiles: ['.claude/settings.json', '.claude/settings.local.json'],
    homeConfigDirs: ['.claude'],
    ignoreCheckPaths: [{ path: 'CLAUDE.md', isDir: false }, { path: '.claude', isDir: true }],
    // Left out: `~/.claude.json`. The product's changelog says it holds MCP
    // server entries (anthropics/claude-code CHANGELOG.md, read 2026-12-27)
    // but not under which key, so the file is not read.
    source: CARRIED,
  },
  {
    id: 'claude-desktop',
    name: 'Claude Desktop',
    kind: 'assistant',
    // No process pattern or environment signal is documented; none is guessed.
    processPatterns: [],
    envSignals: [],
    instructionFiles: [],
    projectMcpConfigs: [],
    homeMcpConfigs: [
      { path: 'Library/Application Support/Claude/claude_desktop_config.json', key: 'mcpServers', format: 'json' },
      { path: '.config/Claude/claude_desktop_config.json', key: 'mcpServers', format: 'json' },
      { path: 'Claude/claude_desktop_config.json', key: 'mcpServers', format: 'json', base: 'appdata' },
    ],
    settingsFiles: [],
    // macOS, Linux and Windows paths and the `mcpServers` key: Model Context
    // Protocol documentation, "Connect to local MCP servers"
    // (modelcontextprotocol/modelcontextprotocol,
    // docs/docs/2026-07-28/develop/connect-local-servers.mdx), read 2026-12-27.
    source: 'Model Context Protocol docs, develop/connect-local-servers, read 2026-12-27',
  },
  {
    id: 'cursor',
    name: 'Cursor',
    kind: 'assistant',
    processPatterns: [/Cursor\.app/i, /cursor-agent/i],
    envSignals: [{ name: 'CURSOR', sessionConfidence: 0.9 }],
    instructionFiles: ['.cursorrules'],
    projectMcpConfigs: [{ path: '.cursor/mcp.json', key: 'mcpServers', format: 'json' }],
    homeMcpConfigs: [{ path: '.cursor/mcp.json', key: 'mcpServers', format: 'json', bareMap: true }],
    settingsFiles: ['.cursor/config.json', '.cursor/rules'],
    homeConfigDirs: ['.cursor'],
    ignoreCheckPaths: [{ path: '.cursorrules', isDir: false }],
    source: CARRIED,
  },
  {
    id: 'copilot',
    name: 'GitHub Copilot',
    kind: 'assistant',
    processPatterns: [/\bcopilot\b/i],
    // GITHUB_COPILOT is carried over from `shield`'s list and is unverified:
    // the editor's documentation names no environment variable that says this
    // assistant is driving a terminal (microsoft/vscode-docs,
    // docs/terminal/shell-integration.md and
    // docs/agents/reference/mcp-configuration.md, read 2026-12-27). It
    // therefore has no sessionConfidence, and no session is attributed on it.
    envSignals: [{ name: 'GITHUB_COPILOT' }],
    instructionFiles: ['.github/copilot-instructions.md'],
    projectMcpConfigs: [],
    // `~/.copilot/mcp-config.json` with a top-level `mcpServers` object:
    // microsoft/vscode-docs, docs/agents/reference/mcp-configuration.md
    // ("Configuration file"), read 2026-12-27. The same page says COPILOT_HOME
    // moves the folder; that variable is not followed here.
    homeMcpConfigs: [{ path: '.copilot/mcp-config.json', key: 'mcpServers', format: 'json' }],
    settingsFiles: ['.copilot'],
    homeConfigDirs: ['.config/github-copilot'],
    ignoreCheckPaths: [{ path: '.copilot', isDir: true }],
    source: `${CARRIED}; home MCP config: VS Code docs, agents/reference/mcp-configuration, read 2026-12-27`,
  },
  {
    id: 'windsurf',
    name: 'Windsurf',
    kind: 'assistant',
    processPatterns: [/Windsurf\.app/i, /windsurf-agent/i],
    envSignals: [],
    instructionFiles: ['.windsurfrules'],
    projectMcpConfigs: [],
    homeMcpConfigs: [{ path: '.config/windsurf/mcp.json', key: 'mcpServers', format: 'json', bareMap: true }],
    settingsFiles: ['.windsurf/config.json'],
    homeConfigDirs: ['.windsurf'],
    ignoreCheckPaths: [{ path: '.windsurfrules', isDir: false }],
    source: CARRIED,
  },
  {
    id: 'aider',
    name: 'Aider',
    kind: 'assistant',
    processPatterns: [/\baider\b/],
    // AIDER is carried over from `shield`'s list and is unverified, so it has
    // no sessionConfidence. TERM_PROGRAM=aider is carried over from the
    // session rules, at the weight any TERM_PROGRAM value had.
    envSignals: [{ name: 'AIDER' }, { name: 'TERM_PROGRAM', equals: 'aider', sessionConfidence: 0.3 }],
    instructionFiles: [],
    projectMcpConfigs: [],
    homeMcpConfigs: [],
    settingsFiles: ['.aider.conf.yml', '.aiderignore', '.aider.model.settings.yml'],
    sessionFiles: ['.aider.input.history'],
    source: CARRIED,
  },
  {
    id: 'continue',
    name: 'Continue',
    kind: 'assistant',
    processPatterns: [/continue-server/i, /\bcontinue\.dev\b/i],
    envSignals: [],
    instructionFiles: [],
    projectMcpConfigs: [],
    homeMcpConfigs: [],
    settingsFiles: ['.continue/config.json', '.continuerules'],
    source: CARRIED,
  },
  {
    id: 'cline',
    name: 'Cline',
    kind: 'assistant',
    processPatterns: [/\bcline\b/],
    envSignals: [],
    instructionFiles: ['.clinerules'],
    projectMcpConfigs: [],
    homeMcpConfigs: [
      { path: '.vscode/globalStorage/saoudrizwan.claude-dev/mcp_servers.json', key: 'mcpServers', format: 'json', bareMap: true },
    ],
    settingsFiles: [],
    ignoreCheckPaths: [{ path: '.clinerules', isDir: false }],
    source: CARRIED,
  },
  ...([
    ['amazon-q', 'Amazon Q', [/\bamazon-q\b/i, /\bq-developer\b/i]],
    ['tabnine', 'Tabnine', [/\btabnine\b/i]],
    ['cody', 'Sourcegraph Cody', [/\bcody\b/i, /sourcegraph.*cody/i]],
    ['supermaven', 'Supermaven', [/\bsupermaven\b/i]],
    ['augment', 'Augment Code', [/\baugment\b/i]],
  ] as [string, string, RegExp[]][]).map(([id, name, processPatterns]): AssistantRecord => ({
    id,
    name,
    kind: 'assistant',
    processPatterns,
    envSignals: [],
    instructionFiles: [],
    projectMcpConfigs: [],
    homeMcpConfigs: [],
    settingsFiles: [],
    source: CARRIED,
  })),
  {
    // The editor itself, not an assistant: a terminal inside it says only
    // that, so a session with no assistant signal is attributed here.
    id: 'vscode',
    name: 'VS Code',
    kind: 'editor',
    processPatterns: [],
    // VSCODE_PID is carried over from the session rules.
    envSignals: [{ name: 'VSCODE_PID', sessionConfidence: 0.7 }],
    instructionFiles: [],
    // `.vscode/mcp.json` with a top-level `servers` object: microsoft/vscode-docs,
    // docs/agents/reference/mcp-configuration.md ("Editor-managed
    // configuration", "Configuration structure"), read 2026-12-27.
    projectMcpConfigs: [{ path: '.vscode/mcp.json', key: 'servers', format: 'json' }],
    homeMcpConfigs: [],
    settingsFiles: [],
    source: `${CARRIED}; project MCP config: VS Code docs, agents/reference/mcp-configuration, read 2026-12-27`,
  },
];

// ---------------------------------------------------------------------------
// Derived lists
// ---------------------------------------------------------------------------

/** The records that are assistants (the editor record is left out). */
export function assistants(): AssistantRecord[] {
  return ASSISTANTS.filter(a => a.kind === 'assistant');
}

export function assistantById(id: string): AssistantRecord | undefined {
  return ASSISTANTS.find(a => a.id === id);
}

export interface ProjectMcpConfig extends McpConfigRef {
  /** The record that owns the file, or null for a shared project file. */
  owner: AssistantRecord | null;
}

/** Every project MCP config: the shared files first, then each record's own. */
export function projectMcpConfigs(): ProjectMcpConfig[] {
  const out: ProjectMcpConfig[] = SHARED_PROJECT_MCP_CONFIGS.map(ref => ({ ...ref, owner: null }));
  for (const owner of ASSISTANTS) {
    for (const ref of owner.projectMcpConfigs) {
      if (!out.some(o => o.path === ref.path)) out.push({ ...ref, owner });
    }
  }
  return out;
}

/** The project-relative paths of projectMcpConfigs(), in the same order. */
export function projectMcpConfigPaths(): string[] {
  return projectMcpConfigs().map(c => c.path);
}

export interface HomeMcpConfig extends McpConfigRef {
  owner: AssistantRecord;
  /** The absolute path on this machine. */
  filePath: string;
  /** The path as shown to a reader, e.g. `~/.cursor/mcp.json`. */
  display: string;
}

/**
 * Every home MCP config that can exist on this machine. A config under
 * %APPDATA% is listed only when that variable is set.
 */
export function homeMcpConfigs(home: string = os.homedir()): HomeMcpConfig[] {
  const out: HomeMcpConfig[] = [];
  for (const owner of ASSISTANTS) {
    for (const ref of owner.homeMcpConfigs) {
      if (ref.base === 'appdata') {
        const appData = process.env.APPDATA;
        if (!appData) continue;
        out.push({ ...ref, owner, filePath: path.join(appData, ref.path), display: `%APPDATA%\\${ref.path.replace(/\//g, '\\')}` });
      } else {
        out.push({ ...ref, owner, filePath: path.join(home, ref.path), display: `~/${ref.path}` });
      }
    }
  }
  return out;
}

/**
 * The server map a parsed MCP config holds, or null when it holds none. The
 * file's own key is read first; a `bareMap` file may also hold the map under
 * `mcpServers` or `servers`, or be the map itself.
 */
export function mcpServerMap(
  parsed: unknown,
  ref: Pick<McpConfigRef, 'key' | 'bareMap'>,
): Record<string, unknown> | null {
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) return null;
  const root = parsed as Record<string, unknown>;
  const candidates = ref.bareMap ? [root[ref.key], root['mcpServers'], root['servers'], root] : [root[ref.key]];
  for (const candidate of candidates) {
    if (candidate === undefined || candidate === null) continue;
    if (typeof candidate !== 'object' || Array.isArray(candidate)) return null;
    return candidate as Record<string, unknown>;
  }
  return null;
}

/** True when `value` satisfies the signal. */
export function envSignalMatches(signal: EnvSignal, value: string | undefined): boolean {
  if (!value) return false;
  return signal.equals === undefined || value.toLowerCase() === signal.equals.toLowerCase();
}

/** The assistants that have a file `shield init` and `protect` write a section to. */
export function assistantsWithInstructionFile(): AssistantRecord[] {
  return assistants().filter(a => a.instructionFiles.length > 0);
}
