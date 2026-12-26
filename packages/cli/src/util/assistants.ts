/**
 * One table of AI coding assistants, and the lists every command derives from it.
 *
 * `detect`, `mcp audit`, `shield`, `guard`, `init` and `protect` each used to
 * keep their own list of process patterns, instruction files and MCP config
 * paths, and the lists disagreed. They now read this table, so a path added
 * here is read by all of them.
 *
 * Where each fact comes from is in the record's `source`. A fact marked
 * "unverified" was copied from this repository or from the table in
 * hackmyagent (src/scanner/detect.ts) and could not be read from the vendor's
 * own documentation when this file was written (2026-12-25); it is kept as it
 * was, not vouched for.
 */

/** File formats an MCP config is written in. Every one known today is JSON. */
export type McpConfigFormat = 'json';

export interface McpConfigRef {
  /** Path relative to the project root (project configs) or to the home directory (home configs). */
  path: string;
  /** Top-level key that holds the map of server name to server entry. */
  key: string;
  format: McpConfigFormat;
  /**
   * True for the paths whose readers have always also taken the whole document
   * as the server map when the key is absent. False for a file that holds
   * other settings beside its servers, where the root is not a server map.
   */
  rootIsServerMap: boolean;
  /** Source label `detect` prints for a home config, when it is not "<name> (global)". */
  label?: string;
}

export interface EnvSignal {
  /** Environment variable name. */
  name: string;
  /** When set, the variable must equal this (compared in lower case); otherwise any non-empty value counts. */
  value?: string;
}

export interface AssistantRecord {
  /** Stable id; the `agent` of a Shield session. */
  id: string;
  /** Display name; the `name` `detect` and `shield` report. */
  name: string;
  /** `editor`: a program that hosts assistants and is not one itself. */
  kind: 'assistant' | 'editor';
  /** Matched against `ps` lines by `detect`. */
  processPatterns: RegExp[];
  /** Environment variables that say a terminal session runs under this assistant. */
  envSignals: EnvSignal[];
  /** Project files the assistant reads its instructions from; the first is the one sections are written to. */
  instructionFiles: string[];
  projectMcpConfigs: McpConfigRef[];
  homeMcpConfigs: McpConfigRef[];
  /** Project files that hold the assistant's settings. */
  settingsFiles: string[];
  /** Directories the assistant keeps in a project. */
  projectDirs: string[];
  /** Directories the assistant keeps in the home directory. */
  homeDirs: string[];
  /** Where the facts in this record come from. */
  source: string;
}

function mcp(path: string, key: string, rootIsServerMap: boolean, label?: string): McpConfigRef {
  return { path, key, format: 'json', rootIsServerMap, ...(label ? { label } : {}) };
}

const COPIED = 'unverified: copied from the lists this table replaced';
const COPIED_HMA = 'unverified: copied from the table in hackmyagent src/scanner/detect.ts';

/**
 * Project MCP configs that belong to no single assistant: several read
 * `.mcp.json`, and `mcp.json` and `.mcp/config.json` are generic names the
 * commands have always read. Source: unverified, copied from the lists this
 * table replaced.
 */
export const SHARED_PROJECT_MCP_CONFIGS: readonly McpConfigRef[] = [
  mcp('mcp.json', 'mcpServers', true),
  mcp('.mcp.json', 'mcpServers', true),
  mcp('.mcp/config.json', 'mcpServers', true),
];

export const ASSISTANTS: readonly AssistantRecord[] = [
  {
    id: 'claude-code',
    name: 'Claude Code',
    kind: 'assistant',
    processPatterns: [/@anthropic-ai\/claude-code/i, /\bclaude\s*$/im, /\bclaude\s+/i],
    envSignals: [{ name: 'TERM_PROGRAM', value: 'claude' }, { name: 'CLAUDE_CODE' }],
    instructionFiles: ['CLAUDE.md'],
    projectMcpConfigs: [mcp('.claude/settings.json', 'mcpServers', false)],
    homeMcpConfigs: [
      mcp('.claude/mcp_servers.json', 'mcpServers', true),
      mcp('.claude/.mcp.json', 'mcpServers', true),
      // A file whose other top-level keys are settings and per-project state,
      // so its root is never taken as a server map.
      mcp('.claude.json', 'mcpServers', false, 'Claude Code (user)'),
      mcp('.claude/settings.json', 'mcpServers', false),
    ],
    settingsFiles: ['.claude/settings.json', '.claude/settings.local.json'],
    projectDirs: ['.claude'],
    homeDirs: ['.claude'],
    source: `${COPIED}; .claude.json ${COPIED_HMA}`,
  },
  {
    id: 'cursor',
    name: 'Cursor',
    kind: 'assistant',
    processPatterns: [/Cursor\.app/i, /cursor-agent/i],
    envSignals: [{ name: 'CURSOR' }],
    instructionFiles: ['.cursorrules'],
    projectMcpConfigs: [mcp('.cursor/mcp.json', 'mcpServers', false)],
    homeMcpConfigs: [mcp('.cursor/mcp.json', 'mcpServers', true)],
    settingsFiles: ['.cursor/config.json', '.cursor/rules'],
    projectDirs: [],
    homeDirs: ['.cursor'],
    source: COPIED,
  },
  {
    id: 'copilot',
    name: 'GitHub Copilot',
    kind: 'assistant',
    processPatterns: [/\bcopilot\b/i],
    // GITHUB_COPILOT is the name shield has always looked for; no vendor page
    // was found that says a terminal carries it.
    envSignals: [{ name: 'GITHUB_COPILOT' }],
    instructionFiles: ['.github/copilot-instructions.md'],
    projectMcpConfigs: [],
    homeMcpConfigs: [],
    settingsFiles: ['.copilot'],
    projectDirs: ['.copilot'],
    homeDirs: ['.config/github-copilot'],
    source: COPIED,
  },
  {
    id: 'windsurf',
    name: 'Windsurf',
    kind: 'assistant',
    processPatterns: [/Windsurf\.app/i, /windsurf-agent/i],
    envSignals: [],
    instructionFiles: ['.windsurfrules'],
    projectMcpConfigs: [],
    homeMcpConfigs: [mcp('.config/windsurf/mcp.json', 'mcpServers', true)],
    settingsFiles: ['.windsurf/config.json'],
    projectDirs: [],
    homeDirs: ['.windsurf'],
    source: COPIED,
  },
  {
    id: 'aider',
    name: 'Aider',
    kind: 'assistant',
    processPatterns: [/\baider\b/],
    envSignals: [{ name: 'TERM_PROGRAM', value: 'aider' }, { name: 'AIDER' }],
    instructionFiles: [],
    projectMcpConfigs: [],
    homeMcpConfigs: [],
    settingsFiles: ['.aider.conf.yml', '.aiderignore', '.aider.model.settings.yml', '.aider.input.history'],
    projectDirs: [],
    homeDirs: [],
    source: COPIED,
  },
  {
    id: 'continue',
    name: 'Continue',
    kind: 'assistant',
    processPatterns: [/continue-server/i, /\bcontinue\.dev\b/i],
    envSignals: [],
    // .continuerules is listed as a settings file, as `detect` always listed
    // it: no command writes a section to it.
    instructionFiles: [],
    projectMcpConfigs: [],
    homeMcpConfigs: [],
    settingsFiles: ['.continue/config.json', '.continuerules'],
    projectDirs: [],
    homeDirs: [],
    source: COPIED,
  },
  {
    id: 'cline',
    name: 'Cline',
    kind: 'assistant',
    processPatterns: [/\bcline\b/],
    envSignals: [],
    instructionFiles: ['.clinerules'],
    projectMcpConfigs: [],
    homeMcpConfigs: [mcp('.vscode/globalStorage/saoudrizwan.claude-dev/mcp_servers.json', 'mcpServers', true)],
    settingsFiles: [],
    projectDirs: [],
    homeDirs: [],
    source: COPIED,
  },
  {
    id: 'amazon-q',
    name: 'Amazon Q',
    kind: 'assistant',
    processPatterns: [/\bamazon-q\b/i, /\bq-developer\b/i],
    envSignals: [], instructionFiles: [], projectMcpConfigs: [], homeMcpConfigs: [],
    settingsFiles: [], projectDirs: [], homeDirs: [],
    source: COPIED,
  },
  {
    id: 'tabnine',
    name: 'Tabnine',
    kind: 'assistant',
    processPatterns: [/\btabnine\b/i],
    envSignals: [], instructionFiles: [], projectMcpConfigs: [], homeMcpConfigs: [],
    settingsFiles: [], projectDirs: [], homeDirs: [],
    source: COPIED,
  },
  {
    id: 'cody',
    name: 'Sourcegraph Cody',
    kind: 'assistant',
    processPatterns: [/\bcody\b/i, /sourcegraph.*cody/i],
    envSignals: [], instructionFiles: [], projectMcpConfigs: [], homeMcpConfigs: [],
    settingsFiles: [], projectDirs: [], homeDirs: [],
    source: COPIED,
  },
  {
    id: 'supermaven',
    name: 'Supermaven',
    kind: 'assistant',
    processPatterns: [/\bsupermaven\b/i],
    envSignals: [], instructionFiles: [], projectMcpConfigs: [], homeMcpConfigs: [],
    settingsFiles: [], projectDirs: [], homeDirs: [],
    source: COPIED,
  },
  {
    id: 'augment',
    name: 'Augment Code',
    kind: 'assistant',
    processPatterns: [/\baugment\b/i],
    envSignals: [], instructionFiles: [], projectMcpConfigs: [], homeMcpConfigs: [],
    settingsFiles: [], projectDirs: [], homeDirs: [],
    source: COPIED,
  },
  {
    id: 'claude-desktop',
    name: 'Claude Desktop',
    kind: 'assistant',
    // No process pattern or environment signal: none could be confirmed.
    processPatterns: [],
    envSignals: [],
    instructionFiles: [],
    projectMcpConfigs: [],
    homeMcpConfigs: [
      // macOS, then Linux. The documented key only: the root is not a server map.
      mcp('Library/Application Support/Claude/claude_desktop_config.json', 'mcpServers', false, 'Claude Desktop'),
      mcp('.config/Claude/claude_desktop_config.json', 'mcpServers', false, 'Claude Desktop'),
    ],
    settingsFiles: [],
    projectDirs: [],
    homeDirs: [],
    source: COPIED_HMA,
  },
  {
    id: 'vscode',
    name: 'VS Code',
    kind: 'editor',
    processPatterns: [],
    // TERM_PROGRAM=vscode: microsoft/vscode-docs docs/terminal/shell-integration.md,
    // read 2026-12-25 ("check that $TERM_PROGRAM is vscode"). VSCODE_PID is the
    // signal shield has always collected; unverified.
    envSignals: [{ name: 'TERM_PROGRAM', value: 'vscode' }, { name: 'VSCODE_PID' }],
    instructionFiles: [],
    // Workspace `.vscode/mcp.json` with a top-level `servers` object:
    // microsoft/vscode-docs docs/agents/reference/mcp-configuration.md
    // (DateApproved 12/15/2026), read 2026-12-25.
    projectMcpConfigs: [mcp('.vscode/mcp.json', 'servers', false)],
    homeMcpConfigs: [],
    settingsFiles: [],
    projectDirs: [],
    homeDirs: [],
    source: 'microsoft/vscode-docs, read 2026-12-25; VSCODE_PID unverified',
  },
];

/** An MCP config and the assistant it belongs to (null for the shared project files). */
export interface McpConfigSite extends McpConfigRef {
  assistant: AssistantRecord | null;
}

/** Every project MCP config, the shared files first, then each assistant's in table order. */
export function projectMcpConfigSites(): McpConfigSite[] {
  return [
    ...SHARED_PROJECT_MCP_CONFIGS.map(ref => ({ ...ref, assistant: null })),
    ...ASSISTANTS.flatMap(a => a.projectMcpConfigs.map(ref => ({ ...ref, assistant: a }))),
  ];
}

/** Every home MCP config, in table order. */
export function homeMcpConfigSites(): McpConfigSite[] {
  return ASSISTANTS.flatMap(a => a.homeMcpConfigs.map(ref => ({ ...ref, assistant: a })));
}

/** Project-relative paths of every project MCP config. */
export const PROJECT_MCP_CONFIG_PATHS: readonly string[] = projectMcpConfigSites().map(s => s.path);

/**
 * The server map a parsed MCP config holds: the value under the config's own
 * key, or null when there is none. The root is never returned; a reader that
 * keeps the older fallback for `rootIsServerMap` files applies it itself.
 */
export function serverMapUnderKey(doc: unknown, ref: McpConfigRef): Record<string, unknown> | null {
  if (typeof doc !== 'object' || doc === null || Array.isArray(doc)) return null;
  const value = (doc as Record<string, unknown>)[ref.key];
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return null;
  return value as Record<string, unknown>;
}

/** Assistants that have an instruction file, each with the file a section is written to. */
export function instructionTargets(): { assistant: AssistantRecord; file: string }[] {
  return ASSISTANTS
    .filter(a => a.instructionFiles.length > 0)
    .map(a => ({ assistant: a, file: a.instructionFiles[0] }));
}

/** True when the environment carries this signal. */
export function envSignalPresent(signal: EnvSignal, env: NodeJS.ProcessEnv = process.env): boolean {
  const value = env[signal.name];
  if (!value) return false;
  return signal.value === undefined || value.toLowerCase() === signal.value;
}

export function assistantById(id: string): AssistantRecord | undefined {
  return ASSISTANTS.find(a => a.id === id);
}
