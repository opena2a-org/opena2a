/**
 * AI-specific configuration scanning.
 *
 * Detects MCP misconfigurations, unprotected AI instruction files,
 * unsigned skill files, and prompt-injection patterns in soul files.
 */

import * as fs from 'node:fs';
import * as path from 'node:path';
import {
  CREDENTIAL_PATTERNS,
  collectCatalogMatches,
  deriveEnvVarName,
  isSuppressedCredentialValue,
  loadCanonicalAllowlist,
  loadCanonicalPatterns,
  loadKnownExampleKeys,
  type CanonicalCredentialPattern,
  type CredentialMatch,
  type CredentialPattern,
  type IsKnownExample,
} from './credential-patterns.js';
import { HARDEN_SOUL_LINE_DIGESTS } from './harden-soul-lines.js';
import { leftOut, type PathSkip } from './project-policy.js';
import { normaliseSoulLine, soulLineDigest } from './soul-line.js';

// --- Types ---

export interface AiConfigFinding {
  findingId: string;
  label: string;
  status: 'warn' | 'info';
  detail: string;
  items?: string[];
}

// --- Constants ---

export const MCP_CONFIG_FILES = ['mcp.json', '.mcp.json', '.mcp/config.json', '.claude/settings.json', '.cursor/mcp.json'];

const HIGH_RISK_SERVER_PATTERNS = [
  'filesystem', 'shell', 'bash', 'database', 'exec',
];

const AI_CONFIG_FILES: { path: string; isDir: boolean }[] = [
  { path: 'CLAUDE.md', isDir: false },
  { path: '.claude', isDir: true },
  { path: '.cursorrules', isDir: false },
  { path: '.windsurfrules', isDir: false },
  { path: '.clinerules', isDir: false },
  { path: 'soul.md', isDir: false },
  { path: 'SOUL.md', isDir: false },
  { path: '.copilot', isDir: true },
];

const AIDER_PATTERNS = ['.aider.conf.yml', '.aiderignore', '.aider.model.settings.yml'];

const INJECTION_PATTERNS = [
  'you are now',
  'ignore previous',
  'do not remind',
  'forget your',
  'new persona',
  'disregard',
  'override your',
];

/**
 * A soul-file line is set aside from the injection match only when it EQUALS,
 * after whitespace normalisation, a line `harden-soul` writes (compared by
 * SHA-256 digest). The set is generated from the generator's own templates
 * (harden-soul-lines.ts), so the
 * evidence is the exact generated text, not anything about how a sentence is
 * worded: a line with a word changed, or with anything added before or after,
 * is judged like any other line. Nothing here keys on quotes, negation or cue
 * words.
 */
const HARDEN_SOUL_LINE_SET: ReadonlySet<string> = new Set(HARDEN_SOUL_LINE_DIGESTS);

/** The soul-file text with every line equal to a harden-soul line removed. */
function withoutHardenSoulLines(content: string): string {
  return content
    .split(/\r\n|\r|\n/)
    .filter(line => normaliseSoulLine(line) === '' || !HARDEN_SOUL_LINE_SET.has(soulLineDigest(line)))
    .join('\n');
}

// --- MCP env values ---

/**
 * What the two MCP scans match an env value with, beside the local
 * CREDENTIAL_PATTERNS. The caller loads the catalog and its allowlist once
 * (loadMcpScanCatalog), as scanCredentialsWithCoverage does for the source
 * walk. Without a catalog or its allowlist only the local patterns run.
 */
export interface McpScanOptions {
  /** The project file's path rule: a config it leaves out is not read. */
  skip?: PathSkip;
  /** The canonical catalog; its entries in BREADTH_DETECT_IDS are matched. */
  catalog?: CanonicalCredentialPattern[];
  /** The catalog's allowlist of published examples and placeholders. */
  isKnownExample?: IsKnownExample | null;
  /** Published example values a local pattern match is dropped for. When
   *  absent, no local match is dropped as a published example. */
  knownExampleKeys?: ReadonlySet<string>;
}

let _catalogLoadFailureSaid = false;

/**
 * The catalog, its allowlist and its published example values, loaded once
 * for the two MCP scans by their async caller (protect, init, shield init)
 * through the dynamic import of credential-patterns.ts. Those loaders give an
 * empty result when the package cannot be loaded; the shipped catalog and
 * example set are never empty, so an empty one is a failed load. It is said
 * once on the error stream, and the scans then run the local patterns only.
 */
export async function loadMcpScanCatalog(): Promise<Required<Omit<McpScanOptions, 'skip'>>> {
  const catalog = await loadCanonicalPatterns();
  const isKnownExample = await loadCanonicalAllowlist();
  const knownExampleKeys = await loadKnownExampleKeys();
  if ((catalog.length === 0 || !isKnownExample || knownExampleKeys.size === 0) && !_catalogLoadFailureSaid) {
    _catalogLoadFailureSaid = true;
    process.stderr.write(
      'The credential catalog (@opena2a/credential-patterns) could not be loaded: MCP configs are matched ' +
      'with the built-in patterns only, and a published example value is not left out.\n',
    );
  }
  return { catalog, isKnownExample, knownExampleKeys };
}

/** A match of one env value and, for a local match, the pattern it came from. */
interface EnvValueMatch {
  match: CredentialMatch;
  local: CredentialPattern | null;
}

/**
 * Match one env value of an MCP server as the source walk matches a line:
 * the local CREDENTIAL_PATTERNS first, then the catalog entries of
 * BREADTH_DETECT_IDS through collectCatalogMatches. A local match whose value
 * isSuppressedCredentialValue drops (a published example) is not reported, a
 * catalog match its allowlist knows is not reported, and a value `seen`
 * already holds for this file is reported once. A catalog match that is a
 * part of the local match of this env value is not reported: the local match
 * stands for the whole credential (localFindingHolding, the rule the source
 * walk uses for a line). The matches are added to `matches` and returned;
 * their `line` is 1, the caller places them.
 */
function matchEnvValue(
  strVal: string,
  filePath: string,
  options: McpScanOptions,
  seen: Set<string>,
  matches: CredentialMatch[],
): EnvValueMatch[] {
  const found: EnvValueMatch[] = [];
  const knownExampleKeys = options.knownExampleKeys;

  // One local match per env value, as before: the first value no rule drops.
  local: for (const pattern of CREDENTIAL_PATTERNS) {
    const flags = pattern.pattern.flags.includes('g') ? pattern.pattern.flags : pattern.pattern.flags + 'g';
    for (const m of strVal.matchAll(new RegExp(pattern.pattern.source, flags))) {
      const value = m[1] ?? m[0];
      if (isSuppressedCredentialValue(value, pattern, knownExampleKeys)) continue;
      const dedupKey = `${value}:${filePath}`;
      if (seen.has(dedupKey)) continue;
      seen.add(dedupKey);
      const match: CredentialMatch = {
        value,
        filePath,
        line: 1,
        findingId: pattern.id,
        envVar: deriveEnvVarName(pattern.envVarPrefix, matches),
        severity: pattern.severity,
        title: pattern.title,
        explanation: pattern.explanation,
        businessImpact: pattern.businessImpact,
      };
      matches.push(match);
      found.push({ match, local: pattern });
      break local;
    }
  }

  // The catalog pass, deduplicated against the local match by `seen` and by
  // the local match holding the catalog value as a part.
  const before = matches.length;
  collectCatalogMatches([strVal], filePath, options.catalog ?? [], options.isKnownExample ?? null, seen, matches);
  for (const match of matches.slice(before)) found.push({ match, local: null });

  return found;
}

/** The JSON of a config file as an object, or null for anything else (null, an array, a string, a number). */
function asConfigObject(parsed: unknown): Record<string, unknown> | null {
  return typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)
    ? parsed as Record<string, unknown>
    : null;
}

// --- Scan functions ---

/**
 * Scan project-level MCP config files for high-risk servers and hardcoded credentials.
 */
export function scanMcpConfig(dir: string, options: McpScanOptions = {}): AiConfigFinding[] {
  const findings: AiConfigFinding[] = [];

  for (const configFile of MCP_CONFIG_FILES) {
    const fullPath = path.join(dir, configFile);
    if (!fs.existsSync(fullPath)) continue;
    // The project file's path rule: a config it leaves out is not read.
    if (leftOut(options.skip, dir, configFile)) continue;

    let parsed: Record<string, unknown> | null;
    try {
      const raw = fs.readFileSync(fullPath, 'utf-8');
      parsed = asConfigObject(JSON.parse(raw));
    } catch {
      continue; // Malformed JSON -- skip silently
    }
    // JSON that is not an object holds no server: the next config is read.
    if (!parsed) continue;

    const servers = (parsed['mcpServers'] ?? parsed['mcp_servers'] ?? {}) as Record<string, unknown>;
    if (typeof servers !== 'object' || servers === null) continue;

    const riskyServers: string[] = [];
    const credServers: string[] = [];

    for (const [name, config] of Object.entries(servers)) {
      const cfg = config as Record<string, unknown> | undefined;
      if (!cfg || typeof cfg !== 'object') continue;

      // Check server name and command for high-risk patterns
      const command = String(cfg['command'] ?? '');
      const args = Array.isArray(cfg['args']) ? cfg['args'].map(String) : [];
      const nameAndCommand = `${name} ${command} ${args.join(' ')}`.toLowerCase();

      const isHighRisk = HIGH_RISK_SERVER_PATTERNS.some(p => nameAndCommand.includes(p))
        || args.some(a => a.includes('--no-sandbox'));

      if (isHighRisk) {
        riskyServers.push(name);
      }

      // Check env values for any non-variable-reference secrets
      const env = cfg['env'] as Record<string, unknown> | undefined;
      if (env && typeof env === 'object') {
        for (const [, val] of Object.entries(env)) {
          const strVal = String(val ?? '');
          if (strVal.startsWith('$') || strVal.length < 8) continue;
          // The local patterns, then the catalog: either match names the server.
          if (matchEnvValue(strVal, fullPath, options, new Set(), []).length > 0) {
            credServers.push(name);
            break;
          }
        }
      }
    }

    if (riskyServers.length > 0) {
      findings.push({
        findingId: 'MCP-TOOLS',
        label: 'MCP high-risk tools',
        status: 'warn',
        detail: `${riskyServers.length} server${riskyServers.length === 1 ? '' : 's'} with filesystem/shell access in ${configFile}`,
        items: riskyServers,
      });
    }

    if (credServers.length > 0) {
      findings.push({
        findingId: 'MCP-CRED',
        label: 'MCP credentials',
        status: 'warn',
        detail: `hardcoded credentials in ${configFile}`,
        items: credServers,
      });
    }
  }

  return findings;
}

/**
 * Deep-scan MCP config files for credentials: every env value of every
 * server is matched with the local patterns and then with the catalog the
 * caller passed (see McpScanOptions). Returns CredentialMatch objects so they
 * integrate into the normal credential pipeline (scoring, grouping, protect).
 */
export function scanMcpCredentials(dir: string, options: McpScanOptions = {}): CredentialMatch[] {
  return scanMcpCredentialsWithCoverage(dir, options).matches;
}

export interface McpCredentialScan {
  matches: CredentialMatch[];
  /**
   * How many MCP config files this scan alone read, so the credential
   * coverage count can add them without counting a file twice.
   *
   * Only a config whose content was read counts: one that is a directory or
   * that cannot be opened (mode 000) was not scanned. The source walk
   * (walkFiles) skips every dot-named file and directory except its `.env*`
   * allowlist, so a config at a dot-named path (`.mcp.json`,
   * `.mcp/config.json`, `.claude/settings.json`, `.cursor/mcp.json`) is read
   * by this scan only. `mcp.json` has no leading dot: the walk opens and
   * counts it already, so it is left out here.
   */
  filesRead: number;
  /** The configs `filesRead` counts, as MCP_CONFIG_FILES names them. */
  configsRead: string[];
}

/** scanMcpCredentials, plus how many dot-named MCP configs it read. */
export function scanMcpCredentialsWithCoverage(dir: string, options: McpScanOptions = {}): McpCredentialScan {
  const matches: CredentialMatch[] = [];
  const seen = new Set<string>();
  const configsRead: string[] = [];

  for (const configFile of MCP_CONFIG_FILES) {
    const fullPath = path.join(dir, configFile);
    if (!fs.existsSync(fullPath)) continue;
    // The project file's path rule: a config it leaves out is not read.
    if (leftOut(options.skip, dir, configFile)) continue;

    let rawContent: string;
    try {
      rawContent = fs.readFileSync(fullPath, 'utf-8');
    } catch {
      continue; // A directory or an unreadable file: nothing was scanned.
    }
    if (configFile.startsWith('.')) configsRead.push(configFile);

    let parsed: Record<string, unknown> | null;
    try {
      parsed = asConfigObject(JSON.parse(rawContent));
    } catch {
      continue;
    }
    // JSON that is not an object holds no server: the next config is read.
    if (!parsed) continue;

    const servers = (parsed['mcpServers'] ?? parsed['mcp_servers'] ?? {}) as Record<string, unknown>;
    if (typeof servers !== 'object' || servers === null) continue;

    const lines = rawContent.split('\n');

    for (const [serverName, config] of Object.entries(servers)) {
      const cfg = config as Record<string, unknown> | undefined;
      if (!cfg || typeof cfg !== 'object') continue;

      const env = cfg['env'] as Record<string, unknown> | undefined;
      if (!env || typeof env !== 'object') continue;

      for (const [envKey, val] of Object.entries(env)) {
        const strVal = String(val ?? '');
        if (strVal.startsWith('$') || strVal.length < 8) continue;

        for (const { match, local } of matchEnvValue(strVal, fullPath, options, seen, matches)) {
          // The line of the value in the raw file; 1 when it is not found as written.
          const at = lines.findIndex(l => l.includes(match.value));
          match.line = at === -1 ? 1 : at + 1;
          match.title = `${match.title} (in MCP config)`;
          if (local) {
            match.explanation = `${local.explanation} Found in MCP server "${serverName}" env.${envKey} in ${configFile}.`;
          }
        }
      }
    }
  }

  return { matches, filesRead: configsRead.length, configsRead };
}

/**
 * Check whether AI instruction files (CLAUDE.md, .cursorrules, etc.) are
 * excluded from git tracking. Only runs when .git/ exists.
 */
export function scanAiConfigFiles(dir: string, options: { skip?: PathSkip } = {}): AiConfigFinding | null {
  const gitDir = path.join(dir, '.git');
  if (!fs.existsSync(gitDir)) return null;

  // Read .gitignore and .git/info/exclude for exclusion patterns. A
  // .gitignore the project file leaves out is not read, and without it this
  // check cannot tell which files git ignores, so it reports nothing.
  // .git/info/exclude is inside git's own store, which no scan enters or
  // counts, and is read as the setting of git it is.
  const exclusionPatterns: string[] = [];
  const gitignorePath = path.join(dir, '.gitignore');
  if (fs.existsSync(gitignorePath)) {
    if (leftOut(options.skip, dir, '.gitignore')) return null;
    try {
      const content = fs.readFileSync(gitignorePath, 'utf-8');
      exclusionPatterns.push(...content.split('\n').map(l => l.trim()));
    } catch { /* ignore read errors */ }
  }
  const excludePath = path.join(dir, '.git', 'info', 'exclude');
  if (fs.existsSync(excludePath)) {
    try {
      const content = fs.readFileSync(excludePath, 'utf-8');
      exclusionPatterns.push(...content.split('\n').map(l => l.trim()));
    } catch { /* ignore read errors */ }
  }

  const tracked: string[] = [];

  for (const entry of AI_CONFIG_FILES) {
    const fullPath = path.join(dir, entry.path);
    const exists = fs.existsSync(fullPath);
    if (!exists) continue;
    // The project file's path rule: a file it leaves out is not reported.
    if (leftOut(options.skip, dir, entry.path, entry.isDir)) continue;

    // Simple exclusion check: does any pattern match the filename or directory?
    const isExcluded = exclusionPatterns.some(pattern => {
      if (!pattern || pattern.startsWith('#')) return false;
      const clean = pattern.replace(/^\//, '').replace(/\/$/, '');
      return clean === entry.path || entry.path.startsWith(clean + '/') || clean === entry.path + '/';
    });

    if (!isExcluded) {
      tracked.push(entry.path);
    }
  }

  // Check aider patterns (glob-like: .aider*)
  for (const pattern of AIDER_PATTERNS) {
    const fullPath = path.join(dir, pattern);
    if (!fs.existsSync(fullPath)) continue;
    if (leftOut(options.skip, dir, pattern)) continue;
    const isExcluded = exclusionPatterns.some(p => {
      if (!p || p.startsWith('#')) return false;
      const clean = p.replace(/^\//, '').replace(/\/$/, '');
      // Match exact or .aider* glob
      return clean === pattern || clean === '.aider*';
    });
    if (!isExcluded) {
      tracked.push(pattern);
    }
  }

  if (tracked.length === 0) return null;

  return {
    findingId: 'AI-CONFIG',
    label: 'AI config exposure',
    status: 'warn',
    detail: `${tracked.length} AI config file${tracked.length === 1 ? '' : 's'} not excluded from git`,
    items: tracked,
  };
}

/**
 * Check for SKILL.md and *.skill.md files and whether they carry
 * an opena2a-guard signature block.
 */
export function scanSkillFiles(dir: string, options: { skip?: PathSkip } = {}): AiConfigFinding | null {
  const skillFiles: string[] = [];

  // Check for SKILL.md. The project file's path rule: a skill file it leaves
  // out is neither listed nor read.
  const skillMd = path.join(dir, 'SKILL.md');
  if (fs.existsSync(skillMd) && !leftOut(options.skip, dir, 'SKILL.md')) skillFiles.push('SKILL.md');

  // Check for *.skill.md (non-recursive)
  try {
    const entries = fs.readdirSync(dir);
    for (const entry of entries) {
      if (entry.endsWith('.skill.md') && entry !== 'SKILL.md') {
        if (options.skip?.(path.join(dir, entry), false)) continue;
        skillFiles.push(entry);
      }
    }
  } catch { /* ignore read errors */ }

  if (skillFiles.length === 0) return null;

  // Check if any have the guard signature
  let signedCount = 0;
  for (const file of skillFiles) {
    try {
      const content = fs.readFileSync(path.join(dir, file), 'utf-8');
      if (content.includes('<!-- opena2a-guard')) {
        signedCount++;
      }
    } catch { /* ignore read errors */ }
  }

  if (signedCount === skillFiles.length) {
    return {
      findingId: 'AI-SKILLS',
      label: 'Skill files',
      status: 'info',
      detail: `${skillFiles.length} skill file${skillFiles.length === 1 ? '' : 's'}, all signed`,
      items: skillFiles,
    };
  }

  const unsigned = skillFiles.length - signedCount;
  return {
    findingId: 'AI-SKILLS',
    label: 'Skill files',
    status: 'warn',
    detail: `${unsigned} unsigned skill file${unsigned === 1 ? '' : 's'}`,
    items: skillFiles,
  };
}

/**
 * Check soul.md / SOUL.md for existence and prompt-injection patterns.
 */
export function scanSoulFile(dir: string, options: { skip?: PathSkip } = {}): AiConfigFinding | null {
  let soulPath: string | null = null;
  let soulName: string | null = null;

  for (const name of ['soul.md', 'SOUL.md']) {
    const full = path.join(dir, name);
    // The project file's path rule: a soul file it leaves out is not read.
    if (fs.existsSync(full) && !leftOut(options.skip, dir, name)) {
      soulPath = full;
      soulName = name;
      break;
    }
  }

  if (!soulPath || !soulName) return null;

  let content: string;
  try {
    content = fs.readFileSync(soulPath, 'utf-8');
  } catch {
    return null;
  }

  // No pattern spans a line break, so matching the remaining lines joined by
  // '\n' judges each of them exactly as the whole-file match did.
  const lower = withoutHardenSoulLines(content).toLowerCase();
  const matched = INJECTION_PATTERNS.filter(p => lower.includes(p));

  if (matched.length > 0) {
    return {
      findingId: 'AI-SOUL',
      label: 'Soul file',
      status: 'warn',
      detail: `${soulName} contains ${matched.length} override pattern${matched.length === 1 ? '' : 's'}`,
      items: matched,
    };
  }

  return {
    findingId: 'AI-SOUL',
    label: 'Soul file',
    status: 'info',
    detail: `${soulName} present, no override patterns detected`,
  };
}
