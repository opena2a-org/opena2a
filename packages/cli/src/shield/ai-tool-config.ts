/**
 * AI Tool Configuration for Shield
 *
 * Adds Shield-specific security context to AI coding tool instruction files.
 * Each tool gets its own marker so Secretless and Shield sections coexist
 * without interfering with each other.
 *
 * Secretless owns:  <!-- secretless:managed -->
 * Shield owns:      <!-- opena2a-shield:managed -->
 */

import { existsSync, readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { instructionTargets } from '../util/assistants.js';

const SHIELD_MARKER = '<!-- opena2a-shield:managed -->';

const SHIELD_SECTION = `${SHIELD_MARKER}
## Shield Security Context

This project is protected by OpenA2A Shield.

**Security posture:**
- \`opena2a shield status\` -- view protection status
- \`opena2a shield log\` -- query security event log
- \`opena2a shield selfcheck\` -- verify integrity

**Config file changes:**
- Run \`opena2a guard resign\` after intentional config modifications
- Config integrity is monitored -- unauthorized changes trigger alerts

**Agent identity:**
- This session has a local Ed25519 identity (view: \`opena2a shield session\`)
`;

export interface AiToolConfigResult {
  toolsConfigured: string[];
  toolsSkipped: string[];
  /** Names of the assistants looked for, so a run that found none can say which. */
  lookedFor: string[];
}

/** The instruction file of one assistant of util/assistants.ts, in a project. */
function instructionPath(targetDir: string, assistantId: string): string {
  const target = instructionTargets().find(t => t.assistant.id === assistantId);
  if (!target) throw new Error(`no instruction file is known for "${assistantId}"`);
  return join(targetDir, target.file);
}

/**
 * Configure Claude Code with Shield context.
 * Appends to CLAUDE.md if marker is not already present.
 */
export function configureClaudeCodeForShield(targetDir: string): boolean {
  return appendShieldSection(instructionPath(targetDir, 'claude-code'));
}

/**
 * Configure Cursor with Shield context.
 * Appends to .cursorrules if marker is not already present.
 */
export function configureCursorForShield(targetDir: string): boolean {
  return appendShieldSection(instructionPath(targetDir, 'cursor'));
}

/**
 * Configure Windsurf with Shield context.
 * Appends to .windsurfrules if marker is not already present.
 */
export function configureWindsurfForShield(targetDir: string): boolean {
  return appendShieldSection(instructionPath(targetDir, 'windsurf'));
}

/**
 * Configure GitHub Copilot with Shield context.
 * Appends to .github/copilot-instructions.md if marker is not already present.
 */
export function configureCopilotForShield(targetDir: string): boolean {
  return appendShieldSection(instructionPath(targetDir, 'copilot'));
}

/**
 * Configure Cline with Shield context.
 * Appends to .clinerules if marker is not already present.
 */
export function configureClineForShield(targetDir: string): boolean {
  return appendShieldSection(instructionPath(targetDir, 'cline'));
}

/**
 * Append the Shield section to a file if the marker is not already present.
 * Creates the file if it doesn't exist.
 * Returns true if the section was added, false if already present.
 */
function appendShieldSection(filePath: string): boolean {
  if (existsSync(filePath)) {
    const content = readFileSync(filePath, 'utf-8');
    if (content.includes(SHIELD_MARKER)) {
      return false; // Already configured
    }
    // Append to existing file
    const separator = content.endsWith('\n') ? '\n' : '\n\n';
    writeFileSync(filePath, content + separator + SHIELD_SECTION, { mode: 0o600 });
    return true;
  }

  // Create new file with shield section
  const dir = dirname(filePath);
  if (!existsSync(dir)) {
    mkdirSync(dir, { recursive: true });
  }
  writeFileSync(filePath, SHIELD_SECTION, { mode: 0o600 });
  return true;
}

/** The Secretless section, from its marker to the last line Secretless writes. */
const SECRETLESS_SECTION = /<!-- secretless:managed -->[\s\S]*?redacted by Secretless AI\n?/g;

/**
 * True when an instruction file holds nothing but the sections Shield and
 * Secretless write, so `shield init` wrote all of it. A line anyone else
 * added makes it false.
 */
export function holdsOnlyManagedSections(content: string): boolean {
  return content.split(SHIELD_SECTION).join('').replace(SECRETLESS_SECTION, '').trim() === '';
}

/**
 * Check if the Shield marker exists in a file.
 */
export function hasShieldMarker(filePath: string): boolean {
  if (!existsSync(filePath)) return false;
  try {
    return readFileSync(filePath, 'utf-8').includes(SHIELD_MARKER);
  } catch {
    return false;
  }
}

/**
 * Write the Shield section to the instruction file of each detected assistant.
 *
 * An assistant is detected when the environment scan named it
 * (`detectedAssistants`) or when its instruction file is already in the
 * project. No assistant is written to by default: a project where none is
 * detected gets no file, and `lookedFor` names the assistants that were
 * looked for. The assistants and their files come from util/assistants.ts.
 */
export function configureAiTools(targetDir: string, detectedAssistants: string[]): AiToolConfigResult {
  const toolsConfigured: string[] = [];
  const toolsSkipped: string[] = [];
  const targets = instructionTargets();

  for (const { assistant, file } of targets) {
    const filePath = join(targetDir, file);
    if (!detectedAssistants.includes(assistant.name) && !existsSync(filePath)) continue;

    if (appendShieldSection(filePath)) {
      toolsConfigured.push(`${assistant.name} (${file})`);
    } else {
      toolsSkipped.push(`${assistant.name} (already configured)`);
    }
  }

  return { toolsConfigured, toolsSkipped, lookedFor: targets.map(t => t.assistant.name) };
}
