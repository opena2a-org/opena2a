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

import { assistantById, assistantsWithInstructionFile } from '../util/assistants.js';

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
  /** The assistants looked for, by name: every assistant of the table that has an instruction file. */
  lookedFor: string[];
}

/** Add the Shield section to an assistant's instruction file in targetDir. False when it is already there. */
function configureForShield(assistantId: string, targetDir: string): boolean {
  const file = assistantById(assistantId)?.instructionFiles[0];
  if (!file) return false;
  return appendShieldSection(join(targetDir, file));
}

/** Add the Shield section to CLAUDE.md. */
export function configureClaudeCodeForShield(targetDir: string): boolean {
  return configureForShield('claude-code', targetDir);
}

/** Add the Shield section to .cursorrules. */
export function configureCursorForShield(targetDir: string): boolean {
  return configureForShield('cursor', targetDir);
}

/** Add the Shield section to .windsurfrules. */
export function configureWindsurfForShield(targetDir: string): boolean {
  return configureForShield('windsurf', targetDir);
}

/** Add the Shield section to .github/copilot-instructions.md. */
export function configureCopilotForShield(targetDir: string): boolean {
  return configureForShield('copilot', targetDir);
}

/** Add the Shield section to .clinerules. */
export function configureClineForShield(targetDir: string): boolean {
  return configureForShield('cline', targetDir);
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
 * Add the Shield section to the instruction file of each assistant found:
 * one named in `detectedAssistants`, or one whose instruction file is already
 * in the project. No assistant is configured by default, so a project where
 * none is found gets no file; `lookedFor` says which were looked for.
 */
export function configureAiTools(targetDir: string, detectedAssistants: string[]): AiToolConfigResult {
  const toolsConfigured: string[] = [];
  const toolsSkipped: string[] = [];
  const candidates = assistantsWithInstructionFile();

  for (const assistant of candidates) {
    const file = assistant.instructionFiles[0];
    const found = detectedAssistants.includes(assistant.name) || existsSync(join(targetDir, file));
    if (!found) continue;

    if (appendShieldSection(join(targetDir, file))) {
      toolsConfigured.push(`${assistant.name} (${file})`);
    } else {
      toolsSkipped.push(`${assistant.name} (already configured)`);
    }
  }

  return { toolsConfigured, toolsSkipped, lookedFor: candidates.map(a => a.name) };
}
