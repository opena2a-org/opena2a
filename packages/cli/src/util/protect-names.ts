/**
 * The names `opena2a protect` finds in use before it gives one.
 *
 * protect stores each value it finds under a name, BASE or BASE_2, BASE_3,
 * and writes a reference to that name where the value stood. A run that
 * numbered from its own matches alone gave a new value the name an earlier
 * run had given another one: the store then held the new value under it, and
 * the references of the earlier run read the wrong value.
 *
 * A name is in use when a file of the project refers to it: a line of
 * `.env.example`, and each form of reference protect writes into a source
 * file or an MCP config (getEnvVarReplacement in commands/protect.ts). Only
 * names are read here; no value is.
 *
 * The store's own names are not asked for. `listSecrets()` of secretless-ai's
 * SecretStore returns names only, but gets them from `backend.resolve()`,
 * which reads every value the store holds (one `security` or `op` call per
 * secret on those backends). A name is never learned by reading a value.
 */
import * as fs from 'node:fs';
import * as path from 'node:path';
import { MCP_CONFIG_FILES } from './ai-config.js';

const NAME = '([A-Za-z_][A-Za-z0-9_]*)';

/** Every reference getEnvVarReplacement writes, each with the name as a group. */
const REFERENCE = new RegExp([
  `process\\.env\\.${NAME}`,
  `os\\.environ\\.get\\('${NAME}'\\)`,
  `os\\.Getenv\\("${NAME}"\\)`,
  `ENV\\['${NAME}'\\]`,
  `System\\.getenv\\("${NAME}"\\)`,
  `std::env::var\\("${NAME}"\\)`,
  `\\$\\{${NAME}\\}`,
  `\\$${NAME}`,
].join('|'), 'g');

/** A line of `.env.example` as updateEnvExample writes it: `NAME=`. */
const ENV_EXAMPLE_LINE = new RegExp(`^[ \\t]*(?:export[ \\t]+)?${NAME}[ \\t]*=`, 'gm');

function addGroups(text: string, pattern: RegExp, names: Set<string>): void {
  for (const match of text.matchAll(pattern)) {
    const name = match.slice(1).find(group => group !== undefined);
    if (name) names.add(name);
  }
}

/** Adds to `names` every name `text` refers to in a form protect writes. */
export function addReferencedNames(text: string, names: Set<string>): void {
  if (!text.includes('$') && !/env|ENV/.test(text)) return;
  addGroups(text, REFERENCE, names);
}

/**
 * Adds to `names` the names of `.env.example` and the names the MCP configs
 * of `targetDir` refer to. The source walk reads neither a template env file
 * nor a dot-named config, so they are read here. A file that is absent or
 * cannot be read names nothing.
 */
export function addProjectFileNames(targetDir: string, names: Set<string>): void {
  const readText = (relative: string): string | null => {
    try {
      return fs.readFileSync(path.join(targetDir, relative), 'utf-8');
    } catch {
      return null;
    }
  };
  const envExample = readText('.env.example');
  if (envExample !== null) addGroups(envExample, ENV_EXAMPLE_LINE, names);
  for (const configFile of MCP_CONFIG_FILES) {
    const config = readText(configFile);
    if (config !== null) addReferencedNames(config, names);
  }
}
