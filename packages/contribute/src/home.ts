import { homedir } from 'node:os';
import { join, resolve } from 'node:path';

/**
 * The directory that holds the consent config, the queue and the salt:
 * `OPENA2A_HOME`, trimmed, when it is not blank, else `~/.opena2a`. The
 * variable names the directory itself, not a parent of `.opena2a`. Same rule
 * as `getUserConfigDir` in @opena2a/shared, kept here so this package has no
 * dependencies. Read on each call, not at import.
 */
export function opena2aHome(): string {
  const configured = process.env.OPENA2A_HOME?.trim();
  if (configured) return resolve(configured);
  return join(homedir(), '.opena2a');
}
