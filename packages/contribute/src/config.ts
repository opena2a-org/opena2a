/**
 * Minimal config reader for the contribute package.
 * Reads config.json under OPENA2A_HOME, or under ~/.opena2a when that is unset
 * or blank, without depending on @opena2a/shared,
 * keeping this package zero-dependency and small (~2KB).
 */

import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { opena2aHome } from './home.js';

interface MinimalConfig {
  contribute?: { enabled?: boolean };
}

/**
 * Returns true if the user has opted into community contributions.
 * Default: false. Reads config.json in the directory `opena2aHome` names.
 */
export function isContributeEnabled(): boolean {
  const path = join(opena2aHome(), 'config.json');
  if (!existsSync(path)) return false;
  try {
    const raw: MinimalConfig = JSON.parse(readFileSync(path, 'utf-8'));
    return raw.contribute?.enabled === true;
  } catch {
    return false;
  }
}
