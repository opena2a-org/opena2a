/**
 * The files a scan policy lets a scan read.
 *
 * A policy document (the server's, its cached copy, or the repository file:
 * see ./enrollment.ts for which governs) may carry a `scan` block with
 * `include` and `exclude`. This module turns that block into one question a
 * file walk asks of each file. Nothing here is specific to one command: the
 * CLI's credential checks ask it, and a scanner can ask it the same way.
 *
 *   include  paths relative to the scanned directory. A file is in scope
 *            when it lies under one of them; `./` is the whole directory.
 *   exclude  an entry with one segment (`vendor`) leaves out every file or
 *            folder of that name at any depth; an entry with more
 *            (`packages/legacy`) leaves out that path under the scanned
 *            directory.
 * Entries are names and paths, compared segment by segment. They are not
 * glob patterns: `*` has no special meaning.
 *
 * The scope narrows a walk. It does not make a walk enter a folder it skips
 * by its own rules.
 */

import { isAbsolute, relative, resolve } from 'node:path';
import type { ProjectConfig } from '@opena2a/shared';

/** True when the policy lets a scan read this file. */
export type InScanScope = (filePath: string) => boolean;

function segments(entry: string): string[] {
  return entry.split(/[\\/]+/).filter((part) => part !== '' && part !== '.');
}

/**
 * The scope the policy sets for a scan of `directory`, or undefined when no
 * policy governs the run or the policy has no `scan` block: the scan then
 * reads what it reads by its own rules.
 */
export function scanScope(policy: ProjectConfig | null | undefined, directory: string): InScanScope | undefined {
  const scan = policy?.scan;
  if (!scan) return undefined;
  const root = resolve(directory);
  const include = scan.include.map(segments);
  const exclude = scan.exclude.map(segments).filter((entry) => entry.length > 0);
  return (filePath) => {
    const fromRoot = relative(root, resolve(filePath));
    if (fromRoot === '' || fromRoot.startsWith('..') || isAbsolute(fromRoot)) return false;
    const parts = segments(fromRoot);
    const under = (path: string[]): boolean => path.length <= parts.length && path.every((part, i) => part === parts[i]);
    if (!include.some(under)) return false;
    return !exclude.some((entry) => (entry.length === 1 ? parts.includes(entry[0]) : under(entry)));
  };
}

/** A policy's words, cut to what is safe to print: the document can come from a server. */
function printable(entries: string[]): string {
  const clean = entries.map((entry) => entry.replace(/[\x00-\x1f\x7f-\x9f]+/g, ' ').trim().slice(0, 200)).filter(Boolean);
  return clean.length > 0 ? clean.join(', ') : 'nothing';
}

/**
 * One line saying what the policy's `scan` block limits a scan to, or null
 * when the policy sets no scope.
 */
export function describeScanScope(policy: ProjectConfig | null | undefined): string | null {
  const scan = policy?.scan;
  if (!scan) return null;
  return `  Credential checks read: ${printable(scan.include)}; leaving out: ${printable(scan.exclude)}.`;
}
