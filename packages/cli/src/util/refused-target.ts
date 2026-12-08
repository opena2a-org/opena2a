/**
 * A target directory a command refuses before it does any work: one that does
 * not exist, is not a directory or cannot be read.
 *
 * Shared by `benchmark` and `harden-soul`, so a mistyped path is reported the
 * same way by both and never reads as a run that succeeded.
 */

import { readdirSync, statSync } from 'node:fs';
import { resolve } from 'node:path';
import { shellWord } from './shell-word.js';

export type TargetProblem = 'does not exist' | 'is not a directory' | 'could not be read';

/** Why a target directory cannot be used, or null when it can. */
export function unusableTargetDir(dir: string): TargetProblem | null {
  let isDirectory: boolean;
  try {
    isDirectory = statSync(dir).isDirectory();
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    return code === 'ENOENT' || code === 'ENOTDIR' ? 'does not exist' : 'could not be read';
  }
  if (!isDirectory) return 'is not a directory';
  try {
    readdirSync(dir);
  } catch {
    return 'could not be read';
  }
  return null;
}

/**
 * A refused target as the refusal prints it: `shown` names it on the message
 * line, `operand` is what the Verify command takes.
 *
 * A path that prints as itself is bare when it holds only [A-Za-z0-9_./-] and
 * shell-quoted otherwise, the same string on both lines, so the Verify line
 * pastes as printed. A path holding a character that `hasDisplayHazard` flags,
 * such as a control character, a bidi control or a zero-width character,
 * cannot print as itself: cli-ui's
 * `$'...'` form shows it with each such character escaped (`\e`, `\u202e`), so
 * none of them reaches the terminal raw. Not every shell reads that rendering
 * back as the same path, so its Verify command takes the `<dir>` placeholder
 * instead.
 */
export async function refusedTarget(dir: string): Promise<{ shown: string; operand: string }> {
  const { hasDisplayHazard, quotePathForDisplay } = await import('@opena2a/cli-ui');
  const resolved = resolve(dir);
  if (hasDisplayHazard(resolved)) return { shown: quotePathForDisplay(resolved), operand: '<dir>' };
  const word = /^[A-Za-z0-9_./-]+$/.test(resolved) ? resolved : shellWord(resolved);
  return { shown: word, operand: word };
}

/**
 * Write the two-line refusal for an unusable target to stderr and return its
 * problem, or return null (writing nothing) when the target can be used.
 * `outcome` ends the first line: "nothing was scanned", "nothing was written".
 */
export async function refuseUnusableTarget(command: string, dir: string, outcome: string): Promise<TargetProblem | null> {
  const problem = unusableTargetDir(dir);
  if (!problem) return null;
  const { shown, operand } = await refusedTarget(dir);
  process.stderr.write(`opena2a ${command}: ${shown} ${problem}, so ${outcome}.\n`);
  process.stderr.write(`  Verify: ls -ld ${operand}\n`);
  return problem;
}
