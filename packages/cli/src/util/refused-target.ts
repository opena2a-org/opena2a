/**
 * A target directory a command refuses before it does any work: one that does
 * not exist, is not a directory or cannot be read.
 *
 * Shared by `benchmark` and `harden-soul`, so a mistyped path is reported the
 * same way by both and never reads as a run that succeeded.
 */

import { accessSync, constants, readdirSync, statSync } from 'node:fs';
import { resolve } from 'node:path';
import { shellWord } from './shell-word.js';

export type TargetProblem = 'does not exist' | 'is not a directory' | 'could not be read';

/**
 * Why a target directory cannot be used, or null when it can.
 *
 * Three probes, each answering what the one before cannot:
 *
 * 1. `statSync`: the path exists and is a directory.
 * 2. `readdirSync`: its entries can be listed. This is the read itself, made
 *    with the identity the scan will read with, so it also fails for what a
 *    mode bit does not show (an ACL, a mount that denies the read).
 * 3. `accessSync(R_OK | X_OK)`: it can be entered. Listing needs only the
 *    read bit; opening anything inside needs the search bit as well. A mode
 *    444 directory lists and cannot be entered, so without this probe it was
 *    accepted and every file in it went unread. `readdirSync` cannot see that
 *    and `accessSync` does not perform a read, which is why both stay.
 *
 * A failure of probe 2 or 3 is "could not be read" whatever its error code:
 * the path was a directory a moment ago and cannot be used now, and the
 * Verify line (`ls -ld`) shows the reader which of the two it was.
 *
 * This is an early refusal with a clear message, not an access control: the
 * commands run with the permissions of the user who started them and the
 * check grants nothing. A target that changes after it returns null is not
 * caught here, as it was not before the third probe was added. Write
 * permission is not asked for: `benchmark` only reads, and `harden-soul`
 * reports a write that fails itself.
 */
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
    accessSync(dir, constants.R_OK | constants.X_OK);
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
