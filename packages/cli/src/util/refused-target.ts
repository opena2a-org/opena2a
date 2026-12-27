/**
 * A target directory a command refuses before it does any work: one that is
 * empty (no path at all), does not exist, is not a directory or cannot be
 * read.
 *
 * Shared by `benchmark` and `harden-soul`, so a mistyped path is reported the
 * same way by both and never reads as a run that succeeded.
 */

import { accessSync, constants, readdirSync, statSync } from 'node:fs';
import { resolve } from 'node:path';
import { shellWord } from './shell-word.js';

export type TargetProblem = 'is empty' | 'does not exist' | 'is not a directory' | 'could not be read';

/**
 * The one path a target stands for: the path the probes look at, the path a
 * refusal names and the path the command then works on. It is the target
 * resolved against the current directory, and resolving it again returns it
 * unchanged, so it can be passed on and is still this path.
 *
 * An empty target stays empty. `resolve('')` is the current directory, which
 * the user did not name: `opena2a benchmark "$DIR"` with DIR unset is neither
 * a statement about the directory it was typed in nor a run over it.
 */
export function checkedTarget(dir: string): string {
  return dir === '' ? '' : resolve(dir);
}

/**
 * Why a target directory cannot be used, or null when it can.
 *
 * An empty target is "is empty", decided before any probe: it names no path
 * to look at.
 *
 * Every other target is resolved once (`checkedTarget`) and all three probes
 * look at that resolved path, the same one `refusedTarget` prints. The file
 * system and `resolve` read some targets differently: with `ab` present and
 * `missing` absent, the system does not find `missing/../ab` and `resolve`
 * makes it `ab`; a file named `afile/` is not found with its slash and
 * resolves to `afile`. Probing the target as given and printing it resolved
 * reported both as a path that exists "does not exist". Probed resolved,
 * `missing/../ab` is the directory `ab` and can be used, and `afile/` is not
 * a directory.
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
  if (dir === '') return 'is empty';
  const checked = checkedTarget(dir);
  let isDirectory: boolean;
  try {
    isDirectory = statSync(checked).isDirectory();
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    return code === 'ENOENT' || code === 'ENOTDIR' ? 'does not exist' : 'could not be read';
  }
  if (!isDirectory) return 'is not a directory';
  try {
    readdirSync(checked);
    accessSync(checked, constants.R_OK | constants.X_OK);
  } catch {
    return 'could not be read';
  }
  return null;
}

/**
 * A refused target as the refusal prints it: `shown` names it on the message
 * line, `operand` is what the Verify command takes. Both name the path
 * `unusableTargetDir` probed (`checkedTarget`). An empty target prints as the
 * empty shell word `''` and never as the current directory.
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
  if (dir === '') return { shown: "''", operand: "''" };
  const { hasDisplayHazard, quotePathForDisplay } = await import('@opena2a/cli-ui');
  const resolved = checkedTarget(dir);
  if (hasDisplayHazard(resolved)) return { shown: quotePathForDisplay(resolved), operand: '<dir>' };
  const word = /^[A-Za-z0-9_./-]+$/.test(resolved) ? resolved : shellWord(resolved);
  return { shown: word, operand: word };
}

/**
 * Write the two-line refusal for an unusable target to stderr and return its
 * problem, or return null (writing nothing) when the target can be used.
 * `outcome` ends the first line: "nothing was scanned", "nothing was written".
 *
 * The target is resolved once here, and that one path is probed and printed.
 * A caller that goes on after null works on `checkedTarget(dir)`, the path
 * that was accepted, not on the target as given.
 *
 * An empty target has no path to show to `ls`, so its second line says what
 * to pass instead of a Verify command.
 */
export async function refuseUnusableTarget(command: string, dir: string, outcome: string): Promise<TargetProblem | null> {
  if (dir === '') {
    process.stderr.write(`opena2a ${command}: the target is empty (''), so ${outcome}.\n`);
    process.stderr.write(`  Name a directory, or . for the current one: opena2a ${command} .\n`);
    return 'is empty';
  }
  const checked = checkedTarget(dir);
  const problem = unusableTargetDir(checked);
  if (!problem) return null;
  const { shown, operand } = await refusedTarget(checked);
  process.stderr.write(`opena2a ${command}: ${shown} ${problem}, so ${outcome}.\n`);
  process.stderr.write(`  Verify: ls -ld ${operand}\n`);
  return problem;
}
