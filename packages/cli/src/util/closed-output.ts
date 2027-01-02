/**
 * A reader that stops early (`opena2a identity create ... | head -1`) closes
 * its end of the pipe. The next write fails with EPIPE, which Node reports as
 * an 'error' event on the stream; with no listener that event is an uncaught
 * exception: a stack trace on stderr and exit 1, whatever the command did.
 *
 * The rule here is hackmyagent's (its src/cli.ts, markStdoutReaderClosed):
 * a reader that is gone is not an error of the command. The command runs to
 * its end, so the files it writes are finished, later writes to the closed
 * stream are dropped, and the process exits with the code the command settles
 * on (process.exitCode, as each handler sets it). A pipeline step that fails
 * on findings still fails under `| head`: never 141, never a forced 0.
 *
 * Any other stream error is thrown on, which is what Node does with an
 * 'error' event nobody listens to.
 */

/** The part of process.stdout / process.stderr the handling uses. */
export interface OutputStream {
  write: NodeJS.WriteStream['write'];
  on(event: 'error', listener: (err: Error) => void): unknown;
}

/** True for the error a write to a pipe with no reader fails with. */
export function isClosedReaderError(err: unknown): boolean {
  return typeof err === 'object' && err !== null && (err as NodeJS.ErrnoException).code === 'EPIPE';
}

/**
 * Replace the stream's write with one that drops the chunk. It reports the
 * write as done (returns true and calls the callback without an error), so
 * code that waits for a write or for 'drain' carries on to its end.
 */
export function dropLaterWrites(stream: OutputStream): void {
  stream.write = ((_chunk: unknown, encoding?: unknown, callback?: unknown): boolean => {
    const done = typeof encoding === 'function' ? encoding : callback;
    if (typeof done === 'function') process.nextTick(done as () => void);
    return true;
  }) as NodeJS.WriteStream['write'];
}

/**
 * The 'error' listener for one output stream: EPIPE marks the reader as gone
 * and drops later writes; anything else is thrown on.
 */
export function closedOutputListener(stream: OutputStream): (err: Error) => void {
  return (err: Error): void => {
    if (!isClosedReaderError(err)) throw err;
    dropLaterWrites(stream);
  };
}

/**
 * Listen on stdout and stderr. Called once, by the entry point, before any
 * command runs. The listener stays for the life of the process: a command
 * that puts back a write it had captured (adapters/import.ts, demo) only
 * causes one more EPIPE, which is handled the same way.
 */
export function installClosedOutputHandling(
  streams: readonly OutputStream[] = [process.stdout, process.stderr],
): void {
  for (const stream of streams) {
    stream.on('error', closedOutputListener(stream));
  }
}
