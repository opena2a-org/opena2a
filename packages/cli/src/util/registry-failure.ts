/**
 * What to tell a user when a call to the OpenA2A Registry failed.
 *
 * The registry client rejects with an error whose message says what happened
 * and what to do: for a network failure it names the cause (refused, host name
 * not found, certificate, reset), and for an answer with a `Retry-After`
 * header it carries the wait in `retryAfterSeconds`. This turns such an error
 * into one line that is safe to print.
 *
 * It reads the error by its fields, not by its class, so it works with the
 * installed client whatever its version: an older client has a shorter
 * message and no `retryAfterSeconds`, and the line is then shorter too.
 */

/** Longest reason printed, in characters. */
const MAX_REASON_LENGTH = 400;

// ESC [ ... final byte: a terminal control sequence.
const ANSI_SEQUENCE_RE = /\x1B\[[0-?]*[ -/]*[@-~]/g;
const CONTROL_CHARS_RE = /[\x00-\x1F\x7F-\x9F]+/g;

/** One line of plain text: no control characters, no terminal sequences, bounded length. */
function oneLine(text: string): string {
  const plain = text.replace(ANSI_SEQUENCE_RE, '').replace(CONTROL_CHARS_RE, ' ').replace(/\s+/g, ' ').trim();
  return plain.length > MAX_REASON_LENGTH ? `${plain.slice(0, MAX_REASON_LENGTH)}...` : plain;
}

/**
 * The seconds the registry asked the caller to wait before the next request,
 * or null when the error carries none.
 */
export function retryAfterSecondsOf(err: unknown): number | null {
  const value = (err as { retryAfterSeconds?: unknown } | null)?.retryAfterSeconds;
  return typeof value === 'number' && Number.isFinite(value) && value >= 0 ? Math.ceil(value) : null;
}

/** "Retry after N seconds.", or null when the registry named no wait. */
export function retryHint(err: unknown): string | null {
  const seconds = retryAfterSecondsOf(err);
  if (seconds === null) return null;
  return `Retry after ${seconds} ${seconds === 1 ? 'second' : 'seconds'}.`;
}

/**
 * One line saying why a registry call failed and what to do, or null when
 * `err` says nothing printable. The line holds the client's message (which
 * names the cause of a network failure) and, when the registry asked for a
 * wait, the retry hint.
 */
export function describeRegistryFailure(err: unknown): string | null {
  const message = (err as { message?: unknown } | null)?.message;
  const reason = typeof message === 'string' ? oneLine(message) : '';
  const hint = retryHint(err);
  if (reason === '') return hint;
  if (hint === null) return reason;
  // A client that already names the wait in its message is not repeated.
  const seconds = retryAfterSecondsOf(err);
  if (new RegExp(`\\b${seconds} seconds?\\b`).test(reason)) return reason;
  return `${reason.replace(/[.;:,\s]+$/, '')}. ${hint}`;
}
