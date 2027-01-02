/**
 * The 'error' listener the entry puts on process.stdout and process.stderr
 * (src/util/closed-output.ts). EPIPE, the error of a write to a pipe whose
 * reader is gone, is taken and later writes are dropped; any other stream
 * error is thrown on, as Node does with an 'error' event nobody listens to.
 *
 * __tests__/closed-output-pipe.test.ts holds the same rule for the built
 * command: its stderr, its exit code and the files it writes.
 */
import { describe, it, expect, afterEach, vi } from 'vitest';
import { Writable } from 'node:stream';

import {
  closedOutputListener,
  dropLaterWrites,
  installClosedOutputHandling,
  isClosedReaderError,
} from '../../src/util/closed-output.js';

function errorWithCode(message: string, code?: string): NodeJS.ErrnoException {
  const err: NodeJS.ErrnoException = new Error(message);
  if (code !== undefined) err.code = code;
  return err;
}

/** A stream that records each chunk that reaches it. */
function recordingStream(): { stream: Writable; chunks: string[] } {
  const chunks: string[] = [];
  const stream = new Writable({
    write(chunk, _encoding, callback) {
      chunks.push(String(chunk));
      callback();
    },
  });
  return { stream, chunks };
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe('isClosedReaderError', () => {
  it('is true for EPIPE only', () => {
    expect(isClosedReaderError(errorWithCode('write EPIPE', 'EPIPE'))).toBe(true);
    expect(isClosedReaderError(errorWithCode('write EIO', 'EIO'))).toBe(false);
    expect(isClosedReaderError(errorWithCode('write ECONNRESET', 'ECONNRESET'))).toBe(false);
    expect(isClosedReaderError(new Error('EPIPE'))).toBe(false);
    expect(isClosedReaderError(undefined)).toBe(false);
    expect(isClosedReaderError('EPIPE')).toBe(false);
  });
});

describe('the error listener on an output stream', () => {
  it('throws on a stdout error that is not EPIPE, and keeps the stream writing', () => {
    const { stream, chunks } = recordingStream();
    installClosedOutputHandling([stream]);
    const write = stream.write;

    const failure = errorWithCode('write EIO', 'EIO');
    let thrown: unknown;
    try {
      stream.emit('error', failure);
    } catch (err) {
      thrown = err;
    }
    // The error itself, not a copy and not a wrapped one.
    expect(thrown).toBe(failure);

    expect(stream.write).toBe(write);
    stream.write('still written\n');
    expect(chunks).toEqual(['still written\n']);
  });

  it('throws on an error that has no code', () => {
    const { stream } = recordingStream();
    const failure = new Error('something else');
    expect(() => closedOutputListener(stream)(failure)).toThrow(failure);
  });

  it('takes EPIPE and drops every later write', async () => {
    const { stream, chunks } = recordingStream();
    installClosedOutputHandling([stream]);
    stream.write('before\n');

    expect(() => stream.emit('error', errorWithCode('write EPIPE', 'EPIPE'))).not.toThrow();

    expect(stream.write('after\n')).toBe(true);
    expect(stream.write('after\n', 'utf8')).toBe(true);
    expect(chunks).toEqual(['before\n']);
  });

  it('takes a second EPIPE, which a write put back after a capture causes', () => {
    const { stream } = recordingStream();
    const write = stream.write;
    installClosedOutputHandling([stream]);
    stream.emit('error', errorWithCode('write EPIPE', 'EPIPE'));

    // What adapters/import.ts and demo do when their capture ends.
    stream.write = write;
    expect(() => stream.emit('error', errorWithCode('write EPIPE', 'EPIPE'))).not.toThrow();
    expect(stream.write).not.toBe(write);
  });
});

describe('a dropped write', () => {
  it('reports the write as done: true, and the callback without an error', async () => {
    const { stream, chunks } = recordingStream();
    dropLaterWrites(stream);

    const results = await Promise.all([
      new Promise<unknown[]>((resolve) => {
        expect(stream.write('one\n', (...args: unknown[]) => resolve(args))).toBe(true);
      }),
      new Promise<unknown[]>((resolve) => {
        expect(stream.write('two\n', 'utf8', (...args: unknown[]) => resolve(args))).toBe(true);
      }),
    ]);

    expect(results).toEqual([[], []]);
    expect(chunks).toEqual([]);
  });
});

describe('installClosedOutputHandling with no argument', () => {
  it('listens for errors on process.stdout and process.stderr', () => {
    const onStdout = vi.spyOn(process.stdout, 'on').mockImplementation(() => process.stdout);
    const onStderr = vi.spyOn(process.stderr, 'on').mockImplementation(() => process.stderr);

    installClosedOutputHandling();

    expect(onStdout.mock.calls.map((call) => call[0])).toEqual(['error']);
    expect(onStderr.mock.calls.map((call) => call[0])).toEqual(['error']);
  });
});
