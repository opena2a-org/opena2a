import { afterEach, beforeEach } from 'vitest';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

/**
 * Give every test of the calling file its own empty `OPENA2A_HOME`, and remove
 * it after the test, so no test sees the files another test left.
 * Returns the path of a file in the current test's directory; with no name,
 * the directory itself. Call it before the file's own `beforeEach`.
 *
 * Keeping tests out of the real home does not rest on this call:
 * `setup-home.ts` gives each file a scratch home before its first line. A
 * test in `scratch-home.test.ts` fails for a file that writes under the home
 * and does not call this.
 */
export function useScratchHome(): (name?: string) => string {
  let dir = '';
  let saved: string | undefined;

  beforeEach(() => {
    saved = process.env.OPENA2A_HOME;
    dir = mkdtempSync(join(tmpdir(), 'contribute-home-'));
    process.env.OPENA2A_HOME = dir;
  });

  afterEach(() => {
    if (saved === undefined) delete process.env.OPENA2A_HOME;
    else process.env.OPENA2A_HOME = saved;
    rmSync(dir, { recursive: true, force: true });
  });

  return (name = '') => join(dir, name);
}
