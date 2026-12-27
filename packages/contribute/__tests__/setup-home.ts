import { afterAll } from 'vitest';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

/**
 * Loaded by vitest.config.ts before every test file of this package, so a
 * file that forgets `useScratchHome()` still cannot read, write or empty the
 * consent config, the queue or the salt of whoever runs the tests.
 *
 * `OPENA2A_HOME` names one empty directory for the file. `HOME` and
 * `USERPROFILE` name another, so a test that unsets `OPENA2A_HOME` lands in
 * `.opena2a` under that one and not under the real home. Both are removed
 * and the three variables put back when the file is done.
 */
const NAMES = ['OPENA2A_HOME', 'HOME', 'USERPROFILE'] as const;
const saved = NAMES.map((name) => process.env[name]);

const opena2aHome = mkdtempSync(join(tmpdir(), 'contribute-home-'));
const userHome = mkdtempSync(join(tmpdir(), 'contribute-home-'));
process.env.OPENA2A_HOME = opena2aHome;
process.env.HOME = userHome;
process.env.USERPROFILE = userHome;

afterAll(() => {
  NAMES.forEach((name, i) => {
    if (saved[i] === undefined) delete process.env[name];
    else process.env[name] = saved[i];
  });
  rmSync(opena2aHome, { recursive: true, force: true });
  rmSync(userHome, { recursive: true, force: true });
});
