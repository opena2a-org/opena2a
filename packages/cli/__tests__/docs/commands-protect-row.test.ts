/**
 * The `opena2a protect` row of docs/commands.md promises only what protect does.
 *
 * It listed "masked previews, rollback manifest". protect writes no rollback
 * manifest: a copy of the original file would hold the credential it has just
 * moved, so its Rollback block prints commands and nothing else. The row also
 * points a reader with MCP findings to `opena2a shield init`.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

const REPO_ROOT = resolve(__dirname, '../../../..');
const REFERENCE = 'docs/commands.md';
const ROW_START = '| `opena2a protect` |';

describe(`${REFERENCE}: opena2a protect`, () => {
  it('the protect row promises no rollback manifest or masked previews and names shield init', () => {
    const row = readFileSync(join(REPO_ROOT, REFERENCE), 'utf-8')
      .split(/\r?\n/)
      .find((line) => line.startsWith(ROW_START));
    expect(row, `${REFERENCE} has a row that starts with ${ROW_START}`).toBeDefined();

    expect(row).not.toMatch(/rollback manifest/i);
    expect(row).not.toMatch(/masked previews/i);
    expect(row).toMatch(/MCP findings are handled by `opena2a shield init`\. \|$/i);
  });
});
