/**
 * docs/commands.md and the help of `mcp audit` and `mcp verify` say what the
 * two commands ask the Registry.
 *
 * Both send one trust query for each configured MCP server that is started
 * from an npm package. The `opena2a mcp ...` row and the paragraph on what the
 * CLI sends without a server name the request, the field it carries and the
 * flag that skips it; the help of each subcommand lists that flag.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { MCP_HELP } from '../../src/util/subcommand-help.js';

const REPO_ROOT = resolve(__dirname, '../../../..');
const REFERENCE = 'docs/commands.md';
const PLACES = [
  ['the mcp row', '| `opena2a mcp ...` |'],
  ['the no-server paragraph', '`opena2a-cli` needs no server.'],
];
const NAMED = ['`mcp audit`', '`mcp verify`', '/api/v1/trust/query', 'package name', '`mcp_server`', '`--ci`'];

describe(`${REFERENCE}: the Registry lookup of mcp audit and mcp verify`, () => {
  it.each(PLACES)('%s names the request, what it carries and the flag that skips it', (_place, start) => {
    const line = readFileSync(join(REPO_ROOT, REFERENCE), 'utf-8')
      .split(/\r?\n/)
      .find((l) => l.startsWith(start));
    expect(line, `${REFERENCE} has a line that starts with ${start}`).toBeDefined();
    for (const text of NAMED) expect(line).toContain(text);
  });
});

describe('opena2a mcp help: the Registry lookup', () => {
  it.each(['audit', 'verify'])('%s says what it asks the Registry and lists --ci', (sub) => {
    expect(MCP_HELP[sub].summary).toMatch(
      /Asks the OpenA2A Registry about each server started from an npm package, by package name\.$/,
    );
    expect(MCP_HELP[sub].options?.find((o) => o.flag === '--ci')?.description).toBe(
      'Send no Registry lookup; trust shows as not looked up',
    );
  });
});
