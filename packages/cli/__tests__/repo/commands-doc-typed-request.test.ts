/**
 * docs/commands.md tells the reader that the classifier check on a request
 * typed in plain words is off by default, how to turn it on, and what the CLI
 * prints when the check stops a request.
 *
 * The switch is read from the page and not written here: the suite sets what
 * the page says to set and runs `handleNaturalLanguage` from the source
 * against a stand-in daemon that flags every request. A page that stops naming
 * the switch fails, and so does a source that no longer reads the name or the
 * value the page gives. The message on the page is compared with the one the
 * source builds.
 *
 * The daemon is a server of this process on 127.0.0.1; nothing else is asked.
 */
import { describe, it, expect, beforeAll, beforeEach, afterAll, afterEach, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { resolve } from 'node:path';
import { formatClassifierBlock, handleNaturalLanguage } from '../../src/natural/llm-fallback.js';

const FILE = 'docs/commands.md';
const HEADING = '## Type a request in plain words';
const PAGE = readFileSync(resolve(__dirname, '../../../..', FILE), 'utf-8').replace(/\r\n/g, '\n');

/** The text under HEADING, up to the next heading of its level; empty when the page has none. */
const SECTION = (PAGE.split(`\n${HEADING}\n`)[1] ?? '').split(/^## /m)[0];

/** Each `NAME=value` the section gives in a code span. */
const SWITCHES = [...SECTION.matchAll(/`([A-Z][A-Z0-9_]*)=([^`\s]+)`/g)].map(([, name, value]) => ({ name, value }));

/** The request the section shows: the quoted words after `opena2a` in a code span. */
const REQUEST = /`opena2a "([^"`\n]+)"`/.exec(SECTION)?.[1] ?? '';

/** The lines of the message the section quotes: the list items that are one code span. */
const SHOWN = [...SECTION.matchAll(/^- `([^`\n]+)`$/gm)].map((m) => m[1]);

let daemon: Server;
let requests = 0;

beforeAll(async () => {
  daemon = createServer((_req, res) => {
    requests += 1;
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify({
      intent: 'INTENT_CHECK',
      result: 'flagged',
      attackClass: 'prompt_injection',
      confidence: 0.93,
      latencyMs: 1,
      modelVersion: '<version>',
    }));
  });
  await new Promise<void>((done) => daemon.listen(0, '127.0.0.1', done));
});

afterAll(async () => {
  await new Promise((done) => daemon.close(done));
});

beforeEach(() => {
  requests = 0;
  vi.stubEnv('MOCK_NANOMIND_URL', `http://127.0.0.1:${(daemon.address() as AddressInfo).port}`);
  // Whatever the shell that runs the tests has set: no prompt, no model call, the default of the check.
  vi.stubEnv('CI', '1');
  vi.stubEnv('ANTHROPIC_API_KEY', undefined);
  for (const { name } of SWITCHES) vi.stubEnv(name, undefined);
  vi.spyOn(process.stdout, 'write').mockReturnValue(true);
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
});

describe(`${FILE}: "${HEADING}"`, () => {
  it('shows a request, names one switch and says the check is off without it', () => {
    expect(SECTION, `${FILE} has no section "${HEADING}"`).not.toBe('');
    expect(REQUEST, 'the section shows no typed request').not.toBe('');
    expect(SWITCHES, 'the section gives one `NAME=value` in a code span').toHaveLength(1);
    expect(SECTION).toMatch(/\bcheck is off unless you turn it on\b/);
  });

  it('without the switch the classifier is not asked and the request is not stopped', async () => {
    expect(await handleNaturalLanguage(REQUEST)).toBeNull();
    expect(requests).toBe(0);
  });

  it('the switch the page names turns the check on, and the message is the one the page shows', async () => {
    const [{ name, value }] = SWITCHES;
    vi.stubEnv(name, value);

    const result = await handleNaturalLanguage(REQUEST);
    expect(requests, `the source does not turn the check on for ${name}=${value}, which ${FILE} gives`).toBe(1);
    if (result === null || typeof result === 'string') {
      throw new Error(`the request was not stopped with ${name}=${value}`);
    }

    const same = (text: string): string => text;
    // The section rule above the message is left out: the page does not show it.
    const printed = formatClassifierBlock(result, {
      verdictColor: () => same,
      divider: () => '',
      gray: same,
      sanitize: same,
    });
    const lines = printed.split('\n').map((line) => line.trim()).filter((line) => line !== '');
    // The page puts this one line in its own words: it holds an example command.
    const advice = /^Rephrase the request, or run the intended command explicitly/;
    expect(lines.filter((line) => advice.test(line))).toHaveLength(1);
    expect(SHOWN).toEqual(lines.filter((line) => !advice.test(line)));
  });
});
