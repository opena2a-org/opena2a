/**
 * docs/commands.md tells a reader about to run `opena2a protect` on a project
 * with real keys when a found key leaves the machine for its issuer: never
 * without `--check-liveness`, and with it, what goes to which host. It also
 * says what `--skip-liveness` does today: it is accepted, and needed for
 * nothing.
 *
 * Nothing the page says is repeated here as a fact of the CLI. The hosts are
 * read from the page and compared with the hosts the code asks:
 *
 * - `opena2a protect --help` of the build is asked for the two flags.
 * - The build runs `protect --dry-run` on a scratch project that holds a
 *   Google API key and an AWS key pair, with each combination of the two
 *   flags. readme-commands.ts gives the run its scratch HOME and a preload
 *   that refuses every connection to another host and writes the host down,
 *   so what the CLI tried to reach is read from that list and nothing leaves
 *   the machine.
 * - src/util/drift-verification.ts, the code that asks an issuer, is run from
 *   the source with `fetch` replaced by a stand-in that answers every request,
 *   which is the one way to see the request that follows an accepted one.
 *
 * The keys are put together at run time, so no key-shaped text is in this
 * file; none of them was ever issued.
 */
import { describe, it, expect, afterAll, afterEach, vi } from 'vitest';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { quickCredentialScan } from '../../src/util/credential-patterns.js';
import { verifyDriftFindings } from '../../src/util/drift-verification.js';
import { CLI_PATH, CLI_ROOT, RUN_TIMEOUT, help, logLines, removeSandbox, sandbox } from './readme-commands.js';

const FILE = 'docs/commands.md';
const PART = '### Protect';
const HEADING = "#### When `protect` contacts a key's issuer";
const CHECK = '--check-liveness';
const SKIP = '--skip-liveness';
const TEST_TIMEOUT = 120_000;

const PAGE = fs.readFileSync(path.resolve(CLI_ROOT, '..', '..', FILE), 'utf-8').replace(/\r\n/g, '\n');

/** The part of the page that covers protect: from its heading to the next of that level or above. */
const PROTECT_PART = (PAGE.split(`\n${PART}\n`)[1] ?? '').split(/^#{1,3} /m)[0];

/** The text under HEADING, up to the next heading; empty when the protect part has none. */
const SECTION = (PROTECT_PART.split(`\n${HEADING}\n`)[1] ?? '').split(/^#{1,6} /m)[0];

/** The paragraphs of a text, each as one line. */
const paragraphs = (text: string): string[] =>
  text.split(/\n{2,}/).map((p) => p.replace(/\s*\n\s*/g, ' ').trim()).filter((p) => p !== '');

/** Each host the section names in a code span, in the order it names them. */
const PAGE_HOSTS = [...SECTION.matchAll(/`([a-z0-9-]+(?:\.[a-z0-9-]+)+)`/g)].map((m) => m[1]);

// ---------------------------------------------------------------------------
// The scratch project
// ---------------------------------------------------------------------------

const GOOGLE_KEY = 'AI' + 'za' + 'Q'.repeat(35);
const AWS_KEY_ID = 'AK' + 'IA' + 'Q7'.repeat(8);
const AWS_SECRET = 'aB3dE6gH9k'.repeat(4);

/**
 * A project folder with the Google key and the AWS key ID in one file. The AWS
 * secret stands `secretLinesBelow` lines under the key ID, or nowhere.
 */
function project(secretLinesBelow: number | null = 1): string {
  const dir = fs.mkdtempSync(path.join(sandbox().cwd, 'project-'));
  fs.writeFileSync(path.join(dir, 'package.json'), '{"name": "scratch"}\n');
  const lines = [`export const mapsKey = "${GOOGLE_KEY}";`, `export const awsAccessKeyId = "${AWS_KEY_ID}";`];
  if (secretLinesBelow !== null) {
    for (let i = 1; i < secretLinesBelow; i++) lines.push('//');
    lines.push(`export const awsSecretAccessKey = "${AWS_SECRET}";`);
  }
  fs.writeFileSync(path.join(dir, 'config.ts'), `${lines.join('\n')}\n`);
  return dir;
}

afterAll(removeSandbox);

// ---------------------------------------------------------------------------
// The build: `opena2a protect <project> --dry-run`, offline
// ---------------------------------------------------------------------------

interface BuiltRun {
  /** The JSON report the run printed. */
  report: { totalFound?: number; results?: { credential: { findingId: string } }[]; livenessResults?: object };
  /** The hosts the run tried to reach and was refused, each once. */
  hosts: string[];
}

/** One preview by the built CLI: it stores nothing and changes no file of the project. */
function runBuilt(flags: string[]): BuiltRun {
  const { cwd, env } = sandbox();
  const before = logLines('refused').length;
  const res = spawnSync(
    process.execPath,
    [CLI_PATH, 'protect', project(), '--dry-run', '--ci', '--skip-sign', '--skip-git', ...flags, '--json'],
    { cwd, env, encoding: 'utf8', timeout: RUN_TIMEOUT },
  );
  const asked = `opena2a protect <project> --dry-run ${flags.join(' ')}`.trim();
  let report: BuiltRun['report'];
  try {
    report = JSON.parse(res.stdout);
  } catch {
    throw new Error(`\`${asked}\` printed no JSON report (exit ${res.status}): ${res.stdout}${res.stderr}`);
  }
  // A run that found neither key would ask nobody whatever the flags are.
  const found = (report.results ?? []).map((r) => r.credential.findingId);
  expect(found, `\`${asked}\` found the Google key and the AWS key ID`).toEqual(
    expect.arrayContaining(['DRIFT-001', 'DRIFT-002']),
  );
  return { report, hosts: [...new Set(logLines('refused').slice(before))] };
}

// ---------------------------------------------------------------------------
// The source: the code that asks an issuer, with a stand-in for `fetch`
// ---------------------------------------------------------------------------

interface Asked {
  host: string;
  method: string;
  /** The URL, the headers and the body: everything the request would put on the wire. */
  sent: string;
}

/** What the issuer check asks about the keys of `dir` when every request gets `answer`. */
async function askedFromSource(dir: string, answer: () => Response): Promise<Asked[]> {
  const asked: Asked[] = [];
  vi.stubGlobal('fetch', async (url: string | URL, init: RequestInit = {}) => {
    asked.push({
      host: new URL(String(url)).host,
      method: init.method ?? 'GET',
      sent: [String(url), JSON.stringify(init.headers ?? {}), String(init.body ?? '')].join('\n'),
    });
    return answer();
  });
  await verifyDriftFindings(await quickCredentialScan(dir));
  return asked;
}

const accepted = (): Response => new Response('{}', { status: 200 });
const rejected = (): Response => new Response('', { status: 403 });
const unreachable = (): Response => {
  throw new TypeError('fetch failed');
};

afterEach(() => {
  vi.unstubAllGlobals();
});

// ---------------------------------------------------------------------------

describe(`${FILE}: "${HEADING}"`, () => {
  it(`the protect part names ${CHECK} and says the issuer is contacted only with it`, () => {
    expect(PROTECT_PART, `${FILE} has no part "${PART}"`).not.toBe('');
    expect(SECTION, `the protect part of ${FILE} has no section "${HEADING}"`).not.toBe('');
    expect(SECTION).toContain(`\`${CHECK}\``);
    expect(SECTION).toContain(`Without \`${CHECK}\`, \`protect\` makes no request to a key's issuer.`);
    expect(SECTION).toContain(`The issuer is contacted only with \`${CHECK}\``);
    expect(PAGE_HOSTS.length, 'the section names the hosts a key is sent to, each in a code span').toBeGreaterThan(0);
  });

  it(`${SKIP} is named in one paragraph of the page, as accepted and as needed for nothing`, () => {
    const naming = paragraphs(PAGE).filter((p) => p.includes(SKIP));
    expect(naming, `${SKIP} is named outside the one paragraph that says what it does`).toHaveLength(1);
    expect(paragraphs(SECTION)).toContain(naming[0]);

    expect(naming[0]).toContain(`\`${SKIP}\` is still accepted`);
    expect(naming[0]).toContain(`With it there is no request, also when \`${CHECK}\` is passed beside it.`);
    expect(naming[0]).toContain('Alone it changes nothing: the check is already off.');
    // No wording that makes the flag the way to keep protect off the network.
    expect(naming[0]).not.toMatch(
      /\b(?:need(?:s|ed)?|require[sd]?|must|should|ha(?:ve|s) to|in order to|to (?:avoid|prevent|stop|keep|stay|disable|turn off))\b/i,
    );
  });

  it('`opena2a protect --help` lists both flags, each a switch with no value and no default', () => {
    const page = help(['protect']);
    expect(page.status, page.text).toBe(0);
    for (const flag of [CHECK, SKIP]) {
      expect(page.flags.has(flag), `${page.asked} lists ${flag}`).toBe(true);
      expect(page.flags.get(flag), `${flag} takes a value`).toBe(false);
      // `--no-<flag>` would mean the switch is on until it is turned off.
      expect(page.flags.has(flag.replace(/^--/, '--no-'))).toBe(false);
    }
    // The Options rows, each as one line with its wrapped description.
    const rows = page.text.replace(/\s+/g, ' ').split(/ (?=--[a-z][\w-]*(?: <[^>]+>)? {1,2}[A-Z])/);
    const own = rows.filter((row) => row.startsWith(`${CHECK} `) || row.startsWith(`${SKIP} `));
    expect(own).toHaveLength(2);
    for (const row of own) expect(row).not.toMatch(/\(default/);
  }, TEST_TIMEOUT);

  it(`without ${CHECK} the built CLI tries no host, with ${SKIP} or without it`, () => {
    for (const flags of [[], [SKIP]]) {
      const { hosts, report } = runBuilt(flags);
      expect(hosts, `opena2a protect ${flags.join(' ')}`).toEqual([]);
      expect(report).not.toHaveProperty('livenessResults');
    }
  }, TEST_TIMEOUT);

  it(`with ${CHECK} the built CLI tries the issuers, and they are hosts the page names`, async () => {
    // What the source asks first, before any answer: the build's connections are all refused.
    const first = [...new Set((await askedFromSource(project(), unreachable)).map((a) => a.host))];
    expect(first.length).toBeGreaterThan(0);

    const { hosts, report } = runBuilt([CHECK]);
    expect([...hosts].sort()).toEqual([...first].sort());
    expect(PAGE_HOSTS).toEqual(expect.arrayContaining(hosts));
    expect(report).toHaveProperty('livenessResults');
  }, TEST_TIMEOUT);

  it(`with ${SKIP} beside ${CHECK} the built CLI tries no host, as the page says`, () => {
    for (const flags of [[CHECK, SKIP], [SKIP, CHECK]]) {
      const { hosts, report } = runBuilt(flags);
      expect(hosts, `opena2a protect ${flags.join(' ')}`).toEqual([]);
      expect(report).not.toHaveProperty('livenessResults');
    }
  }, TEST_TIMEOUT);

  it('the hosts the page names are the hosts the source asks when every request is accepted', async () => {
    const asked = await askedFromSource(project(), accepted);
    expect([...new Set(asked.map((a) => a.host))].sort()).toEqual([...new Set(PAGE_HOSTS)].sort());
  });

  it('the Google key goes in the URL of a GET, to the host the page gives for it', async () => {
    const asked = await askedFromSource(project(), accepted);
    const withKey = asked.filter((a) => a.sent.includes(GOOGLE_KEY));
    expect(withKey).toHaveLength(1);
    expect(withKey[0].method).toBe('GET');
    expect(withKey[0].sent.split('\n')[0]).toContain(GOOGLE_KEY);
    expect(SECTION).toContain(`a found Google API key is sent to Google in the URL of a GET to \`${withKey[0].host}\``);
  });

  it('the AWS key ID goes in signed requests to the hosts the page gives, the secret in none', async () => {
    const asked = await askedFromSource(project(), accepted);
    const withId = asked.filter((a) => a.sent.includes(AWS_KEY_ID));
    expect(withId).toHaveLength(2);
    for (const request of withId) expect(request.sent).toMatch(/"Authorization":"AWS4-HMAC-SHA256 [^"]*Signature=[0-9a-f]{64}"/);
    for (const request of asked) expect(request.sent).not.toContain(AWS_SECRET);

    const [first, second] = withId.map((a) => a.host);
    expect(SECTION).toContain(`a request to \`${first}\` signed with that secret, which is not sent itself`);
    expect(SECTION).toContain(`when AWS accepts the request a second, signed the same way, goes to \`${second}\``);

    // The second request follows an accepted first one only.
    const refused = (await askedFromSource(project(), rejected)).filter((a) => a.sent.includes(AWS_KEY_ID));
    expect(refused.map((a) => a.host)).toEqual([first]);
  });

  it('an AWS key ID is sent only when its secret is within five lines of it, as the page says', async () => {
    expect(SECTION).toContain('a found AWS access key ID that has its secret key within five lines of it');
    const sentWith = async (secretLinesBelow: number | null): Promise<number> =>
      (await askedFromSource(project(secretLinesBelow), accepted)).filter((a) => a.sent.includes(AWS_KEY_ID)).length;

    expect(await sentWith(5)).toBeGreaterThan(0);
    expect(await sentWith(6)).toBe(0);
    expect(await sentWith(null)).toBe(0);
  });
});
