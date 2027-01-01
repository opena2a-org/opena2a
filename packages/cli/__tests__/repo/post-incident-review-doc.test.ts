/**
 * docs/post-incident-review.md: the paragraph on the log file and the section
 * "The chain fields", held to the built CLI.
 *
 * The page is opened after an incident, to read the local audit log by hand.
 * These two parts tell the reader where the log is, where its older lines go
 * when it is rotated, and what `seq`, `prevHash` and `sig` of a line are.
 *
 * Every sentence the two parts give to that is written out below, in SAYS.
 * The first case finds each of them on the page. Each later case names the
 * sentences it holds, then proves them on a log the CLI wrote: the case fails
 * when the page no longer says the sentence, and when the CLI no longer does
 * what the sentence says. The other sentences of the paragraph on the log file
 * are not read here.
 *
 * The log is written by `opena2a identity log` alone, run from the build in a
 * scratch HOME, with an environment built from scratch and
 * OPENA2A_TELEMETRY=off. Nothing here starts a server or needs the network.
 */
import { describe, it, expect, afterAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { createHash, createPublicKey, verify as verifySignature } from 'node:crypto';
import * as fs from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';

const CLI_ROOT = path.resolve(__dirname, '..', '..');
const DOC = 'docs/post-incident-review.md';
const CLI_PATH = path.join(CLI_ROOT, 'dist', 'index.js');
const RUN_TIMEOUT = 30_000;
const CASE_TIMEOUT = 120_000;

// ---------------------------------------------------------------------------
// What the page says
// ---------------------------------------------------------------------------

const MB = 1024 * 1024;
/** The size above which a write renames the log, in MB. */
const ROTATE_ABOVE_MB = 50;
/** How many renamed files stay. */
const KEPT = 5;
/** `prevHash` of a line with no line before it. */
const ZEROS = '0'.repeat(64);

const code = (text: string): string => '`' + text + '`';

const HOME_LOG = '~/.opena2a/aim-core/audit.jsonl';
const MOVED_LOG = '$OPENA2A_HOME/aim-core/audit.jsonl';
const LOG = path.basename(HOME_LOG);
const RENAMED = `${LOG}.<time>.<pid>.<random>`;
const KEY_FILE = 'identity.json';
const CHAIN_FIELDS = ['seq', 'prevHash', 'sig'];

/** The paragraph on the log file begins with this; the section has this heading. */
const LOG_FILE_BEGINS = 'The audit log lives at';
const CHAIN_HEADING = '## The chain fields';

/** The sentences held here, each under the name the cases below know it by. */
const SAYS = {
  locations: `${LOG_FILE_BEGINS} ${code(HOME_LOG)}, or at ${code(MOVED_LOG)} when that variable is set.`,
  rotation:
    `A write that finds ${code(LOG)} larger than ${ROTATE_ABOVE_MB} MB renames it to ${code(RENAMED)} ` +
    `in the same folder and starts a new ${code(LOG)}.`,
  kept: `The ${KEPT} newest renamed files are kept; older lines are in those files.`,
  seq:
    `${code('seq')} is one more than the ${code('seq')} of the line before, and 1 when there is no line ` +
    'before or the line before carries none.',
  prevHash:
    `${code('prevHash')} is the SHA-256 (hex) of the bytes of the line before, without its line end, ` +
    `and ${ZEROS.length} zeros when there is no line before.`,
  rotated:
    `In a rotated log, the line before the first line of the new ${code(LOG)} is the last line of the ` +
    "renamed file, so that first line continues the count and carries that line's hash, not zeros.",
  older:
    `In a log older than the chain, the first lines carry no ${code('seq')}, ${code('prevHash')} or ` +
    `${code('sig')}; the first chained line after them has ${code('seq')} 1 and the hash of the last of them.`,
  sig:
    `With the agent key in the folder of the log, a line ends with ${code('sig')}, the key's Ed25519 ` +
    `signature (base64) over the line without ${code('sig')}; ${code('publicKey')}, the public half of ` +
    `that key, is in ${code(KEY_FILE)} beside the log.`,
};

/** The sentences of the paragraph on the log file that are held here. */
const LOG_FILE_SENTENCES = [SAYS.locations, SAYS.rotation, SAYS.kept];
/** The paragraphs of the section, each a run of the sentences above. */
const CHAIN_PARAGRAPHS = [`${SAYS.seq} ${SAYS.prevHash}`, `${SAYS.rotated} ${SAYS.older}`, SAYS.sig];

const PAGE = fs.readFileSync(path.resolve(CLI_ROOT, '..', '..', DOC), 'utf-8').replace(/\r\n/g, '\n');

/** The paragraphs of a text, each as one line. */
const paragraphs = (text: string): string[] =>
  text.split(/\n{2,}/).map((p) => p.replace(/\s*\n\s*/g, ' ').trim()).filter((p) => p !== '');

/** The paragraph on the log file; empty when the page has none. */
const LOG_FILE = paragraphs(PAGE).find((p) => p.startsWith(LOG_FILE_BEGINS)) ?? '';

/** The paragraphs under the section's heading, up to the next heading; none when the page has no such section. */
const CHAIN = paragraphs((PAGE.split(`\n${CHAIN_HEADING}\n`)[1] ?? '').split(/^#{1,6} /m)[0]);

/** Fails unless `part` of the page holds each of `sentences`, word for word. */
function pageSays(part: string, ...sentences: string[]): void {
  for (const sentence of sentences) expect(part, `${DOC} says: ${sentence}`).toContain(sentence);
}

// ---------------------------------------------------------------------------
// Scratch folders and runs
// ---------------------------------------------------------------------------

interface Sandbox {
  readonly project: string;
  readonly env: NodeJS.ProcessEnv;
}

const roots: string[] = [];

/**
 * A HOME and a project of its own. The environment is built from scratch, not
 * from process.env, so no login, server or vault setting of the developer's
 * shell reaches the command under test. With `moved`, OPENA2A_HOME names a
 * folder outside that HOME.
 */
function sandbox(name: string, moved = false): Sandbox {
  const root = fs.mkdtempSync(path.join(tmpdir(), `opena2a-post-incident-${name}-`));
  roots.push(root);
  const home = path.join(root, 'home');
  const bin = path.join(root, 'bin');
  const project = path.join(root, 'project');
  for (const dir of [project, bin, path.join(home, '.secretless-ai')]) fs.mkdirSync(dir, { recursive: true });

  // No credential store is reachable: a vault backend with no VAULT_* set
  // fails before any process starts, and the OS keychain tools exit 1.
  fs.writeFileSync(path.join(home, '.secretless-ai', 'config.json'), '{"backend":"vault"}\n');
  for (const tool of ['security', 'secret-tool']) {
    fs.writeFileSync(path.join(bin, tool), '#!/bin/sh\nexit 1\n');
    fs.chmodSync(path.join(bin, tool), 0o755);
  }

  const env: NodeJS.ProcessEnv = {
    PATH: `${bin}:${process.env.PATH}`,
    HOME: home,
    TMPDIR: root,
    NODE_OPTIONS: '',
    NO_COLOR: '1',
    OPENA2A_TELEMETRY: 'off',
    OPENA2A_AUTH_FORCE_FILE: '1',
    XDG_CONFIG_HOME: path.join(home, '.config'),
    CI: 'true',
    ...(moved ? { OPENA2A_HOME: path.join(root, 'moved') } : {}),
  };
  return { project, env };
}

afterAll(() => {
  for (const root of roots) fs.rmSync(root, { recursive: true, force: true });
});

/** A location as the page writes it, in the environment of `box`. */
function at(location: string, box: Sandbox): string {
  const [first, ...rest] = location.split('/');
  const start = first === '~' ? box.env.HOME : first === '$OPENA2A_HOME' ? box.env.OPENA2A_HOME : undefined;
  if (!start) throw new Error(`${location} begins with something this environment does not have`);
  return path.join(start, ...rest);
}

/** The log of `box`, where the page says a write puts it. */
const logOf = (box: Sandbox): string => at(box.env.OPENA2A_HOME ? MOVED_LOG : HOME_LOG, box);

/** One write to the log of `box`: `opena2a identity log --action <action>`. Returns the id of the process that wrote. */
function write(box: Sandbox, action: string): number {
  const res = spawnSync(process.execPath, [CLI_PATH, 'identity', 'log', '--action', action], {
    cwd: box.project,
    env: box.env,
    encoding: 'utf8',
    timeout: RUN_TIMEOUT,
    input: '',
  });
  expect(res.status, `identity log --action ${action}\n${res.stdout}\n${res.stderr}`).toBe(0);
  return res.pid;
}

/** The lines of a log file, as they are on disk, without their line ends. */
const linesOf = (file: string): string[] => fs.readFileSync(file, 'utf-8').split('\n').filter((l) => l !== '');

interface Line {
  seq?: unknown;
  prevHash?: unknown;
  sig?: unknown;
}

const parse = (line: string): Line => JSON.parse(line) as Line;

/** The SHA-256 (hex) of the bytes of a line. */
const sha256 = (line: string): string => createHash('sha256').update(Buffer.from(line, 'utf-8')).digest('hex');

/** The renamed files beside the log of `box`, oldest name first. */
function renamedOf(box: Sandbox): string[] {
  return fs.readdirSync(path.dirname(logOf(box))).filter((name) => name.startsWith(`${LOG}.`)).sort();
}

/** Add line ends to `file` until it is `size` bytes: they add size and no line. */
function padTo(file: string, size: number): void {
  const fd = fs.openSync(file, 'a');
  try {
    const block = Buffer.alloc(MB, '\n');
    for (let left = size - fs.fstatSync(fd).size; left > 0; left -= block.length) {
      fs.writeSync(fd, block, 0, Math.min(left, block.length));
    }
  } finally {
    fs.closeSync(fd);
  }
  expect(fs.statSync(file).size).toBe(size);
}

/** The name of a renamed file, as the page writes it: the three parts after the name of the log. */
const RENAMED_NAME = new RegExp(
  '^' +
    RENAMED.replace(/[.]/g, '\\.')
      .replace('<time>', '(\\d+)')
      .replace('<pid>', '(\\d+)')
      .replace('<random>', '([0-9a-f]+)') +
    '$',
);

/** Fails unless each line after the first of `lines` counts one more than, and carries the hash of, the line before. */
function expectChained(lines: string[]): void {
  for (let i = 1; i < lines.length; i++) {
    expect(parse(lines[i]).seq, `seq of line ${i + 1}`).toBe((parse(lines[i - 1]).seq as number) + 1);
    expect(parse(lines[i]).prevHash, `prevHash of line ${i + 1}`).toBe(sha256(lines[i - 1]));
  }
}

/** A line as a release before the chain wrote it: none of the three fields. */
const oldLine = (target: string): string =>
  JSON.stringify({ timestamp: '2025-01-01T00:00:00.000Z', plugin: 'cli', action: 'db:read', target, result: 'allowed' });

// ---------------------------------------------------------------------------

describe(`${DOC}: the log file and the chain fields`, () => {
  it('dist/index.js exists', () => {
    expect(fs.existsSync(CLI_PATH)).toBe(true);
  });

  it('names both locations, 50 MB, the 5 files kept, the name of a renamed file, the three fields and both cases', () => {
    pageSays(LOG_FILE, ...LOG_FILE_SENTENCES);
    for (const name of [HOME_LOG, MOVED_LOG, RENAMED]) expect(LOG_FILE).toContain(code(name));
    expect(LOG_FILE).toContain('50 MB');
    expect(LOG_FILE).toContain('The 5 newest renamed files');

    // The section is those sentences and nothing else about the three fields
    expect(CHAIN.filter((p) => CHAIN_FIELDS.some((field) => p.includes(code(field))))).toEqual(CHAIN_PARAGRAPHS);
    const section = CHAIN.join(' ');
    for (const field of CHAIN_FIELDS) expect(section).toContain(code(field));
    expect(section).toContain('In a rotated log');
    expect(section).toContain('In a log older than the chain');

    // The two fields are told by the line before, not by a place in a file
    expect(PAGE).not.toMatch(/position/i);
    expect(PAGE).not.toMatch(/zeros\s+on\s+the\s+first\s+line\s+of/i);
  });

  it('a write under a scratch HOME lands at the first location, and at the second only when OPENA2A_HOME is set', () => {
    pageSays(LOG_FILE, SAYS.locations);

    const home = sandbox('home');
    expect(home.env.OPENA2A_HOME).toBeUndefined();
    write(home, 'db:read');
    expect(fs.existsSync(at(HOME_LOG, home))).toBe(true);

    const moved = sandbox('moved', true);
    write(moved, 'db:read');
    expect(fs.existsSync(at(MOVED_LOG, moved))).toBe(true);
    expect(fs.existsSync(at(HOME_LOG, moved))).toBe(false);
  }, CASE_TIMEOUT);

  it('a fresh log: the first line has `seq` 1 and 64 zeros, each later line one more and the SHA-256 of the line before, and `sig` is the last field and verifies', () => {
    pageSays(CHAIN.join(' '), SAYS.seq, SAYS.prevHash, SAYS.sig);

    const box = sandbox('fresh');
    for (const action of ['db:read', 'db:write', 'net:connect']) write(box, action);
    const lines = linesOf(logOf(box));
    expect(lines.length).toBeGreaterThanOrEqual(3);

    expect(parse(lines[0]).seq).toBe(1);
    expect(parse(lines[0]).prevHash).toBe(ZEROS);
    expectChained(lines);

    const identity = JSON.parse(fs.readFileSync(path.join(path.dirname(logOf(box)), KEY_FILE), 'utf-8')) as {
      publicKey: string;
    };
    // An Ed25519 public key as node:crypto takes it: its 32 bytes behind the fixed SPKI prefix
    const publicKey = createPublicKey({
      key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(identity.publicKey, 'base64')]),
      format: 'der',
      type: 'spki',
    });
    const signedBy = (text: string, sig: string): boolean =>
      verifySignature(null, Buffer.from(text, 'utf-8'), publicKey, Buffer.from(sig, 'base64'));

    const withoutSig: string[] = [];
    for (const line of lines) {
      const sig = parse(line).sig as string;
      expect(Object.keys(parse(line)).at(-1)).toBe('sig');
      expect(sig).toMatch(/^[A-Za-z0-9+/]+={0,2}$/);
      const ending = `,"sig":"${sig}"}`;
      expect(line.endsWith(ending)).toBe(true);
      withoutSig.push(`${line.slice(0, -ending.length)}}`);
      expect(signedBy(withoutSig.at(-1) as string, sig), `sig of line ${withoutSig.length}`).toBe(true);
    }
    // The check tells one line from another: no line's signature is that of the line before it
    for (let i = 1; i < lines.length; i++) {
      expect(signedBy(withoutSig[i - 1], parse(lines[i]).sig as string)).toBe(false);
    }
  }, CASE_TIMEOUT);

  it('a rotated log: a write renames a log larger than 50 MB, the renamed file holds the old lines, and the one line of the new log continues their count and carries the hash of the last', () => {
    pageSays(LOG_FILE, SAYS.rotation, SAYS.kept);
    pageSays(CHAIN.join(' '), SAYS.rotated);

    const box = sandbox('rotated');
    const log = logOf(box);
    write(box, 'db:read');

    // At 50 MB the log is not larger than 50 MB: the write leaves it in place
    padTo(log, ROTATE_ABOVE_MB * MB);
    write(box, 'db:write');
    expect(renamedOf(box)).toEqual([]);
    const old = fs.readFileSync(log);
    expect(old.length).toBeGreaterThan(ROTATE_ABOVE_MB * MB);
    const oldLines = linesOf(log);
    expectChained(oldLines);

    const from = Date.now();
    const pid = write(box, 'net:connect');
    const until = Date.now();

    const renamed = renamedOf(box);
    expect(renamed).toHaveLength(1);
    const [, time, writer, random] = RENAMED_NAME.exec(renamed[0]) ?? [];
    expect(random, `${renamed[0]} is named ${RENAMED}`).toBeDefined();
    expect(Number(time)).toBeGreaterThanOrEqual(from);
    expect(Number(time)).toBeLessThanOrEqual(until);
    expect(Number(writer)).toBe(pid);
    expect(fs.readFileSync(path.join(path.dirname(log), renamed[0])).equals(old)).toBe(true);

    const lines = linesOf(log);
    expect(lines).toHaveLength(1);
    const last = oldLines.at(-1) as string;
    expect(parse(lines[0]).seq).toBe((parse(last).seq as number) + 1);
    expect(parse(lines[0]).prevHash).toBe(sha256(last));
    expect(parse(lines[0]).prevHash).not.toBe(ZEROS);
  }, CASE_TIMEOUT);

  it('five files with older names of renamed files and one more rotation: 5 remain, and the oldest is gone', () => {
    pageSays(LOG_FILE, SAYS.kept);

    const box = sandbox('kept');
    const log = logOf(box);
    write(box, 'db:read');
    const older = Array.from({ length: KEPT }, (_, i) => `${LOG}.170000000000${i}.123.0a1b2c3d`);
    for (const name of older) {
      expect(name).toMatch(RENAMED_NAME);
      fs.writeFileSync(path.join(path.dirname(log), name), `${oldLine(name)}\n`);
    }
    expect(renamedOf(box)).toEqual(older);

    padTo(log, ROTATE_ABOVE_MB * MB + 1);
    write(box, 'db:write');

    const renamed = renamedOf(box);
    expect(renamed).toHaveLength(KEPT);
    expect(renamed.slice(0, KEPT - 1)).toEqual(older.slice(1));
    expect(renamed).not.toContain(older[0]);
    expect(renamed.at(-1)).toMatch(RENAMED_NAME);
    expect(linesOf(log)).toHaveLength(1);
  }, CASE_TIMEOUT);

  it('a log older than the chain: the old lines stay as they are, and the first chained line has `seq` 1 and the SHA-256 of the last of them', () => {
    pageSays(CHAIN.join(' '), SAYS.seq, SAYS.older);

    const box = sandbox('older');
    const log = logOf(box);
    const old = [oldLine('customers'), oldLine('orders')];
    for (const line of old) for (const field of CHAIN_FIELDS) expect(parse(line)).not.toHaveProperty(field);
    const oldBytes = old.map((line) => `${line}\n`).join('');
    fs.mkdirSync(path.dirname(log), { recursive: true });
    fs.writeFileSync(log, oldBytes);

    write(box, 'db:write');

    expect(fs.readFileSync(log, 'utf-8').startsWith(oldBytes)).toBe(true);
    const lines = linesOf(log);
    expect(lines.slice(0, old.length)).toEqual(old);
    const chained = lines.slice(old.length);
    expect(chained.length).toBeGreaterThanOrEqual(1);
    expect(parse(chained[0]).seq).toBe(1);
    expect(parse(chained[0]).prevHash).toBe(sha256(old[1]));
    expectChained(chained);
  }, CASE_TIMEOUT);
});
