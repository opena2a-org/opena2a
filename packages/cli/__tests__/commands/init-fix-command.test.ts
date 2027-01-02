import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

// The README's quick start runs `npx opena2a-cli init my-agent` from the
// directory that holds `my-agent`, and the Fix under a finding is there to be
// copied into that same shell. `opena2a protect` rewrites the source files of
// the directory it is given, else of the one it is run in, so a Fix that
// names no directory would, typed there, work on the parent: on nothing, or
// on the projects that sit beside the one init assessed.
//
// So the built command (dist/index.js, `npm run build` first) is run the way
// a person runs it, and every Fix line it prints that begins with `opena2a
// protect` is handed to `sh -c` exactly as printed, in the directory init was
// run in. The `opena2a` the shell finds there is a stand-in that rewrites
// nothing: it writes down the directory it was started in and each word it
// was given, which is what the shell made of the line.

const CLI_PATH = path.resolve(__dirname, '../../dist/index.js');
const ANSI = new RegExp(String.fromCharCode(27) + '\\[[0-9;]*m', 'g');
// A made-up key, joined here so that no line of this file holds one.
const KEY = [['sk', 'ant', 'api03'].join('-'), 'Fx4'.repeat(30)].join('-');
/** A project beside the assessed one, which no Fix line may reach. */
const NEIGHBOUR = 'other-agent';

describe('the Fix init prints for a finding acts on the project init assessed when run as printed', () => {
  let scratch: string;
  let home: string;
  let bin: string;
  /** What the stand-in `opena2a` wrote down; see `typed`. */
  let record: string;
  /** One line for every run of init, and one for every request it tried to make. */
  let requests: string;
  let noNetwork: string;
  let parents = 0;

  beforeAll(() => {
    scratch = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'init-fix-as-printed-')));
    home = path.join(scratch, 'home');
    fs.mkdirSync(home);
    record = path.join(scratch, 'typed.txt');
    requests = path.join(scratch, 'requests.log');

    // Loaded into init before it starts. init looks for a local model server
    // on two loopback ports; here that look is refused before a socket opens,
    // so no finding depends on what this machine runs.
    noNetwork = path.join(scratch, 'no-network.cjs');
    fs.writeFileSync(noNetwork, [
      `const fs = require('node:fs');`,
      `const net = require('node:net');`,
      `const note = (line) => fs.appendFileSync(${JSON.stringify(requests)}, line + '\\n');`,
      `note('loaded');`,
      `globalThis.fetch = async (input) => {`,
      `  note('fetch ' + String(input && input.url ? input.url : input));`,
      `  throw new TypeError('fetch failed');`,
      `};`,
      `net.Socket.prototype.connect = function (...args) {`,
      `  note('socket ' + JSON.stringify(args[0]));`,
      `  this.destroy(new Error('the network is off in this test'));`,
      `  return this;`,
      `};`,
      '',
    ].join('\n'));

    // The `opena2a` a pasted Fix line reaches: first on PATH, it writes the
    // directory it runs in and then each of its words on a line of its own.
    bin = path.join(scratch, 'bin');
    fs.mkdirSync(bin);
    fs.writeFileSync(path.join(bin, 'opena2a'), [
      '#!/bin/sh',
      `{ pwd -P; for word in "$@"; do printf '%s\\n' "$word"; done; } > "$OPENA2A_TYPED_RECORD"`,
      '',
    ].join('\n'), { mode: 0o755 });
  });

  afterAll(() => {
    fs.rmSync(scratch, { recursive: true, force: true });
  });

  /** One folder that holds a source file with the key hardcoded in it. */
  function writeProject(dir: string): void {
    fs.mkdirSync(path.join(dir, 'src'), { recursive: true });
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'agent', version: '1.0.0' }) + '\n');
    fs.writeFileSync(path.join(dir, '.gitignore'), '.env\nnode_modules\n');
    fs.writeFileSync(path.join(dir, 'src', 'agent.js'), `const client = "${KEY}";\n`);
  }

  /** A parent of its own that holds the project `folder` and, beside it, the neighbour. */
  function buildParent(folder: string): { parent: string; project: string } {
    const parent = path.join(scratch, `parent-${++parents}`);
    const project = path.join(parent, folder);
    writeProject(project);
    writeProject(path.join(parent, NEIGHBOUR));
    return { parent, project };
  }

  /** Run the built init in `cwd` and return the command of every Fix line that begins with `opena2a protect`. */
  function protectFixes(cwd: string, args: string[]): string[] {
    const run = spawnSync(process.execPath, ['--require', noNetwork, CLI_PATH, 'init', ...args], {
      cwd,
      env: {
        PATH: process.env.PATH ?? '',
        HOME: home,
        USERPROFILE: home,
        TMPDIR: scratch,
        NO_COLOR: '1',
        OPENA2A_TELEMETRY: 'off',
        OPENA2A_ADVISORIES: 'off',
      },
      encoding: 'utf-8',
      timeout: 60_000,
    });
    if (run.error) throw run.error;
    expect(run.signal, run.stderr).toBeNull();
    // The run loaded `noNetwork`, and connected no socket.
    const noted = fs.existsSync(requests) ? fs.readFileSync(requests, 'utf-8').split('\n').filter(Boolean) : [];
    fs.rmSync(requests, { force: true });
    expect(noted[0]).toBe('loaded');
    expect(noted.filter(line => line.startsWith('socket '))).toEqual([]);

    const fixes = run.stdout.replace(ANSI, '').split('\n')
      .map(l => l.trim())
      .filter(l => l.startsWith('Fix:'))
      .map(l => l.slice('Fix:'.length).trim())
      .filter(command => /^opena2a protect( |$)/.test(command));
    expect(fixes.length, `init ${args.join(' ')} printed no Fix line for opena2a protect:\n${run.stdout}`).toBeGreaterThan(0);
    return fixes;
  }

  /**
   * Type one printed command into a POSIX shell in `cwd`, exactly as printed,
   * and return what `opena2a` was handed: the directory it ran in and its
   * words, the way the shell split them.
   */
  function typed(cwd: string, command: string): { ranIn: string; words: string[] } {
    fs.rmSync(record, { force: true });
    const run = spawnSync('sh', ['-c', command], {
      cwd,
      env: {
        PATH: `${bin}${path.delimiter}${process.env.PATH ?? ''}`,
        HOME: home,
        OPENA2A_TYPED_RECORD: record,
      },
      encoding: 'utf-8',
      timeout: 30_000,
    });
    if (run.error) throw run.error;
    expect(run.status, `${command}\n${run.stderr}`).toBe(0);
    const lines = fs.readFileSync(record, 'utf-8').split('\n').slice(0, -1);
    return { ranIn: lines[0], words: lines.slice(1) };
  }

  /** The directory `protect` works on when handed `words` in `ranIn`: the one it is given, else the one it is run in. */
  function worksOn({ ranIn, words }: { ranIn: string; words: string[] }): string {
    return fs.realpathSync(path.resolve(ranIn, words[1] ?? '.'));
  }

  it('run from the parent on a subfolder, each Fix line for opena2a protect names a directory that resolves to the assessed project', () => {
    const { parent, project } = buildParent('my-agent');
    // What the README's quick start types, and the same folder spelled as a path.
    for (const arg of ['my-agent', './my-agent/']) {
      for (const command of protectFixes(parent, [arg])) {
        const told = `init ${arg}: ${command}`;
        const got = typed(parent, command);
        expect(got.ranIn, told).toBe(parent);
        // `protect` and one more word, the directory.
        expect(got.words, told).toHaveLength(2);
        expect(got.words[0], told).toBe('protect');
        expect(worksOn(got), told).toBe(project);
        expect(worksOn(got), told).not.toBe(path.join(parent, NEIGHBOUR));
      }
    }
  }, 180_000);

  it('a folder name that holds a space is quoted, so the shell passes it as one word', () => {
    const folder = 'my agent';
    const { parent, project } = buildParent(folder);

    // The harness can fail: left bare, the name reaches protect as two words
    // and the first names no folder of this parent.
    const bare = typed(parent, `opena2a protect ${folder}`);
    expect(bare.words).toEqual(['protect', 'my', 'agent']);
    expect(fs.existsSync(path.resolve(bare.ranIn, bare.words[1]))).toBe(false);

    for (const command of protectFixes(parent, [folder])) {
      const got = typed(parent, command);
      expect(got.ranIn, command).toBe(parent);
      expect(got.words, command).toEqual(['protect', folder]);
      expect(worksOn(got), command).toBe(project);
    }
  }, 180_000);

  it('run inside the project, the Fix line names no other directory', () => {
    const { parent, project } = buildParent('my-agent');
    // No path, and the current directory named.
    for (const args of [[], ['.']]) {
      for (const command of protectFixes(project, args)) {
        const told = `init ${args.join(' ')}: ${command}`;
        // The line is the bare command, as it has always been here.
        expect(command, told).toBe('opena2a protect');
        const got = typed(project, command);
        expect(got.ranIn, told).toBe(project);
        expect(got.words, told).toEqual(['protect']);
        expect(worksOn(got), told).toBe(project);
        expect(worksOn(got), told).not.toBe(parent);
      }
    }
  }, 180_000);
});
