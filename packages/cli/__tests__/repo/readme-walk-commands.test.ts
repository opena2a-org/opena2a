/**
 * packages/cli/README.md is the npm page of opena2a-cli. A reader who followed
 * the page of 0.10.13 from an empty directory, running its commands in order,
 * met two that exited 1 with no explanation on the page:
 *
 *   line 7    npx opena2a-cli review
 *   line 39   opena2a "find leaked credentials"
 *
 * The page now writes them as `npx opena2a-cli review my-agent` and
 * `opena2a find hardcoded credentials`. This suite reads both commands from
 * the README, runs them with the built CLI the way a shell would pass them,
 * and holds the exit code to what the page says next to each command:
 *
 * 1. The first command. `my-agent` is the reader's own project, which the
 *    page says before the command. `review` exits 0 for a composite score of
 *    50 or higher and 1 for a lower one, and 2 with `Directory not found` when
 *    there is no such directory; the page states all three after the command.
 * 2. The natural-language example. It exits 0 and names the command it
 *    matched. spawnSync gives the child no terminal, so the CLI prints the
 *    match and does not ask whether to run it.
 *
 * Nothing is downloaded. Each run gets its own home, temporary directory and
 * PATH, and a preload that refuses every connection to a host other than this
 * machine, as on a machine with no network. `review` starts HackMyAgent with
 * `npx hackmyagent`, which would fetch the package where it is not installed:
 * the `npx` on the PATH here is a stand-in that exits 1, so the review reports
 * that scan as not run. `open` and `xdg-open` are stand-ins that do nothing,
 * so the HTML report opens in no browser.
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { tmpdir } from 'node:os';

const CLI_ROOT = path.resolve(__dirname, '..', '..');
const CLI_PATH = path.join(CLI_ROOT, 'dist', 'index.js');
const README_LINES = fs.readFileSync(path.join(CLI_ROOT, 'README.md'), 'utf-8').split('\n');
const STRIP_ANSI = /\x1b\[[0-9;]*m/g;
const FENCE = /^\s*```/;

/** How the README starts the CLI: through npx, or by the name a global install gives it. */
const LAUNCHERS = ['npx opena2a-cli', 'opena2a'];

interface ReadmeCommand {
  /** The line as the README prints it, without its trailing comment. */
  text: string;
  /** 1-based line number in the README. */
  line: number;
  /** What follows the command on its line after `#`, or ''. */
  comment: string;
}

/** Every command line inside the README's ```bash blocks, in reading order. */
function bashCommands(): ReadmeCommand[] {
  const out: ReadmeCommand[] = [];
  let inBash = false;
  let inFence = false;
  README_LINES.forEach((raw, i) => {
    if (FENCE.test(raw)) {
      inBash = !inFence && /^\s*```bash\s*$/.test(raw);
      inFence = !inFence;
      return;
    }
    if (!inBash || raw.trim() === '') return;
    const hash = raw.search(/\s#\s/);
    out.push({
      text: (hash === -1 ? raw : raw.slice(0, hash)).trim(),
      line: i + 1,
      comment: hash === -1 ? '' : raw.slice(hash).replace(/^\s#\s*/, '').trim(),
    });
  });
  return out;
}

/**
 * The arguments a shell hands the CLI for a README command. Only a command
 * made of plain words is taken: with no quote, glob or expansion character in
 * it, splitting on spaces is what every shell does.
 */
function cliArgs(command: ReadmeCommand): string[] {
  const launcher = LAUNCHERS.find((l) => command.text.startsWith(`${l} `));
  if (!launcher) throw new Error(`README line ${command.line} does not start the CLI: ${command.text}`);
  const args = command.text.slice(launcher.length).trim().split(/\s+/);
  for (const arg of args) {
    if (!/^[A-Za-z0-9][A-Za-z0-9._/-]*$/.test(arg)) {
      throw new Error(`README line ${command.line}: "${arg}" is not a plain word, so this test cannot tell what a shell passes for it`);
    }
  }
  return args;
}

/** The paragraph directly above (-1) or below (+1) the fenced block that holds `line`. */
function paragraphBeside(line: number, direction: -1 | 1): string {
  let i = line - 1;
  while (README_LINES[i] !== undefined && !FENCE.test(README_LINES[i])) i += direction;
  i += direction;
  while (README_LINES[i] !== undefined && README_LINES[i].trim() === '') i += direction;
  const out: string[] = [];
  while (README_LINES[i] !== undefined && README_LINES[i].trim() !== '' && !FENCE.test(README_LINES[i])) {
    out.push(README_LINES[i]);
    i += direction;
  }
  return (direction === 1 ? out : out.reverse()).join(' ');
}

const COMMANDS = bashCommands();
/** The first command of the page that starts the CLI: line 7 of the 0.10.13 README. */
const FIRST = COMMANDS.filter((c) => LAUNCHERS.some((l) => c.text.startsWith(`${l} `)))[0];
/** The natural-language example: line 39 of the 0.10.13 README. */
const NATURAL = COMMANDS.filter((c) => /natural language/i.test(c.comment));

/** Refuses, before any lookup, a connection to a host that is not this machine, and records the host. */
const OFFLINE_PRELOAD = `
const net = require('node:net');
const fs = require('node:fs');
const LOOPBACK = new Set(['localhost', '127.0.0.1', '::1', '[::1]']);
const connect = net.Socket.prototype.connect;
net.Socket.prototype.connect = function (...args) {
  const first = Array.isArray(args[0]) ? args[0][0] : args[0];
  if (typeof first === 'string') return connect.apply(this, args); // a local socket path
  const options = typeof first === 'object' && first !== null
    ? first
    : { port: first, host: typeof args[1] === 'string' ? args[1] : undefined };
  const host = options.host || 'localhost';
  if (options.path !== undefined || LOOPBACK.has(host)) return connect.apply(this, args);
  fs.appendFileSync(process.env.README_WALK_REFUSED, host + '\\n');
  const error = Object.assign(new Error('connect ENETUNREACH ' + host + ' (this test runs offline)'), { code: 'ENETUNREACH' });
  process.nextTick(() => this.destroy(error));
  return this;
};
`;

interface Sandbox {
  /** The empty directory the reader starts in. */
  cwd: string;
  env: NodeJS.ProcessEnv;
  /** The lines of a log under the sandbox: `npx` (what the stand-in was asked to run) or `refused` (hosts). */
  log(name: string): string[];
}

let base: string;

beforeEach(() => {
  base = fs.mkdtempSync(path.join(tmpdir(), 'readme-walk-'));
});

afterEach(() => {
  fs.rmSync(base, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
});

function sandbox(): Sandbox {
  const dirs = { home: path.join(base, 'home'), bin: path.join(base, 'bin'), tmp: path.join(base, 'tmp'), cwd: path.join(base, 'cwd') };
  for (const dir of Object.values(dirs)) fs.mkdirSync(dir);
  const logPath = (name: string) => path.join(base, `${name}.log`);
  // Stand-ins. `npx` records what it was asked to run and exits 1; the two
  // that would open a browser exit 0. None of them starts anything.
  fs.writeFileSync(path.join(dirs.bin, 'npx'), `#!/bin/sh\necho "$*" >> '${logPath('npx')}'\nexit 1\n`, { mode: 0o755 });
  for (const name of ['open', 'xdg-open']) {
    fs.writeFileSync(path.join(dirs.bin, name), '#!/bin/sh\nexit 0\n', { mode: 0o755 });
  }
  const preload = path.join(base, 'offline.cjs');
  fs.writeFileSync(preload, OFFLINE_PRELOAD);
  return {
    cwd: dirs.cwd,
    // Built from nothing, so no setting of the machine running the suite (CI,
    // a proxy, a token) reaches the CLI.
    env: {
      PATH: [dirs.bin, path.dirname(process.execPath), '/usr/bin', '/bin', '/usr/sbin', '/sbin'].join(':'),
      HOME: dirs.home,
      XDG_CONFIG_HOME: path.join(dirs.home, '.config'),
      TMPDIR: dirs.tmp,
      NO_COLOR: '1',
      OPENA2A_TELEMETRY: 'off',
      NODE_OPTIONS: `--require ${JSON.stringify(preload)}`,
      README_WALK_REFUSED: logPath('refused'),
    },
    log(name: string): string[] {
      return fs.existsSync(logPath(name)) ? fs.readFileSync(logPath(name), 'utf-8').split('\n').filter(Boolean) : [];
    },
  };
}

interface Run {
  status: number | null;
  stdout: string;
  stderr: string;
}

function runNode(args: string[], box: Sandbox): Run {
  const res = spawnSync(process.execPath, args, { cwd: box.cwd, env: box.env, encoding: 'utf8', timeout: 90000 });
  return {
    status: res.status,
    stdout: (res.stdout ?? '').replace(STRIP_ANSI, ''),
    stderr: (res.stderr ?? '').replace(STRIP_ANSI, ''),
  };
}

/** Runs a README command with the built CLI, in the sandbox's empty directory. */
function runReadme(command: ReadmeCommand, box: Sandbox): Run {
  return runNode([CLI_PATH, ...cliArgs(command)], box);
}

/** The composite score a review printed. */
function scoreOf(run: Run): number {
  const match = /^\s*Score: (\d+)\/100/m.exec(run.stdout);
  if (!match) throw new Error(`no "Score: N/100" line in:\n${run.stdout}\n${run.stderr}`);
  return Number(match[1]);
}

/** Every file under `dir`, relative to it. */
function filesUnder(dir: string, prefix = ''): string[] {
  const out: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const relative = path.join(prefix, entry.name);
    if (entry.isDirectory()) out.push(...filesUnder(path.join(dir, entry.name), relative));
    else out.push(relative);
  }
  return out.sort();
}

describe('the sandbox these commands run in', () => {
  it('dist/index.js exists: run `npm run build` first', () => {
    expect(fs.existsSync(CLI_PATH)).toBe(true);
  });

  it('refuses a connection to another host and records it', () => {
    const box = sandbox();
    // 192.0.2.1 is an address reserved for documentation; nothing is sent to it.
    const script =
      "require('node:net').connect(443, '192.0.2.1').on('error', (e) => { console.log(e.code); })" +
      ".on('connect', () => { console.log('connected'); process.exit(0); });";
    const run = runNode(['-e', script], box);
    expect(run.stdout.trim()).toBe('ENETUNREACH');
    expect(box.log('refused')).toEqual(['192.0.2.1']);
  });

  it('puts the stand-in npx first on the PATH', () => {
    const box = sandbox();
    const res = spawnSync('npx', ['hackmyagent', '--version'], { cwd: box.cwd, env: box.env, encoding: 'utf8' });
    expect(res.status).toBe(1);
    expect(box.log('npx')).toEqual(['hackmyagent --version']);
  });
});

describe('README first command: npx opena2a-cli review <your project>', () => {
  const [subcommand, target] = FIRST ? cliArgs(FIRST) : [];

  it('is a review of a project the page names by a relative path', () => {
    expect(FIRST.text.startsWith('npx opena2a-cli ')).toBe(true);
    expect(cliArgs(FIRST)).toHaveLength(2);
    expect(subcommand).toBe('review');
    expect(path.isAbsolute(target)).toBe(false);
  });

  it('the page says, before the command, that the name stands for the reader\'s project', () => {
    const before = paragraphBeside(FIRST.line, -1);
    expect(before).toContain(`\`${target}\` is the path to your project`);
    expect(before).toContain('run the command from the directory that contains it');
  });

  it('the page states exit codes 0, 1 and 2 directly after the command', () => {
    const after = paragraphBeside(FIRST.line, 1);
    expect(after).toContain('exits 0 when the composite score is 50 or higher');
    expect(after).toContain('1 when the score is below 50');
    expect(after).toContain('Exit code 1 is the designed result for a low score');
    expect(after).toContain(`with no \`${target}\` directory where you ran the command, it prints \`Directory not found\` and exits 2`);
  });

  it('the sample output the page cites for exit code 1 shows a score below 50', () => {
    const sample = /Security Score\s+(\d+) \/ 100/.exec(README_LINES.join('\n'));
    expect(sample, 'the sample output has no "Security Score N / 100" line').not.toBeNull();
    const score = Number(sample![1]);
    expect(score).toBeLessThan(50);
    expect(paragraphBeside(FIRST.line, 1)).toContain(`a low score such as the ${score} in the sample below`);
  });

  it('exits 2 with "Directory not found" in an empty directory, where the project does not exist', () => {
    const box = sandbox();
    const run = runReadme(FIRST, box);
    expect(run.stderr).toContain(`Directory not found: ${path.join(fs.realpathSync(box.cwd), target)}`);
    expect(run.status).toBe(2);
    expect(run.stdout).not.toContain('Score:');
    expect(filesUnder(box.cwd)).toEqual([]);
    expect(box.log('npx')).toEqual([]);
  });

  it('exits 0 for a project that scores 50 or higher', () => {
    const box = sandbox();
    const project = path.join(box.cwd, target);
    fs.mkdirSync(project);
    fs.writeFileSync(path.join(project, 'package.json'), `${JSON.stringify({ name: 'my-agent', version: '1.0.0' })}\n`);
    fs.writeFileSync(path.join(project, '.gitignore'), 'node_modules\n.env\n');
    fs.writeFileSync(path.join(project, 'index.js'), "console.log('hello');\n");

    const run = runReadme(FIRST, box);
    expect(scoreOf(run)).toBeGreaterThanOrEqual(50);
    expect(run.status).toBe(0);
    // The review reads the project and writes its report elsewhere.
    expect(filesUnder(box.cwd)).toEqual(['.gitignore', 'index.js', 'package.json'].map((f) => path.join(target, f)));
    // HackMyAgent was asked for through the stand-in, so nothing was installed.
    expect(box.log('npx')).toEqual(['hackmyagent --version']);
    expect(run.stdout).toMatch(/Running HMA security scan\.\.\.\s+not installed/);
  });

  it('exits 1 for a project that scores below 50: a hardcoded key in a source file', () => {
    const box = sandbox();
    const project = path.join(box.cwd, target);
    fs.mkdirSync(project);
    fs.writeFileSync(path.join(project, 'package.json'), `${JSON.stringify({ name: 'my-agent', version: '1.0.0' })}\n`);
    // The shape of a key, assembled here so this file holds none; it opens nothing.
    const keyShaped = ['sk', 'ant', 'api03', 'A'.repeat(85)].join('-');
    fs.writeFileSync(path.join(project, 'agent.js'), `const key = "${keyShaped}";\n`);

    const run = runReadme(FIRST, box);
    expect(scoreOf(run)).toBeLessThan(50);
    expect(run.status).toBe(1);
    // The low score is a result, not a breakdown: the summary and the report are there.
    expect(run.stdout).toMatch(/1 critical/);
    expect(run.stdout).toMatch(/^\s*Report: \S+\.html/m);
    expect(run.stderr).not.toContain('Directory not found');
  });
});

describe('README natural-language example: opena2a find hardcoded credentials', () => {
  it('the page shows one, started as `opena2a` and made of plain words', () => {
    expect(NATURAL).toHaveLength(1);
    expect(NATURAL[0].text.startsWith('opena2a ')).toBe(true);
    expect(cliArgs(NATURAL[0]).length).toBeGreaterThanOrEqual(2);
  });

  it('exits 0 in an empty directory and names the command it matched', () => {
    const box = sandbox();
    const run = runReadme(NATURAL[0], box);
    expect(run.stderr).not.toContain('unknown command');
    expect(run.stdout).toContain('Matched: opena2a secrets scan');
    // No terminal here, so the match is printed and not run.
    expect(run.stdout).toContain('Run with: opena2a secrets scan');
    expect(run.status).toBe(0);
    expect(filesUnder(box.cwd)).toEqual([]);
    expect(box.log('npx')).toEqual([]);
  });

  it('the command it names exits 0 in an empty directory: there is no credential to find', () => {
    const box = sandbox();
    const run = runNode([CLI_PATH, 'secrets', 'scan'], box);
    expect(run.stdout).toContain('No hardcoded credentials found.');
    expect(run.status).toBe(0);
    expect(box.log('npx')).toEqual([]);
  });
});
