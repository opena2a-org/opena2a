// What `opena2a scan --json` and `opena2a check --json` print for a
// directory, taken from a real run of the built CLI, and the fixtures kept
// from such a run.
//
// Two folders are made for each run: one with a package.json that names it,
// and one with no package file. The built CLI (dist/index.js) is started
// with `node` in a home directory of its own where sharing is saved as off,
// and with `--no-contribute`, so the run queues and sends nothing. The
// egress preload is loaded into the CLI and into the scanner it starts: it
// refuses every connection that is not loopback and writes down each one
// tried.
//
// A second kind of run reads what the scanner itself queues while sharing is
// on for one run (`--contribute`): the event it adds to
// ~/.opena2a/contribute-queue.json. The preload refuses every outside
// connection in that run as well.
//
// Make the fixtures again, after `npm run build`, from packages/cli:
//
//   npx tsx __tests__/directory-scan/capture.ts
//
// `publishing-commands.test.ts` reads the fixtures and compares them with a
// run of its own.

import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

export const CLI_PATH = path.resolve(__dirname, '../../dist/index.js');
const PRELOAD_PATH = path.resolve(__dirname, '../egress/preload.cjs');
export const FIXTURE_DIR = path.resolve(__dirname, 'fixtures');

/** The two commands that scan a directory. */
export const COMMANDS = ['scan', 'check'] as const;
export type Command = (typeof COMMANDS)[number];

/** The two folders: the name each has on disk, and the files in it. */
export const FOLDERS = {
  named: {
    dir: 'folder-with-package-file',
    files: {
      'package.json': '{\n  "name": "consent-fixture-named",\n  "version": "1.2.3"\n}\n',
      'index.js': 'console.log("hello");\n',
    },
  },
  unnamed: {
    dir: 'folder-without-package-file',
    files: {
      'index.js': 'console.log("hello");\n',
    },
  },
} as const;
export type Folder = keyof typeof FOLDERS;

/** The name the package.json of the named folder gives it. */
export const NAMED_PACKAGE = 'consent-fixture-named';

/** The four cases: each command on each folder. */
export const CASES: ReadonlyArray<{ command: Command; folder: Folder }> = COMMANDS.flatMap((command) =>
  (Object.keys(FOLDERS) as Folder[]).map((folder) => ({ command, folder })),
);

export function fixturePath(command: Command, folder: Folder): string {
  return path.join(FIXTURE_DIR, `${command}-${folder}.json`);
}

export function queuedFixturePath(folder: Folder): string {
  return path.join(FIXTURE_DIR, `queued-${folder}.json`);
}

/** A loopback address nothing listens on, given as the Registry. */
const CLOSED_REGISTRY = 'http://127.0.0.1:9';

/** Lists longer than this are cut in a fixture, where `trim` says so. */
const KEPT_ENTRIES = 2;

/**
 * The printed document as a fixture keeps it. Every top-level key stays, and
 * `findings` stays whole. Two parts are cut, since they make up nine tenths
 * of the 43 kB a run prints and no test here reads past their first
 * entries: `allFindings`, and every list under `coverage`, keep their first
 * two entries.
 */
export function trim(printed: Record<string, unknown>): Record<string, unknown> {
  const cut = (value: unknown): unknown => {
    if (Array.isArray(value)) return value.slice(0, KEPT_ENTRIES).map(cut);
    if (value !== null && typeof value === 'object') {
      return Object.fromEntries(Object.entries(value).map(([key, inner]) => [key, cut(inner)]));
    }
    return value;
  };
  const out: Record<string, unknown> = { ...printed };
  if (Array.isArray(out.allFindings)) out.allFindings = out.allFindings.slice(0, KEPT_ENTRIES);
  if ('coverage' in out) out.coverage = cut(out.coverage);
  return out;
}

/**
 * The shape of a printed document: its top-level keys, and every key a
 * finding in `findings` has. A fixture and a fresh run are compared by it.
 */
export function shapeOf(printed: Record<string, unknown>): { keys: string[]; findingKeys: string[] } {
  const findings = Array.isArray(printed.findings) ? (printed.findings as Array<Record<string, unknown>>) : [];
  return {
    keys: Object.keys(printed).sort(),
    findingKeys: [...new Set(findings.flatMap((finding) => Object.keys(finding)))].sort(),
  };
}

export interface DirectoryScanRun {
  status: number | null;
  /** What the command printed to stdout, as printed. */
  stdout: string;
  stderr: string;
  /** Each host the run tried that is not loopback, as `<kind> <host>`. The preload refused every one. */
  outsideHosts: string[];
  /** The events the scanner left in ~/.opena2a/contribute-queue.json; none when the file was not written. */
  queued: Array<Record<string, unknown>>;
}

/**
 * Run `opena2a <command> --json ./<folder>` with the built CLI in a
 * directory made for the run and removed after it. With `contribute` the
 * run carries `--contribute`; without it, `--no-contribute`.
 */
export function runDirectoryScan(command: Command, folder: Folder, options: { contribute?: boolean } = {}): DirectoryScanRun {
  if (!fs.existsSync(CLI_PATH)) throw new Error(`${CLI_PATH} is missing: run npm run build first`);
  const workDir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-directory-scan-')));
  try {
    const homeDir = path.join(workDir, 'home');
    const egressLog = path.join(workDir, 'egress.jsonl');
    for (const dir of ['home/.opena2a', 'home/.nanomind', 'xdg-config', 'tmp']) {
      fs.mkdirSync(path.join(workDir, dir), { recursive: true });
    }
    // Sharing is saved as off. The Registry address is a closed loopback port.
    fs.writeFileSync(path.join(homeDir, '.opena2a', 'config.json'), JSON.stringify({
      version: 1,
      registry: { url: CLOSED_REGISTRY },
      contribute: { enabled: false, consentedAt: null, consentVersion: '1.0' },
    }, null, 2));
    // A plain file where the scanner keeps its classifier model: with it in
    // place the scanner asks no outside host for a model.
    fs.writeFileSync(path.join(homeDir, '.nanomind', 'models'), '');

    for (const { dir, files } of Object.values(FOLDERS)) {
      fs.mkdirSync(path.join(workDir, dir));
      for (const [name, text] of Object.entries(files)) fs.writeFileSync(path.join(workDir, dir, name), text);
    }

    // The environment is built here, not copied: a proxy setting or a saved
    // choice of the machine the run is on would otherwise decide what is sent.
    const env: Record<string, string> = {
      HOME: homeDir,
      USERPROFILE: homeDir,
      XDG_CONFIG_HOME: path.join(workDir, 'xdg-config'),
      TMPDIR: path.join(workDir, 'tmp'),
      TEMP: path.join(workDir, 'tmp'),
      TMP: path.join(workDir, 'tmp'),
      NODE_OPTIONS: `--require ${JSON.stringify(PRELOAD_PATH)}`,
      // The CLI leaves NODE_OPTIONS out of the scanner's environment unless
      // it is named here; with it the preload is loaded into the scanner too.
      OPENA2A_CHILD_ENV_ALLOW: 'NODE_OPTIONS',
      OPENA2A_EGRESS_LOG: egressLog,
      OPENA2A_TELEMETRY: 'off',
      OPENA2A_ADVISORIES: 'off',
      DO_NOT_TRACK: '1',
      NO_COLOR: '1',
    };
    for (const name of ['PATH', 'SystemRoot', 'PATHEXT', 'COMSPEC']) {
      const value = process.env[name];
      if (value !== undefined) env[name] = value;
    }

    // A run that shares is pointed at the closed loopback port: the scanner
    // asks the Registry it is given whether it is up before it sends.
    const sharing = options.contribute ? ['--contribute', '--registry-url', CLOSED_REGISTRY] : ['--no-contribute'];
    const res = spawnSync(
      process.execPath,
      [CLI_PATH, command, '--json', ...sharing, `./${FOLDERS[folder].dir}`],
      { cwd: workDir, env, encoding: 'utf8', timeout: 120_000, stdio: ['ignore', 'pipe', 'pipe'], maxBuffer: 16 * 1024 * 1024 },
    );
    if (res.error) throw res.error;

    const lines = fs.existsSync(egressLog)
      ? fs.readFileSync(egressLog, 'utf8').split('\n').filter(Boolean).map((line) => JSON.parse(line) as { kind: string; host: string | null; allowed: boolean })
      : [];
    const queueFile = path.join(homeDir, '.opena2a', 'contribute-queue.json');
    const queued = fs.existsSync(queueFile)
      ? (JSON.parse(fs.readFileSync(queueFile, 'utf8')) as { events?: Array<Record<string, unknown>> }).events ?? []
      : [];
    return {
      status: res.status,
      stdout: res.stdout,
      stderr: res.stderr,
      outsideHosts: [...new Set(lines.filter((line) => !line.allowed).map((line) => `${line.kind} ${line.host}`))],
      queued,
    };
  } finally {
    fs.rmSync(workDir, { recursive: true, force: true });
  }
}

/** The one event of a queue that holds a scan result. */
export function scanResultEvent(queued: Array<Record<string, unknown>>): Record<string, unknown> | undefined {
  return queued.find((event) => event.type === 'scan_result');
}

/** Run each case and write its fixture; then the event the scanner queues for each folder under `--contribute`. */
function writeFixtures(): void {
  fs.mkdirSync(FIXTURE_DIR, { recursive: true });
  for (const { command, folder } of CASES) {
    const run = runDirectoryScan(command, folder);
    if (run.outsideHosts.length > 0) throw new Error(`${command} ${folder} tried ${run.outsideHosts.join(', ')}`);
    if (run.queued.length > 0) throw new Error(`${command} ${folder} queued an event with sharing off`);
    const printed = JSON.parse(run.stdout) as Record<string, unknown>;
    fs.writeFileSync(fixturePath(command, folder), `${JSON.stringify(trim(printed), null, 2)}\n`);
    process.stdout.write(`${path.relative(process.cwd(), fixturePath(command, folder))}: ${run.stdout.length} bytes printed\n`);
  }
  for (const folder of Object.keys(FOLDERS) as Folder[]) {
    const run = runDirectoryScan('scan', folder, { contribute: true });
    if (run.outsideHosts.length > 0) throw new Error(`scan ${folder} --contribute tried ${run.outsideHosts.join(', ')}`);
    const event = scanResultEvent(run.queued);
    if (!event) throw new Error(`scan ${folder} --contribute queued no scan result`);
    fs.writeFileSync(queuedFixturePath(folder), `${JSON.stringify(event, null, 2)}\n`);
    process.stdout.write(`${path.relative(process.cwd(), queuedFixturePath(folder))}\n`);
  }
}

if (require.main === module) writeFixtures();
