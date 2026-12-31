/**
 * The Node.js floor check (src/node-floor.ts) and its place in the entry.
 *
 * `engines.node` only makes npm warn, so a person on an older Node.js could
 * still start the CLI and met whatever the first unsupported import threw.
 * The entry now loads src/node-floor.ts first: under the floor it writes one
 * refusal to stderr and exits. No old Node.js is needed here: the pure
 * function takes any version, and the built entry is run under a preload that
 * makes `process.versions.node` report the version under test.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import {
  LAST_RELEASE_ON_PREVIOUS_FLOOR,
  NODE_FLOOR_EXIT_CODE,
  nodeFloorRefusal,
  readNodeFloor,
} from '../src/node-floor.js';

const CLI_ROOT = path.resolve(__dirname, '..');
const REPO_ROOT = path.resolve(CLI_ROOT, '..', '..');
const manifest = JSON.parse(fs.readFileSync(path.join(CLI_ROOT, 'package.json'), 'utf-8')) as {
  bin: Record<string, string>;
  engines: { node: string };
};
const BUILT_ENTRY = path.join(CLI_ROOT, manifest.bin.opena2a);
const ENTRY_SOURCE = path.join(CLI_ROOT, 'src', 'index.ts');
const MODULE_SOURCE = path.join(CLI_ROOT, 'src', 'node-floor.ts');

/** The floor as the manifest states it, derived here without the module under test. */
const MANIFEST_FLOOR = manifest.engines.node.replace(/^>=\s*/, '');

/** Import and require specifiers of a source text, in order, comments removed. */
function loadedSpecifiers(source: string): string[] {
  const code = source.replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '');
  const found: { at: number; specifier: string }[] = [];
  const patterns = [
    /^\s*import\s+(?:[^'";]*?\sfrom\s+)?['"]([^'"]+)['"]/gm,
    /\brequire\(\s*['"]([^'"]+)['"]\s*\)/g,
    /\bimport\(\s*['"]([^'"]+)['"]\s*\)/g,
  ];
  for (const pattern of patterns) {
    for (const match of code.matchAll(pattern)) found.push({ at: match.index, specifier: match[1] });
  }
  return found.sort((a, b) => a.at - b.at).map((entry) => entry.specifier);
}

describe('nodeFloorRefusal', () => {
  it('refuses a version under the floor, naming the floor, the running version and the upgrade', () => {
    const refusal = nodeFloorRefusal('20.11.0', '22.12.0');
    expect(refusal).toBeDefined();
    expect(refusal).toContain('22.12.0');
    expect(refusal).toContain('20.11.0');
    expect(refusal).toContain('Upgrade Node.js');
    expect(refusal).toBe(
      'opena2a requires Node.js 22.12.0 or later. This is Node.js 20.11.0.\n' +
        'Upgrade Node.js to 22.12.0 or later, then run the command again.',
    );
  });

  it('refuses nothing at the floor itself or on a later version', () => {
    expect(nodeFloorRefusal('22.12.0', '22.12.0')).toBeUndefined();
    expect(nodeFloorRefusal('22.12.1', '22.12.0')).toBeUndefined();
    expect(nodeFloorRefusal('22.13.0', '22.12.0')).toBeUndefined();
    expect(nodeFloorRefusal('24.0.0', '22.12.0')).toBeUndefined();
    expect(nodeFloorRefusal('26.13.1', '22.12.0')).toBeUndefined();
  });

  it('compares versions as numbers, not as text', () => {
    // As text, "22.9.0" sorts after "22.12.0" and "100.0.0" before it.
    expect(nodeFloorRefusal('22.9.0', '22.12.0')).toContain('22.9.0');
    expect(nodeFloorRefusal('100.0.0', '22.12.0')).toBeUndefined();
    expect(nodeFloorRefusal('9.99.99', '22.12.0')).toContain('9.99.99');
    expect(nodeFloorRefusal('22.12.9', '22.12.10')).toContain('22.12.9');
    expect(nodeFloorRefusal('22.12.10', '22.12.9')).toBeUndefined();
  });

  it('reads the version process.version gives, and a pre-release of the floor as the floor', () => {
    expect(nodeFloorRefusal('v20.11.0', '22.12.0')).toContain('v20.11.0');
    expect(nodeFloorRefusal('v22.12.0', '22.12.0')).toBeUndefined();
    expect(nodeFloorRefusal('22.12.0-rc.1', '22.12.0')).toBeUndefined();
  });

  it('refuses nothing when either version cannot be read', () => {
    expect(nodeFloorRefusal('', '22.12.0')).toBeUndefined();
    expect(nodeFloorRefusal('not a version', '22.12.0')).toBeUndefined();
    expect(nodeFloorRefusal('20.11.0', '')).toBeUndefined();
    expect(nodeFloorRefusal('20.11.0', '>=22')).toBeUndefined();
  });
});

describe('the floor the check uses', () => {
  it('is engines.node of packages/cli/package.json', () => {
    expect(manifest.engines.node).toMatch(/^>=\d+\.\d+\.\d+$/);
    const floor = readNodeFloor();
    expect(floor, 'engines.node is not read as a floor, so the check refuses nothing').toBeDefined();
    expect(`>=${floor}`).toBe(manifest.engines.node);
  });

  it('refuses the release just under it and admits it, on the running manifest', () => {
    const [major, minor, patch] = MANIFEST_FLOOR.split('.').map(Number);
    const under = patch > 0 ? `${major}.${minor}.${patch - 1}` : minor > 0 ? `${major}.${minor - 1}.99` : `${major - 1}.99.99`;
    expect(nodeFloorRefusal(under, readNodeFloor()!)).toContain(MANIFEST_FLOOR);
    expect(nodeFloorRefusal(MANIFEST_FLOOR, readNodeFloor()!)).toBeUndefined();
  });

  it('is not typed a second time in the module', () => {
    expect(fs.readFileSync(MODULE_SOURCE, 'utf-8')).not.toContain(MANIFEST_FLOOR);
  });
});

describe('the release to stay on', () => {
  const { release, nodeFloor } = LAST_RELEASE_ON_PREVIOUS_FLOOR;

  it('is named to a reader whose Node.js that release admits', () => {
    for (const running of [nodeFloor, '20.20.0', '21.7.3', '22.11.0']) {
      const refusal = nodeFloorRefusal(running, '22.12.0');
      expect(refusal, running).toContain(`opena2a-cli@${release}`);
      expect(refusal, running).toContain(`To stay on Node.js ${running}`);
    }
  });

  it('is not named to a reader whose Node.js cannot run that release either', () => {
    for (const running of ['16.20.2', '18.20.4', '20.11.0', '20.18.3']) {
      const refusal = nodeFloorRefusal(running, '22.12.0');
      expect(refusal, running).toBeDefined();
      expect(refusal, running).not.toContain(release);
      expect(refusal, running).not.toContain('stay on');
    }
  });

  it('is the release the Node.js floor entry of CHANGELOG.md names, with the floor that release declares', () => {
    const [major, minor] = MANIFEST_FLOOR.split('.');
    const changelog = fs.readFileSync(path.join(REPO_ROOT, 'CHANGELOG.md'), 'utf-8');
    const entries = changelog
      .split('\n')
      .filter((line) => line.startsWith(`- opena2a-cli requires Node.js ${major}.${minor} or later`));
    expect(entries, `CHANGELOG.md has no entry for the Node.js ${major}.${minor} floor`).toHaveLength(1);
    expect(entries[0]).toContain(`stay on opena2a-cli ${release}`);
    expect(entries[0]).toContain(`\`engines.node\` said \`>=${nodeFloor}\``);
  });
});

describe('the check in the entry', () => {
  it('is the first import of src/index.ts, before every other import or require', () => {
    const specifiers = loadedSpecifiers(fs.readFileSync(ENTRY_SOURCE, 'utf-8'));
    expect(specifiers.length).toBeGreaterThan(1);
    expect(specifiers[0]).toBe('./node-floor.js');
    expect(specifiers.filter((specifier) => specifier === './node-floor.js')).toHaveLength(1);
  });

  it('is the first require of the built entry', () => {
    expect(fs.existsSync(BUILT_ENTRY), 'dist/index.js is missing: run `npm run build` first').toBe(true);
    const specifiers = loadedSpecifiers(fs.readFileSync(BUILT_ENTRY, 'utf-8'));
    expect(specifiers[0]).toBe('./node-floor.js');
  });

  it('loads only built-ins that Node.js 18 has before it runs', () => {
    expect(loadedSpecifiers(fs.readFileSync(MODULE_SOURCE, 'utf-8')).sort()).toEqual(['node:fs', 'node:path']);
  });
});

describe('the built entry on a Node.js that reports another version', () => {
  let scratch: string;
  let preload: string;

  beforeAll(() => {
    scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-node-floor-'));
    preload = path.join(scratch, 'report-node-version.cjs');
    // Runs before the entry: reports the version under test, and at exit
    // writes down which modules were loaded.
    fs.writeFileSync(
      preload,
      [
        "const fs = require('node:fs');",
        "Object.defineProperty(process.versions, 'node', { value: process.env.NODE_FLOOR_TEST_VERSION });",
        "process.on('exit', () => {",
        '  fs.writeFileSync(process.env.NODE_FLOOR_TEST_LOADED, JSON.stringify(Object.keys(require.cache)));',
        '});',
        '',
      ].join('\n'),
    );
  });

  afterAll(() => {
    fs.rmSync(scratch, { recursive: true, force: true });
  });

  function runEntry(version: string): { status: number | null; stdout: string; stderr: string; loaded: string[] } {
    const loadedList = path.join(scratch, `loaded-${version}.json`);
    const res = spawnSync(process.execPath, ['--require', preload, BUILT_ENTRY, '--version'], {
      cwd: scratch,
      encoding: 'utf8',
      timeout: 60000,
      env: {
        ...process.env,
        NODE_OPTIONS: '',
        NO_COLOR: '1',
        OPENA2A_TELEMETRY: 'off',
        HOME: scratch,
        XDG_CONFIG_HOME: path.join(scratch, 'config'),
        NODE_FLOOR_TEST_VERSION: version,
        NODE_FLOOR_TEST_LOADED: loadedList,
      },
    });
    expect(res.error, String(res.error)).toBeUndefined();
    const loaded = (JSON.parse(fs.readFileSync(loadedList, 'utf-8')) as string[])
      .filter((file) => file !== preload)
      .map((file) => path.relative(fs.realpathSync(CLI_ROOT), fs.realpathSync(file)));
    return { status: res.status, stdout: res.stdout, stderr: res.stderr, loaded };
  }

  it('under the floor: the refusal on stderr, nothing on stdout, a nonzero exit, no other module loaded', () => {
    expect(NODE_FLOOR_EXIT_CODE).not.toBe(0);
    for (const version of ['18.20.4', '20.19.5', '22.9.0']) {
      const res = runEntry(version);
      expect(res.stderr, version).toBe(`${nodeFloorRefusal(version, MANIFEST_FLOOR)}\n`);
      expect(res.stderr, version).toContain(MANIFEST_FLOOR);
      expect(res.stderr, version).toContain(version);
      expect(res.stdout, version).toBe('');
      expect(res.status, version).toBe(NODE_FLOOR_EXIT_CODE);
      expect(res.loaded.sort(), version).toEqual([path.join('dist', 'index.js'), path.join('dist', 'node-floor.js')]);
    }
  }, 180000);

  it('at the floor and above it: the command runs and nothing is said about Node.js', () => {
    for (const version of [MANIFEST_FLOOR, '100.0.0']) {
      const res = runEntry(version);
      expect(res.status, version).toBe(0);
      expect(res.stdout.trim(), version).toMatch(/^opena2a \d+\.\d+\.\d+/);
      expect(res.stderr, version).not.toContain('Node.js');
      expect(res.loaded.length, version).toBeGreaterThan(2);
    }
  }, 180000);
});
