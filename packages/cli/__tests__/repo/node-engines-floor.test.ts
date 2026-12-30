import { describe, it, expect } from 'vitest';
import * as fs from 'fs';
import * as path from 'path';
import { generateGitHubAction } from '../../src/commands/create/templates.js';

// The Node.js floor a package declares in `engines.node` is a promise to the
// people who install it: every version it admits must be one that every
// package it installs at runtime admits too, and the install docs must state
// the same floor. opena2a-cli and the workspace root once declared
// `>=18.0.0`, and the docs said "Node.js 18 or later", while secretless-ai,
// the @noble crypto packages and @hono/node-server in the installed tree
// require Node 20.19 or 20. This test walks each workspace's runtime
// dependency tree in package-lock.json, as `npm ls --omit=dev --all` does,
// and compares every `engines.node` range it finds with the declared floor.
// The floor was then `>=20.19.0`, which admits Node.js 21 and the 22 releases
// before 22.12. The scanner the CLI runs, hackmyagent, supports
// `^20.19.0 || >=22.12.0` from 0.34.0 on, so a floor of 20.19 could not hold
// once that release is pinned. The floor is `>=22.12.0`, raised before the
// pin, and the scanner's range is held below so that it stays inside it.
// Contributors also install the devDependencies of the root and of every
// workspace (eslint, typescript, turbo, vitest, tsx). Several of those skip
// Node.js releases above the floor, so CONTRIBUTING.md states the range of
// releases to develop on, and the development tree is checked against it.

const REPO_ROOT = path.resolve(__dirname, '..', '..', '..', '..');

type Version = [number, number, number];

/** A contiguous run of versions; `hi: null` means no upper bound. */
interface Interval {
  lo: Version;
  loInc: boolean;
  hi: Version | null;
  hiInc: boolean;
}

interface LockEntry {
  name?: string;
  version?: string;
  link?: boolean;
  resolved?: string;
  engines?: { node?: string };
  dependencies?: Record<string, string>;
  devDependencies?: Record<string, string>;
  optionalDependencies?: Record<string, string>;
  peerDependencies?: Record<string, string>;
  peerDependenciesMeta?: Record<string, { optional?: boolean }>;
}

const lock = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'package-lock.json'), 'utf-8')) as {
  packages: Record<string, LockEntry>;
};

function readManifest(rel: string): { name: string; version: string; engines?: { node?: string } } {
  return JSON.parse(fs.readFileSync(path.join(REPO_ROOT, rel, 'package.json'), 'utf-8'));
}

function cmp(a: Version, b: Version): number {
  for (let i = 0; i < 3; i++) if (a[i] !== b[i]) return a[i] - b[i];
  return 0;
}

/** A version with 1 to 3 numeric parts; `*` and `x` are not accepted here. */
function parseVersion(text: string): { v: Version; parts: number } {
  if (!/^\d+(\.\d+){0,2}$/.test(text)) throw new Error(`unsupported version "${text}"`);
  const nums = text.split('.').map(Number);
  return { v: [nums[0], nums[1] ?? 0, nums[2] ?? 0], parts: nums.length };
}

/** The exclusive upper bound of a partial version: `20` -> 21.0.0, `20.19` -> 20.20.0. */
function nextAfter(v: Version, parts: number): Version {
  if (parts === 1) return [v[0] + 1, 0, 0];
  if (parts === 2) return [v[0], v[1] + 1, 0];
  return [v[0], v[1], v[2] + 1];
}

/**
 * Turns a semver range into intervals, one per `||` alternative. Only the
 * forms that appear in engines fields are accepted; anything else throws so
 * that the test fails rather than passing on a range it did not read.
 */
function parseRange(range: string): Interval[] {
  return range.split('||').map(alt => {
    const out: Interval = { lo: [0, 0, 0], loInc: true, hi: null, hiInc: false };
    const raise = (lo: Version, inc: boolean) => {
      const c = cmp(lo, out.lo);
      if (c > 0 || (c === 0 && !inc)) Object.assign(out, { lo, loInc: inc });
    };
    const lower = (hi: Version, inc: boolean) => {
      const c = out.hi === null ? -1 : cmp(hi, out.hi);
      if (c < 0 || (c === 0 && !inc)) Object.assign(out, { hi, hiInc: inc });
    };
    const tokens = alt.trim().replace(/(>=|<=|>|<|=|\^|~)\s+/g, '$1').split(/\s+/).filter(Boolean);
    for (const token of tokens) {
      if (token === '*' || token === 'x') continue;
      const m = /^(>=|<=|>|<|=|\^|~)?v?(.+)$/.exec(token);
      if (!m) throw new Error(`unsupported comparator "${token}" in "${range}"`);
      const { v, parts } = parseVersion(m[2]);
      switch (m[1]) {
        case '>=': raise(v, true); break;
        case '<': lower(v, false); break;
        case '>':
          if (parts === 3) raise(v, false);
          else raise(nextAfter(v, parts), true);
          break;
        case '<=':
          if (parts === 3) lower(v, true);
          else lower(nextAfter(v, parts), false);
          break;
        case '^': {
          raise(v, true);
          const idx = v[0] > 0 || parts === 1 ? 1 : v[1] > 0 || parts === 2 ? 2 : 3;
          lower(nextAfter(v, idx), false);
          break;
        }
        case '~':
          raise(v, true);
          lower(nextAfter(v, Math.min(parts, 2)), false);
          break;
        default:
          raise(v, true);
          if (parts === 3) lower(v, true);
          else lower(nextAfter(v, parts), false);
      }
    }
    return out;
  });
}

/** True when every version from `floor` upward lies inside `range`. */
function admitsEverythingFrom(floor: Version, range: string): boolean {
  return admitsInterval({ lo: floor, loInc: true, hi: null, hiInc: false }, range);
}

/** True when every version `inner` admits lies inside `range`. */
function admitsEveryVersionOf(inner: string, range: string): boolean {
  return parseRange(inner).every(iv => admitsInterval(iv, range));
}

/** True when every version in `span` lies inside `range`. */
function admitsInterval(span: Interval, range: string): boolean {
  const intervals = parseRange(range);
  let at = span.lo;
  let atInc = span.loInc;
  if (span.hi !== null) {
    const c = cmp(at, span.hi);
    if (c > 0 || (c === 0 && !(atInc && span.hiInc))) return true;
  }
  for (let guard = 0; guard <= intervals.length; guard++) {
    const next = intervals.find(iv => {
      const lo = cmp(iv.lo, at);
      const reachesBack = lo < 0 || (lo === 0 && (iv.loInc || !atInc));
      if (!reachesBack) return false;
      if (iv.hi === null) return true;
      const hi = cmp(iv.hi, at);
      return hi > 0 || (hi === 0 && iv.hiInc && atInc);
    });
    if (!next) return false;
    if (next.hi === null) return true;
    if (span.hi !== null) {
      const c = cmp(next.hi, span.hi);
      if (c > 0 || (c === 0 && (next.hiInc || !span.hiInc))) return true;
    }
    at = next.hi;
    atInc = !next.hiInc;
  }
  return false;
}

/** The single lower bound an `engines.node` value of the form `>=X.Y.Z` states. */
function declaredFloor(range: string): Version {
  const m = /^>=\s*(\d+\.\d+\.\d+)$/.exec(range.trim());
  if (!m) throw new Error(`engines.node "${range}" is not of the form >=X.Y.Z`);
  return parseVersion(m[1]).v;
}

/** The lock key npm installs `name` at when it is required from `from`. */
function resolveDep(from: string, name: string): string | null {
  const parts = from === '' ? [] : from.split('/');
  for (let i = parts.length; i >= 0; i--) {
    const key = [...parts.slice(0, i), 'node_modules', name].join('/');
    if (lock.packages[key]) return key;
  }
  return null;
}

/**
 * Every lock entry installed at runtime under `start`, and any required
 * dependency that did not resolve. With `withDev`, the devDependencies of
 * `start` itself are installed too, as `npm install` does for the root and
 * each workspace; devDependencies of installed packages are never installed.
 */
function runtimeClosure(start: string, withDev = false): { keys: Set<string>; missing: string[] } {
  const keys = new Set<string>([start]);
  const missing: string[] = [];
  const queue = [start];
  while (queue.length > 0) {
    const key = queue.shift()!;
    const entry = lock.packages[key];
    const optionalPeers = entry.peerDependenciesMeta ?? {};
    const wanted: Array<[string, boolean]> = [
      ...Object.keys(entry.dependencies ?? {}).map(n => [n, true] as [string, boolean]),
      ...(withDev && key === start
        ? Object.keys(entry.devDependencies ?? {}).map(n => [n, true] as [string, boolean])
        : []),
      ...Object.keys(entry.optionalDependencies ?? {}).map(n => [n, false] as [string, boolean]),
      ...Object.keys(entry.peerDependencies ?? {}).map(
        n => [n, !optionalPeers[n]?.optional] as [string, boolean],
      ),
    ];
    for (const [name, required] of wanted) {
      let dep = resolveDep(key, name);
      if (dep === null) {
        if (required) missing.push(`${name} (required by ${key || 'the workspace root'})`);
        continue;
      }
      if (lock.packages[dep].link && lock.packages[dep].resolved) dep = lock.packages[dep].resolved!;
      if (!keys.has(dep)) {
        keys.add(dep);
        queue.push(dep);
      }
    }
  }
  return { keys, missing };
}

function label(key: string): string {
  const entry = lock.packages[key];
  const name = entry.name ?? key.slice(key.lastIndexOf('node_modules/') + 'node_modules/'.length);
  return `${name}@${entry.version ?? '?'}`;
}

const WORKSPACES = Object.keys(lock.packages).filter(k => /^packages\/[^/]+$/.test(k));

/** Every workspace's tree together, with or without the devDependencies of the root and each workspace. */
function workspaceTree(withDev: boolean): ReturnType<typeof runtimeClosure> {
  const keys = new Set<string>();
  const missing: string[] = [];
  for (const start of withDev ? ['', ...WORKSPACES] : WORKSPACES) {
    const c = runtimeClosure(start, withDev);
    c.keys.forEach(k => keys.add(k));
    missing.push(...c.missing);
  }
  return { keys, missing };
}

// The workspace root declares the floor for working in this repository; its
// runtime tree is every workspace's runtime tree.
const SUBJECTS: Array<{ rel: string; closure: () => ReturnType<typeof runtimeClosure> }> = [
  {
    rel: '.',
    closure: () => workspaceTree(false),
  },
  ...WORKSPACES.filter(ws => readManifest(ws).engines?.node).map(ws => ({
    rel: ws,
    closure: () => runtimeClosure(ws),
  })),
];

describe('engines.node admits only Node versions the runtime dependency tree admits', () => {
  it('covers opena2a-cli and the workspace root', () => {
    expect(SUBJECTS.map(s => s.rel)).toEqual(expect.arrayContaining(['.', 'packages/cli']));
  });

  for (const subject of SUBJECTS) {
    const manifest = readManifest(subject.rel);
    it(`${manifest.name} (${subject.rel === '.' ? 'workspace root' : subject.rel})`, () => {
      const floor = declaredFloor(manifest.engines!.node!);
      const { keys, missing } = subject.closure();
      expect(missing).toEqual([]);
      const excluded = new Set<string>();
      for (const key of keys) {
        const range = lock.packages[key].engines?.node;
        if (range && !admitsEverythingFrom(floor, range)) {
          excluded.add(`${label(key)} requires node ${range}`);
        }
      }
      expect([...excluded].sort()).toEqual([]);
    });
  }
});

// The scanner's supported range from hackmyagent 0.34.0 on. The release the
// lockfile pins today may declare a wider one; when the pin moves, the walk
// above reads the range from the lockfile, and this statement of it keeps the
// floor from being lowered to a release the scanner refuses in the meantime.
const SCANNER_NODE_RANGE = '^20.19.0 || >=22.12.0';

describe('engines.node admits only Node versions the scanner supports', () => {
  for (const rel of ['.', 'packages/cli']) {
    const manifest = readManifest(rel);
    it(`${manifest.name} (${rel === '.' ? 'workspace root' : rel}) admits no release outside ${SCANNER_NODE_RANGE}`, () => {
      const floor = declaredFloor(manifest.engines!.node!);
      expect(
        admitsEverythingFrom(floor, SCANNER_NODE_RANGE),
        `engines.node "${manifest.engines!.node}" admits a Node.js release that ${SCANNER_NODE_RANGE} does not`,
      ).toBe(true);
    });
  }

  it('the workspace root and opena2a-cli declare the same floor', () => {
    expect(readManifest('.').engines!.node).toBe(readManifest('packages/cli').engines!.node);
  });

  it('package-lock.json records the floor each of the two manifests declares', () => {
    expect(lock.packages[''].engines?.node).toBe(readManifest('.').engines!.node);
    expect(lock.packages['packages/cli'].engines?.node).toBe(readManifest('packages/cli').engines!.node);
  });
});

// "Development: Node.js `^22.13.0 || >=24`".
const DEV_RANGE_STATEMENT = /Development:\s*Node\.js\s*`([^`]+)`/g;

describe('CONTRIBUTING.md states the Node.js releases the development tree admits', () => {
  const stated = [...fs.readFileSync(path.join(REPO_ROOT, 'CONTRIBUTING.md'), 'utf-8').matchAll(DEV_RANGE_STATEMENT)]
    .map(m => m[1]);

  it('states one development range', () => {
    expect(stated).toHaveLength(1);
  });

  it('the development range lies within the floor of the workspace root', () => {
    const floor = declaredFloor(readManifest('.').engines!.node!);
    expect(admitsEveryVersionOf(stated[0], `>=${floor.join('.')}`)).toBe(true);
  });

  it('the development tree walks the devDependencies of the root and every workspace', () => {
    const { keys } = workspaceTree(true);
    const devNames = ['', ...WORKSPACES].flatMap(ws => Object.keys(lock.packages[ws].devDependencies ?? {}));
    expect(devNames).toEqual(expect.arrayContaining(['eslint', 'typescript', 'turbo', 'vitest']));
    const unwalked = devNames.filter(
      n => ![...keys].some(k => k === `node_modules/${n}` || k.endsWith(`/node_modules/${n}`)),
    );
    expect(unwalked).toEqual([]);
  });

  it('every package in the development tree admits every release of that range', () => {
    const { keys, missing } = workspaceTree(true);
    expect(missing).toEqual([]);
    const excluded = new Set<string>();
    for (const key of keys) {
      const range = lock.packages[key].engines?.node;
      if (range && !admitsEveryVersionOf(stated[0], range)) {
        excluded.add(`${label(key)} requires node ${range}`);
      }
    }
    expect([...excluded].sort()).toEqual([]);
  });
});

/** Files that tell a reader which Node.js to install, and the manifest whose floor they state. */
const FLOOR_DOCS: Array<{ file: string; manifest: string }> = [
  { file: 'README.md', manifest: 'packages/cli' },
  { file: 'packages/cli/README.md', manifest: 'packages/cli' },
  { file: 'CONTRIBUTING.md', manifest: '.' },
  { file: 'llm-instructions.md', manifest: 'packages/cli' },
  { file: 'docs/getting-started.md', manifest: 'packages/cli' },
  ...fs
    .readdirSync(path.join(REPO_ROOT, 'docs', 'use-cases'))
    .filter(f => f.endsWith('.md'))
    .map(f => ({ file: `docs/use-cases/${f}`, manifest: 'packages/cli' })),
];

// "Node.js 22.12 or later", "Node.js >= 22.12", "Node.js 22.12+".
const FLOOR_STATEMENT = /Node(?:\.js)?\s*(?:>=\s*(\d+(?:\.\d+){0,2})|(\d+(?:\.\d+){0,2})(?:\+|\s+or\s+later))/g;

// A CI runtime a doc tells the reader to use, in each spelling a CI system
// gives it. The reader once knew `node-version:`, `image: node:` and
// `cimg/node:` only, so the Azure Pipelines example, which spells it
// `versionSpec: '20.x'`, stayed on Node.js 20 when the floor rose to 22.12 and
// the test passed. Two things keep a spelling from passing unread again: the
// table below names the spellings, and `unreadVersionLines` fails on any line
// of a CI config that sets a version and is neither read here nor listed in
// NOT_NODE.
const SPEC = String.raw`(\d+(?:\.(?:\d+|[xX*])){0,2})`;

interface CiSpelling {
  /** The CI system or tool, for the failure message. */
  system: string;
  pattern: RegExp;
  /** How the changelog entry of a floor names this runtime. */
  cite: (spec: string) => string;
}

const CI_SPELLINGS: CiSpelling[] = [
  {
    system: 'actions/setup-node (GitHub Actions)',
    pattern: new RegExp(String.raw`\bnode-version['"]?\s*:\s*['"]?v?${SPEC}`, 'g'),
    cite: () => 'node-version',
  },
  {
    system: 'NodeTool or UseNode (Azure Pipelines)',
    pattern: new RegExp(String.raw`\bversionSpec['"]?\s*:\s*['"]?v?${SPEC}`, 'g'),
    cite: spec => `versionSpec: '${spec}'`,
  },
  {
    system: 'cimg/node or circleci/node image (CircleCI)',
    pattern: new RegExp(String.raw`\b(?:cimg|circleci)\/node:${SPEC}`, 'g'),
    cite: spec => `cimg/node:${spec}`,
  },
  {
    system: 'node container image (GitLab CI, Bitbucket, Docker)',
    pattern: new RegExp(String.raw`(?<![\w/])(?:(?:docker\.io\/)?library\/)?node:${SPEC}`, 'g'),
    cite: spec => `node:${spec}`,
  },
  {
    system: 'nvm',
    pattern: new RegExp(String.raw`\bnvm\s+(?:install|use)\s+v?${SPEC}`, 'g'),
    cite: spec => `nvm install ${spec}`,
  },
  {
    system: 'node_js (Travis CI)',
    pattern: new RegExp(String.raw`\bnode_js\s*:\s*\[?\s*['"]?v?${SPEC}`, 'g'),
    cite: () => 'node_js',
  },
  {
    system: 'NODE_VERSION variable',
    pattern: new RegExp(String.raw`\bNODE_VERSION['"]?\s*[:=]\s*['"]?v?${SPEC}`, 'g'),
    cite: () => 'NODE_VERSION',
  },
];

interface CiRuntime {
  line: number;
  /** The text that names the runtime, as written. */
  text: string;
  spec: string;
  spelling: CiSpelling;
}

/** Every Node.js runtime `text` names, in any spelling of CI_SPELLINGS. */
function ciRuntimes(text: string): CiRuntime[] {
  const found: CiRuntime[] = [];
  text.split('\n').forEach((lineText, i) => {
    for (const spelling of CI_SPELLINGS) {
      for (const m of lineText.matchAll(spelling.pattern)) {
        found.push({ line: i + 1, text: m[0], spec: m[1], spelling });
      }
    }
  });
  return found;
}

/**
 * Whether the newest release `spec` floats to is at or above `floor`. A
 * partial version floats to the newest release under it, as setup-node,
 * NodeTool and the image tags do; `22.x` is `22`.
 */
function floatsToAtLeast(spec: string, floor: Version): boolean {
  const nums = spec
    .split('.')
    .filter(part => !/^[xX*]$/.test(part))
    .map(Number);
  for (let i = 0; i < nums.length; i++) {
    if (nums[i] !== floor[i]) return nums[i] > floor[i];
  }
  return true;
}

/** The runtimes `text` names that float to a release below `floor`, as `line N: text`. */
function runtimesBelow(text: string, floor: Version): string[] {
  return ciRuntimes(text)
    .filter(r => !floatsToAtLeast(r.spec, floor))
    .map(r => `line ${r.line}: ${r.text}`);
}

// A line of a CI config whose key sets a version of something, or that names
// Node.js as an image, a package or a tool to install. Wider than
// CI_SPELLINGS on purpose: what this matches and no spelling reads is a line
// nobody has classified.
const VERSION_LINE =
  /^(?:-\s*)?['"]?[\w.-]*version[\w-]*['"]?\s*[:=]|\bNODE_VERSION\b|\bnode(?:js)?[:@][\w$'"[{]|\bnvm\s+(?:install|use)\b|\bnode_js\b|\b(?:setup-node|NodeTool|UseNode)@|\bFROM\s+\S*node/i;

// A step that installs Node.js. It names its version on a line of its own.
const INSTALLER_STEP = /\b(?:setup-node|NodeTool|UseNode)@/;

/** Lines VERSION_LINE matches that set the version of something other than Node.js. */
const NOT_NODE: Array<{ file: string; line: string; sets: string }> = [
  { file: 'docs/use-cases/ci-cd.md', line: 'version: 2.1', sets: 'the CircleCI configuration format' },
];

/**
 * The lines of a CI config that set a version no spelling reads as a Node.js
 * runtime, and the steps that install Node.js without naming one.
 */
function unreadVersionLines(config: string, file = ''): string[] {
  const lines = config.split('\n');
  const read = ciRuntimes(config);
  const problems: string[] = [];
  lines.forEach((lineText, i) => {
    const trimmed = lineText.trim();
    if (!VERSION_LINE.test(trimmed) || INSTALLER_STEP.test(trimmed)) return;
    if (read.some(r => r.line === i + 1)) return;
    if (NOT_NODE.some(n => n.file === file && n.line === trimmed)) return;
    problems.push(`sets a version the test does not read: ${trimmed}`);
  });
  const installers = lines.filter(l => INSTALLER_STEP.test(l)).length;
  if (installers > read.length) {
    problems.push(`${installers} step(s) install Node.js and ${read.length} version(s) are named`);
  }
  return problems;
}

/** The CI configs a file holds: the file itself when it is YAML, the YAML and Dockerfile blocks of a markdown file. */
function ciConfigs(file: string, text: string): string[] {
  if (!file.endsWith('.md')) return [text];
  const blocks: string[] = [];
  const fence = /^([ \t]*)(`{3,}|~{3,})([^\n]*)\n([\s\S]*?)^\1\2[ \t]*$/gm;
  for (const m of text.matchAll(fence)) {
    if (/^(ya?ml|docker(file)?|toml|groovy)?$/i.test(m[3].trim())) blocks.push(m[4]);
  }
  return blocks;
}

describe('the docs state the Node.js floor the manifests declare', () => {
  for (const { file, manifest } of FLOOR_DOCS) {
    it(`${file} states the floor of ${manifest === '.' ? 'the workspace root' : manifest}`, () => {
      const floor = declaredFloor(readManifest(manifest).engines!.node!);
      const text = fs.readFileSync(path.join(REPO_ROOT, file), 'utf-8');
      const stated = [...text.matchAll(FLOOR_STATEMENT)].map(m => m[1] ?? m[2]);
      expect(stated.length).toBeGreaterThan(0);
      expect(stated.map(v => parseVersion(v).v.join('.'))).toEqual(stated.map(() => floor.join('.')));
    });

  }
});

function filesUnder(rel: string): string[] {
  const dir = path.join(REPO_ROOT, rel);
  if (!fs.existsSync(dir)) return [];
  return fs
    .readdirSync(dir, { withFileTypes: true })
    .flatMap(e => (e.isDirectory() ? filesUnder(`${rel}/${e.name}`) : [`${rel}/${e.name}`]))
    .sort();
}

const GENERATED_WORKFLOW = 'the skill-verify.yml that `opena2a create skill` writes';

/**
 * Everything that shows a reader a CI runtime to copy: the docs above, every
 * other page under docs/ and packages/cli/docs/, the shipped examples, and the
 * workflow the CLI generates, read as the CLI writes it.
 */
const CI_RUNTIME_FILES: Array<{ file: string; manifest: string; read: () => string }> = [
  ...[
    ...new Set([
      ...FLOOR_DOCS.map(d => d.file),
      ...filesUnder('docs').filter(f => f.endsWith('.md')),
      ...filesUnder('packages/cli/docs').filter(f => f.endsWith('.md')),
      ...filesUnder('packages/cli/examples').filter(f => /\.(ya?ml|md)$/.test(f)),
    ]),
  ].map(file => ({
    file,
    manifest: FLOOR_DOCS.find(d => d.file === file)?.manifest ?? 'packages/cli',
    read: () => fs.readFileSync(path.join(REPO_ROOT, file), 'utf-8'),
  })),
  { file: GENERATED_WORKFLOW, manifest: 'packages/cli', read: () => generateGitHubAction('sample-skill') },
];

describe('the docs and examples run CI on a Node.js release the manifests admit', () => {
  it('covers the use-case guides, the examples directory and the generated workflow', () => {
    expect(CI_RUNTIME_FILES.map(f => f.file)).toEqual(
      expect.arrayContaining([
        'docs/use-cases/ci-cd.md',
        'docs/use-cases/mcp-server-author.md',
        'packages/cli/examples/github-actions-shield.yml',
        GENERATED_WORKFLOW,
      ]),
    );
  });

  // A file that is known to set a runtime must be read as setting one, so a
  // spelling the reader stops matching fails here and does not pass unread.
  it.each([
    ['docs/use-cases/ci-cd.md', 10],
    ['docs/use-cases/mcp-server-author.md', 1],
    ['packages/cli/examples/github-actions-shield.yml', 1],
    [GENERATED_WORKFLOW, 1],
  ] as Array<[string, number]>)('%s sets at least %i CI runtime(s) the reader reads', (file, atLeast) => {
    const entry = CI_RUNTIME_FILES.find(f => f.file === file)!;
    expect(ciRuntimes(entry.read()).length).toBeGreaterThanOrEqual(atLeast);
  });

  // The Azure Pipelines example ran `versionSpec: '20.x'` under a floor of 22.12.
  it('docs/use-cases/ci-cd.md shows GitHub Actions, GitLab CI, Azure Pipelines and CircleCI, and each is read', () => {
    const text = fs.readFileSync(path.join(REPO_ROOT, 'docs/use-cases/ci-cd.md'), 'utf-8');
    const section = (heading: string): string => {
      const start = text.indexOf(`\n### ${heading}\n`);
      expect(start, `no "### ${heading}" section`).toBeGreaterThan(-1);
      const end = text.indexOf('\n##', start + 1);
      return text.slice(start, end === -1 ? undefined : end);
    };
    const floor = declaredFloor(readManifest('packages/cli').engines!.node!);
    for (const heading of ['GitLab CI', 'Azure Pipelines', 'CircleCI']) {
      const runtimes = ciRuntimes(section(heading));
      expect(runtimes.map(r => r.spec), `${heading} names no runtime the reader reads`).toHaveLength(1);
      expect(floatsToAtLeast(runtimes[0].spec, floor), `${heading} runs ${runtimes[0].text}`).toBe(true);
    }
    expect(ciRuntimes(text).filter(r => r.spelling.system.includes('GitHub Actions')).length).toBeGreaterThan(0);
  });

  for (const { file, manifest, read } of CI_RUNTIME_FILES) {
    it(`${file} runs CI on a Node.js release at or above the floor of ${manifest === '.' ? 'the workspace root' : manifest}`, () => {
      const floor = declaredFloor(readManifest(manifest).engines!.node!);
      expect(runtimesBelow(read(), floor)).toEqual([]);
    });

    it(`${file} sets no version in a CI config that the reader does not read`, () => {
      expect(ciConfigs(file, read()).flatMap(config => unreadVersionLines(config, file))).toEqual([]);
    });
  }

  it('every line listed as not setting Node.js is still in its file', () => {
    for (const { file, line } of NOT_NODE) {
      const text = fs.readFileSync(path.join(REPO_ROOT, file), 'utf-8');
      expect(text.split('\n').map(l => l.trim()), `${file} no longer has "${line}"`).toContain(line);
    }
  });
});

describe('the CI runtime reader', () => {
  it.each([
    ['          node-version: 22', '22'],
    ["          node-version: '22'", '22'],
    ['          node-version: "20.x"', '20.x'],
    ["{ uses: 'actions/setup-node@v4', with: { 'node-version': 20 } }", '20'],
    ["      versionSpec: '20.x'", '20.x'],
    ['      versionSpec: "22.x"', '22.x'],
    ['      versionSpec: 22.12.0', '22.12.0'],
    ['  image: node:20', '20'],
    ['  image: node:22-alpine', '22'],
    ['    container: docker.io/library/node:20.19-slim', '20.19'],
    ['      - image: cimg/node:20.19', '20.19'],
    ['      - image: circleci/node:18', '18'],
    ['FROM node:20-bookworm', '20'],
    ['    - nvm install 20', '20'],
    ['node_js: 20', '20'],
    ['  NODE_VERSION: "20"', '20'],
  ])('reads the runtime of `%s` as %s', (line, spec) => {
    expect(ciRuntimes(line).map(r => r.spec)).toEqual([spec]);
  });

  it.each([
    ['22', true],
    ['22.x', true],
    ['22.12', true],
    ['22.12.0', true],
    ['22.12.x', true],
    ['24', true],
    ['24.x', true],
    ['22.11', false],
    ['22.11.x', false],
    ['22.11.9', false],
    ['20.x', false],
    ['20', false],
    ['20.19', false],
    ['21.x', false],
    ['18', false],
  ])('a runtime of %s floats to 22.12.0 or later: %s', (spec, expected) => {
    expect(floatsToAtLeast(spec, [22, 12, 0])).toBe(expected);
  });

  it('finds the Azure Pipelines step that runs Node.js 20 under a floor of 22.12', () => {
    const azure = ['steps:', '  - task: NodeTool@0', '    inputs:', "      versionSpec: '20.x'", '  - script: npx opena2a-cli detect'].join('\n');
    expect(runtimesBelow(azure, [22, 12, 0])).toEqual(["line 4: versionSpec: '20.x"]);
    expect(runtimesBelow(azure.replace('20.x', '22.x'), [22, 12, 0])).toEqual([]);
    expect(unreadVersionLines(azure)).toEqual([]);
  });

  it.each([
    ["      versionSpec: 'lts/*'"],
    ['          node-version: ${{ matrix.node }}'],
    ['          node-version: [18, 20, 22]'],
    ['          node-version-file: .nvmrc'],
    ['  image: node:lts'],
    ['  image: node:${NODE_MAJOR}'],
    ["      version: '20.x'"],
    ['    - nvm install --lts'],
    ['node_js:'],
    ['FROM mcr.microsoft.com/devcontainers/javascript-node'],
    ['    - npm install -g node@20'],
    ['  nodejs_version: "20"'],
  ])('reports `%s` as a version it does not read', line => {
    expect(ciRuntimes(line)).toEqual([]);
    expect(unreadVersionLines(line)).toHaveLength(1);
  });

  it('reports a step that installs Node.js and names no version', () => {
    const steps = ['      - uses: actions/checkout@v4', '      - uses: actions/setup-node@v4', '      - run: npx opena2a-cli detect'].join('\n');
    expect(unreadVersionLines(steps)).toEqual(['1 step(s) install Node.js and 0 version(s) are named']);
    expect(unreadVersionLines(`${steps}\n        with:\n          node-version: 22`)).toEqual([]);
  });

  it('passes a line listed as not setting Node.js in its own file only', () => {
    expect(unreadVersionLines('version: 2.1', 'docs/use-cases/ci-cd.md')).toEqual([]);
    expect(unreadVersionLines('version: 2.1', 'docs/use-cases/developer.md')).toHaveLength(1);
  });

  it('reads the CI configs of a markdown page from its YAML blocks and not from its prose or shell blocks', () => {
    const page = ['Run `node --version`.', '', '```bash', 'echo "version: 1"', '```', '', '```yaml', 'steps:', "  versionSpec: 'lts/*'", '```', ''].join('\n');
    expect(ciConfigs('page.md', page)).toEqual(["steps:\n  versionSpec: 'lts/*'\n"]);
    expect(ciConfigs('example.yml', page)).toEqual([page]);
  });
});

// The changelog entry that announces a floor says which runtimes the CI
// examples run on. The entry for 22.12 said "the CI examples run on Node.js
// 22" and listed them while the Azure Pipelines example ran 20.x.
//
// It also says which release to stay on. The entry for 22.12 was written
// under [Unreleased] and said "stay on opena2a-cli 0.11.0, the last release
// whose `engines.node` admits them", while packages/cli/package.json was at
// 0.11.0 with the new floor and the section [0.11.0] was already written:
// 0.11.0 is the release that carries the floor, and 0.10.13 is the one to stay
// on. A version cannot be published twice, so the manifest that declares the
// floor at a version makes that version a release with the floor. Two things
// follow, and `floorEntryFaults` holds both: once the changelog has the
// section of the manifest's version, the entry is in a release's section and
// not under [Unreleased]; and the release the entry says to stay on is the
// release before the one that carries the floor, the highest dated heading
// below it.
interface ChangelogSection {
  /** The text between the brackets of the heading: `Unreleased` or a version. */
  name: string;
  /** The version of a heading that carries a date, and null for any other. */
  release: Version | null;
  lines: string[];
}

function changelogSections(text: string): ChangelogSection[] {
  const sections: ChangelogSection[] = [];
  for (const line of text.split('\n')) {
    const heading = /^## \[([^\]]+)\](.*)$/.exec(line);
    if (!heading) {
      sections[sections.length - 1]?.lines.push(line);
      continue;
    }
    const dated = /^\d+\.\d+\.\d+$/.test(heading[1]) && /^ - \d{4}-\d{2}-\d{2}$/.test(heading[2]);
    sections.push({ name: heading[1], release: dated ? parseVersion(heading[1]).v : null, lines: [] });
  }
  return sections;
}

const STAY_ON = /\bor stay on opena2a-cli (\d+\.\d+\.\d+), the last release whose `engines\.node` admits them/g;

/** Where the floor entry stands in a changelog, for a manifest at `manifestVersion` that declares the floor. */
function floorEntry(changelog: string, announced: string, manifestVersion: string) {
  const sections = changelogSections(changelog);
  const holders = sections.filter(s => s.lines.some(l => l.startsWith(announced)));
  const holder = holders[0];
  const entry = holder?.lines.find(l => l.startsWith(announced)) ?? '';
  /** The release in preparation: its version is the manifest's, so no later change can be in an earlier release. */
  const preparing = sections.find(s => s.name === manifestVersion && s.release !== null);
  return { sections, holder, entry, preparing, open: holder !== undefined && (holder.release === null || holder === preparing) };
}

/** What is wrong with where the floor entry sits and with the release it says to stay on; empty when nothing is. */
function floorEntryFaults(changelog: string, announced: string, manifestVersion: string): string[] {
  const { sections, holder, entry, preparing } = floorEntry(changelog, announced, manifestVersion);
  if (!holder) return [`no entry starts with "${announced}"`];
  const faults: string[] = [];
  const manifest = parseVersion(manifestVersion).v;
  if (holder.release === null && preparing) {
    faults.push(`the entry is under [${holder.name}] while the section [${manifestVersion}] of the manifest's version is written: the release ${manifestVersion} carries the floor`);
  }
  if (holder.release !== null && cmp(holder.release, manifest) > 0) {
    faults.push(`the entry is under [${holder.name}], a release above the manifest's version ${manifestVersion}`);
  }
  // The release that carries the floor: the one whose section holds the entry, and the manifest's while it is not cut.
  const carrier = holder.release ?? manifest;
  const named = [...entry.matchAll(STAY_ON)].map(m => m[1]);
  if (named.length !== 1) return [...faults, `the entry names ${named.length} release(s) to stay on, and one is expected`];
  const before = sections
    .flatMap(s => (s.release !== null && cmp(s.release, carrier) < 0 ? [s.release] : []))
    .sort(cmp)
    .pop();
  if (!before) return [...faults, `the changelog has no dated release below ${carrier.join('.')}`];
  if (named[0] !== before.join('.')) {
    faults.push(`the entry says to stay on ${named[0]}, and the release before ${carrier.join('.')}, which carries the floor, is ${before.join('.')}`);
  }
  return faults;
}

describe('CHANGELOG.md announces the floor the manifests declare', () => {
  const changelog = fs.readFileSync(path.join(REPO_ROOT, 'CHANGELOG.md'), 'utf-8');
  const manifest = readManifest('packages/cli');
  const floor = declaredFloor(manifest.engines!.node!);
  const announced = `- opena2a-cli requires Node.js ${floor[0]}.${floor[1]} or later`;
  const entries = changelog.split('\n').filter(l => l.startsWith(announced));
  const { open } = floorEntry(changelog, announced, manifest.version);

  it('has one entry for the floor', () => {
    expect(entries).toHaveLength(1);
  });

  it('the entry is in the section of the release that carries the floor, and names the release before it as the one to stay on', () => {
    expect(floorEntryFaults(changelog, announced, manifest.version)).toEqual([]);
  });

  it('while the entry is unreleased, under [Unreleased] or in the section of the version the manifest carries, it names every CI runtime the docs and examples show', () => {
    if (!open) return;
    const cited = new Set(
      CI_RUNTIME_FILES.flatMap(f => ciRuntimes(f.read())).map(r => r.spelling.cite(r.spec)),
    );
    expect([...cited]).toContain('node-version');
    expect([...cited].filter(c => !entries[0].includes(c))).toEqual([]);
  });
});

describe('the changelog reader of the floor entry', () => {
  const announced = '- opena2a-cli requires Node.js 22.12 or later';
  const entry = (stayOn: string) =>
    `${announced}. Upgrade Node.js, or stay on opena2a-cli ${stayOn}, the last release whose \`engines.node\` admits them.`;
  const log = (...sections: Array<[string, ...string[]]>) =>
    ['# Changelog', '', ...sections.flatMap(([heading, ...lines]) => [`## ${heading}`, '', ...lines, ''])].join('\n');
  const CUT = '[0.11.0] - 2026-12-28';
  const PRIOR = '[0.10.13] - 2026-08-05';
  const OLDER = '[0.10.12] - 2026-07-29';

  it('fails the entry as it was written: under [Unreleased], naming the manifest version, with that version\'s section written', () => {
    const was = log(['[Unreleased]', '### Changed', entry('0.11.0')], [CUT, '### Fixed', '- a fix'], [PRIOR], [OLDER]);
    expect(floorEntryFaults(was, announced, '0.11.0')).toEqual([
      "the entry is under [Unreleased] while the section [0.11.0] of the manifest's version is written: the release 0.11.0 carries the floor",
      'the entry says to stay on 0.11.0, and the release before 0.11.0, which carries the floor, is 0.10.13',
    ]);
  });

  it('fails each half on its own', () => {
    const misplaced = log(['[Unreleased]', '### Changed', entry('0.10.13')], [CUT], [PRIOR]);
    expect(floorEntryFaults(misplaced, announced, '0.11.0')).toHaveLength(1);
    expect(floorEntryFaults(misplaced, announced, '0.11.0')[0]).toMatch(/^the entry is under \[Unreleased\]/);
    const misnamed = log(['[Unreleased]'], [CUT, '### Changed', entry('0.11.0')], [PRIOR]);
    expect(floorEntryFaults(misnamed, announced, '0.11.0')).toEqual([
      'the entry says to stay on 0.11.0, and the release before 0.11.0, which carries the floor, is 0.10.13',
    ]);
    const tooOld = log(['[Unreleased]'], [CUT, '### Changed', entry('0.10.12')], [PRIOR], [OLDER]);
    expect(floorEntryFaults(tooOld, announced, '0.11.0')).toEqual([
      'the entry says to stay on 0.10.12, and the release before 0.11.0, which carries the floor, is 0.10.13',
    ]);
  });

  it('passes the entry in the section of the manifest version, and keeps passing after later releases', () => {
    const cut = log(['[Unreleased]'], [CUT, '### Changed', entry('0.10.13')], [PRIOR], [OLDER]);
    expect(floorEntryFaults(cut, announced, '0.11.0')).toEqual([]);
    const later = log(['[Unreleased]', '### Fixed', '- a fix'], ['[0.11.1] - 2027-01-15'], [CUT, '### Changed', entry('0.10.13')], [PRIOR]);
    expect(floorEntryFaults(later, announced, '0.11.1')).toEqual([]);
    expect(floorEntryFaults(later, announced, '0.12.0')).toEqual([]);
  });

  it('passes an entry under [Unreleased] while the section of the manifest version is not written, and reads the release before from the manifest', () => {
    const ahead = log(['[Unreleased]', '### Changed', entry('0.10.13')], [PRIOR], [OLDER]);
    expect(floorEntryFaults(ahead, announced, '0.11.0')).toEqual([]);
    expect(floorEntryFaults(ahead, announced, '0.10.13')).toEqual([
      "the entry is under [Unreleased] while the section [0.10.13] of the manifest's version is written: the release 0.10.13 carries the floor",
      'the entry says to stay on 0.10.13, and the release before 0.10.13, which carries the floor, is 0.10.12',
    ]);
  });

  it('fails an entry that names no release, two releases, or sits in a release above the manifest version', () => {
    const none = log(['[Unreleased]'], [CUT, '### Changed', `${announced}. Upgrade Node.js.`], [PRIOR]);
    expect(floorEntryFaults(none, announced, '0.11.0')).toEqual(['the entry names 0 release(s) to stay on, and one is expected']);
    const two = log(['[Unreleased]'], [CUT, '### Changed', `${entry('0.10.13')} Before that, upgrade, or stay on opena2a-cli 0.10.12, the last release whose \`engines.node\` admits them.`], [PRIOR]);
    expect(floorEntryFaults(two, announced, '0.11.0')).toEqual(['the entry names 2 release(s) to stay on, and one is expected']);
    const above = log(['[Unreleased]'], [CUT, '### Changed', entry('0.10.13')], [PRIOR]);
    expect(floorEntryFaults(above, announced, '0.10.13')[0]).toBe("the entry is under [0.11.0], a release above the manifest's version 0.10.13");
    expect(floorEntryFaults(log(['[Unreleased]'], [CUT]), announced, '0.11.0')).toEqual([`no entry starts with "${announced}"`]);
    const first = log(['[Unreleased]'], [CUT, '### Changed', entry('0.10.13')]);
    expect(floorEntryFaults(first, announced, '0.11.0')).toEqual(['the changelog has no dated release below 0.11.0']);
  });

  it('counts the entry as unreleased under [Unreleased] and in the section of the manifest version, and as released below it', () => {
    const cut = log(['[Unreleased]'], [CUT, '### Changed', entry('0.10.13')], [PRIOR]);
    expect(floorEntry(cut, announced, '0.11.0').open).toBe(true);
    expect(floorEntry(cut, announced, '0.11.1').open).toBe(false);
    const ahead = log(['[Unreleased]', '### Changed', entry('0.10.13')], [CUT], [PRIOR]);
    expect(floorEntry(ahead, announced, '0.11.0').open).toBe(true);
    expect(floorEntry(log(['[Unreleased]'], [CUT]), announced, '0.11.0').open).toBe(false);
  });

  it('reads a heading with a date as a release and any other as none', () => {
    const sections = changelogSections(log(['[Unreleased]', '- a'], [CUT, '- b', '- c'], ['[0.9.0]', '### Added', '- d', '- e']));
    expect(sections.map(s => [s.name, s.release, s.lines.filter(l => l !== '').length])).toEqual([
      ['Unreleased', null, 1],
      ['0.11.0', [0, 11, 0], 2],
      ['0.9.0', null, 3],
    ]);
  });
});

describe('the range reader', () => {
  it.each([
    ['>=20.19.0', [20, 19, 0], true],
    ['>= 20.19.0', [20, 19, 0], true],
    ['>= 20.19.0', [18, 0, 0], false],
    ['>=20', [20, 19, 0], true],
    ['>=20', [18, 0, 0], false],
    ['^18.17.0 || >=20.5.0', [20, 19, 0], true],
    ['^18.17.0 || >=20.5.0', [18, 0, 0], false],
    ['^18.17.0 || >=20.5.0', [18, 17, 0], false],
    ['^18.17.0 || ^20 || >=21', [20, 19, 0], true],
    ['^18.17.0 || ^20 || >=22', [20, 19, 0], false],
    ['^14.21.3 || >=16', [18, 0, 0], true],
    ['>=16 <22', [20, 19, 0], false],
    ['^20.19.0 || >=22.12.0', [22, 12, 0], true],
    ['^20.19.0 || >=22.12.0', [20, 19, 0], false],
    ['^20.19.0 || >=22.12.0', [22, 0, 0], false],
    ['^20.19.0 || ^22.13.0 || >=24', [22, 12, 0], false],
    ['>=20.19.0', [22, 12, 0], true],
  ] as Array<[string, Version, boolean]>)('%s admits every version from %j: %s', (range, floor, expected) => {
    expect(admitsEverythingFrom(floor, range)).toBe(expected);
  });

  it.each([
    ['^20.19.0 || ^22.13.0 || >=24', '^20.19.0 || ^22.13.0 || >=24.0.0', true],
    ['^20.19.0 || ^22.13.0 || >=24', '^20.19.0 || >=22.12.0', true],
    ['^20.19.0 || ^22.13.0 || >=24', '^20.0.0 || ^22.0.0 || >=24.0.0', true],
    ['^20.19.0 || ^22.13.0 || >=24', '18 || 20 || >=22', true],
    ['^20.19.0 || ^22.13.0 || >=24', '>=20.19.0', true],
    ['^20.19.0 || ^22.13.0 || >=24', '^20.19.0 || ^22.14.0 || >=24', false],
    ['^20.19.0 || ^22.13.0 || >=24', '^20.19.0 || >=24', false],
    ['>=20.19.0', '^20.19.0 || >=22.12.0', false],
    ['^22.13.0 || >=24', '^20.19.0 || ^22.13.0 || >=24', true],
    ['^22.13.0 || >=24', '^20.0.0 || ^22.0.0 || >=24.0.0', true],
    ['^22.13.0 || >=24', '>=22.12.0', true],
    ['^20.19.0 || ^22.13.0 || >=24', '>=22.12.0', false],
    ['>=22.12.0', '^20.19.0 || >=22.12.0', true],
    ['^20.19.0', '>=20.19.0 <21', true],
    ['^20.19.0', '>=20.19.0 <20.20', false],
  ])('every version of %s lies in %s: %s', (inner, range, expected) => {
    expect(admitsEveryVersionOf(inner, range)).toBe(expected);
  });

  it('refuses a form it does not read instead of passing it', () => {
    expect(() => admitsEverythingFrom([20, 19, 0], '20.x')).toThrow(/unsupported/);
    expect(() => admitsEverythingFrom([20, 19, 0], '18.0.0 - 22.0.0')).toThrow(/unsupported/);
  });
});
