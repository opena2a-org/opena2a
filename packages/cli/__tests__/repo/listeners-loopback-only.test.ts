/**
 * Every network listener the workspace source starts, and every container
 * port it publishes, is on loopback only.
 *
 * A security tool that opens a port on every interface exposes the person
 * who runs it on a shared network. This file reads the non-test source of
 * every workspace package (packages/<name>/src), finds each place that
 * starts a listener or publishes a container port, and fails when the bind
 * host of one is not stated in the source or is not loopback (127.0.0.1, ::1
 * or localhost). A listen call with no host binds every interface in Node.js,
 * so it is a fault.
 *
 * What the finder reads as a place:
 *   - a `.listen(...)` call (net, http, https, or a framework built on them);
 *   - a `.bind(...)` call in a file that loads dgram;
 *   - `Bun.serve(...)`, `Deno.serve(...)`, or a call of an imported `serve`;
 *   - `new WebSocketServer({ port })` or `new <ws>.Server({ port })`;
 *   - in a file that runs docker, podman or nerdctl: each `-p` / `--publish`
 *     argument, `-P` / `--publish-all`, the host network, and each string
 *     shaped like a port mapping;
 *   - a command line in one string that runs a container with those flags;
 *   - each mapping in a `ports: [...]` list of strings, in any file.
 *
 * The places the source has today are written down in KNOWN_PLACES, and the
 * run prints every place it checked.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import ts from 'typescript';
import { DockerAdapter } from '../../src/adapters/docker.js';
import { ADAPTER_REGISTRY } from '../../src/adapters/registry.js';
import type { AdapterConfig } from '../../src/adapters/types.js';

// The adapter's spawn is replaced, so no container is started: the test reads
// the argument list docker would have been given.
vi.mock('node:child_process', () => ({
  spawn: vi.fn(() => {
    const stream = { on: vi.fn() };
    return {
      stdout: stream,
      stderr: stream,
      on: vi.fn((event: string, handler: (code: number) => void) => {
        if (event === 'close') setTimeout(() => handler(0), 0);
      }),
    };
  }),
}));

const REPO_ROOT = path.resolve(__dirname, '..', '..', '..', '..');
const PACKAGES_DIR = path.join(REPO_ROOT, 'packages');

type Kind = 'listener' | 'published port';

interface Place {
  /** Path from the repository root, with forward slashes. */
  file: string;
  line: number;
  kind: Kind;
  /** The source of the place, on one line. */
  code: string;
  /** The bind host the source states; null when it states none the finder can read. */
  host: string | null;
  /** Why the place is not on loopback; null when it is. */
  fault: string | null;
  /** A port mapping built when the program runs, so its host is not in the source. */
  builtAtRunTime: boolean;
}

/**
 * The places the source has. The finder must still find each of them: a
 * finder that went blind would pass with nothing to check.
 */
const KNOWN_PLACES: { file: string; kind: Kind; code: string; what: string }[] = [
  {
    file: 'packages/cli/src/adapters/docker.ts',
    kind: 'published port',
    code: "dockerArgs.push('-p', withHostAddress(mapping))",
    what: 'the -p arguments of the docker run that `opena2a train` starts',
  },
  {
    file: 'packages/cli/src/adapters/docker.ts',
    kind: 'published port',
    code: "'127.0.0.1:3000:3000'",
    what: 'the mapping a docker adapter without a ports list falls back to',
  },
  {
    file: 'packages/cli/src/adapters/registry.ts',
    kind: 'published port',
    code: "'127.0.0.1:9000:9000'",
    what: "the lab's dashboard port, in the train adapter's ports list",
  },
  {
    file: 'packages/cli/src/adapters/registry.ts',
    kind: 'published port',
    code: "'127.0.0.1:7001-7023:7001-7023'",
    what: "the lab's agent ports, in the train adapter's ports list",
  },
];

/**
 * Files whose published port is built at run time, so the source alone does
 * not show the host address. Each needs a test below that runs the code and
 * reads what it publishes; the value says which.
 */
const PROVEN_BY_RUNNING: Record<string, string> = {
  'packages/cli/src/adapters/docker.ts':
    'the docker adapter, run with every docker entry of the adapter registry and with mappings that state no address',
};

/**
 * Listeners and published ports that are meant to be reached from another
 * machine, by file, with the reason. A person decides each entry. There are
 * none.
 */
const REACHED_FROM_ANOTHER_MACHINE_BY_DESIGN: Record<string, string> = {};

const LOOPBACK_HOSTS = new Set(['127.0.0.1', '::1', 'localhost']);

function isLoopback(host: string): boolean {
  return LOOPBACK_HOSTS.has(host.trim().toLowerCase().replace(/^\[(.*)\]$/, '$1'));
}

/** The host address in front of a port mapping ('127.0.0.1:8080:80'), or null when it has none. */
function mappingHost(mapping: string): string | null {
  const bare = mapping.trim().replace(/\/[a-z]+$/i, '');
  const bracketed = /^\[([^\]]*)\]:/.exec(bare);
  if (bracketed) return bracketed[1] === '' ? null : bracketed[1];
  const parts = bare.split(':');
  if (parts.length < 3) return null;
  const host = parts.slice(0, -2).join(':');
  return host === '' ? null : host;
}

function mappingFault(mapping: string): { host: string | null; fault: string | null } {
  const host = mappingHost(mapping);
  if (host === null) return { host, fault: 'the mapping states no host address: the port is published on every interface' };
  if (!isLoopback(host)) return { host, fault: `the host address ${host} is not loopback` };
  return { host, fault: null };
}

const CONTAINER_CLI = /^(?:docker|podman|nerdctl)(?:-compose)?$/;
/** A command line, in one string, that starts a container. */
const CONTAINER_COMMAND_LINE = /\b(?:docker|podman|nerdctl)(?:-compose)?\b[^\n;|&]*\s(?:run|create|up)\b/;
/** The shape of a port mapping with at least a host port and a container port. */
const MAPPING_SHAPE = /^(?:(?:\[[0-9a-f:.]+\]|[\w.]*):)?(?:\d+(?:-\d+)?)?:\d+(?:-\d+)?(?:\/[a-z]+)?$/i;
/** What a string in a `ports` list may look like and still be a mapping ('80' is one). */
const PORTS_ENTRY_SHAPE = /^[\w.[\]:-]*\d(?:\/[a-z]+)?$/i;
const LOADS_DGRAM = /(?:from\s+|require\(\s*|import\(\s*)['"](?:node:)?dgram['"]/;
const IMPORTS_SERVE = /import\s*(?:type\s*)?\{[^}]*\bserve\b[^}]*\}\s*from/;

function unwrap(node: ts.Expression): ts.Expression {
  let current = node;
  while (
    ts.isParenthesizedExpression(current) ||
    ts.isAsExpression(current) ||
    ts.isSatisfiesExpression(current) ||
    ts.isNonNullExpression(current)
  ) {
    current = current.expression;
  }
  return current;
}

function isStringNode(node: ts.Node): node is ts.StringLiteral | ts.NoSubstitutionTemplateLiteral {
  return ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node);
}

/**
 * The finder: every listener and published port in one source text.
 * `file` only labels the places; nothing is read from disk.
 */
function findPlaces(file: string, text: string): Place[] {
  const scriptKind = /\.(?:tsx|jsx)$/.test(file) ? ts.ScriptKind.TSX : /\.[cm]?js$/.test(file) ? ts.ScriptKind.JS : ts.ScriptKind.TS;
  const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, scriptKind);
  const places: Place[] = [];

  // `const NAME = <expression>` declarations, so a host held in a constant of
  // the same file is read. A name declared twice is not read at all.
  const constants = new Map<string, ts.Expression | null>();
  const collect = (node: ts.Node): void => {
    if (
      ts.isVariableDeclaration(node) &&
      ts.isIdentifier(node.name) &&
      node.initializer !== undefined &&
      ts.isVariableDeclarationList(node.parent) &&
      (node.parent.flags & ts.NodeFlags.Const) !== 0
    ) {
      constants.set(node.name.text, constants.has(node.name.text) ? null : node.initializer);
    }
    ts.forEachChild(node, collect);
  };
  collect(sf);

  const resolve = (node: ts.Expression, depth = 0): ts.Expression => {
    const inner = unwrap(node);
    if (ts.isIdentifier(inner) && depth < 5) {
      const initializer = constants.get(inner.text);
      if (initializer) return resolve(initializer, depth + 1);
    }
    return inner;
  };
  const stringOf = (node: ts.Expression): string | undefined => {
    const resolved = resolve(node);
    return isStringNode(resolved) ? resolved.text : undefined;
  };
  const objectOf = (node: ts.Expression): ts.ObjectLiteralExpression | undefined => {
    const resolved = resolve(node);
    return ts.isObjectLiteralExpression(resolved) ? resolved : undefined;
  };
  const property = (object: ts.ObjectLiteralExpression, names: string[]): ts.Expression | undefined => {
    for (const member of object.properties) {
      if (member.name === undefined) continue;
      const name = ts.isIdentifier(member.name) || isStringNode(member.name) ? member.name.text : undefined;
      if (name === undefined || !names.includes(name)) continue;
      if (ts.isPropertyAssignment(member)) return member.initializer;
      if (ts.isShorthandPropertyAssignment(member)) return member.name;
    }
    return undefined;
  };

  const add = (node: ts.Node, kind: Kind, host: string | null, fault: string | null, builtAtRunTime = false): void => {
    places.push({
      file,
      line: sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1,
      kind,
      code: node.getText(sf).replace(/\s+/g, ' ').slice(0, 160),
      host,
      fault,
      builtAtRunTime,
    });
  };

  const NO_HOST = 'no host is given: Node.js binds every interface';
  const UNREAD_HOST = 'the host is not a string stated in this file';

  const addListenerWithHost = (node: ts.Node, hostNode: ts.Expression): void => {
    const host = stringOf(hostNode);
    if (host === undefined) add(node, 'listener', null, UNREAD_HOST);
    else add(node, 'listener', host, isLoopback(host) ? null : `the host ${host} is not loopback`);
  };

  /** A listener whose arguments are (port, host, ...), (options) or (socket path). */
  const addListener = (node: ts.Node, args: readonly ts.Expression[], hostKeys: string[]): void => {
    const first = args[0];
    const options = first === undefined ? undefined : objectOf(first);
    if (options !== undefined) {
      const hostNode = property(options, hostKeys);
      if (hostNode !== undefined) return addListenerWithHost(node, hostNode);
      if (property(options, ['path']) !== undefined && property(options, ['port']) === undefined) {
        return add(node, 'listener', 'a local socket path', null);
      }
      return add(node, 'listener', null, NO_HOST);
    }
    const firstString = first === undefined ? undefined : stringOf(first);
    if (firstString !== undefined && !/^\d+$/.test(firstString)) return add(node, 'listener', 'a local socket path', null);
    const second = args[1] === undefined ? undefined : resolve(args[1]);
    if (
      second === undefined ||
      ts.isArrowFunction(second) ||
      ts.isFunctionExpression(second) ||
      ts.isNumericLiteral(second)
    ) {
      return add(node, 'listener', null, NO_HOST);
    }
    return addListenerWithHost(node, second);
  };

  /** A listener configured by one options object, wherever it is in the arguments. */
  const addOptionsListener = (node: ts.Node, args: readonly ts.Expression[], hostKeys: string[]): void => {
    const options = args.map(arg => objectOf(arg)).find(found => found !== undefined);
    const hostNode = options === undefined ? undefined : property(options, hostKeys);
    if (hostNode === undefined) add(node, 'listener', null, NO_HOST);
    else addListenerWithHost(node, hostNode);
  };

  const addMapping = (node: ts.Node, mapping: string): void => {
    const { host, fault } = mappingFault(mapping);
    add(node, 'published port', host, fault);
  };
  const EVERY_PORT = 'every exposed port is published on every interface';
  const HOST_NETWORK = 'the container shares the host network: its ports are open on every interface';
  const RUN_TIME = 'the mapping is built at run time: no host address can be read from the source';

  const loadsDgram = LOADS_DGRAM.test(text);
  const importsServe = IMPORTS_SERVE.test(text);
  let startsContainer = false;
  const findContainerStart = (node: ts.Node): void => {
    if ((ts.isCallExpression(node) || ts.isNewExpression(node)) && node.arguments?.[0] !== undefined) {
      const command = stringOf(node.arguments[0]);
      if (command !== undefined && CONTAINER_CLI.test(command.trim())) startsContainer = true;
    }
    ts.forEachChild(node, findContainerStart);
  };
  findContainerStart(sf);

  /** String nodes already read as the mapping that follows a publish flag. */
  const readAsMapping = new Set<ts.Node>();
  const siblingsOf = (node: ts.Node): readonly ts.Expression[] | undefined => {
    const parent = node.parent;
    if (ts.isArrayLiteralExpression(parent)) return parent.elements;
    if (ts.isCallExpression(parent) || ts.isNewExpression(parent)) return parent.arguments;
    return undefined;
  };

  /** One argument of a container command, in a file that runs one. */
  const readContainerArgument = (node: ts.StringLiteral | ts.NoSubstitutionTemplateLiteral): void => {
    const value = node.text;
    const siblings = siblingsOf(node);
    const next = siblings === undefined ? undefined : siblings[siblings.indexOf(node) + 1];
    if (value === '-p' || value === '--publish') {
      if (siblings === undefined) return;
      const mapping = next === undefined ? undefined : stringOf(next);
      if (next !== undefined && isStringNode(unwrap(next))) readAsMapping.add(unwrap(next));
      if (mapping === undefined) add(node.parent, 'published port', null, RUN_TIME, true);
      else addMapping(node.parent, mapping);
      return;
    }
    const joined = /^(?:-p=?|--publish=)(.+)$/.exec(value);
    if (joined) return addMapping(node, joined[1]);
    if (value === '-P' || value === '--publish-all') return add(node, 'published port', null, EVERY_PORT);
    if (/^--net(?:work)?=host$/.test(value)) return add(node, 'published port', null, HOST_NETWORK);
    if ((value === '--network' || value === '--net') && next !== undefined && stringOf(next) === 'host') {
      return add(node.parent, 'published port', null, HOST_NETWORK);
    }
    if (MAPPING_SHAPE.test(value) && !readAsMapping.has(node)) addMapping(node, value);
  };

  /** A whole container command line held in one string. */
  const readCommandLine = (node: ts.Node, line: string): void => {
    if (!CONTAINER_COMMAND_LINE.test(line)) return;
    for (const match of line.matchAll(/(?:^|\s)(?:-p|--publish)(?:=|\s+)([^\s'"`]+)/g)) {
      if (match[1].includes('${')) add(node, 'published port', null, RUN_TIME, true);
      else addMapping(node, match[1]);
    }
    if (/(?:^|\s)(?:-P|--publish-all)(?=\s|$)/.test(line)) add(node, 'published port', null, EVERY_PORT);
    if (/(?:^|\s)--net(?:work)?(?:=|\s+)host\b/.test(line)) add(node, 'published port', null, HOST_NETWORK);
  };

  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node)) {
      const callee = node.expression;
      const method = ts.isPropertyAccessExpression(callee)
        ? callee.name.text
        : ts.isElementAccessExpression(callee) && isStringNode(callee.argumentExpression)
          ? callee.argumentExpression.text
          : undefined;
      if (method === 'listen') addListener(node, node.arguments, ['host', 'hostname']);
      else if (method === 'bind' && loadsDgram) addListener(node, node.arguments, ['address']);
      else if (method === 'serve' && /^(?:Bun|Deno)\.serve$/.test(callee.getText(sf))) {
        addOptionsListener(node, node.arguments, ['hostname', 'host']);
      } else if (ts.isIdentifier(callee) && callee.text === 'serve' && importsServe) {
        addOptionsListener(node, node.arguments, ['hostname', 'host']);
      }
    } else if (ts.isNewExpression(node) && /(?:^|\.)(?:WebSocketServer|Server)$/.test(node.expression.getText(sf))) {
      const options = (node.arguments ?? []).map(arg => objectOf(arg)).find(found => found !== undefined);
      if (options !== undefined && property(options, ['port']) !== undefined) {
        addOptionsListener(node, node.arguments ?? [], ['host']);
      }
    } else if (
      ts.isPropertyAssignment(node) &&
      (ts.isIdentifier(node.name) || isStringNode(node.name)) &&
      node.name.text === 'ports' &&
      ts.isArrayLiteralExpression(unwrap(node.initializer))
    ) {
      for (const element of (unwrap(node.initializer) as ts.ArrayLiteralExpression).elements) {
        const entry = unwrap(element);
        if (isStringNode(entry) && PORTS_ENTRY_SHAPE.test(entry.text)) {
          readAsMapping.add(entry);
          addMapping(entry, entry.text);
        }
      }
    }

    const inExpression = !ts.isLiteralTypeNode(node.parent ?? sf) && !ts.isImportDeclaration(node.parent ?? sf);
    if (isStringNode(node) && inExpression) {
      if (/\s/.test(node.text.trim())) readCommandLine(node, node.text);
      else if (startsContainer) readContainerArgument(node);
    } else if (ts.isTemplateExpression(node)) {
      readCommandLine(node, node.getText(sf));
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);

  return places;
}

const SOURCE_FILE = /\.(?:ts|tsx|mts|cts|js|jsx|mjs|cjs)$/;
const NOT_SOURCE = /\.(?:test|spec)\.[a-z]+$|\.d\.[cm]?ts$/;
const NOT_SOURCE_DIR = /^(?:node_modules|__tests__|__mocks__|__fixtures.*|fixtures|test-fixtures)$/;

/** Every non-test source file under packages/<name>/src, from the repository root. */
function sourceFiles(): string[] {
  const walk = (dir: string): string[] =>
    fs.readdirSync(dir, { withFileTypes: true }).flatMap(entry => {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) return NOT_SOURCE_DIR.test(entry.name) ? [] : walk(full);
      return entry.isFile() && SOURCE_FILE.test(entry.name) && !NOT_SOURCE.test(entry.name) ? [full] : [];
    });
  return fs
    .readdirSync(PACKAGES_DIR, { withFileTypes: true })
    .filter(entry => entry.isDirectory() && fs.existsSync(path.join(PACKAGES_DIR, entry.name, 'src')))
    .flatMap(entry => walk(path.join(PACKAGES_DIR, entry.name, 'src')))
    .map(full => path.relative(REPO_ROOT, full).split(path.sep).join('/'))
    .sort();
}

function placesOfTheSource(): { files: string[]; places: Place[] } {
  const files = sourceFiles();
  const places = files.flatMap(file => findPlaces(file, fs.readFileSync(path.join(REPO_ROOT, file), 'utf-8')));
  return { files, places };
}

function describePlace(place: Place): string {
  const host = place.builtAtRunTime ? 'built at run time' : (place.host ?? 'none');
  const proof = place.builtAtRunTime ? PROVEN_BY_RUNNING[place.file] : undefined;
  const verdict =
    place.fault === null ? 'loopback' : proof !== undefined ? `loopback, proven by running ${proof}` : `FAULT: ${place.fault}`;
  return `${place.file}:${place.line}  ${place.kind}  host: ${host}  ${verdict}\n      ${place.code}`;
}

/** A fault is a place that is not on loopback, a run-time mapping proven by running aside. */
function faultsOf(places: Place[]): Place[] {
  return places.filter(
    place =>
      place.fault !== null &&
      !(place.builtAtRunTime && place.file in PROVEN_BY_RUNNING) &&
      !(place.file in REACHED_FROM_ANOTHER_MACHINE_BY_DESIGN),
  );
}

// A sample the finder must fault: one listen call with no host and one
// published port with no loopback address. It is never run.
const FAULTY_SAMPLE = [
  'const server = createServer(handler);',
  'server.listen(8080);',
  "spawn('docker', ['run', '--rm', '-p', '8080:80', 'example/image']);",
  '',
].join('\n');

describe('listeners and published container ports are on loopback only', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('the finder reports a listen call with no host and a published port with no loopback address', () => {
    const places = findPlaces('sample.ts', FAULTY_SAMPLE);

    expect(places.map(place => [place.kind, place.line, place.host])).toEqual([
      ['listener', 2, null],
      ['published port', 3, null],
    ]);
    expect(places[0].fault).toBe('no host is given: Node.js binds every interface');
    expect(places[1].fault).toBe('the mapping states no host address: the port is published on every interface');
    expect(faultsOf(places)).toHaveLength(2);
  });

  it.each([
    ['a listen call with a callback and no host', 'server.listen(3000, () => ready());', 'listener'],
    ['a listen call with no argument', 'app.listen();', 'listener'],
    ['a listen call on every interface', "server.listen(3000, '0.0.0.0');", 'listener'],
    ['a listen call on the IPv6 wildcard', "server.listen({ port: 3000, host: '::' });", 'listener'],
    ['a listen call with options and no host', 'server.listen({ port: 3000 });', 'listener'],
    ['a listen call whose host the file does not state', 'server.listen(3000, options.host);', 'listener'],
    ['a UDP socket bound with no address', "import dgram from 'node:dgram';\ndgram.createSocket('udp4').bind(5353);", 'listener'],
    ['a WebSocket server with no host', 'new WebSocketServer({ port: 8080 });', 'listener'],
    ['a framework serve call with no hostname', 'Bun.serve({ port: 3000, fetch });', 'listener'],
    ['a mapping on every interface', "execFile('docker', ['run', '-p', '0.0.0.0:8080:80', 'image']);", 'published port'],
    ['a mapping on another address', "spawn('podman', ['run', '--publish', '192.0.2.10:8080:80', 'image']);", 'published port'],
    ['a flag and mapping in one argument', "spawn('docker', ['run', '--publish=8080:80', 'image']);", 'published port'],
    ['every exposed port published', "spawn('docker', ['run', '-P', 'image']);", 'published port'],
    ['the host network', "spawn('docker', ['run', '--network', 'host', 'image']);", 'published port'],
    ['a command line in one string', "execSync('docker run -d -p 8080:80 image');", 'published port'],
    ['a ports list with no address', "const lab = { method: 'docker', ports: ['9000:9000'] };", 'published port'],
    ['a ports list on every interface', "const lab = { ports: ['0.0.0.0:9000:9000'] };", 'published port'],
  ])('the finder faults %s', (_name, source, kind) => {
    const places = findPlaces('sample.ts', source);

    expect(places.map(place => place.kind)).toEqual([kind]);
    expect(places[0].fault).not.toBeNull();
    expect(faultsOf(places)).toHaveLength(1);
  });

  it.each([
    ['a listen call on 127.0.0.1', "server.listen(3000, '127.0.0.1', () => ready());", '127.0.0.1'],
    ['a listen call on ::1', "server.listen({ port: 0, host: '::1' });", '::1'],
    ['a listen call on localhost', "server.listen(port, 'localhost');", 'localhost'],
    ['a host held in a constant of the file', "const HOST = '127.0.0.1';\nserver.listen(port, HOST);", '127.0.0.1'],
    ['a listen call on a socket path', "server.listen('/tmp/opena2a.sock');", 'a local socket path'],
    ['a mapping on 127.0.0.1', "spawn('docker', ['run', '-p', '127.0.0.1:8080:80', 'image']);", '127.0.0.1'],
    ['a mapping on ::1', "spawn('docker', ['run', '-p', '[::1]:8080:80/tcp', 'image']);", '::1'],
    ['a ports list on 127.0.0.1', "const lab = { ports: ['127.0.0.1:7001-7023:7001-7023'] };", '127.0.0.1'],
  ])('the finder passes %s', (_name, source, host) => {
    const places = findPlaces('sample.ts', source);

    expect(places.map(place => place.host)).toEqual([host]);
    expect(places[0].fault).toBeNull();
  });

  it('the finder does not take another tool\'s -p, or text about docker, for a published port', () => {
    const source = [
      "if (arg === '--package' || arg === '-p') return next;",
      "const VALUE_OPTIONS = new Set(['-p', '--python']);",
      "console.error('Start it with: docker compose up');",
      "type Method = 'spawn' | 'docker';",
      '',
    ].join('\n');

    expect(findPlaces('sample.ts', source)).toEqual([]);
  });

  it('a mapping built at run time is a fault until a test that runs the code is named for its file', () => {
    const source = "spawn('docker', ['run', '-p', mappingFor(port), 'image']);";

    const unnamed = findPlaces('packages/example/src/run.ts', source);
    expect(unnamed.map(place => place.builtAtRunTime)).toEqual([true]);
    expect(faultsOf(unnamed)).toHaveLength(1);

    const named = findPlaces(Object.keys(PROVEN_BY_RUNNING)[0], source);
    expect(faultsOf(named)).toEqual([]);
  });

  it('finds the places the source is known to have', () => {
    const { files, places } = placesOfTheSource();

    expect(files.length).toBeGreaterThan(0);
    expect(files).toContain('packages/cli/src/adapters/docker.ts');
    for (const known of KNOWN_PLACES) {
      const found = places.filter(
        place => place.file === known.file && place.kind === known.kind && place.code === known.code,
      );
      expect(found, `${known.what} (${known.file}: ${known.code}) is no longer found`).toHaveLength(1);
    }
  });

  it('every listener and published port in packages/*/src states a loopback host', () => {
    const { files, places } = placesOfTheSource();

    console.log(
      `listeners and published ports found in ${files.length} source files under packages/*/src:\n` +
        (places.length === 0 ? '  (none)' : places.map(place => `  ${describePlace(place)}`).join('\n')),
    );

    const faults = faultsOf(places);
    expect(
      faults.map(describePlace),
      'a listener or a published container port is not on loopback. Bind it to 127.0.0.1 (or ::1, or ' +
        'localhost) and state the host in the call. If it is meant to be reached from another machine, ' +
        'a person lists its file in REACHED_FROM_ANOTHER_MACHINE_BY_DESIGN with the reason.',
    ).toEqual([]);
  });

  it('names a run-time proof only for a file that builds a mapping at run time, and an exception only for a fault', () => {
    const { places } = placesOfTheSource();

    const builtAtRunTime = [...new Set(places.filter(place => place.builtAtRunTime).map(place => place.file))].sort();
    expect(Object.keys(PROVEN_BY_RUNNING).sort()).toEqual(builtAtRunTime);

    const faulty = new Set(places.filter(place => place.fault !== null && !place.builtAtRunTime).map(place => place.file));
    const stale = Object.keys(REACHED_FROM_ANOTHER_MACHINE_BY_DESIGN).filter(file => !faulty.has(file));
    expect(stale, 'listed as reached from another machine, but no longer has such a place').toEqual([]);
  });

  /** The values the docker adapter passes after each -p, and the whole argument list. */
  async function dockerArgsFor(config: AdapterConfig): Promise<{ published: string[]; args: string[] }> {
    const { spawn } = await import('node:child_process');
    vi.mocked(spawn).mockClear();

    await new DockerAdapter(config).run({ args: [], quiet: true });

    expect(spawn).toHaveBeenCalledTimes(1);
    const [command, args] = vi.mocked(spawn).mock.calls[0] as unknown as [string, string[]];
    expect(command).toBe('docker');
    return { published: args.filter((_, i) => args[i - 1] === '-p'), args };
  }

  function expectLoopbackOnly(name: string, published: string[], args: string[]): void {
    expect(published.length, `${name} publishes no port`).toBeGreaterThan(0);
    for (const mapping of published) {
      expect(mappingFault(mapping).fault, `${name} publishes ${mapping}`).toBeNull();
    }
    for (const arg of args) {
      expect(arg, `${name} passes ${arg}`).not.toMatch(/^(?:-P|--publish-all|--publish(?:=.*)?|--net(?:work)?(?:=.*)?)$/);
    }
  }

  it('the docker adapter, run, publishes on loopback for every docker entry of the adapter registry', async () => {
    const dockerEntries = Object.entries(ADAPTER_REGISTRY).filter(([, config]) => config.method === 'docker');
    expect(dockerEntries.map(([name]) => name)).toContain('train');

    const lines: string[] = [];
    for (const [name, config] of dockerEntries) {
      const { published, args } = await dockerArgsFor(config);
      expectLoopbackOnly(name, published, args);
      lines.push(`  ${name}: docker ${args.join(' ')}`);
    }
    console.log(`docker commands the adapter registry starts:\n${lines.join('\n')}`);
  });

  it('the docker adapter, run, publishes a mapping that states no address on loopback', async () => {
    const base: AdapterConfig = { name: 'sample', method: 'docker', image: 'example/image', description: 'sample' };

    const fallback = await dockerArgsFor(base);
    expectLoopbackOnly('an adapter with no ports list', fallback.published, fallback.args);

    const ports = ['8080:80', '80', ':8080:80', '53:53/udp', '7001-7023:7001-7023'];
    const { published, args } = await dockerArgsFor({ ...base, ports });
    expect(published).toHaveLength(ports.length);
    expectLoopbackOnly('an adapter whose mappings state no address', published, args);
  });
});
