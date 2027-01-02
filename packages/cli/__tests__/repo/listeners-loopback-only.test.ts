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
 *   - a call of anything named `listen` (net, http, https, or a framework
 *     built on them), and `listen` taken as a value to be called elsewhere;
 *   - a call of anything named `serve`, however it was come by: imported,
 *     required, taken by dynamic import, or called on an object;
 *   - a `.bind(...)` call in a file that uses dgram;
 *   - `new WebSocketServer(...)` that is not attached to a server, and
 *     `new <any>.Server(...)` given a port;
 *   - each `-p` / `--publish` argument with a mapping after it, `--publish=`,
 *     `--publish-all` and the host network, in any file;
 *   - in a file that names docker, podman or nerdctl: every `-p`, `-P`,
 *     `--network`, and each string or template shaped like a port mapping;
 *   - in such a file, every string with a space in it is read word by word as
 *     a command line or a piece of one, with its quotes taken off;
 *   - a publish flag is read the same way in an argument and in a word of a
 *     command line: `-p X`, `-pX`, `-p=X`, `--publish X`, `--publish=X`, `-P`,
 *     `--publish-all`, and short flags in one argument (`-dp X`, `-itP`);
 *   - each entry of a `ports: [...]` list, in any file;
 *   - a port binding of the Docker API (`HostPort`, `PublishAllPorts`,
 *     `NetworkMode`).
 *
 * An options object states a host only under the one key that kind of call
 * reads (HOST_KEY): Node.js does not read `hostname` in `listen({...})`, so a
 * host given under it is no host.
 *
 * A host counts as stated when it is a string at the place, or a `const`
 * string that the name stands for in the scope of the place. Anything else
 * (a parameter, a `let`, an import, options held elsewhere) is a fault: the
 * finder reports what it cannot read, it does not pass over it.
 *
 * What it cannot see: a listener started by a program the source spawns
 * (`npx serve`, `python -m http.server`), ports published by a compose file,
 * and container arguments built in a file that names no container program
 * and passed to one that does.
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
    file: 'packages/cli/src/adapters/docker.ts',
    kind: 'published port',
    code: '`127.0.0.1::${mapping}`',
    what: 'the loopback address the docker adapter puts in front of a lone container port',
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
 * Published ports built at run time, so the source alone does not show the
 * host address. Each is named by its file and its exact code, and is forgiven
 * only while that code is in the file once: another run-time mapping in the
 * same file is a fault. Each needs a test below that runs the code and reads
 * what it publishes; `proof` says which.
 */
const PROVEN_BY_RUNNING: { file: string; code: string; proof: string }[] = [
  {
    file: 'packages/cli/src/adapters/docker.ts',
    code: "dockerArgs.push('-p', withHostAddress(mapping))",
    proof:
      'the docker adapter, run with every docker entry of the adapter registry and with mappings that state no address',
  },
];

/**
 * Listeners and published ports that are meant to be reached from another
 * machine: the file, the exact code of the place, and the reason. A person
 * decides each entry, and an entry forgives that one place, not its file.
 * There are none.
 */
const REACHED_FROM_ANOTHER_MACHINE_BY_DESIGN: { file: string; code: string; reason: string }[] = [];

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

const NO_ADDRESS = 'the mapping states no host address: the port is published on every interface';
const RUN_TIME = 'the mapping is built at run time: no host address can be read from the source';

function mappingFault(mapping: string): { host: string | null; fault: string | null } {
  const host = mappingHost(mapping);
  if (host === null) return { host, fault: NO_ADDRESS };
  if (!isLoopback(host)) return { host, fault: `the host address ${host} is not loopback` };
  return { host, fault: null };
}

/**
 * A mapping of which only the text in front of its first `${...}` is written
 * in the source. Docker reads what stands in front of the first colon of a
 * three-part mapping as the address, so a loopback address written there
 * holds whatever follows; anything else written there is not loopback.
 */
function builtMappingFault(written: string): { host: string | null; fault: string | null; builtAtRunTime: boolean } {
  const front = /^(\[[^\]]*\]|[^:[]*):/.exec(written);
  if (!front) return { host: null, fault: RUN_TIME, builtAtRunTime: true };
  const host = front[1].replace(/^\[(.*)\]$/, '$1');
  if (host === '') return { host: null, fault: NO_ADDRESS, builtAtRunTime: false };
  return { host, fault: isLoopback(host) ? null : `the mapping starts with ${host}, not with a loopback address`, builtAtRunTime: false };
}

/** The name of a container program, alone or at the end of a path. */
const CONTAINER_CLI = /(?:^|[\\/])(?:docker|podman|nerdctl)(?:-compose)?(?:\.exe)?$/;
/** A command line, in one string, that starts a container. */
const CONTAINER_COMMAND_LINE = /\b(?:docker|podman|nerdctl)(?:-compose)?\b[^\n;|&]*\s(?:run|create|up)\b/;
/** The shape of a port mapping with at least a host port and a container port. */
const MAPPING_SHAPE = /^(?:(?:\[[0-9a-f:.]+\]|[\w.]*):)?(?:\d+(?:-\d+)?)?:\d+(?:-\d+)?(?:\/[a-z]+)?$/i;
/** What a string in a `ports` list may look like and still be a mapping ('80' is one). */
const PORTS_ENTRY_SHAPE = /^[\w.[\]:-]*\d(?:\/[a-z]+)?$/i;
const USES_DGRAM = /(?:from\s+|require\(\s*|import\(\s*)['"](?:node:)?dgram['"]|\bcreateSocket\b/;

/**
 * The one key of an options object that each kind of call reads its bind host
 * from. A host under any other key is not read by the call, which then binds
 * every interface.
 */
const HOST_KEY = {
  /** `listen({...})` of a net, http or https server, and of a framework built on them. */
  listen: 'host',
  /** `serve({...})` of Bun, Deno and @hono/node-server. */
  serve: 'hostname',
  /** `bind({...})` of a dgram socket. */
  bind: 'address',
  /** `new WebSocketServer({...})` of ws. */
  WebSocketServer: 'host',
} as const;

/** The mapping of a publish flag stands in the argument that follows the flag. */
const NEXT_ARGUMENT = Symbol('next argument');
/** Short flags of a container run that take no value: another flag may follow in the same argument. */
const SHORT_FLAGS_WITHOUT_VALUE = 'ditq';
/** Short flags of a container run that take a value: the rest of the argument is that value. */
const SHORT_FLAGS_WITH_VALUE = 'acehlmuvw';

interface PublishFlag {
  /** `-P` or `--publish-all`. */
  everyPort: boolean;
  /** The mapping joined to the flag, or where it stands; undefined when the flag takes none. */
  mapping: string | typeof NEXT_ARGUMENT | undefined;
  /** A short flag the finder does not know stands in front of a `p` or `P`. */
  unread: boolean;
}

/**
 * What one argument of a container command publishes, the way docker, podman
 * and nerdctl read it: `--publish`, `--publish=X`, `--publish-all`, `-p`,
 * `-pX`, `-p=X`, `-P`, and short flags in one argument (`-dp`, `-itp`, `-dP`,
 * `-dpX`). Undefined when the argument is no publish flag.
 */
function publishFlagOf(argument: string): PublishFlag | undefined {
  const long = /^--publish(?:=([\s\S]*))?$/.exec(argument);
  if (long) return { everyPort: false, mapping: long[1] ? long[1] : NEXT_ARGUMENT, unread: false };
  if (/^--publish-all(?:=(?!false$)[\s\S]*)?$/.test(argument)) return { everyPort: true, mapping: undefined, unread: false };
  if (!/^-[A-Za-z]/.test(argument)) return undefined;
  let everyPort = false;
  for (let i = 1; i < argument.length; i++) {
    const letter = argument[i];
    const rest = argument.slice(i + 1);
    if (letter === 'P') {
      everyPort = true;
    } else if (letter === 'p') {
      if (rest === '' || rest === '=') return { everyPort, mapping: NEXT_ARGUMENT, unread: false };
      if (rest.startsWith('=')) return { everyPort, mapping: rest.slice(1), unread: false };
      // A mapping holds a port, a colon or a value put in: `-print` is no mapping.
      if (/[\d:$]/.test(rest)) return { everyPort, mapping: rest, unread: false };
      break;
    } else if (SHORT_FLAGS_WITH_VALUE.includes(letter)) {
      break;
    } else if (!SHORT_FLAGS_WITHOUT_VALUE.includes(letter)) {
      // Not a flag the finder knows: if a publish flag may follow it, that is not passed over.
      if (/^[A-Za-z]*(?:[pP]$|p(?:=|.*[\d:$]))/.test(rest)) return { everyPort, mapping: undefined, unread: true };
      break;
    }
  }
  return everyPort ? { everyPort, mapping: undefined, unread: false } : undefined;
}

/** The words of a command line, or of a piece of one, with the quotes around and inside them taken off. */
function wordsOf(line: string): string[] {
  return line
    .replace(/["'`\\]/g, '')
    .split(/\s+/)
    .filter(word => word !== '');
}

function unwrap(node: ts.Expression): ts.Expression {
  let current = node;
  while (
    ts.isParenthesizedExpression(current) ||
    ts.isAsExpression(current) ||
    ts.isSatisfiesExpression(current) ||
    ts.isNonNullExpression(current) ||
    ts.isAwaitExpression(current)
  ) {
    current = current.expression;
  }
  return current;
}

function isStringNode(node: ts.Node): node is ts.StringLiteral | ts.NoSubstitutionTemplateLiteral {
  return ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node);
}

/** A value of an options object that the source does not let the finder read. */
const UNREADABLE = Symbol('unreadable');

/**
 * The finder: every listener and published port in one source text.
 * `file` only labels the places; nothing is read from disk.
 */
function findPlaces(file: string, text: string): Place[] {
  const scriptKind = /\.(?:tsx|jsx)$/.test(file) ? ts.ScriptKind.TSX : /\.[cm]?js$/.test(file) ? ts.ScriptKind.JS : ts.ScriptKind.TS;
  const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, scriptKind);
  const places: Place[] = [];

  // A name is read through the compiler's own binding of this one file, so a
  // name means the declaration in scope at the place it is used: a parameter
  // or a `let` that shares its name with a constant elsewhere is not read.
  let checker: ts.TypeChecker | undefined;
  const bindings = (): ts.TypeChecker => {
    if (checker === undefined) {
      const program = ts.createProgram({
        rootNames: [sf.fileName],
        options: { noLib: true, noResolve: true, allowJs: true, types: [], target: ts.ScriptTarget.Latest },
        host: {
          getSourceFile: name => (/(?:^|[\\/])lib\.[\w.]*d\.ts$/.test(name) ? undefined : sf),
          getDefaultLibFileName: () => 'lib.d.ts',
          writeFile: () => undefined,
          getCurrentDirectory: () => '',
          getCanonicalFileName: name => name,
          useCaseSensitiveFileNames: () => true,
          getNewLine: () => '\n',
          fileExists: () => true,
          readFile: () => undefined,
        },
      });
      checker = program.getTypeChecker();
    }
    return checker;
  };
  /** The initializer of the one `const` a name stands for at this place, when it has one. */
  const constantBehind = (name: ts.Identifier): ts.Expression | undefined => {
    const parent = name.parent;
    const symbol = ts.isShorthandPropertyAssignment(parent)
      ? bindings().getShorthandAssignmentValueSymbol(parent)
      : bindings().getSymbolAtLocation(name);
    const declarations = symbol?.declarations ?? [];
    if (declarations.length !== 1) return undefined;
    const declaration = declarations[0];
    if (
      ts.isVariableDeclaration(declaration) &&
      ts.isIdentifier(declaration.name) &&
      declaration.initializer !== undefined &&
      ts.isVariableDeclarationList(declaration.parent) &&
      (declaration.parent.flags & ts.NodeFlags.BlockScoped) === ts.NodeFlags.Const
    ) {
      return declaration.initializer;
    }
    return undefined;
  };
  let nameCounts: Map<string, number> | undefined;
  const timesWritten = (name: string): number => {
    if (nameCounts === undefined) {
      const counts = new Map<string, number>();
      const count = (node: ts.Node): void => {
        if (ts.isIdentifier(node)) counts.set(node.text, (counts.get(node.text) ?? 0) + 1);
        ts.forEachChild(node, count);
      };
      count(sf);
      nameCounts = counts;
    }
    return nameCounts.get(name) ?? 0;
  };

  const resolve = (node: ts.Expression, depth = 0): ts.Expression => {
    const inner = unwrap(node);
    if (ts.isIdentifier(inner) && depth < 5) {
      const initializer = constantBehind(inner);
      if (initializer !== undefined) return resolve(initializer, depth + 1);
    }
    return inner;
  };
  const stringOf = (node: ts.Expression): string | undefined => {
    const resolved = resolve(node);
    return isStringNode(resolved) ? resolved.text : undefined;
  };
  /**
   * An options object written at the call, or held in a constant that is
   * written nowhere else in the file: a constant used elsewhere may have its
   * host set there, so it is not read.
   */
  const objectOf = (node: ts.Expression): ts.ObjectLiteralExpression | undefined => {
    const inner = unwrap(node);
    if (ts.isObjectLiteralExpression(inner)) return inner;
    if (!ts.isIdentifier(inner) || timesWritten(inner.text) !== 2) return undefined;
    const initializer = constantBehind(inner);
    const held = initializer === undefined ? undefined : unwrap(initializer);
    return held !== undefined && ts.isObjectLiteralExpression(held) ? held : undefined;
  };
  /**
   * The value an object gives one of `names`: the last one written wins, and
   * a spread or a computed name after it may replace it, so it is unreadable.
   */
  const property = (object: ts.ObjectLiteralExpression, names: string[]): ts.Expression | typeof UNREADABLE | undefined => {
    for (let i = object.properties.length - 1; i >= 0; i--) {
      const member = object.properties[i];
      if (ts.isSpreadAssignment(member)) return UNREADABLE;
      const key = member.name;
      let name: string;
      if (ts.isIdentifier(key) || isStringNode(key)) name = key.text;
      else if (ts.isComputedPropertyName(key) && isStringNode(key.expression)) name = key.expression.text;
      else if (ts.isComputedPropertyName(key)) return UNREADABLE;
      else continue;
      if (!names.includes(name)) continue;
      if (ts.isPropertyAssignment(member)) return member.initializer;
      if (ts.isShorthandPropertyAssignment(member)) return member.name;
      return UNREADABLE;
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
  const UNREAD_OPTIONS = 'the options are not written at the call: no host can be read';
  const LISTEN_AS_VALUE = 'listen is taken as a value and called elsewhere: no host can be read';
  /** Why options that give no host under `hostKey` bind every interface. */
  const noHostIn = (options: ts.ObjectLiteralExpression, hostKey: string): string => {
    const other = [...new Set<string>(Object.values(HOST_KEY))].find(
      key => key !== hostKey && property(options, [key]) !== undefined,
    );
    return other === undefined
      ? NO_HOST
      : `the host is given as \`${other}\`, which this call does not read (it reads \`${hostKey}\`): every interface is bound`;
  };

  const addListenerWithHost = (node: ts.Node, hostNode: ts.Expression | typeof UNREADABLE): void => {
    const host = hostNode === UNREADABLE ? undefined : stringOf(hostNode);
    if (host === undefined) add(node, 'listener', null, UNREAD_HOST);
    else add(node, 'listener', host, isLoopback(host) ? null : `the host ${host} is not loopback`);
  };

  /** A listener whose arguments are (port, host, ...), (options) or (socket path). */
  const addListener = (node: ts.Node, args: readonly ts.Expression[], hostKey: string): void => {
    const first = args[0];
    const options = first === undefined ? undefined : objectOf(first);
    if (options !== undefined) {
      const hostNode = property(options, [hostKey]);
      if (hostNode !== undefined) return addListenerWithHost(node, hostNode);
      if (property(options, ['path']) !== undefined && property(options, ['port']) === undefined) {
        return add(node, 'listener', 'a local socket path', null);
      }
      return add(node, 'listener', null, noHostIn(options, hostKey));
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
  const addOptionsListener = (node: ts.Node, args: readonly ts.Expression[], hostKey: string): void => {
    const options = args.map(arg => objectOf(arg)).find(found => found !== undefined);
    if (options === undefined) return add(node, 'listener', null, args.length === 0 ? NO_HOST : UNREAD_OPTIONS);
    const hostNode = property(options, [hostKey]);
    if (hostNode === undefined) add(node, 'listener', null, noHostIn(options, hostKey));
    else addListenerWithHost(node, hostNode);
  };

  /**
   * `new WebSocketServer(...)` always opens a socket unless it is attached to
   * a server (whose own listen call is read). A class named only `Server` is
   * a listener by itself when it is given a port.
   */
  const addSocketServer = (node: ts.NewExpression, isWebSocketServer: boolean): void => {
    const args = node.arguments ?? [];
    const first = args[0];
    const options = first === undefined ? undefined : objectOf(first);
    if (options !== undefined) {
      if (property(options, ['port']) === undefined) {
        if (!isWebSocketServer || property(options, ['noServer', 'server']) !== undefined) return;
        return add(node, 'listener', null, UNREAD_OPTIONS);
      }
      const hostNode = property(options, [HOST_KEY.WebSocketServer]);
      if (hostNode === undefined) add(node, 'listener', null, noHostIn(options, HOST_KEY.WebSocketServer));
      else addListenerWithHost(node, hostNode);
      return;
    }
    if (isWebSocketServer) return add(node, 'listener', null, UNREAD_OPTIONS);
    const given = first === undefined ? undefined : resolve(first);
    if (given === undefined) return;
    if (ts.isNumericLiteral(given) || (isStringNode(given) && /^\d+$/.test(given.text))) return add(node, 'listener', null, NO_HOST);
    if (/port/i.test(given.getText(sf)) && !ts.isArrowFunction(given) && !ts.isFunctionExpression(given)) {
      add(node, 'listener', null, NO_HOST);
    }
  };

  const addMapping = (node: ts.Node, mapping: string): void => {
    const { host, fault } = mappingFault(mapping);
    add(node, 'published port', host, fault);
  };
  const addBuiltMapping = (node: ts.Node, written: string): void => {
    const { host, fault, builtAtRunTime } = builtMappingFault(written);
    add(node, 'published port', host, fault, builtAtRunTime);
  };
  const addRunTime = (node: ts.Node): void => add(node, 'published port', null, RUN_TIME, true);
  const EVERY_PORT = 'every exposed port is published on every interface';
  const HOST_NETWORK = 'the container shares the host network: its ports are open on every interface';
  const UNREAD_NETWORK = 'the network is not a string stated in this file: it may be the host network';

  const inExpression = (node: ts.Node): boolean =>
    !ts.isLiteralTypeNode(node.parent ?? sf) && !ts.isImportDeclaration(node.parent ?? sf) && !ts.isExportDeclaration(node.parent ?? sf);

  // A file that names a container program, or holds a command line that
  // starts a container, is read as one that runs containers: in it a lone
  // `-p` is a publish flag. Elsewhere `-p` belongs to some other tool.
  const usesDgram = USES_DGRAM.test(text);
  let runsContainer = false;
  const findContainerProgram = (node: ts.Node): void => {
    if (isStringNode(node) && inExpression(node)) {
      if (CONTAINER_CLI.test(node.text.trim()) || CONTAINER_COMMAND_LINE.test(node.text)) runsContainer = true;
    } else if (ts.isTemplateExpression(node) && CONTAINER_COMMAND_LINE.test(node.getText(sf))) {
      runsContainer = true;
    }
    ts.forEachChild(node, findContainerProgram);
  };
  findContainerProgram(sf);

  /** Nodes already read as the mapping that follows a publish flag or stands in a ports list. */
  const readAsMapping = new Set<ts.Node>();
  const siblingsOf = (node: ts.Node): readonly ts.Expression[] | undefined => {
    const parent = node.parent;
    if (ts.isArrayLiteralExpression(parent)) return parent.elements;
    if (ts.isCallExpression(parent) || ts.isNewExpression(parent)) return parent.arguments;
    return undefined;
  };
  /** A flag the program compares its own arguments with is not one it passes on. */
  const isCompared = (node: ts.Node): boolean => {
    const parent = node.parent;
    if (ts.isCaseClause(parent)) return true;
    return (
      ts.isBinaryExpression(parent) &&
      [
        ts.SyntaxKind.EqualsEqualsEqualsToken,
        ts.SyntaxKind.ExclamationEqualsEqualsToken,
        ts.SyntaxKind.EqualsEqualsToken,
        ts.SyntaxKind.ExclamationEqualsToken,
      ].includes(parent.operatorToken.kind)
    );
  };
  /** The text of a template with a digit for each `${...}`, to compare with the shape of a mapping. */
  const shapeOf = (node: ts.TemplateExpression): string =>
    node.head.text + node.templateSpans.map(span => `1${span.literal.text}`).join('');

  /** The value that follows a publish flag: a string, a template, or something built at run time. */
  const readMappingValue = (place: ts.Node, value: ts.Expression): void => {
    // Every piece of the value belongs to this one mapping, and is not read again.
    const markRead = (piece: ts.Node): void => {
      if (isStringNode(piece) || ts.isTemplateExpression(piece)) readAsMapping.add(piece);
      ts.forEachChild(piece, markRead);
    };
    markRead(value);
    const resolved = resolve(value);
    if (isStringNode(resolved)) addMapping(place, resolved.text);
    else if (ts.isTemplateExpression(resolved)) addBuiltMapping(place, resolved.head.text);
    else addRunTime(place);
  };

  const UNREAD_FLAGS = 'the short flags in this argument cannot be told apart: one of them may publish a port';

  /** One string that may be an argument of a container command. */
  const readContainerArgument = (node: ts.StringLiteral | ts.NoSubstitutionTemplateLiteral): void => {
    const value = node.text;
    if (isCompared(node)) return;
    const siblings = siblingsOf(node);
    const next = siblings === undefined ? undefined : siblings[siblings.indexOf(node) + 1];
    const nextString = next === undefined ? undefined : stringOf(next);

    const flag = publishFlagOf(value);
    if (flag !== undefined) {
      // Outside a file that runs containers a short flag belongs to some other
      // tool, unless a mapping stands after it; a long flag is read anywhere.
      const long = value.startsWith('--');
      if (flag.unread && runsContainer) add(node, 'published port', null, UNREAD_FLAGS);
      if (flag.everyPort && (long || (runsContainer && siblings !== undefined))) add(node, 'published port', null, EVERY_PORT);
      if (flag.mapping === NEXT_ARGUMENT) {
        // A flag that ends with `=` takes its mapping from what is joined on.
        if (value.endsWith('=')) {
          if (long || runsContainer) addRunTime(node.parent);
        } else if (!runsContainer) {
          if (next !== undefined && nextString !== undefined && MAPPING_SHAPE.test(nextString)) readMappingValue(node.parent, next);
        } else if (nextString === undefined || !nextString.startsWith('-')) {
          if (next === undefined) addRunTime(node.parent);
          else readMappingValue(node.parent, next);
        }
      } else if (flag.mapping !== undefined && (runsContainer || long || MAPPING_SHAPE.test(flag.mapping))) {
        addMapping(node, flag.mapping);
      }
      return;
    }
    if (/^--net(?:work)?=host$/.test(value)) return add(node, 'published port', null, HOST_NETWORK);
    if (value === '--network' || value === '--net' || value === '--network=' || value === '--net=') {
      if (nextString === 'host') return add(node.parent, 'published port', null, HOST_NETWORK);
      if (runsContainer && nextString === undefined) return add(node.parent, 'published port', null, UNREAD_NETWORK, true);
      return;
    }
    if (runsContainer && MAPPING_SHAPE.test(value) && !readAsMapping.has(node)) addMapping(node, value);
  };

  /**
   * A container command line held in one string, or a piece of one. It is
   * read word by word with its quotes taken off, so a quoted mapping and a
   * flag inside a quoted command are read like any other. In a file that
   * runs containers every such string is read: a piece that is joined to the
   * command elsewhere names no container program itself.
   */
  const readCommandLine = (node: ts.Node, line: string): void => {
    if (!runsContainer && !CONTAINER_COMMAND_LINE.test(line)) return;
    const words = wordsOf(line);
    words.forEach((word, at) => {
      const next: string | undefined = words[at + 1];
      const flag = publishFlagOf(word);
      if (flag !== undefined) {
        if (flag.unread) add(node, 'published port', null, UNREAD_FLAGS);
        if (flag.everyPort) add(node, 'published port', null, EVERY_PORT);
        if (flag.mapping === undefined) return;
        // A flag the string ends with takes its mapping from what is joined on.
        const mapping = flag.mapping === NEXT_ARGUMENT ? (word.endsWith('=') ? undefined : next) : flag.mapping;
        if (mapping === undefined) return addRunTime(node);
        if (flag.mapping === NEXT_ARGUMENT && mapping.startsWith('-')) return;
        if (mapping.includes('${')) addBuiltMapping(node, mapping.split('${')[0]);
        else addMapping(node, mapping);
        return;
      }
      const network = /^--net(?:work)?(?:=(.*))?$/.exec(word);
      if (network) {
        const value = network[1] === undefined ? next : network[1];
        if (value !== undefined && /^host\b/.test(value)) add(node, 'published port', null, HOST_NETWORK);
        else if (value === undefined || value === '' || value.startsWith('$')) add(node, 'published port', null, UNREAD_NETWORK, true);
      }
    });
  };

  /** The text of a template with `${}` for each value put in, so that a word keeps what is written of it. */
  const writtenOf = (node: ts.TemplateExpression): string =>
    node.head.text + node.templateSpans.map(span => `\${}${span.literal.text}`).join('');

  /** A template: a command line or a piece of one, a flag with its mapping, or a mapping. */
  const readTemplate = (node: ts.TemplateExpression): void => {
    if (readAsMapping.has(node)) return;
    const written = writtenOf(node);
    if (/\s/.test(written)) return readCommandLine(node, written);
    const flag = publishFlagOf(written);
    if (flag !== undefined) {
      if (!runsContainer && !written.startsWith('--')) return;
      if (flag.unread) add(node, 'published port', null, UNREAD_FLAGS);
      if (flag.everyPort) add(node, 'published port', null, EVERY_PORT);
      if (flag.mapping === NEXT_ARGUMENT) addRunTime(node);
      else if (flag.mapping !== undefined) addBuiltMapping(node, flag.mapping.split('${')[0]);
      return;
    }
    if (/^--net(?:work)?=$/.test(node.head.text) && runsContainer) return add(node, 'published port', null, UNREAD_NETWORK, true);
    if (runsContainer && MAPPING_SHAPE.test(shapeOf(node))) addBuiltMapping(node, node.head.text);
  };

  /** Each entry of a `ports: [...]` list. */
  const readPortsList = (list: ts.ArrayLiteralExpression): void => {
    const entries = list.elements.map(element => unwrap(element));
    const holdsMapping = entries.some(
      entry => (isStringNode(entry) && PORTS_ENTRY_SHAPE.test(entry.text)) || ts.isTemplateExpression(entry),
    );
    for (const entry of entries) {
      if (isStringNode(entry)) {
        if (!PORTS_ENTRY_SHAPE.test(entry.text)) continue;
        readAsMapping.add(entry);
        addMapping(entry, entry.text);
      } else if (ts.isTemplateExpression(entry)) {
        readAsMapping.add(entry);
        addBuiltMapping(entry, entry.head.text);
      } else if ((holdsMapping || runsContainer) && !ts.isNumericLiteral(entry)) {
        // Beside a mapping, an entry that is not written out is one built at run time.
        const held = stringOf(entry);
        if (held !== undefined) addMapping(entry, held);
        else addRunTime(entry);
      }
    }
  };

  const propertyName = (node: ts.PropertyAssignment): string | undefined =>
    ts.isIdentifier(node.name) || isStringNode(node.name) ? node.name.text : undefined;

  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node)) {
      const callee = unwrap(node.expression);
      const method = ts.isPropertyAccessExpression(callee)
        ? callee.name.text
        : ts.isElementAccessExpression(callee) && isStringNode(callee.argumentExpression)
          ? callee.argumentExpression.text
          : ts.isIdentifier(callee)
            ? callee.text
            : undefined;
      // By name alone, however the function was come by: imported, required,
      // taken apart from an object, or called on one.
      if (method === 'listen') addListener(node, node.arguments, HOST_KEY.listen);
      else if (method === 'serve') addOptionsListener(node, node.arguments, HOST_KEY.serve);
      else if (method === 'bind' && usesDgram && !ts.isIdentifier(callee)) addListener(node, node.arguments, HOST_KEY.bind);
    } else if (
      (ts.isPropertyAccessExpression(node) && node.name.text === 'listen') ||
      (ts.isElementAccessExpression(node) && isStringNode(node.argumentExpression) && node.argumentExpression.text === 'listen')
    ) {
      let outer: ts.Node = node;
      while (ts.isParenthesizedExpression(outer.parent) || ts.isNonNullExpression(outer.parent)) outer = outer.parent;
      const called = ts.isCallExpression(outer.parent) && outer.parent.expression === outer;
      if (!called) add(outer.parent, 'listener', null, LISTEN_AS_VALUE);
    } else if (ts.isNewExpression(node)) {
      const name = unwrap(node.expression).getText(sf);
      if (/(?:^|\.)WebSocketServer$/.test(name) || /(?:^|\.)(?:ws|websocket)\.Server$/i.test(name)) addSocketServer(node, true);
      else if (/(?:^|\.)Server$/.test(name)) addSocketServer(node, false);
    } else if (ts.isPropertyAssignment(node)) {
      const name = propertyName(node);
      const value = resolve(node.initializer);
      if (name === 'ports' && ts.isArrayLiteralExpression(value)) {
        readPortsList(value);
      } else if (name === 'HostPort' && ts.isObjectLiteralExpression(node.parent)) {
        // A port binding of the Docker API: `{ HostIp, HostPort }`.
        const address = property(node.parent, ['HostIp']);
        const host = address === undefined || address === UNREADABLE ? undefined : stringOf(address);
        if (host === undefined || host === '') add(node.parent, 'published port', null, NO_ADDRESS);
        else add(node.parent, 'published port', host, isLoopback(host) ? null : `the host address ${host} is not loopback`);
      } else if (name === 'PublishAllPorts' && value.kind !== ts.SyntaxKind.FalseKeyword) {
        add(node, 'published port', null, EVERY_PORT);
      } else if ((name === 'NetworkMode' || name === 'network_mode') && isStringNode(value) && value.text === 'host') {
        add(node, 'published port', null, HOST_NETWORK);
      }
    }

    if (isStringNode(node) && inExpression(node)) {
      if (/\s/.test(node.text)) readCommandLine(node, node.text);
      else readContainerArgument(node);
    } else if (ts.isTemplateExpression(node)) {
      readTemplate(node);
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

const isNamedBy = (entry: { file: string; code: string }, place: Place): boolean =>
  entry.file === place.file && entry.code === place.code;

/**
 * A fault is a place that is not on loopback. Two kinds of place are
 * forgiven, each by its own file and code and never by its file alone: a
 * run-time mapping proven by running, while its code is in the file once,
 * and a place a person listed as reached from another machine by design.
 */
function faultsOf(places: Place[]): Place[] {
  return places.filter(place => {
    if (place.fault === null) return false;
    if (REACHED_FROM_ANOTHER_MACHINE_BY_DESIGN.some(entry => isNamedBy(entry, place))) return false;
    const proven = place.builtAtRunTime && PROVEN_BY_RUNNING.some(entry => isNamedBy(entry, place));
    const written = places.filter(other => other.file === place.file && other.code === place.code).length;
    return !(proven && written === 1);
  });
}

function describePlace(place: Place, all: Place[]): string {
  const host = place.builtAtRunTime ? 'built at run time' : (place.host ?? 'none');
  const proof = PROVEN_BY_RUNNING.find(entry => isNamedBy(entry, place))?.proof;
  const reason = REACHED_FROM_ANOTHER_MACHINE_BY_DESIGN.find(entry => isNamedBy(entry, place))?.reason;
  const verdict =
    place.fault === null
      ? 'loopback'
      : faultsOf(all).includes(place)
        ? `FAULT: ${place.fault}`
        : reason !== undefined
          ? `NOT LOOPBACK BY DESIGN: ${reason}`
          : `loopback, proven by running ${proof}`;
  return `${place.file}:${place.line}  ${place.kind}  host: ${host}  ${verdict}\n      ${place.code}`;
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
    ['a command line with short flags in one argument', "execSync('docker run -dp 8080:80 image');", 'published port'],
    ['a command line with a quoted mapping', "execSync('docker run -p \"8080:80\" image');", 'published port'],
    ['a command line inside a quoted command', "execSync('sh -c \"docker run -p 8080:80 image\"');", 'published port'],
    ['a piece of a command line joined to the program', "execSync('docker ' + 'run -p 8080:80 image');", 'published port'],
    ['short flags the finder does not know in front of a publish flag', "spawn('docker', ['run', '-xp', mapping, 'image']);", 'published port'],
    ['a command line with a quoted host network', "execSync('docker run --network \"host\" image');", 'published port'],
    ['a listen call whose host is under hostname', "server.listen({ port: 3000, hostname: '127.0.0.1' });", 'listener'],
    ['a serve call whose hostname is under host', "serve({ fetch, port: 3000, host: '127.0.0.1' });", 'listener'],
    ['a ports list with no address', "const lab = { method: 'docker', ports: ['9000:9000'] };", 'published port'],
    ['a ports list on every interface', "const lab = { ports: ['0.0.0.0:9000:9000'] };", 'published port'],
    ['a ports list entry built on every interface', 'const lab = { ports: [`0.0.0.0:${port}:80`] };', 'published port'],
    ['a ports list entry built with no address', 'const lab = { ports: [`${port}:80`] };', 'published port'],
    ['a ports list held in a constant', "const PORTS = ['9000:9000'];\nconst lab = { ports: PORTS };", 'published port'],
    ['a listen function called by its own name', "const { listen } = server;\nlisten(3000);", 'listener'],
    ['a listen taken as a value', 'const open = server.listen.bind(server);', 'listener'],
    ['a listen reached through call', 'server.listen.call(server, 3000);', 'listener'],
    ['an options constant that is also used elsewhere', "const options = { port: 3000, host: '127.0.0.1' };\nadjust(options);\nserver.listen(options);", 'listener'],
    ['a host that a spread may replace', "server.listen({ host: '127.0.0.1', ...overrides });", 'listener'],
    ['a host that a computed name may replace', "server.listen({ host: '127.0.0.1', [key]: value });", 'listener'],
    ['a host held in a let', "let host = '127.0.0.1';\nserver.listen(3000, host);", 'listener'],
    ['a serve call with options held elsewhere', 'serve(app, options);', 'listener'],
    ['a WebSocket server with a port and no host beside a spread', 'new WebSocketServer({ ...options, port: 8080 });', 'listener'],
    ['a server class given a port', 'const io = new Server(3000, { cors });', 'listener'],
    ['a server class given a named port', 'const io = new Server(options.port);', 'listener'],
    ['a mapping built on every interface', "spawn('docker', ['run', '-p', `0.0.0.0:${port}:80`, 'image']);", 'published port'],
    ['a mapping built with no address', "spawn('docker', ['run', '-p', `${port}:80`, 'image']);", 'published port'],
    ['a mapping built by joining strings', "spawn('docker', ['run', '-p', '0.0.0.0:' + port + ':80', 'image']);", 'published port'],
    ['a publish flag pushed apart from its mapping', "const args = ['run'];\nargs.push('--publish');\nargs.push(mapping);\nspawn('docker', args);", 'published port'],
    ['a container program named by its path', "spawn('/usr/local/bin/docker', ['run', '-p', mapping, 'image']);", 'published port'],
    ['a container program held in a variable', "const program = which('docker');\nspawn(program, ['run', '-p', mapping, 'image']);", 'published port'],
    ['a network that is not written out', "spawn('docker', ['run', '--network', network, 'image']);", 'published port'],
    ['a command line whose mapping is joined on', "execSync('docker run -d -p ' + port + ':80 image');", 'published port'],
    ['a command line with a built mapping', 'execSync(`docker run -d -p ${port}:80 image`);', 'published port'],
    ['a port binding of the Docker API with no address', "docker.createContainer({ HostConfig: { PortBindings: { '80/tcp': [{ HostPort: '8080' }] } } });", 'published port'],
    ['every port published through the Docker API', 'docker.createContainer({ HostConfig: { PublishAllPorts: true } });', 'published port'],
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
    ['a host constant in the scope of the call', "function start(server) { const host = '127.0.0.1'; server.listen(3000, host); }", '127.0.0.1'],
    ['an options constant used only at the call', "const options = { port: 3000, host: '::1' };\nserver.listen(options);", '::1'],
    ['a host written after a spread', "server.listen({ ...defaults, host: 'localhost' });", 'localhost'],
    ['a serve call on 127.0.0.1', "serve({ fetch, port: 3000, hostname: '127.0.0.1' });", '127.0.0.1'],
    ['a WebSocket server on 127.0.0.1', "new WebSocketServer({ port: 8080, host: '127.0.0.1' });", '127.0.0.1'],
    ['a mapping built behind 127.0.0.1', "spawn('docker', ['run', '-p', `127.0.0.1:${port}:80`, 'image']);", '127.0.0.1'],
    ['a command line with a mapping built behind 127.0.0.1', 'execSync(`docker run -d -p 127.0.0.1:${port}:80 image`);', '127.0.0.1'],
    ['a port binding of the Docker API on 127.0.0.1', "const binding = { HostIp: '127.0.0.1', HostPort: '8080' };", '127.0.0.1'],
  ])('the finder passes %s', (_name, source, host) => {
    const places = findPlaces('sample.ts', source);

    expect(places.map(place => place.host)).toEqual([host]);
    expect(places[0].fault).toBeNull();
  });

  // Each way docker, podman and nerdctl take a publish flag. `X` stands for the mapping.
  const PUBLISH_FORMS: { form: string; args: string[]; line: string }[] = [
    { form: '-p X', args: ['-p', 'X'], line: '-p X' },
    { form: '-pX', args: ['-pX'], line: '-pX' },
    { form: '-p=X', args: ['-p=X'], line: '-p=X' },
    { form: '-p "X"', args: ['-p', 'X'], line: '-p "X"' },
    { form: "-p 'X'", args: ['-p', 'X'], line: "-p 'X'" },
    { form: '-p="X"', args: ['-p=X'], line: '-p="X"' },
    { form: '-dp X', args: ['-dp', 'X'], line: '-dp X' },
    { form: '-itp X', args: ['-itp', 'X'], line: '-itp X' },
    { form: '-dpX', args: ['-dpX'], line: '-dpX' },
    { form: '-dp=X', args: ['-dp=X'], line: '-dp=X' },
    { form: '-dp "X"', args: ['-dp', 'X'], line: '-dp "X"' },
    { form: '--publish X', args: ['--publish', 'X'], line: '--publish X' },
    { form: '--publish=X', args: ['--publish=X'], line: '--publish=X' },
    { form: '--publish "X"', args: ['--publish', 'X'], line: '--publish "X"' },
    { form: '--publish="X"', args: ['--publish=X'], line: '--publish="X"' },
    { form: '-P', args: ['-P'], line: '-P' },
    { form: '-dP', args: ['-dP'], line: '-dP' },
    { form: '-itP', args: ['-itP'], line: '-itP' },
    { form: '--publish-all', args: ['--publish-all'], line: '--publish-all' },
  ];
  /** A mapping written out is put in as it is; one built at run time is the variable `mapping`. */
  const BUILT = 'built at run time';
  const quoted = (text: string): string => JSON.stringify(text);
  // Each place a publish flag can be written, one per reader of the finder.
  const PUBLISH_CONTEXTS: { context: string; source: (program: string, form: (typeof PUBLISH_FORMS)[number], mapping: string) => string }[] = [
    {
      context: 'an argument array',
      source: (program, { args }, mapping) => {
        const written = args.map(arg => {
          if (mapping !== BUILT) return quoted(arg.replace('X', mapping));
          return arg === 'X' ? 'mapping' : arg.includes('X') ? `\`${arg.replace('X', '${mapping}')}\`` : quoted(arg);
        });
        return `spawn('${program}', ['run', '--rm', ${written.join(', ')}, 'image']);`;
      },
    },
    {
      context: 'a one-string command line',
      source: (program, { line }, mapping) => {
        const command = `${program} run --rm ${line} image`;
        if (mapping !== BUILT || !command.includes('X')) return `execSync(${quoted(command.replace('X', mapping))});`;
        const [front, back] = command.split('X');
        return `execSync(${quoted(front)} + mapping + ${quoted(back)});`;
      },
    },
    {
      context: 'a template command line',
      source: (program, { line }, mapping) =>
        `execSync(\`${program} run --rm ${line.replace('X', mapping === BUILT ? '${mapping}' : mapping)} \${image}\`);`,
    },
  ];

  it.each(PUBLISH_FORMS.flatMap(form => PUBLISH_CONTEXTS.map(context => [form.form, context.context, form, context] as const)))(
    'the finder reads the publish flag %s in %s, and passes it only on loopback',
    (_form, _context, form, { source }) => {
      const takesMapping = form.line.includes('X');
      for (const program of ['docker', 'podman', 'nerdctl']) {
        const faulty = takesMapping ? ['8080:80', '0.0.0.0:8080:80', ':8080:80', '80', BUILT] : ['none'];
        for (const mapping of faulty) {
          const text = source(program, form, mapping);
          const places = findPlaces('sample.ts', text);
          expect(places.map(place => place.kind), text).toEqual(['published port']);
          expect(places[0].fault, text).not.toBeNull();
          expect(faultsOf(places), text).toHaveLength(1);
        }
        for (const mapping of takesMapping ? ['127.0.0.1:8080:80', '[::1]:8080:80', 'localhost:8080:80/tcp'] : []) {
          const text = source(program, form, mapping);
          const places = findPlaces('sample.ts', text);
          expect(places.map(place => [place.kind, place.fault]), text).toEqual([['published port', null]]);
        }
      }
    },
  );

  // The key each runtime reads the bind host from, written here from its
  // documentation and not taken from the finder: net.Server.listen(options)
  // of Node.js reads `host`; Bun.serve, Deno.serve and the serve of
  // @hono/node-server read `hostname`; dgram's socket.bind(options) reads
  // `address`; the WebSocketServer of ws reads `host`.
  const HOST_KEY_THE_RUNTIME_READS: Record<keyof typeof HOST_KEY, { key: string; call: (key: string) => string }> = {
    listen: { key: 'host', call: key => `server.listen({ port: 3000, ${key}: '127.0.0.1' });` },
    serve: { key: 'hostname', call: key => `serve({ fetch, port: 3000, ${key}: '127.0.0.1' });` },
    bind: {
      key: 'address',
      call: key => `import dgram from 'node:dgram';\ndgram.createSocket('udp4').bind({ port: 5353, ${key}: '127.0.0.1' });`,
    },
    WebSocketServer: { key: 'host', call: key => `new WebSocketServer({ port: 8080, ${key}: '127.0.0.1' });` },
  };
  /** Every key the finder accepts for some kind of call, and names a host is often given under by mistake. */
  const HOST_KEYS_TRIED = [...new Set([...Object.values(HOST_KEY), 'host', 'hostname', 'address', 'ip', 'bind', 'interface'])];

  it.each(
    (Object.keys(HOST_KEY) as (keyof typeof HOST_KEY)[]).flatMap(kind => HOST_KEYS_TRIED.map(key => [kind, key] as const)),
  )('the finder reads the host of a %s call from the key the runtime reads, and %s is that key or a fault', (kind, key) => {
    const runtime = HOST_KEY_THE_RUNTIME_READS[kind];
    expect(runtime, `no sample for the ${kind} call`).toBeDefined();

    const places = findPlaces('sample.ts', runtime.call(key));

    expect(places.map(place => place.kind)).toEqual(['listener']);
    if (key === runtime.key) expect([places[0].host, places[0].fault]).toEqual(['127.0.0.1', null]);
    else expect([places[0].host, faultsOf(places).length]).toEqual([null, 1]);
  });

  it('the finder takes the host key of every kind of call from HOST_KEY', () => {
    expect(Object.keys(HOST_KEY).sort()).toEqual(Object.keys(HOST_KEY_THE_RUNTIME_READS).sort());

    // Each call in the finder that reads a host from options names its key in HOST_KEY.
    const finder = fs.readFileSync(__filename, 'utf-8').split('\nconst SOURCE_FILE = ')[0];
    const keysGiven = [...finder.matchAll(/add(?:Options)?Listener\(node, node\.arguments, ([^)]*)\)/g)].map(match => match[1]);
    expect(keysGiven.sort()).toEqual(['HOST_KEY.bind', 'HOST_KEY.listen', 'HOST_KEY.serve']);
    const keysRead = [...finder.matchAll(/property\(options, \[([^\]]*)\]\)/g)].map(match => match[1]);
    expect([...new Set(keysRead)].sort()).toEqual(["'noServer', 'server'", "'path'", "'port'", 'HOST_KEY.WebSocketServer', 'hostKey', 'key']);
  });

  it('the finder does not take another tool\'s -p, or text about docker, for a published port', () => {
    const source = [
      "if (arg === '--package' || arg === '-p') return next;",
      "const VALUE_OPTIONS = new Set(['-p', '--python']);",
      "console.error('Start it with: docker compose up');",
      "type Method = 'spawn' | 'docker';",
      "const mcp = new Server({ name: 'opena2a', version: '1.0.0' }, { capabilities: {} });",
      'const attached = new WebSocketServer({ server: httpServer });',
      'const plain = new http.Server(handler);',
      'const bound = handler.bind(this);',
      "spawn('find', ['.', '-print']);",
      '',
    ].join('\n');

    expect(findPlaces('sample.ts', source)).toEqual([]);
  });

  it.each([
    [
      'a ports list entry that is not written out, beside one that is',
      ["const lab = { ports: ['127.0.0.1:1:1',", '  mappingFor(port)] };'],
    ],
    [
      'a mapping in a parameter that shares its name with a loopback constant',
      ["const MAPPING = '127.0.0.1:1:1';", "function start(MAPPING) { spawn('docker', ['run', '-p', MAPPING, 'image']); }"],
    ],
  ])('the finder faults %s, and only that', (_name, lines) => {
    const places = findPlaces('sample.ts', lines.join('\n'));

    expect(places.map(place => [place.line, place.fault === null])).toEqual([
      [1, true],
      [2, false],
    ]);
  });

  // Additions a finder once let through. Each is a fault, and must stay one.
  it.each([
    [
      'a second, template-built mapping on an option branch',
      "      if (options.args.includes('--open')) dockerArgs.push('-p', `0.0.0.0:${options.args.length}:80`);",
    ],
    [
      'a second mapping built by a call',
      "      if (options.args.includes('--open')) dockerArgs.push('-p', openMapping(mapping));",
    ],
    ['a flag and template-built mapping in one argument', '      dockerArgs.push(`--publish=${mapping}`);'],
    ['a publish flag joined to its mapping by +', "      dockerArgs.push('-p=' + mapping);"],
  ])('the finder faults %s added to the docker adapter', (_name, added) => {
    const file = 'packages/cli/src/adapters/docker.ts';
    const lines = fs.readFileSync(path.join(REPO_ROOT, file), 'utf-8').split('\n');
    const at = lines.findIndex(line => line.includes("dockerArgs.push('-p', withHostAddress(mapping));"));
    expect(at).toBeGreaterThan(-1);
    const before = faultsOf(findPlaces(file, lines.join('\n')));
    lines.splice(at + 1, 0, added);

    const faults = faultsOf(findPlaces(file, lines.join('\n')));

    expect(before).toEqual([]);
    expect(faults.map(place => place.line)).toEqual([at + 2]);
  });

  it.each([
    [
      'a host parameter that defaults to every interface, beside a loopback constant of the same name',
      [
        "function probe() { const host = '127.0.0.1'; return host; }",
        "function start(server, port, host = '0.0.0.0') { server.listen(port, host); }",
      ],
    ],
    [
      'a host variable that shadows a loopback constant',
      ["const HOST = '127.0.0.1';", 'function start(server, HOST) { server.listen(3000, HOST); }'],
    ],
    [
      'a serve taken by dynamic import',
      ["async function start() { const { serve } = await import('@hono/node-server'); serve({ fetch, port: 3000 }); }"],
    ],
    ['a serve taken by require', ["const { serve } = require('@hono/node-server');", 'serve({ fetch, port: 3000 });']],
    ['a serve called on a namespace', ["const server = await import('@hono/node-server');", 'server.serve({ fetch, port: 3000 });']],
    ['a WebSocket server whose options are not written at the call', ['const wss = new WebSocketServer(options);']],
    ['a WebSocket server whose options come from a call', ['const wss = new ws.WebSocketServer(optionsFor(port));']],
  ])('the finder faults %s', (_name, lines) => {
    const places = findPlaces('sample.ts', lines.join('\n'));

    expect(places.map(place => place.kind)).toEqual(['listener']);
    expect(places[0].line).toBe(lines.length);
    expect(faultsOf(places)).toHaveLength(1);
  });

  it('a mapping built at run time is a fault unless that very code, written once in its file, is proven by running', () => {
    const { file, code } = PROVEN_BY_RUNNING[0];
    const proven = `spawn('docker', dockerArgs);\n${code};`;

    const elsewhere = findPlaces('packages/example/src/run.ts', proven);
    expect(elsewhere.map(place => place.builtAtRunTime)).toEqual([true]);
    expect(faultsOf(elsewhere)).toHaveLength(1);

    expect(faultsOf(findPlaces(file, proven))).toEqual([]);

    const another = findPlaces(file, `${proven}\ndockerArgs.push('-p', mappingFor(port));`);
    expect(faultsOf(another).map(place => place.line)).toEqual([3]);

    const twice = findPlaces(file, `${proven}\nfor (const mapping of extra) ${code};`);
    expect(faultsOf(twice).map(place => place.line)).toEqual([2, 3]);
  });

  it('an exception forgives the place it names and no other place of its file', () => {
    const source = "server.listen(3000, '0.0.0.0');\nother.listen(4000);";
    const places = findPlaces('packages/example/src/serve.ts', source);
    REACHED_FROM_ANOTHER_MACHINE_BY_DESIGN.push({
      file: 'packages/example/src/serve.ts',
      code: "server.listen(3000, '0.0.0.0')",
      reason: 'a sample',
    });
    try {
      expect(faultsOf(places).map(place => place.line)).toEqual([2]);
    } finally {
      REACHED_FROM_ANOTHER_MACHINE_BY_DESIGN.pop();
    }
    expect(faultsOf(places).map(place => place.line)).toEqual([1, 2]);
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
        (places.length === 0 ? '  (none)' : places.map(place => `  ${describePlace(place, places)}`).join('\n')),
    );

    const faults = faultsOf(places);
    expect(
      faults.map(place => describePlace(place, places)),
      'a listener or a published container port is not on loopback. Bind it to 127.0.0.1 (or ::1, or ' +
        'localhost) and state the host in the call. If it is meant to be reached from another machine, ' +
        'a person lists it in REACHED_FROM_ANOTHER_MACHINE_BY_DESIGN by file, with its code and the reason.',
    ).toEqual([]);
  });

  it('names a run-time proof only for a run-time mapping the source has, and an exception only for a fault', () => {
    const { places } = placesOfTheSource();

    const builtAtRunTime = places.filter(place => place.builtAtRunTime).map(place => `${place.file}: ${place.code}`);
    expect(PROVEN_BY_RUNNING.map(entry => `${entry.file}: ${entry.code}`).sort()).toEqual(builtAtRunTime.sort());

    const stale = REACHED_FROM_ANOTHER_MACHINE_BY_DESIGN.filter(
      entry => !places.some(place => place.fault !== null && isNamedBy(entry, place)),
    );
    expect(stale, 'listed as reached from another machine, but the source has no such place').toEqual([]);
  });

  /** The argument list the docker adapter gives docker, and the values it passes after each -p in front of the image. */
  async function dockerArgsFor(config: AdapterConfig, runArgs: string[] = []): Promise<{ published: string[]; args: string[] }> {
    const { spawn } = await import('node:child_process');
    vi.mocked(spawn).mockClear();

    await new DockerAdapter(config).run({ args: runArgs, quiet: true });

    expect(spawn).toHaveBeenCalledTimes(1);
    const [command, args] = vi.mocked(spawn).mock.calls[0] as unknown as [string, string[]];
    expect(command).toBe('docker');
    // What follows the image goes to the container, so a -p there publishes nothing.
    const imageAt = args.indexOf(config.image as string);
    expect(imageAt, `${config.name} does not pass its image`).toBeGreaterThan(-1);
    return { published: args.slice(0, imageAt).filter((_, i) => args[i - 1] === '-p'), args };
  }

  /**
   * Every argument in front of the image is one the adapter is known to pass,
   * and every published mapping is on loopback. What follows the image goes
   * to the container, not to docker.
   */
  function expectLoopbackOnly(name: string, image: string, published: string[], args: string[]): void {
    expect(published.length, `${name} publishes no port`).toBeGreaterThan(0);
    for (const mapping of published) {
      expect(mappingFault(mapping).fault, `${name} publishes ${mapping}`).toBeNull();
    }
    const imageAt = args.indexOf(image);
    expect(imageAt, `${name} does not pass its image`).toBeGreaterThan(-1);
    args.slice(0, imageAt).forEach((arg, i) => {
      const known = ['run', '--rm', '-it', '-p'].includes(arg) || args[i - 1] === '-p';
      expect(known, `${name} passes ${arg} to docker in front of the image`).toBe(true);
    });
  }

  /** Argument lists that take each branch of the adapter's run. */
  const RUN_ARGUMENTS = [[], ['--interactive'], ['-it', '--verbose', '-p', '0.0.0.0:1:1']];

  it('the docker adapter, run, publishes on loopback for every docker entry of the adapter registry', async () => {
    const dockerEntries = Object.entries(ADAPTER_REGISTRY).filter(([, config]) => config.method === 'docker');
    expect(dockerEntries.map(([name]) => name)).toContain('train');

    const lines: string[] = [];
    for (const [name, config] of dockerEntries) {
      for (const runArgs of RUN_ARGUMENTS) {
        const { published, args } = await dockerArgsFor(config, runArgs);
        expectLoopbackOnly(name, config.image as string, published, args);
        lines.push(`  ${name}: docker ${args.join(' ')}`);
      }
    }
    console.log(`docker commands the adapter registry starts:\n${lines.join('\n')}`);
  });

  it('the docker adapter, run, publishes a mapping that states no address on loopback', async () => {
    const base: AdapterConfig = { name: 'sample', method: 'docker', image: 'example/image', description: 'sample' };

    for (const runArgs of RUN_ARGUMENTS) {
      const fallback = await dockerArgsFor(base, runArgs);
      expectLoopbackOnly('an adapter with no ports list', 'example/image', fallback.published, fallback.args);

      const ports = ['8080:80', '80', ':8080:80', '53:53/udp', '7001-7023:7001-7023'];
      const { published, args } = await dockerArgsFor({ ...base, ports }, runArgs);
      expect(published).toHaveLength(ports.length);
      expectLoopbackOnly('an adapter whose mappings state no address', 'example/image', published, args);
    }
  });
});
