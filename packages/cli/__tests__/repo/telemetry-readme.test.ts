/**
 * packages/telemetry/README.md is the npm page of @opena2a/telemetry, the
 * package that sends the usage events. This suite fails when the page and
 * the package's code drift apart on four points:
 *
 * 1. Keys: which keys a `start`, a `command` and an `error` event carry, and
 *    which of them only when the tool passed a value, is what the "Sent on"
 *    column of the table under "What's collected" says. The events are the
 *    ones the package hands to `fetch` when its functions are called here.
 * 2. Endpoint: the address under "Where events are sent" is the one the
 *    package sends to, and the variable named there is the one that
 *    replaces it.
 * 3. Switches: the table under "Turning events off" names every environment
 *    variable that turns events off and no other, with the reason `status()`
 *    reports for each; the values that count as off, as not set and as the
 *    opt-in are the ones the code compares with; the variable that prints
 *    events and the path of the config file are the code's.
 * 4. Exports: the list under "Exports" names every export of the entry point
 *    and no other name.
 *
 * scripts/__tests__/telemetry-readme-keys.test.mjs already holds the first
 * column of that table against the `UsageEvent` interface. It reads the type
 * only, so it cannot tell which event carries which key, nor that a key of
 * the type is sent at all; point 1 here covers that and leaves the rest of
 * that suite's checks to it.
 *
 * How the code is read: the entry point and config.ts as TypeScript, for the
 * exported names, the environment variables that are read and the strings
 * they are compared with; and the package's source imported into this
 * process and called, for everything else. No list of keys, variables or
 * exports is typed here. `fetch` is replaced while events are sent, so
 * nothing leaves the process, and the config file is in a scratch directory.
 */
import { describe, it, expect, beforeAll, afterAll, vi } from 'vitest';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import ts from 'typescript';

/** packages/cli/__tests__/repo/ -> four levels up is the repository root. */
const REPO_ROOT = path.resolve(__dirname, '..', '..', '..', '..');
const PKG_DIR = path.join(REPO_ROOT, 'packages', 'telemetry');
const SRC_DIR = path.join(PKG_DIR, 'src');
const ENTRY = path.join(SRC_DIR, 'index.ts');
const CONFIG = path.join(SRC_DIR, 'config.ts');
const README = fs.readFileSync(path.join(PKG_DIR, 'README.md'), 'utf-8');

const KEYS_HEADING = "## What's collected";
const ENDPOINT_HEADING = '## Where events are sent';
const SWITCHES_HEADING = '## Switches';
const OFF_HEADING = '### Turning events off';
const BACK_ON_HEADING = '### Turning events back on';
const PRINT_HEADING = '### Printing events';
const EXPORTS_HEADING = '## Exports';

// ---------------------------------------------------------------------------
// The code, read as TypeScript

function parse(file: string): ts.SourceFile {
  return ts.createSourceFile(file, fs.readFileSync(file, 'utf-8'), ts.ScriptTarget.Latest, true);
}

interface EntryExport {
  name: string;
  typeOnly: boolean;
}

/** Every name the entry point exports: its own declarations and its `export { ... } from` lines. */
function entryExports(): EntryExport[] {
  const found: EntryExport[] = [];
  for (const statement of parse(ENTRY).statements) {
    if (ts.isExportDeclaration(statement)) {
      const clause = statement.exportClause;
      if (!clause || !ts.isNamedExports(clause)) {
        throw new Error(`${ENTRY}: "export *" hides its names from this suite; list them`);
      }
      for (const element of clause.elements) {
        found.push({ name: element.name.text, typeOnly: statement.isTypeOnly || element.isTypeOnly });
      }
      continue;
    }
    if (ts.isExportAssignment(statement)) throw new Error(`${ENTRY}: a default export this suite cannot read`);
    const exported =
      ts.canHaveModifiers(statement) &&
      (ts.getModifiers(statement) ?? []).some((m) => m.kind === ts.SyntaxKind.ExportKeyword);
    if (!exported) continue;
    if ((ts.isFunctionDeclaration(statement) || ts.isClassDeclaration(statement)) && statement.name) {
      found.push({ name: statement.name.text, typeOnly: false });
    } else if (ts.isVariableStatement(statement)) {
      for (const decl of statement.declarationList.declarations) {
        if (!ts.isIdentifier(decl.name)) throw new Error(`${ENTRY}: an export this suite cannot read`);
        found.push({ name: decl.name.text, typeOnly: false });
      }
    } else if (ts.isInterfaceDeclaration(statement) || ts.isTypeAliasDeclaration(statement)) {
      found.push({ name: statement.name.text, typeOnly: true });
    } else {
      throw new Error(`${ENTRY}: an export this suite cannot read: ${statement.getText().slice(0, 60)}`);
    }
  }
  return found;
}

/**
 * Every environment variable config.ts reads: `env.NAME`, `env[CONSTANT]`
 * with the constant's string, and `env[key]` inside `LIST.some(...)` with
 * every string of the list. `env` is a parameter that defaults to
 * `process.env`, or `process.env` itself.
 */
function envNamesRead(): string[] {
  const source = parse(CONFIG);
  const strings = new Map<string, string>();
  const lists = new Map<string, string[]>();
  for (const statement of source.statements) {
    if (!ts.isVariableStatement(statement)) continue;
    for (const decl of statement.declarationList.declarations) {
      if (!ts.isIdentifier(decl.name) || !decl.initializer) continue;
      let init: ts.Expression = decl.initializer;
      while (ts.isAsExpression(init)) init = init.expression;
      if (ts.isStringLiteral(init)) strings.set(decl.name.text, init.text);
      else if (ts.isArrayLiteralExpression(init) && init.elements.length > 0 && init.elements.every(ts.isStringLiteral)) {
        lists.set(decl.name.text, init.elements.map((e) => (e as ts.StringLiteral).text));
      }
    }
  }
  const isEnv = (node: ts.Expression): boolean => /^(process\.)?env$/.test(node.getText());
  const names = new Set<string>();
  const listOf = (node: ts.Node): string[] => {
    for (let up: ts.Node | undefined = node.parent; up; up = up.parent) {
      if (
        ts.isCallExpression(up) &&
        ts.isPropertyAccessExpression(up.expression) &&
        ts.isIdentifier(up.expression.expression) &&
        lists.has(up.expression.expression.text)
      ) {
        return lists.get(up.expression.expression.text)!;
      }
    }
    throw new Error(`${CONFIG}: an environment read this suite cannot name: ${node.getText()}`);
  };
  const visit = (node: ts.Node): void => {
    if (ts.isPropertyAccessExpression(node) && isEnv(node.expression)) names.add(node.name.text);
    if (ts.isElementAccessExpression(node) && isEnv(node.expression)) {
      const arg = node.argumentExpression;
      if (ts.isStringLiteral(arg)) names.add(arg.text);
      else if (ts.isIdentifier(arg) && strings.has(arg.text)) names.add(strings.get(arg.text)!);
      else for (const name of listOf(node)) names.add(name);
    }
    ts.forEachChild(node, visit);
  };
  visit(source);
  return [...names].sort();
}

/** The string literals in the body of a top-level function of config.ts. */
function literalsIn(functionName: string): string[] {
  const fn = parse(CONFIG).statements.find(
    (s): s is ts.FunctionDeclaration => ts.isFunctionDeclaration(s) && s.name?.text === functionName,
  );
  if (!fn?.body) throw new Error(`${CONFIG}: no function ${functionName}`);
  const found: string[] = [];
  const visit = (node: ts.Node): void => {
    if (ts.isStringLiteral(node)) found.push(node.text);
    ts.forEachChild(node, visit);
  };
  visit(fn.body);
  return found;
}

/** The event classes the entry point builds: the first argument of each `buildEvent("...")` call. */
function eventKindsBuilt(): string[] {
  const kinds = [...fs.readFileSync(ENTRY, 'utf-8').matchAll(/\bbuildEvent\("([a-z]+)"/g)].map((m) => m[1]);
  return [...new Set(kinds)].sort();
}

const EXPORTS = entryExports();
const ENV_NAMES = envNamesRead();

// ---------------------------------------------------------------------------
// The code, called

interface Probe {
  enabled: boolean;
  /** What `suppressedBy` holds, or null when the field is absent. */
  reason: string | null;
}

interface Facts {
  /** Per event class: the keys every event of the class carried, and the ones only some did. */
  keys: Record<string, { always: string[]; optional: string[] }>;
  /** Where the events went. */
  endpoint: string;
  /** The variables that send events elsewhere. */
  endpointVars: string[];
  /** Per variable that turns events off alone: the reason reported. */
  off: Map<string, string | null>;
  /** The variables that are off by a listed value, not by being set, each with those values. */
  offValues: Map<string, string[]>;
  /** The values with which a variable that is off when set does not count as set. */
  notSetValues: string[];
  /** The reason reported when the home is temporary. */
  temporaryHomeReason: string | null;
  /** The values that turn events back on, and the reasons they overrule. */
  onValues: string[];
  overruled: string[];
  /** `NAME=value` for each variable and value that prints events. */
  print: string[];
  /** The config file, as the page writes it: under the home directory, and under the variable that moves it. */
  configPaths: string[];
  /** What the names `import *` gives at run time. */
  runtimeExports: string[];
  probeEnv: (env: Record<string, string>) => Probe;
  probeFile: (content: string) => Probe;
}

let facts: Facts;
let scratch = '';
let restore: () => void = () => undefined;

const sorted = (values: Iterable<string>): string[] => [...values].sort();
const posix = (p: string): string => p.split(path.sep).join('/');

beforeAll(async () => {
  const config = await import('../../../telemetry/src/config.js');
  const support = await import('../../../telemetry/src/test-support.js');
  const tele = await import('../../../telemetry/src/index.js');

  // A process with none of the variables set, and a home that is not temporary.
  scratch = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'telemetry-readme-'));
  const before = Object.fromEntries(ENV_NAMES.map((name) => [name, process.env[name]]));
  for (const name of ENV_NAMES) delete process.env[name];
  const beforeSupport = support.scrubSuppressionEnv();
  restore = () => {
    support.restoreSuppressionEnv(beforeSupport);
    for (const name of ENV_NAMES) {
      if (before[name] === undefined) delete process.env[name];
      else process.env[name] = before[name];
    }
  };

  // The config file: where it is by default, and which variable moves it.
  const homeFile = config.configPaths().file;
  const configPaths = [`~/${posix(path.relative(os.homedir(), homeFile))}`];
  const movers: string[] = [];
  for (const name of ENV_NAMES) {
    const dir = path.join(scratch, 'config-home');
    process.env[name] = dir;
    const moved = config.configPaths().file;
    delete process.env[name];
    if (moved === homeFile) continue;
    movers.push(name);
    configPaths.push(`$${name}/${posix(path.relative(dir, moved))}`);
  }
  expect(movers).toHaveLength(1);
  process.env[movers[0]] = path.join(scratch, 'config-home');
  support.markPersistent(scratch);
  const file = config.configPaths().file;
  expect(file.startsWith(scratch)).toBe(true);

  // Each probe starts from events on and an install ID already stored, so
  // that nothing is derived from this machine.
  const writeFile = (content: string): void => {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, content);
  };
  const on = JSON.stringify({ enabled: true, installId: '00000000-0000-4000-8000-000000000000' });
  const load = (env: Record<string, string>): Probe => {
    const { config: loaded, suppressedBy } = config.loadConfig(env);
    return { enabled: loaded.enabled, reason: suppressedBy };
  };
  const probeEnv = (env: Record<string, string>): Probe => {
    writeFile(on);
    return load(env);
  };
  const probeFile = (content: string): Probe => {
    writeFile(content);
    return load({});
  };
  expect(probeEnv({})).toEqual({ enabled: true, reason: null });

  // Which variable turns events off, alone, and with which values.
  const SET = '1';
  const off = new Map<string, string | null>();
  const offValues = new Map<string, string[]>();
  const listed = literalsIn('envOptOut');
  for (const name of ENV_NAMES) {
    const set = probeEnv({ [name]: SET });
    if (!set.enabled) {
      off.set(name, set.reason);
      continue;
    }
    const values = listed.filter((value) => !probeEnv({ [name]: value }).enabled);
    if (values.length === 0) continue;
    off.set(name, probeEnv({ [name]: values[0] }).reason);
    offValues.set(name, values);
  }
  const offWhenSet = [...off.keys()].filter((name) => !offValues.has(name));
  const notSetValues = literalsIn('envTruthy').filter(
    (value) => value !== '' && offWhenSet.every((name) => probeEnv({ [name]: value }).enabled),
  );

  // A temporary home, and what the opt-in overrules.
  support.markTemporary(scratch);
  const temporary = probeEnv({});
  expect(temporary.enabled).toBe(false);
  const onValues: string[] = [];
  const overruled = new Set<string>();
  for (const name of offValues.keys()) {
    for (const value of literalsIn('envOptIn')) {
      const turnedOn: string[] = [];
      if (probeEnv({ [name]: value }).enabled && temporary.reason) turnedOn.push(temporary.reason);
      support.markPersistent(scratch);
      for (const other of offWhenSet) {
        const reason = off.get(other);
        if (reason && probeEnv({ [other]: SET, [name]: value }).enabled) turnedOn.push(reason);
      }
      support.markTemporary(scratch);
      if (turnedOn.length === 0) continue;
      onValues.push(value);
      for (const reason of turnedOn) overruled.add(reason);
    }
  }
  support.markPersistent(scratch);

  // Which variable prints, and which one sends events elsewhere.
  const print = ENV_NAMES.flatMap((name) =>
    literalsIn('debugPrintEnabled')
      .filter((value) => config.debugPrintEnabled({ [name]: value }))
      .map((value) => `${name}=${value}`),
  );
  const elsewhere = 'http://127.0.0.1:9/elsewhere';
  const endpointVars = ENV_NAMES.filter((name) => config.endpointURL({ [name]: elsewhere }) === elsewhere);

  // The events themselves: every function that sends, with and without the
  // optional fields. The clock moves a minute per reading, past the pause
  // the package keeps between two events.
  const sent: { url: string; body: Record<string, unknown> }[] = [];
  vi.stubGlobal('fetch', async (url: unknown, init?: { body?: unknown }) => {
    sent.push({ url: String(url), body: JSON.parse(String(init?.body)) as Record<string, unknown> });
    return new Response(null, { status: 204 });
  });
  let clock = Date.now();
  const now = vi.spyOn(Date, 'now').mockImplementation(() => (clock += 60_000));
  try {
    writeFile(on);
    await tele.init({ tool: 'readme-test', version: '0.0.0' });
    tele.start();
    await tele.track('scan');
    await tele.track('scan', { success: true, durationMs: 1, reason: tele.USAGE_REASONS[0] });
    tele.error('scan', 'E_CODE');
    await tele.flush();
    expect(sent).toHaveLength(4);
    expect(sorted(new Set(sent.map((s) => String(s.body.event))))).toEqual(eventKindsBuilt());
    expect(new Set(sent.map((s) => s.url)).size).toBe(1);
    for (const name of endpointVars) {
      process.env[name] = elsewhere;
      tele.start();
      await tele.flush();
      delete process.env[name];
      expect(sent[sent.length - 1].url).toBe(elsewhere);
    }
  } finally {
    now.mockRestore();
    vi.unstubAllGlobals();
  }
  expect(sent[0].url).toBe(config.endpointURL({}));

  const keys: Facts['keys'] = {};
  for (const kind of eventKindsBuilt()) {
    const events = sent.filter((s) => s.body.event === kind).map((s) => Object.keys(s.body));
    const all = new Set(events.flat());
    const always = [...all].filter((key) => events.every((e) => e.includes(key)));
    keys[kind] = { always: sorted(always), optional: sorted([...all].filter((key) => !always.includes(key))) };
  }

  facts = {
    keys,
    endpoint: sent[0].url,
    endpointVars,
    off,
    offValues,
    notSetValues,
    temporaryHomeReason: temporary.reason,
    onValues,
    overruled: sorted(overruled),
    print,
    configPaths,
    runtimeExports: sorted(Object.keys(tele)),
    probeEnv,
    probeFile,
  };
});

afterAll(() => {
  restore();
  if (scratch) fs.rmSync(scratch, { recursive: true, force: true });
});

// ---------------------------------------------------------------------------
// The page

/** The lines under a heading, up to the next heading of the same or a higher level. Fenced blocks hold no heading. */
function section(markdown: string, heading: string): string[] {
  const lines = markdown.split('\n');
  const start = lines.indexOf(heading);
  if (start === -1) return [];
  const level = heading.indexOf(' ');
  let fenced = false;
  let end = lines.length;
  for (let i = start + 1; i < lines.length; i++) {
    if (lines[i].startsWith('```')) fenced = !fenced;
    if (!fenced && /^#{1,6} /.test(lines[i]) && lines[i].indexOf(' ') <= level) {
      end = i;
      break;
    }
  }
  return lines.slice(start + 1, end);
}

/** The text of every code span. */
function spans(text: string): string[] {
  return [...text.matchAll(/`([^`\n]+)`/g)].map((m) => m[1]);
}

/** The cells of each body row of the first table among `lines`. */
function tableRows(lines: string[]): string[][] {
  return lines
    .filter((l) => l.startsWith('|'))
    .slice(2)
    .map((row) => row.split(/(?<!\\)\|/).slice(1, -1).map((cell) => cell.trim()));
}

const ENV_NAME = /^[A-Z][A-Z0-9_]+$/;
/** A code span that is a string in double quotes, without the quotes. */
const quoted = (text: string): string[] =>
  spans(text)
    .filter((s) => /^"[^"]*"$/.test(s))
    .map((s) => s.slice(1, -1));
/** A code span that is one lower-case word or number. */
const words = (text: string): string[] => spans(text).filter((s) => /^[a-z0-9]+$/.test(s));

function differ(what: string, page: Iterable<string>, code: Iterable<string>): string[] {
  const a = sorted(new Set(page));
  const b = sorted(new Set(code));
  return JSON.stringify(a) === JSON.stringify(b) ? [] : [`${what}: the page has [${a.join(', ')}], the code [${b.join(', ')}]`];
}

/** Point 1: what the page says each event carries, against what was sent. */
function keyProblems(readme: string): string[] {
  const rows = tableRows(section(readme, KEYS_HEADING));
  if (rows.length === 0) return [`no table under "${KEYS_HEADING}"`];
  const problems: string[] = [];
  const page: Record<string, { always: string[]; optional: string[] }> = {};
  for (const kind of Object.keys(facts.keys)) page[kind] = { always: [], optional: [] };
  for (const [keyCell, sentOn = '', example = ''] of rows) {
    const key = spans(keyCell)[0] ?? keyCell;
    const kinds = [...sentOn.matchAll(/`([a-z]+)`(\s*\(when passed\))?/g)];
    if (kinds.length === 0) problems.push(`the row of ${key} names no event`);
    for (const [, kind, whenPassed] of kinds) {
      if (!page[kind]) problems.push(`the row of ${key} names an event the package does not send: ${kind}`);
      else page[kind][whenPassed ? 'optional' : 'always'].push(key);
    }
    // The row of the key that holds the event class lists the classes.
    if (Object.keys(facts.keys).every((kind) => facts.keys[kind].always.includes(key)) && quoted(example).length > 0) {
      const classes = quoted(example).filter((value) => /^[a-z]+$/.test(value));
      if (classes.some((value) => value in facts.keys)) {
        problems.push(...differ(`the values of ${key}`, classes, Object.keys(facts.keys)));
      }
    }
  }
  for (const kind of Object.keys(facts.keys)) {
    problems.push(...differ(`keys of every ${kind} event`, page[kind].always, facts.keys[kind].always));
    problems.push(...differ(`keys of a ${kind} event when passed`, page[kind].optional, facts.keys[kind].optional));
  }
  return problems;
}

/** Point 2: where the page says events go. */
function endpointProblems(readme: string): string[] {
  const problems: string[] = [];
  const host = new URL(facts.endpoint).host;
  const domain = host.split('.').slice(-2).join('.');
  const inSection = spans(section(readme, ENDPOINT_HEADING).join('\n'));
  const urls = inSection.filter((s) => /^https?:\/\//.test(s));
  problems.push(...differ(`addresses under "${ENDPOINT_HEADING}"`, urls, [facts.endpoint]));
  problems.push(...differ(`variables under "${ENDPOINT_HEADING}"`, inSection.filter((s) => ENV_NAME.test(s)), facts.endpointVars));
  // Anywhere on the page: a host of the endpoint's domain is the endpoint's host.
  const hosts = spans(readme).filter((s) => /^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(s) && (s === domain || s.endsWith(`.${domain}`)));
  if (!hosts.includes(host)) problems.push(`the page names no host ${host}`);
  for (const other of hosts.filter((h) => h !== host)) problems.push(`the page names the host ${other}, the code sends to ${host}`);
  return problems;
}

/** Point 3: the switches the page names. */
function switchProblems(readme: string): string[] {
  const problems: string[] = [];
  const offLines = section(readme, OFF_HEADING);
  const rows = tableRows(offLines);
  if (rows.length === 0) return [`no table under "${OFF_HEADING}"`];

  // The table: each variable with its reason, and the rows that name none.
  const named: string[] = [];
  const reasonsWithoutVariable: (string | null)[] = [];
  for (const [switchCell, when = '', reasonCell = ''] of rows) {
    const names = spans(switchCell).filter((s) => ENV_NAME.test(s));
    const reason = quoted(reasonCell)[0] ?? null;
    named.push(...names);
    for (const name of names) {
      if (!facts.off.has(name)) continue;
      if (facts.off.get(name) !== reason) {
        problems.push(`${name}: the page gives the reason ${reason}, the code reports ${facts.off.get(name)}`);
      }
      const values = facts.offValues.get(name);
      if (values) problems.push(...differ(`the values of ${name} that turn events off`, words(when), values));
    }
    if (names.length > 0) continue;
    reasonsWithoutVariable.push(reason);
    // A row about the config file: what it says the file holds turns events off.
    for (const member of spans(when).filter((s) => /^"[A-Za-z]+":/.test(s))) {
      const probe = facts.probeFile(`{${member}}`);
      if (probe.enabled) problems.push(`a config file that holds ${member} leaves events on`);
      if (probe.reason !== reason) problems.push(`config file with ${member}: the page gives the reason ${reason}, the code reports ${probe.reason}`);
    }
  }
  problems.push(...differ(`variables in the table under "${OFF_HEADING}"`, named, facts.off.keys()));
  if (!reasonsWithoutVariable.includes(facts.temporaryHomeReason)) {
    problems.push(`no row without a variable gives the reason ${facts.temporaryHomeReason}, which a temporary home reports`);
  }
  if (!rows.some(([, when = '']) => spans(when).some((s) => /^"[A-Za-z]+":/.test(s)))) {
    problems.push('no row says what the config file holds when events are off');
  }

  // The sentence on what counts as set.
  const counts = offLines.filter((l) => l.includes('counts as set'));
  problems.push(...differ('the values with which a variable does not count as set', words(counts.join('\n')), facts.notSetValues));

  // Where the config file is.
  for (const where of facts.configPaths) {
    if (!spans(readme).includes(where)) problems.push(`the page does not give the config file as ${where}`);
  }

  // The opt-in: its values, and the reasons it overrules, in the sentence that names them.
  const backOn = section(readme, BACK_ON_HEADING).join('\n');
  const sentence = backOn.split('nowhere else')[0];
  problems.push(...differ(`the values under "${BACK_ON_HEADING}"`, words(sentence), facts.onValues));
  problems.push(...differ(`the reasons the opt-in overrules`, quoted(sentence), facts.overruled));
  problems.push(...differ(`the variable under "${BACK_ON_HEADING}"`, spans(sentence).filter((s) => ENV_NAME.test(s)), facts.offValues.keys()));

  // Printing.
  const assignments = (text: string): string[] => [...text.matchAll(/\b([A-Z][A-Z0-9_]+)=([A-Za-z0-9]+)/g)].map((m) => m[0]);
  problems.push(...differ(`what prints events under "${PRINT_HEADING}"`, assignments(section(readme, PRINT_HEADING).join('\n')), facts.print));

  // The whole page: every variable the code reads is named, every variable
  // under "Switches" is one the code reads, and every `NAME=value` sets one,
  // unless its line says the variable is not used, which is then checked.
  const everySpan = spans(readme);
  for (const name of ENV_NAMES) {
    if (!everySpan.some((s) => s === name || s.startsWith(`${name}=`))) problems.push(`the page does not name ${name}, which the code reads`);
  }
  for (const name of spans(section(readme, SWITCHES_HEADING).join('\n')).filter((s) => ENV_NAME.test(s))) {
    if (!ENV_NAMES.includes(name)) problems.push(`the page names ${name} as a switch, the code does not read it`);
  }
  for (const line of readme.split('\n')) {
    for (const assignment of assignments(line)) {
      const [name, value] = assignment.split('=');
      if (line.includes('is not used')) {
        if (ENV_NAMES.includes(name) || !facts.probeEnv({ [name]: value }).enabled) {
          problems.push(`the page says ${assignment} is not used, the code reads it`);
        }
      } else if (!ENV_NAMES.includes(name)) {
        problems.push(`the page sets ${assignment}, the code does not read ${name}`);
      }
    }
  }
  return problems;
}

/** Point 4: the exports the page lists. */
function exportProblems(readme: string): string[] {
  const problems: string[] = [];
  const listed: EntryExport[] = [];
  for (const line of section(readme, EXPORTS_HEADING)) {
    const entry = /^- `([A-Za-z_$][\w$]*)[^`]*`( \(type\))?:?(.*)$/.exec(line);
    if (!entry) continue;
    listed.push({ name: entry[1], typeOnly: Boolean(entry[2]) });
    if (entry[3].trim().length < 10) problems.push(`the entry of ${entry[1]} does not say what it does`);
  }
  problems.push(...differ(`names under "${EXPORTS_HEADING}"`, listed.map((e) => e.name), EXPORTS.map((e) => e.name)));
  if (new Set(listed.map((e) => e.name)).size !== listed.length) problems.push('a name is listed twice');
  for (const entry of listed) {
    const exported = EXPORTS.find((e) => e.name === entry.name);
    if (exported && exported.typeOnly !== entry.typeOnly) {
      problems.push(`${entry.name}: the page ${entry.typeOnly ? 'calls' : 'does not call'} it a type`);
    }
  }
  // The examples call the package as `tele`: each member they use is an export.
  const values = EXPORTS.filter((e) => !e.typeOnly).map((e) => e.name);
  for (const [, member] of readme.matchAll(/\btele\.([A-Za-z_$][\w$]*)/g)) {
    if (!values.includes(member)) problems.push(`the page uses tele.${member}, which the entry point does not export`);
  }
  return problems;
}

/** Every occurrence of `find` replaced, with a check that there was one. */
function changed(readme: string, find: string | RegExp, replacement: string): string {
  const out = typeof find === 'string' ? readme.split(find).join(replacement) : readme.replace(find, replacement);
  expect(out, `nothing to change for ${String(find)}`).not.toBe(readme);
  return out;
}

// ---------------------------------------------------------------------------

describe('the code this suite reads', () => {
  it('reads the environment in config.ts only', () => {
    const others = fs
      .readdirSync(SRC_DIR)
      .filter((name) => name.endsWith('.ts') && !name.endsWith('.test.ts') && name !== 'test-support.ts' && name !== 'config.ts');
    expect(others).toContain('index.ts');
    for (const name of others) {
      expect(fs.readFileSync(path.join(SRC_DIR, name), 'utf-8'), name).not.toMatch(/process\.env|\benv\s*[.[]/);
    }
  });

  it('exports at run time the names the entry point declares as values', () => {
    expect(facts.runtimeExports).toEqual(sorted(EXPORTS.filter((e) => !e.typeOnly).map((e) => e.name)));
  });

  it('found events, switches and exports to compare the page with', () => {
    expect(Object.keys(facts.keys).length).toBeGreaterThan(0);
    for (const kind of Object.keys(facts.keys)) expect(facts.keys[kind].always.length).toBeGreaterThan(0);
    expect(facts.off.size).toBeGreaterThan(0);
    expect(facts.offValues.size).toBeGreaterThan(0);
    expect(facts.notSetValues.length).toBeGreaterThan(0);
    expect(facts.onValues.length).toBeGreaterThan(0);
    expect(facts.print.length).toBeGreaterThan(0);
    expect(facts.endpointVars.length).toBeGreaterThan(0);
    expect(EXPORTS.some((e) => e.typeOnly)).toBe(true);
  });
});

describe('packages/telemetry/README.md', () => {
  it('says which keys each event carries, as the package sends them', () => {
    expect(keyProblems(README)).toEqual([]);
  });

  it('says where events are sent, as the package sends them', () => {
    expect(endpointProblems(README)).toEqual([]);
  });

  it('names every switch the package honours, and no other', () => {
    expect(switchProblems(README)).toEqual([]);
  });

  it('lists every export of the entry point, and no other name', () => {
    expect(exportProblems(README)).toEqual([]);
  });
});

describe('a change in the README alone fails', () => {
  it('a key that is renamed, dropped, added or moved to another event', () => {
    const keys = sorted(new Set(Object.values(facts.keys).flatMap((k) => [...k.always, ...k.optional])));
    for (const key of keys) {
      expect(keyProblems(changed(README, `\`${key}\``, `\`${key}_x\``)), key).not.toEqual([]);
      const without = README.split('\n').filter((l) => !l.startsWith(`| \`${key}\``)).join('\n');
      expect(without).not.toBe(README);
      expect(keyProblems(without), key).not.toEqual([]);
    }
    const lines = README.split('\n');
    const last = lines.findLastIndex((l) => l.startsWith(`| \`${keys[0]}\``));
    lines.splice(last + 1, 0, lines[last].replace(`\`${keys[0]}\``, '`country`'));
    expect(keyProblems(lines.join('\n'))).not.toEqual([]);
    expect(keyProblems(changed(README, / \(when passed\)/, ''))).not.toEqual([]);
  });

  it('another host or another path for the endpoint', () => {
    const url = new URL(facts.endpoint);
    expect(endpointProblems(changed(README, url.host, `elsewhere.${url.host}`))).not.toEqual([]);
    expect(endpointProblems(changed(README, `\`${facts.endpoint}\``, `\`${url.origin}/v2/event\``))).not.toEqual([]);
    expect(endpointProblems(changed(README, `\`${facts.endpoint}\``, `\`${facts.endpoint.replace(url.host, 'example.com')}\``))).not.toEqual([]);
    for (const name of facts.endpointVars) {
      expect(endpointProblems(changed(README, new RegExp(`\\b${name}\\b`, 'g'), `${name}_X`)), name).not.toEqual([]);
    }
  });

  it('a switch that is renamed, dropped or added, or a value or reason that is changed', () => {
    for (const name of ENV_NAMES) {
      expect(switchProblems(changed(README, new RegExp(`\\b${name}\\b`, 'g'), `${name}_X`)), name).not.toEqual([]);
    }
    const rows = section(README, OFF_HEADING).filter((l) => l.startsWith('|')).slice(2);
    for (const row of rows) {
      expect(switchProblems(changed(README, `${row}\n`, '')), row).not.toEqual([]);
    }
    expect(switchProblems(changed(README, `${rows[0]}\n`, `${rows[0]}\n| \`NO_TELEMETRY\` | it is set | none |\n`))).not.toEqual([]);
    for (const reason of new Set([...facts.off.values(), facts.temporaryHomeReason])) {
      if (!reason) continue;
      const cell = new RegExp(`\\| \`"${reason}"\` \\|`, 'g');
      expect(switchProblems(changed(README, cell, '| `"other"` |')), reason).not.toEqual([]);
    }
    for (const values of facts.offValues.values()) {
      expect(switchProblems(changed(README, `\`${values[0]}\`, `, '')), values[0]).not.toEqual([]);
    }
    expect(switchProblems(changed(README, `\`${facts.onValues[0]}\`, `, ''))).not.toEqual([]);
    for (const assignment of facts.print) {
      expect(switchProblems(changed(README, assignment, `${assignment}s`)), assignment).not.toEqual([]);
    }
    expect(switchProblems(`${README}\nSet \`TELEMETRY_OFF=1\` to turn events off.\n`)).not.toEqual([]);
  });

  it('an export that is dropped, or a name that is not exported', () => {
    for (const { name } of EXPORTS) {
      const without = README.split('\n').filter((l) => !new RegExp(`^- \`${name}\\b`).test(l)).join('\n');
      expect(without, name).not.toBe(README);
      expect(exportProblems(without), name).not.toEqual([]);
    }
    const heading = `${EXPORTS_HEADING}\n`;
    expect(exportProblems(changed(README, heading, `${heading}\n- \`reset()\`: deletes the install ID and the config file.\n`))).not.toEqual([]);
    expect(exportProblems(`${README}\n\`\`\`ts\ntele.reset();\n\`\`\`\n`)).not.toEqual([]);
  });
});
