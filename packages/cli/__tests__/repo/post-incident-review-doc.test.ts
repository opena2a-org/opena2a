/**
 * docs/post-incident-review.md tells a reader which commands to run after an
 * incident, where the audit log is and when it rotates. This suite fails when
 * one of those stops being what the code holds:
 *
 * 1. Commands: each `opena2a identity <sub>` the page shows is a case of the
 *    subcommand switch in src/commands/identity.ts.
 * 2. Flags: each flag shown with a command is an option row of the help that
 *    `opena2a identity <sub> --help` prints.
 * 3. Rotation: the size in MB and the number of generations kept are the
 *    MAX_AUDIT_SIZE and MAX_ROTATED_LOGS of packages/aim-core/src/audit.ts.
 * 4. Path: each path to the log ends in the data directory and file name
 *    aim-core writes to, which are aim-core/audit.jsonl today.
 *
 * It reads files only. Nothing here starts a process or reaches the network.
 * The jq examples of the page are run against the build by
 * __tests__/docs/post-incident-review-jq-examples.test.ts.
 */
import { describe, it, expect } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { IDENTITY_HELP, printSubcommandHelp } from '../../src/util/subcommand-help.js';

const CLI_ROOT = path.resolve(__dirname, '..', '..');
const REPO_ROOT = path.resolve(CLI_ROOT, '..', '..');
const DOC = 'docs/post-incident-review.md';
const IDENTITY_SOURCE = 'packages/cli/src/commands/identity.ts';
const AUDIT_SOURCE = 'packages/aim-core/src/audit.ts';
const AIM_CORE_SOURCE = 'packages/aim-core/src/index.ts';
const MIB = 1024 * 1024;

function read(relative: string): string {
  return fs.readFileSync(path.join(REPO_ROOT, relative), 'utf-8');
}

/** The one match of `pattern` in `source`, or an error that names the file. */
function capture(source: string, pattern: RegExp, file: string, what: string): string {
  const match = pattern.exec(source);
  if (!match) throw new Error(`${file}: ${what} not found`);
  return match[1];
}

/**
 * What the page shows as code: the code spans of its prose and the lines of
 * its fenced blocks, without the comment lines of a block.
 */
function codeOf(markdown: string): string[] {
  const out: string[] = [];
  let fenced = false;
  for (const line of markdown.split('\n')) {
    if (line.startsWith('```')) {
      fenced = !fenced;
    } else if (!fenced) {
      out.push(...[...line.matchAll(/`([^`]+)`/g)].map((m) => m[1]));
    } else if (line.trim() !== '' && !line.trim().startsWith('#')) {
      out.push(line.trim());
    }
  }
  return out;
}

interface Invocation {
  readonly shown: string;
  readonly sub: string | undefined;
  readonly flags: string[];
}

/** Each `opena2a identity ...` in the code, one per command of a pipeline or list. */
function identityInvocations(code: string[]): Invocation[] {
  const out: Invocation[] = [];
  for (const text of code) {
    for (const command of text.split(/\|\||&&|[|;]/)) {
      const words = command.trim().split(/\s+/);
      if (words[0] === 'npx') words.shift();
      if (words[0] !== 'opena2a' || words[1] !== 'identity') continue;
      const rest = words.slice(2);
      out.push({
        shown: command.trim(),
        sub: rest[0]?.startsWith('-') ? undefined : rest[0],
        flags: rest.filter((word) => word.startsWith('-')).map((word) => word.split('=')[0]),
      });
    }
  }
  return out;
}

/** The case labels of the `switch (sub)` that dispatches `opena2a identity <sub>`. */
function identityCases(): string[] {
  const body = capture(read(IDENTITY_SOURCE), /\n {2}switch \(sub\) \{\n([\s\S]*?)\n {2}\}\n/, IDENTITY_SOURCE, 'switch (sub)');
  return [...body.matchAll(/^ {4}case '([^']+)':/gm)].map((m) => m[1]);
}

/** The flags of the option rows `opena2a identity <sub> --help` prints; none when it has no help of its own. */
function helpFlags(sub: string): string[] {
  const chunks: string[] = [];
  const write = process.stdout.write;
  process.stdout.write = ((chunk: string | Uint8Array) => {
    chunks.push(String(chunk));
    return true;
  }) as typeof process.stdout.write;
  try {
    printSubcommandHelp('identity', sub, IDENTITY_HELP);
  } finally {
    process.stdout.write = write;
  }
  // An option row is indented by two columns and starts with its flag; a
  // wrapped description is indented further and an example starts with `opena2a`.
  return chunks
    .join('')
    .split('\n')
    .filter((line) => /^ {2}-/.test(line))
    .flatMap((line) => line.trim().split(/ {2,}/)[0].match(/--?[A-Za-z][\w-]*/g) ?? []);
}

describe(DOC, () => {
  const page = read(DOC);
  const code = codeOf(page);

  it('every command and figure on the page is what the code holds', () => {
    // 1. Commands, and 2. their flags.
    const invocations = identityInvocations(code);
    expect(invocations.length, 'the page shows no `opena2a identity` command').toBeGreaterThan(0);
    const cases = identityCases();
    expect(cases.length, `${IDENTITY_SOURCE}: the switch has no case`).toBeGreaterThan(0);
    for (const { shown, sub, flags } of invocations) {
      expect(sub, `\`${shown}\` names no subcommand`).toBeDefined();
      expect(cases, `\`${shown}\`: "${sub}" is not a case in ${IDENTITY_SOURCE}`).toContain(sub);
      if (flags.length === 0) continue;
      const known = helpFlags(sub as string);
      for (const flag of flags) {
        expect(known, `\`${shown}\`: ${flag} is not in the help of identity ${sub}`).toContain(flag);
      }
    }
    expect(invocations.flatMap((i) => i.flags).length, 'the page shows no flag').toBeGreaterThan(0);

    // 3. Rotation figures.
    const audit = read(AUDIT_SOURCE);
    const maxSize = capture(audit, /\bconst MAX_AUDIT_SIZE = (\d+(?: \* \d+)*);/, AUDIT_SOURCE, 'MAX_AUDIT_SIZE')
      .split(' * ')
      .reduce((product, factor) => product * Number(factor), 1);
    const maxRotated = Number(capture(audit, /\bconst MAX_ROTATED_LOGS = (\d+);/, AUDIT_SOURCE, 'MAX_ROTATED_LOGS'));

    const sizes = [...page.matchAll(/(\d+(?:\.\d+)?) ?MB\b/g)].map((m) => Number(m[1]) * MIB);
    expect(sizes, 'the rotation size, in MB').toEqual([maxSize]);
    const kept = [...page.matchAll(/\blast (\d+) generations kept\b/g)].map((m) => Number(m[1]));
    expect(kept, 'the number of rotated logs kept').toEqual([maxRotated]);

    // 4. Path of the log.
    const dataDir = capture(
      read(AIM_CORE_SOURCE),
      /defaultDataDir\(\): string \{\s*return path\.join\(opena2aHome\(\), '([^']+)'\);/,
      AIM_CORE_SOURCE,
      'the data directory of defaultDataDir()',
    );
    const logFile = capture(audit, /\bconst AUDIT_FILE = '([^']+)';/, AUDIT_SOURCE, 'AUDIT_FILE');
    const logPaths = code.flatMap((text) => text.split(/\s+/)).filter((word) => word.includes(logFile));
    expect(logPaths.length, 'the page shows no path to the log').toBeGreaterThan(0);
    for (const logPath of logPaths) {
      expect(logPath.endsWith(`/${dataDir}/${logFile}`), `${logPath} is not ${dataDir}/${logFile}`).toBe(true);
    }
  });
});
