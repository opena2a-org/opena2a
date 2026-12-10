/**
 * docs/testing/readme-claims.md lists what the root README.md says the CLI
 * does, with the test that proves each claim or the word `unproven`. This
 * suite keeps the ledger in step with the README and with the test files it
 * names. It fails when:
 *
 * 1. a command shown in the README's Quick start, What you can do, Built-in
 *    help or Telemetry section has no row in the ledger;
 * 2. a row names a test file that does not exist, or a title that is not the
 *    title of a test in that file;
 * 3. a row is neither `proven` nor `unproven`;
 * 4. the counts the ledger ends with do not equal its rows.
 *
 * A README command is a line of a fenced block in one of those sections
 * (with its `# comment` dropped), or a code span in their prose that starts
 * with the program name, sets an environment variable (`NAME=value`) or is a
 * flag (`--name`). `npx opena2a-cli` is read as `opena2a`, as the README's
 * note under Built-in help says. A command is covered by a row whose Command
 * is that command; a flag or an environment setting is covered by a row
 * whose Command holds it as a word.
 *
 * Whether a named test still proves its claim is left to the reader of the
 * ledger: this suite checks that the test exists, not what it asserts.
 *
 * It reads files only: no build step, no process, no network.
 */
import { describe, it, expect } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';

/** packages/cli/__tests__/repo/ -> four levels up is the repository root. */
const REPO_ROOT = path.resolve(__dirname, '..', '..', '..', '..');
const README_REL = 'README.md';
const LEDGER_REL = 'docs/testing/readme-claims.md';

/** The README sections whose commands the ledger must cover. */
const SECTIONS = ['Quick start', 'What you can do', 'Built-in help', 'Telemetry'] as const;

/** The ledger table's header cells, in order. */
const COLUMNS = ['Claim (README\'s words)', 'Command', 'Proof', 'Test file', 'Test title', 'Gap or note'] as const;

const PROGRAM = 'opena2a';
const FENCE = /^\s*(?:`{3}|~{3})/;
/** A fence that opens a block of shell commands. */
const SHELL_FENCE = /^\s*(?:`{3}|~{3})\s*(?:bash|sh|shell|zsh)\s*$/;
const ENV_SETTING = /^[A-Z][A-Z0-9_]*=\S+$/;
const FLAG = /^--[a-z][a-z0-9-]*$/;
const CLOSING = /^Proven: (\d+)\. Unproven: (\d+)\.$/;

function read(rel: string): string {
  return fs.readFileSync(path.join(REPO_ROOT, rel), 'utf-8');
}

// ---------------------------------------------------------------------------
// README commands
// ---------------------------------------------------------------------------

/** The body of each `## ` section, by heading text. */
function sections(markdown: string): Map<string, string[]> {
  const out = new Map<string, string[]>();
  let current: string[] | undefined;
  for (const line of markdown.split('\n')) {
    const heading = /^## (.+?)\s*$/.exec(line);
    if (heading) {
      current = [];
      out.set(heading[1], current);
    } else if (current) {
      current.push(line);
    }
  }
  return out;
}

/** `npx opena2a-cli x` and `npx -y opena2a-cli x` are `opena2a x`; spaces are collapsed. */
function normalise(command: string): string {
  return command
    .trim()
    .replace(/\s+/g, ' ')
    .replace(/(^|\s)npx (?:-y )?opena2a-cli(?=\s|$)/g, `$1${PROGRAM}`);
}

function codeSpans(line: string): string[] {
  return [...line.matchAll(/`([^`]+)`/g)].map((m) => m[1]);
}

function isProgramCommand(text: string): boolean {
  return text === PROGRAM || text.startsWith(`${PROGRAM} `);
}

/** Every command the four sections show, in the order they show it. */
function readmeCommands(readme: string): { section: string; command: string }[] {
  const bySection = sections(readme);
  const found: { section: string; command: string }[] = [];
  for (const section of SECTIONS) {
    const body = bySection.get(section);
    if (body === undefined) throw new Error(`README.md has no "## ${section}" section`);
    let inFence = false;
    let shellFence = false;
    for (const line of body) {
      if (FENCE.test(line)) {
        inFence = !inFence;
        shellFence = inFence && SHELL_FENCE.test(line);
        continue;
      }
      if (inFence) {
        // A block without a shell language is output the README shows, not a command.
        if (!shellFence) continue;
        const command = normalise(line.replace(/\s+#\s.*$/, ''));
        if (command !== '') found.push({ section, command });
        continue;
      }
      for (const span of codeSpans(line)) {
        const text = normalise(span);
        if (isProgramCommand(text) || ENV_SETTING.test(text) || FLAG.test(text)) {
          found.push({ section, command: text });
        }
      }
    }
  }
  return found;
}

// ---------------------------------------------------------------------------
// The ledger
// ---------------------------------------------------------------------------

interface Row {
  /** 1-based line in the ledger. */
  line: number;
  claim: string;
  command: string;
  proof: string;
  testFile: string;
  testTitle: string;
  gap: string;
}

function cells(line: string): string[] {
  return line.trim().replace(/^\|/, '').replace(/\|$/, '').split('|').map((c) => c.trim());
}

/** The one code span a cell holds, or undefined when it holds anything else. */
function soleSpan(cell: string): string | undefined {
  const m = /^`([^`]+)`$/.exec(cell);
  return m ? m[1] : undefined;
}

/** The rows of the ledger table. Throws when there is no table with the expected header. */
function ledgerRows(ledger: string): Row[] {
  const lines = ledger.split('\n');
  const header = lines.findIndex((l) => l.startsWith('|') && cells(l).join('|') === COLUMNS.join('|'));
  if (header === -1) throw new Error(`${LEDGER_REL} has no table with the columns ${COLUMNS.join(', ')}`);
  const rows: Row[] = [];
  for (let i = header + 2; i < lines.length && lines[i].startsWith('|'); i++) {
    const c = cells(lines[i]);
    if (c.length !== COLUMNS.length) {
      throw new Error(`${LEDGER_REL}:${i + 1} has ${c.length} cells, not ${COLUMNS.length}`);
    }
    rows.push({
      line: i + 1,
      claim: c[0],
      command: soleSpan(c[1]) ?? c[1],
      proof: c[2],
      testFile: c[3],
      testTitle: c[4],
      gap: c[5],
    });
  }
  return rows;
}

function escapeRegExp(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/** `title` is written as the title of an `it(...)` or `test(...)` in `source`. */
function isTestTitle(source: string, title: string): boolean {
  const call = /\b(?:it|test)(?:\.(?:only|skip|concurrent|fails))?\(\s*/.source;
  return ['\'', '"', '`'].some((q) =>
    new RegExp(`${call}${q}${escapeRegExp(title)}${q}`).test(source));
}

/** What is wrong with each row, as `ledger:line: problem`. Empty when every row holds. */
function rowProblems(rows: Row[], readFile: (rel: string) => string | undefined): string[] {
  const problems: string[] = [];
  for (const row of rows) {
    const at = `${LEDGER_REL}:${row.line}`;
    if (row.claim === '') problems.push(`${at}: the claim is empty`);
    if (!isProgramCommand(row.command) && !row.command.includes(` ${PROGRAM} `)) {
      problems.push(`${at}: the command "${row.command}" is not one code span holding an ${PROGRAM} command`);
    }
    if (row.proof === 'proven') {
      const file = soleSpan(row.testFile);
      const title = soleSpan(row.testTitle);
      if (file === undefined || title === undefined) {
        problems.push(`${at}: a proven row names its test file and its test title, each as one code span`);
        continue;
      }
      if (!/\.test\.(?:ts|mts|js|mjs)$/.test(file)) {
        problems.push(`${at}: ${file} is not a test file`);
        continue;
      }
      const source = readFile(file);
      if (source === undefined) {
        problems.push(`${at}: ${file} does not exist`);
        continue;
      }
      if (!isTestTitle(source, title)) {
        problems.push(`${at}: ${file} has no test titled "${title}"`);
      }
    } else if (row.proof === 'unproven') {
      if (row.testFile !== '' || row.testTitle !== '') {
        problems.push(`${at}: an unproven row names no test`);
      }
      if (row.gap === '') problems.push(`${at}: an unproven row says what is missing`);
    } else {
      problems.push(`${at}: the proof is "${row.proof}", neither proven nor unproven`);
    }
  }
  return problems;
}

/** The README commands no row covers. */
function uncovered(commands: { section: string; command: string }[], rows: Row[]): string[] {
  const rowCommands = rows.map((r) => normalise(r.command));
  return commands
    .filter(({ command }) => {
      if (isProgramCommand(command)) return !rowCommands.includes(command);
      return !rowCommands.some((rc) => rc.split(' ').includes(command));
    })
    .map(({ section, command }) => `${section}: ${command}`);
}

/** The ledger's last line, as written. */
function closingLine(text: string): string {
  return text.trimEnd().split('\n').pop() ?? '';
}

/** The counts the ledger ends with, or undefined when its last line is not the closing line. */
function closingCounts(ledger: string): { proven: number; unproven: number } | undefined {
  const m = CLOSING.exec(closingLine(ledger).trim());
  return m ? { proven: Number(m[1]), unproven: Number(m[2]) } : undefined;
}

function countsProblem(ledger: string, rows: Row[]): string | undefined {
  const closing = closingCounts(ledger);
  if (closing === undefined) {
    return `${LEDGER_REL} does not end with a line "Proven: N. Unproven: M."`;
  }
  const proven = rows.filter((r) => r.proof === 'proven').length;
  const unproven = rows.filter((r) => r.proof === 'unproven').length;
  if (closing.proven !== proven || closing.unproven !== unproven || proven + unproven !== rows.length) {
    return `${LEDGER_REL} ends with ${closing.proven} proven and ${closing.unproven} unproven; ` +
      `its ${rows.length} rows hold ${proven} proven and ${unproven} unproven`;
  }
  return undefined;
}

function readRepoFile(rel: string): string | undefined {
  const abs = path.resolve(REPO_ROOT, rel);
  if (!abs.startsWith(REPO_ROOT + path.sep)) return undefined;
  return fs.existsSync(abs) && fs.statSync(abs).isFile() ? fs.readFileSync(abs, 'utf-8') : undefined;
}

// ---------------------------------------------------------------------------
// The suite
// ---------------------------------------------------------------------------

const readme = read(README_REL);
const ledger = read(LEDGER_REL);

describe('docs/testing/readme-claims.md accounts for every command the README shows', () => {
  it('reads commands from each of the four README sections', () => {
    const commands = readmeCommands(readme);
    for (const section of SECTIONS) {
      expect(commands.some((c) => c.section === section), `no command read from "## ${section}"`).toBe(true);
    }
  });

  it('has a table of rows', () => {
    expect(ledgerRows(ledger).length).toBeGreaterThan(0);
  });

  it('every command in Quick start, What you can do, Built-in help and Telemetry has a row', () => {
    expect(uncovered(readmeCommands(readme), ledgerRows(ledger))).toEqual([]);
  });

  it('every row is proven by a test that exists, or is marked unproven with what is missing', () => {
    expect(rowProblems(ledgerRows(ledger), readRepoFile)).toEqual([]);
  });

  it('the closing counts equal the proven and unproven rows', () => {
    expect(countsProblem(ledger, ledgerRows(ledger))).toBeUndefined();
  });
});

describe('the ledger checks fail on a planted fault', () => {
  const rows = ledgerRows(ledger);
  const proven = rows.find((r) => r.proof === 'proven');
  /** The commands of a planted README that no row covers and the real README does not show. */
  const newlyUncovered = (planted: string): string[] => {
    const before = new Set(uncovered(readmeCommands(readme), rows));
    return uncovered(readmeCommands(planted), rows).filter((c) => !before.has(c));
  };

  it('a README command with no row', () => {
    const planted = readme.replace(
      '## Built-in help\n\n```bash\n',
      '## Built-in help\n\n```bash\nopena2a no-such-command --planted   # planted\n',
    );
    expect(planted).not.toBe(readme);
    expect(newlyUncovered(planted)).toEqual(['Built-in help: opena2a no-such-command --planted']);
  });

  it('a flag or an environment setting in prose with no row', () => {
    const planted = readme.replace(
      '## Telemetry\n',
      '## Telemetry\n\nSet `OPENA2A_PLANTED=1` or pass `--planted-flag`.\n',
    );
    expect(newlyUncovered(planted)).toEqual(['Telemetry: OPENA2A_PLANTED=1', 'Telemetry: --planted-flag']);
  });

  it('a missing README section', () => {
    expect(() => readmeCommands(readme.replace('## Built-in help', '## Help'))).toThrow(/Built-in help/);
  });

  it('a test file that does not exist, and a title the file does not hold', () => {
    expect(proven).toBeDefined();
    const missingFile = { ...proven!, testFile: '`packages/cli/__tests__/no-such.test.ts`' };
    const missingTitle = { ...proven!, testTitle: '`no test has this planted title`' };
    expect(rowProblems([missingFile, missingTitle], readRepoFile)).toEqual([
      `${LEDGER_REL}:${proven!.line}: packages/cli/__tests__/no-such.test.ts does not exist`,
      `${LEDGER_REL}:${proven!.line}: ${soleSpan(proven!.testFile)} has no test titled "no test has this planted title"`,
    ]);
  });

  it('a title that occurs in the file only outside a test call', () => {
    const source = "describe('a group', () => {\n  // 'a comment'\n  it('a test', () => {});\n});\n";
    expect(isTestTitle(source, 'a test')).toBe(true);
    expect(isTestTitle(source, 'a group')).toBe(false);
    expect(isTestTitle(source, 'a comment')).toBe(false);
  });

  it('a row that is neither proven nor unproven', () => {
    const row = { ...proven!, proof: 'partly' };
    expect(rowProblems([row], readRepoFile)).toEqual([
      `${LEDGER_REL}:${proven!.line}: the proof is "partly", neither proven nor unproven`,
    ]);
  });

  it('an unproven row that names a test or says nothing of what is missing', () => {
    const row = { ...proven!, proof: 'unproven', gap: '' };
    expect(rowProblems([row], readRepoFile)).toEqual([
      `${LEDGER_REL}:${proven!.line}: an unproven row names no test`,
      `${LEDGER_REL}:${proven!.line}: an unproven row says what is missing`,
    ]);
  });

  it('closing counts that do not equal the rows', () => {
    const closing = closingCounts(ledger);
    expect(closing).toBeDefined();
    const off = ledger.trimEnd().replace(closingLine(ledger), `Proven: ${closing!.proven + 1}. Unproven: ${closing!.unproven}.`);
    expect(countsProblem(off, rows)).toMatch(/ends with \d+ proven/);
    expect(countsProblem(`${ledger}\nA line after the counts.\n`, rows)).toMatch(/does not end with/);
  });
});
