/**
 * Make a Python source bind `os` at module level.
 *
 * `protect` rewrites a hardcoded credential in a .py file to
 * `os.environ.get('NAME')`. In a file that never imports `os` that line stops
 * the program with NameError, so the rewrite has to bring the import with it.
 *
 * The import goes after everything Python requires or expects to come first:
 * a shebang and the comment lines that lead the file, the module docstring,
 * and the `from __future__ import` lines. It goes before the first other
 * statement.
 *
 * Returns the source unchanged when it already binds `os` at module level,
 * the source with one `import os` line added when it does not, and null when
 * the source cannot be read with certainty (a string or a bracket that never
 * closes): the caller then leaves the file as it is.
 */
export function ensurePythonOsImport(source: string): string | null {
  const scan = scanPython(source);
  if (scan === null) return null;
  if (bindsOsAtModuleLevel(scan.lines)) return source;

  let insertAt = scan.leadingCommentsEnd;
  let index = 0;

  const first = scan.lines[0];
  if (first !== undefined && first.indent === 0 && first.code.startsWith(STRING)) {
    if (isOnlyStrings(first.code)) {
      insertAt = first.end;
      index = 1;
    } else if (/^[\0\s]*;/.test(first.code)) {
      // `"""doc"""; x = 1`: no line boundary separates the docstring from the
      // statement after it, and an import above it would end its being the
      // docstring.
      return null;
    }
  }

  for (; index < scan.lines.length; index++) {
    const line = scan.lines[index];
    if (line.indent !== 0 || !/^from\s+__future__\s+import\b/.test(line.code)) break;
    // `from __future__ import annotations; x = 1`: the same, for a statement
    // that shares the line of a __future__ import.
    if (/;\s*\S/.test(line.code)) return null;
    insertAt = line.end;
  }

  const eol = source.includes('\r\n') ? '\r\n' : '\n';
  const before = source.slice(0, insertAt);
  const startsLine = insertAt === scan.start || before.endsWith('\n');
  return `${before}${startsLine ? '' : eol}import os${eol}${source.slice(insertAt)}`;
}

/** Stands for one string literal in the code of a logical line. */
const STRING = '\0';

/** A statement, with its continuation lines joined. */
interface LogicalLine {
  /** Columns of whitespace before the statement. */
  indent: number;
  /** The statement: comments dropped, each string literal replaced by STRING. */
  code: string;
  /** Offset just past the newline that ends the statement. */
  end: number;
}

interface PythonScan {
  /** Offset of the first character of the source, past a byte order mark. */
  start: number;
  /** Offset just past the last comment line above the first statement. */
  leadingCommentsEnd: number;
  lines: LogicalLine[];
}

const STRING_PREFIX = /(?<![A-Za-z0-9_])(?:[rR][bBfFtT]?|[bBfFtT][rR]?|[uU])$/;

function isOnlyStrings(code: string): boolean {
  return /^[\0\s]+$/.test(code);
}

/**
 * Split a Python source into its statements. Null when a string literal or a
 * bracket is still open where it has to be closed.
 */
function scanPython(source: string): PythonScan | null {
  const start = source.charCodeAt(0) === 0xfeff ? 1 : 0;
  const length = source.length;
  const lines: LogicalLine[] = [];
  let leadingCommentsEnd = start;
  let i = start;

  while (i < length) {
    // At the first column of a physical line that starts a statement.
    let column = i;
    while (column < length && (source[column] === ' ' || source[column] === '\t' || source[column] === '\f')) column++;
    const lineEnd = endOfLine(source, column);
    if (column >= length || source[column] === '\n' || source[column] === '\r' || source[column] === '#') {
      if (source[column] === '#' && lines.length === 0) leadingCommentsEnd = lineEnd;
      i = lineEnd;
      continue;
    }

    const indent = column - i;
    let code = '';
    let depth = 0;
    i = column;
    for (;;) {
      if (i >= length) {
        if (depth > 0) return null;
        break;
      }
      const c = source[i];
      if (c === '\n') {
        i++;
        if (depth === 0) break;
        code += ' ';
      } else if (c === '\r') {
        i++;
      } else if (c === '#') {
        while (i < length && source[i] !== '\n') i++;
      } else if (c === '\\' && (source[i + 1] === '\n' || (source[i + 1] === '\r' && source[i + 2] === '\n'))) {
        i += source[i + 1] === '\n' ? 2 : 3;
        code += ' ';
      } else if (c === '"' || c === '\'') {
        const after = endOfString(source, i);
        if (after === -1) return null;
        code = code.replace(STRING_PREFIX, '') + STRING;
        i = after;
      } else {
        if (c === '(' || c === '[' || c === '{') depth++;
        else if ((c === ')' || c === ']' || c === '}') && depth > 0) depth--;
        code += c;
        i++;
      }
    }
    lines.push({ indent, code: code.trim(), end: i });
  }

  return { start, leadingCommentsEnd, lines };
}

/** Offset just past the newline of the physical line that holds `from`. */
function endOfLine(source: string, from: number): number {
  const newline = source.indexOf('\n', from);
  return newline === -1 ? source.length : newline + 1;
}

/**
 * Offset just past the string literal whose opening quote is at `open`, or -1
 * when it never closes: a triple-quoted one before the end of the source, any
 * other before the end of its line.
 */
function endOfString(source: string, open: number): number {
  const quote = source[open];
  const triple = source.startsWith(quote.repeat(3), open);
  let i = open + (triple ? 3 : 1);
  while (i < source.length) {
    const c = source[i];
    if (c === '\\') {
      // An escaped quote does not close the literal, in a raw string either.
      i += source[i + 1] === '\r' && source[i + 2] === '\n' ? 3 : 2;
    } else if (triple) {
      if (source.startsWith(quote.repeat(3), i)) return i + 3;
      i++;
    } else {
      if (c === quote) return i + 1;
      if (c === '\n') return -1;
      i++;
    }
  }
  return -1;
}

/**
 * Whether a statement outside every function and class body binds the name
 * `os`: `import os`, `import os.path`, `os` in a comma list, `import x as os`,
 * `from x import os`. An import under `try:` or `if` counts, since it binds
 * the module's name; one in a `def` or a `class` body does not.
 */
function bindsOsAtModuleLevel(lines: LogicalLine[]): boolean {
  /** The open blocks around the current line: each one's indent, and whether it is a def or class. */
  const blocks: Array<{ indent: number; scope: boolean }> = [];

  for (const line of lines) {
    while (blocks.length > 0 && blocks[blocks.length - 1].indent >= line.indent) blocks.pop();
    const inScope = blocks.some(block => block.scope);

    if (/^(?:async\s+)?(?:def|class)\b/.test(line.code)) {
      // The body of a one-line `def f(): import os` is local too.
      if (line.code.endsWith(':')) blocks.push({ indent: line.indent, scope: true });
      continue;
    }
    if (line.code.endsWith(':')) {
      blocks.push({ indent: line.indent, scope: false });
      continue;
    }
    if (inScope) continue;

    const body = line.code.replace(/^(?:try|else|finally)\s*:/, '');
    if (body.split(';').some(statement => importBindsOs(statement.trim()))) return true;
  }
  return false;
}

function importBindsOs(statement: string): boolean {
  const plain = /^import\s+(.+)$/.exec(statement);
  if (plain !== null) {
    return plain[1].split(',').some(item => {
      const name = item.trim();
      return /^os(?:\s*\.\s*\w+)*$/.test(name) || /\sas\s+os$/.test(name);
    });
  }
  const from = /^from\s+\S+\s+import\s+(.+)$/.exec(statement);
  if (from !== null) {
    return from[1].replace(/[()]/g, ' ').split(',').some(item => {
      const name = item.trim();
      return name === 'os' || /\sas\s+os$/.test(name);
    });
  }
  return false;
}
