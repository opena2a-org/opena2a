/**
 * How `opena2a protect` rewrites a source file so that a hardcoded credential
 * becomes an environment variable reference.
 *
 * The rule: the program must build the same bytes after the rewrite as before
 * it, when the environment variable holds the credential. A string that holds
 * more than the credential (`"Bearer <key>"`) keeps the rest of its text, and
 * where that cannot be written safely the rewrite is refused with a reason
 * and the file is left as it was. Nothing here reads or writes a file.
 */

export type RewritePlan =
  /** The file's new text. */
  | { kind: 'rewrite'; content: string }
  /** The value is not in the text, or no reference exists for this file type. */
  | { kind: 'none' }
  /** The value is there and is left alone; `reason` says why. */
  | { kind: 'refused'; reason: string };

/** `.mts` and `.cts` are TypeScript, as `.mjs` and `.cjs` are JavaScript. */
const JS_EXTENSIONS = ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.mts', '.cts'];
/** Files that cannot hold JSX, where `<T>` is a type and never a tag. */
const NO_JSX_EXTENSIONS = ['.ts', '.mts', '.cts'];
const QUOTED_EXTENSIONS = [...JS_EXTENSIONS, '.py', '.go', '.rb', '.java', '.kt', '.rs'];

/**
 * Generate the appropriate env var reference for the file type.
 */
export function getEnvVarReplacement(envVar: string, ext: string, content: string): string | null {
  // Detect language/framework from file extension and content
  switch (ext) {
    case '.ts':
    case '.tsx':
    case '.js':
    case '.jsx':
    case '.mjs':
    case '.cjs':
    case '.mts':
    case '.cts':
      return `process.env.${envVar}`;

    case '.py':
      return `os.environ.get('${envVar}')`;

    case '.go':
      return `os.Getenv("${envVar}")`;

    case '.rb':
      return `ENV['${envVar}']`;

    case '.java':
    case '.kt':
      return `System.getenv("${envVar}")`;

    case '.rs':
      return `std::env::var("${envVar}").unwrap_or_default()`;

    case '.yaml':
    case '.yml':
      return `\${${envVar}}`;

    case '.toml':
    case '.ini':
    case '.cfg':
    case '.conf':
      return `\${${envVar}}`;

    case '.env':
    case '.sh':
    case '.bash':
    case '.zsh':
      return `$${envVar}`;

    case '.json':
      // JSON doesn't support env var references natively.
      // Replace with a placeholder that frameworks commonly understand.
      return `\${${envVar}}`;

    case '.dockerfile':
      return `$${envVar}`;

    default:
      // For Dockerfiles without extension
      if (content.includes('FROM ') || content.includes('RUN ')) {
        return `$${envVar}`;
      }
      // Default to shell-style
      return `\${${envVar}}`;
  }
}

/**
 * The file's text with the credential replaced by an environment variable
 * reference, or the reason it is left alone. Every place the credential
 * stands in the file is rewritten, or none is.
 *
 * `ext` is the file's lower-case extension, with its dot.
 */
export function planCredentialRewrite(content: string, value: string, envVar: string, ext: string): RewritePlan {
  const reference = getEnvVarReplacement(envVar, ext, content);
  if (!reference || !value || !content.includes(value)) return { kind: 'none' };

  if (JS_EXTENSIONS.includes(ext)) return planJavaScript(content, value, reference, !NO_JSX_EXTENSIONS.includes(ext));
  if (QUOTED_EXTENSIONS.includes(ext)) return planQuoted(content, value, reference, ext);

  // Config files (YAML, JSON, .env, shell) take the reference as text, inside
  // whatever quotes the value had.
  return rewritten(content, content.split(value).join(reference));
}

function rewritten(before: string, after: string): RewritePlan {
  return after === before ? { kind: 'none' } : { kind: 'rewrite', content: after };
}

function lineOf(content: string, index: number): number {
  let line = 1;
  for (let i = content.indexOf('\n'); i !== -1 && i < index; i = content.indexOf('\n', i + 1)) line++;
  return line;
}

const NAME_CHAR = /[\w$]/;

// --- Python, Go, Ruby, Java, Kotlin, Rust ---

type QuotedContext =
  /**
   * Inside a string. `start` is the first character of its opening delimiter,
   * `end` is past its closing one, `open` and `close` are their lengths.
   * `plain` is true for a one-line "..." or '...' with nothing before its
   * quote, and for a Go raw string: the strings a reference can stand for.
   */
  | { kind: 'string'; start: number; end: number; open: number; close: number; plain: boolean }
  | { kind: 'comment' }
  | { kind: 'code' };

/**
 * What the character at `target` is part of, in one of the languages above.
 * A small lexer: it knows each language's comments, its quoted strings and
 * its strings of several lines (triple quotes, Go and Rust raw strings, Ruby
 * heredocs), so that quotes inside one of those are not taken for a string.
 */
function quotedContextAt(src: string, target: number, ext: string): QuotedContext {
  const hash = ext === '.py' || ext === '.rb';
  const nests = ext === '.kt' || ext === '.rs';
  const heredocs: string[] = [];
  let i = 0;

  while (i < src.length) {
    const c = src[i];
    let end = i + 1;
    let context: QuotedContext = { kind: 'code' };
    const atLineStart = i === 0 || src[i - 1] === '\n';
    const rawRust = ext === '.rs' && (c === 'r' || c === 'b') && !NAME_CHAR.test(src[i - 1] ?? '')
      ? /^b?r(#*)"/.exec(src.slice(i, i + 40))
      : null;
    const heredoc = ext === '.rb' && c === '<' ? /^<<[~-]?(["'`]?)([A-Za-z_]\w*)\1/.exec(src.slice(i, i + 200)) : null;

    if (hash ? c === '#' : c === '/' && src[i + 1] === '/') {
      const stop = src.indexOf('\n', i);
      end = stop === -1 ? src.length : stop;
      context = { kind: 'comment' };
    } else if (!hash && c === '/' && src[i + 1] === '*') {
      let depth = 1;
      let j = i + 2;
      for (; j < src.length && depth > 0; j++) {
        if (src[j] === '*' && src[j + 1] === '/') { depth--; j++; }
        else if (nests && src[j] === '/' && src[j + 1] === '*') { depth++; j++; }
      }
      end = j;
      context = { kind: 'comment' };
    } else if (ext === '.rb' && atLineStart && src.startsWith('=begin', i)) {
      const stop = src.indexOf('\n=end', i);
      end = stop === -1 ? src.length : stop + 5;
      context = { kind: 'comment' };
    } else if (heredoc) {
      // Its body starts on the next line; the rest of this one is code.
      heredocs.push(heredoc[2]);
      end = i + heredoc[0].length;
    } else if (c === '\n' && heredocs.length > 0) {
      // Each body runs to the line that is its name; one with no such line was no heredoc.
      let bodyEnd = i + 1;
      for (const name of heredocs) {
        let closed = -1;
        for (let lineStart = bodyEnd; lineStart < src.length && closed === -1;) {
          const stop = src.indexOf('\n', lineStart);
          const lineEnd = stop === -1 ? src.length : stop;
          if (src.slice(lineStart, lineEnd).trim() === name) closed = Math.min(lineEnd + 1, src.length);
          lineStart = lineEnd + 1;
        }
        if (closed === -1) break;
        bodyEnd = closed;
      }
      heredocs.length = 0;
      if (bodyEnd > i + 1) {
        end = bodyEnd;
        context = { kind: 'string', start: i + 1, end, open: 0, close: 0, plain: false };
      }
    } else if (rawRust) {
      const closing = '"' + rawRust[1];
      const stop = src.indexOf(closing, i + rawRust[0].length);
      end = stop === -1 ? src.length : stop + closing.length;
      context = { kind: 'string', start: i, end, open: rawRust[0].length, close: closing.length, plain: false };
    } else if (c === '"' || c === "'" || (c === '`' && ext !== '.py' && ext !== '.java' && ext !== '.rs')) {
      const triple = c.repeat(3);
      const lifetime = ext === '.rs' && c === "'" && src[i + 1] !== '\\' && src[i + 2] !== "'";
      if (lifetime) {
        // 'a names a lifetime; it opens nothing.
      } else if (src.startsWith(triple, i) && (ext === '.py' || (c === '"' && (ext === '.java' || ext === '.kt')))) {
        let j = i + 3;
        while (j < src.length && !src.startsWith(triple, j)) j += src[j] === '\\' && ext !== '.kt' ? 2 : 1;
        end = Math.min(j + 3, src.length);
        context = { kind: 'string', start: i, end, open: 3, close: 3, plain: false };
      } else {
        const raw = c === '`';
        const manyLines = ext === '.rs' || ext === '.rb' || (raw && ext === '.go');
        let j = i + 1;
        while (j < src.length && src[j] !== c && (manyLines || src[j] !== '\n')) j += src[j] === '\\' && !raw ? 2 : 1;
        // A quote with no partner is not a string.
        if (src[j] === c) {
          end = j + 1;
          const plain = !NAME_CHAR.test(src[i - 1] ?? '') && (raw ? ext === '.go' : !src.slice(i, end).includes('\n'));
          context = { kind: 'string', start: i, end, open: 1, close: 1, plain };
        }
      }
    }

    if (target < end) return context;
    i = end;
  }

  return { kind: 'code' };
}

/**
 * These languages take the reference as an expression, so the quotes around
 * the credential go with it: `"<key>"` becomes the reference, and in a
 * comment the credential becomes the bare reference. A string that holds
 * other text beside the credential would lose that text, and anywhere else
 * the reference would not mean what the credential meant, so the whole
 * rewrite is refused.
 */
function planQuoted(content: string, value: string, reference: string, ext: string): RewritePlan {
  let src = content;
  // Each pass removes one occurrence, so the count bounds the loop.
  const occurrences = content.split(value).length - 1;

  for (let pass = 0; pass < occurrences; pass++) {
    const at = src.indexOf(value);
    if (at === -1) break;
    const after = at + value.length;
    const context = quotedContextAt(src, at, ext);
    const refuse = (why: string): RewritePlan => ({ kind: 'refused', reason: `line ${lineOf(src, at)}: ${why}` });

    if (context.kind === 'comment') {
      src = src.slice(0, at) + reference + src.slice(after);
      continue;
    }
    if (context.kind !== 'string' || after > context.end - context.close) {
      return refuse('the credential is not inside a string literal');
    }
    if (src.slice(context.start + context.open, context.end - context.close) !== value) {
      return refuse(`the string holds other text beside the credential, which a rewrite to ${reference} would drop`);
    }
    if (!context.plain) {
      return refuse(`the string has a prefix or a delimiter of its own, where ${reference} may not mean what the string meant`);
    }
    if (ext === '.py' || ext === '.rb') {
      // "a" "b" is one string in these two; an expression in its place is not.
      const quotes = '"\'`';
      const p = src.slice(0, context.start).trimEnd();
      const n = src.slice(context.end).trimStart();
      if ((p && quotes.includes(p[p.length - 1])) || (n && quotes.includes(n[0]))) {
        return refuse('the string is joined to the string beside it, which an expression in its place would break');
      }
    }
    src = src.slice(0, context.start) + reference + src.slice(context.end);
  }

  return rewritten(content, src);
}

// --- JavaScript and TypeScript ---

type JsContext =
  /**
   * Inside a '...' or "..." literal in code. `start` is its opening quote,
   * `end` is past its closing one, `prev` is the index of the last character
   * of code before it (comments and spaces passed over), or -1.
   */
  | { kind: 'string'; start: number; end: number; prev: number }
  /** In the text of a template literal; `start` is its opening backtick, `prev` as above. */
  | { kind: 'template'; start: number; prev: number }
  | { kind: 'comment' }
  /** In the quoted value of a JSX attribute. */
  | { kind: 'jsx-attribute' }
  /** In the text between JSX tags. */
  | { kind: 'jsx-text' }
  /** Anywhere else: code, a regular expression. */
  | { kind: 'code' };

/** What the lexer is inside of, innermost last. With none, it is in the file's own code. */
type JsFrame =
  /** The code of a `${}` or of a JSX `{}`; `braces` counts the `{` open in it. */
  | { kind: 'code'; braces: number }
  | { kind: 'template'; start: number; prev: number }
  /** Between `<Name` and its `>`; `angles` counts the `<` of type arguments open in it. */
  | { kind: 'tag'; name: string; angles: number; fromCode: boolean }
  /** Between `<Name ...>` and its closing tag. */
  | { kind: 'children' };

/** Words after which a literal starts an expression and a template is not tagged. */
const KEYWORDS_BEFORE_EXPRESSION = new Set([
  'return', 'typeof', 'case', 'throw', 'yield', 'await', 'in', 'of', 'new', 'delete', 'void',
  'else', 'do', 'instanceof', 'default',
]);

/** Words that may follow an expression on its line. */
const WORDS_AFTER_EXPRESSION = new Set(['as', 'satisfies', 'in', 'instanceof', 'of']);

/** Punctuation after which a `/` starts a regular expression, not a division. */
const BEFORE_REGEX = '(,=:[!&|?{};+-*%>~^';

/** Punctuation after which a string literal is an expression of its own. */
const BEFORE_EXPRESSION = '(,=[:?+!&|{;';

/** Punctuation after which `<Name` opens a JSX element and is not a comparison. */
const BEFORE_JSX = '(,=:[!&|?{};>}';

const JSX_NAME_CHAR = /[\w$.:-]/;

/** The first character at or after `index` that is not a space and not in a comment. */
function nextSignificant(src: string, index: number): number {
  let i = index;
  while (i < src.length) {
    if (/\s/.test(src[i])) {
      i++;
    } else if (src[i] === '/' && src[i + 1] === '/') {
      const stop = src.indexOf('\n', i);
      i = stop === -1 ? src.length : stop;
    } else if (src[i] === '/' && src[i + 1] === '*') {
      const stop = src.indexOf('*/', i + 2);
      i = stop === -1 ? src.length : stop + 2;
    } else {
      break;
    }
  }
  return i;
}

function wordEndingAt(src: string, index: number): string {
  let i = index;
  while (i >= 0 && NAME_CHAR.test(src[i])) i--;
  return src.slice(i + 1, index + 1);
}

function startsExpression(src: string, prev: number, punctuation: string): boolean {
  return prev < 0 || punctuation.includes(src[prev]) ||
    (NAME_CHAR.test(src[prev]) && KEYWORDS_BEFORE_EXPRESSION.has(wordEndingAt(src, prev)));
}

/**
 * What the character at `target` is part of. A small lexer: it knows strings,
 * template literals with their `${}` nesting, comments, regular expressions
 * and, where `jsx` is set, JSX elements: their tags, their attributes, their
 * text and the `{}` that hold code again. It reads forward from the top of
 * the file, so it always knows which of those it is in.
 */
function jsContextAt(src: string, target: number, jsx: boolean): JsContext {
  const frames: JsFrame[] = [];
  // The last character of code read so far that is not a space or a comment.
  let prev = -1;
  // Where the last `</name>` of the file is, found once for each name.
  const closingTags = new Map<string, number>();
  const lastClosingTag = (name: string): number => {
    let last = closingTags.get(name);
    if (last === undefined) {
      last = -1;
      for (let at = src.indexOf('<'); at !== -1; at = src.indexOf('<', at + 1)) {
        let j = at + 1;
        while (/\s/.test(src[j] ?? '')) j++;
        if (src[j] !== '/') continue;
        j++;
        while (/\s/.test(src[j] ?? '')) j++;
        if (!src.startsWith(name, j)) continue;
        j += name.length;
        while (/\s/.test(src[j] ?? '')) j++;
        if (src[j] === '>') last = at;
      }
      closingTags.set(name, last);
    }
    return last;
  };
  let i = 0;

  while (i < src.length) {
    const top = frames[frames.length - 1];
    const c = src[i];
    let end = i + 1;
    let context: JsContext = { kind: 'code' };

    if (top && top.kind === 'template') {
      if (c === '\\' || (c === '$' && src[i + 1] === '{')) end = i + 2;
      context = { kind: 'template', start: top.start, prev: top.prev };
      if (c === '`') { frames.pop(); prev = i; }
      else if (c === '$' && end === i + 2) { frames.push({ kind: 'code', braces: 0 }); prev = i + 1; }
    } else if (top && top.kind === 'children') {
      context = { kind: 'jsx-text' };
      if (c === '{') {
        frames.push({ kind: 'code', braces: 0 });
        prev = i;
      } else if (c === '<' && src[i + 1] === '/') {
        const stop = src.indexOf('>', i);
        end = stop === -1 ? src.length : stop + 1;
        frames.pop();
        prev = end - 1;
      } else if (c === '<') {
        frames.push({ kind: 'tag', name: '', angles: 0, fromCode: false });
        while (end < src.length && JSX_NAME_CHAR.test(src[end])) end++;
      }
    } else if (top && top.kind === 'tag') {
      if (c === '/' && src[i + 1] === '/') {
        const stop = src.indexOf('\n', i);
        end = stop === -1 ? src.length : stop;
        context = { kind: 'comment' };
      } else if (c === '/' && src[i + 1] === '*') {
        const stop = src.indexOf('*/', i + 2);
        end = stop === -1 ? src.length : stop + 2;
        context = { kind: 'comment' };
      } else if (c === '"' || c === "'") {
        // An attribute's string has no escapes and may run over lines.
        const stop = src.indexOf(c, i + 1);
        end = stop === -1 ? src.length : stop + 1;
        context = { kind: 'jsx-attribute' };
      } else if (c === '{') {
        frames.push({ kind: 'code', braces: 0 });
        prev = i;
      } else if (c === '<') {
        top.angles++;
      } else if (c === '>' && top.angles > 0) {
        if (src[i - 1] !== '=') top.angles--;
      } else if (c === '/' && src[i + 1] === '>') {
        end = i + 2;
        frames.pop();
        prev = i + 1;
      } else if (c === '>') {
        frames.pop();
        prev = i;
        // An element has its closing tag further down. What has none was
        // not a tag: the type parameters of a generic, read as code again.
        if (!top.fromCode || lastClosingTag(top.name) > i) frames.push({ kind: 'children' });
      }
    } else if (c === '/' && src[i + 1] === '/') {
      const stop = src.indexOf('\n', i);
      end = stop === -1 ? src.length : stop;
      context = { kind: 'comment' };
    } else if (c === '/' && src[i + 1] === '*') {
      const stop = src.indexOf('*/', i + 2);
      end = stop === -1 ? src.length : stop + 2;
      context = { kind: 'comment' };
    } else if (c === '"' || c === "'") {
      let j = i + 1;
      while (j < src.length && src[j] !== c && src[j] !== '\n') j += src[j] === '\\' ? 2 : 1;
      // A quote with no partner on its line is not a string.
      if (src[j] === c) {
        end = j + 1;
        context = { kind: 'string', start: i, end, prev };
      }
      prev = end - 1;
    } else if (c === '`') {
      frames.push({ kind: 'template', start: i, prev });
      context = { kind: 'template', start: i, prev };
    } else if (c === '}' && top && top.braces === 0) {
      frames.pop();
      prev = i;
    } else if (c === '<' && jsx && /[A-Za-z_$>]/.test(src[i + 1] ?? '') && startsExpression(src, prev, BEFORE_JSX)) {
      let j = i + 1;
      while (j < src.length && JSX_NAME_CHAR.test(src[j])) j++;
      // `<T,>`, `<T extends U>` and `<T = U>` are the type parameters of a generic.
      const generic = /^\s*(,|=|extends\s)/.test(src.slice(j, j + 200));
      if (!generic) {
        frames.push({ kind: 'tag', name: src.slice(i + 1, j), angles: 0, fromCode: true });
        end = j;
      }
      prev = end - 1;
    } else if (c === '/' && startsExpression(src, prev, BEFORE_REGEX)) {
      let j = i + 1;
      let inClass = false;
      while (j < src.length && src[j] !== '\n' && (inClass || src[j] !== '/')) {
        if (src[j] === '\\') j++;
        else if (src[j] === '[') inClass = true;
        else if (src[j] === ']') inClass = false;
        j++;
      }
      if (src[j] === '/') end = j + 1;
      prev = end - 1;
    } else if (!/\s/.test(c)) {
      if (top && c === '{') top.braces++;
      else if (top && c === '}') top.braces--;
      prev = i;
    }

    if (target < end) return context;
    i = end;
  }

  return { kind: 'code' };
}

/**
 * Why a literal that ends before `end` cannot be replaced by another
 * expression, or null when it can. `prev` is the index of the last character
 * of code before the literal. What may stand there is a short list on
 * purpose: after anything else the replacement could be read as a tagged
 * template, or as something this file does not know. `jsx` as in the lexer.
 */
function refusalForPosition(src: string, prev: number, end: number, jsx: boolean): string | null {
  if (prev < 0) return null;
  const c = src[prev];
  const following = nextSignificant(src, end);
  const next = src[following];

  // `{ "a": 1 }` and `"a": string;` name a property; `"a"() {}` and `"a" = 1`
  // name a method and a class field, and are nothing else that runs.
  const names = (c === '{' || c === ',' || c === ';') && next === ':';
  const declares = next === '(' || (next === '=' && src[following + 1] !== '=' && src[following + 1] !== '>');
  if (names || declares) {
    return 'the string is a property name, which takes an expression only inside []';
  }
  const uncertain = 'the string is not where an expression can be read with certainty';
  // A word or a tag straight after a string: this is text, not code.
  const sameLine = /^[ \t]*([\w$]+)/.exec(src.slice(end));
  if (next === '<' || (sameLine && !WORDS_AFTER_EXPRESSION.has(sameLine[1]))) return uncertain;
  if (BEFORE_EXPRESSION.includes(c)) return null;
  // `=>`, and where no JSX can be, the `>` of a comparison or of `<T>"..."`.
  if (c === '>' && (src[prev - 1] === '=' || !jsx)) return null;
  if (NAME_CHAR.test(c) && KEYWORDS_BEFORE_EXPRESSION.has(wordEndingAt(src, prev))) return null;
  return uncertain;
}

/**
 * The inside of a '...' or "..." literal as the same text inside a template
 * literal, or null when a template cannot hold it (an octal escape).
 */
function asTemplateText(raw: string): string | null {
  let out = '';
  for (let i = 0; i < raw.length; i++) {
    const c = raw[i];
    if (c === '\\') {
      const escaped = raw[i + 1] ?? '';
      // \0 alone is the NUL character in both; any other digit is an octal
      // escape, which a template literal does not allow.
      if (/[1-9]/.test(escaped) || (escaped === '0' && /[0-9]/.test(raw[i + 2] ?? ''))) return null;
      out += c + escaped;
      i++;
    } else if (c === '`') {
      out += '\\`';
    } else if (c === '$' && raw[i + 1] === '{') {
      out += '\\$';
    } else {
      out += c;
    }
  }
  return out;
}

/**
 * Every place the credential stands in the file is rewritten, or none is.
 *
 * - `"<key>"` becomes `process.env.X`.
 * - `"Bearer <key>"` becomes `` `Bearer ${process.env.X}` ``: the text around
 *   the credential stays in the program.
 * - Inside a template literal the credential becomes `${process.env.X}`.
 * - In a comment it becomes the bare reference.
 * - Anywhere the new expression would not be read as one (a JSX attribute,
 *   JSX text, a property name, a tagged template, a regular expression), and
 *   anywhere this file cannot tell (it has no parser, so it refuses what it
 *   is not sure of), the whole rewrite is refused.
 *
 * `jsx` is false for a file that cannot hold JSX, where `<T>` is a type.
 */
function planJavaScript(content: string, value: string, reference: string, jsx: boolean): RewritePlan {
  let src = content;
  // Each pass removes one occurrence, so the count bounds the loop.
  const occurrences = content.split(value).length - 1;

  for (let pass = 0; pass < occurrences; pass++) {
    const at = src.indexOf(value);
    if (at === -1) break;
    const context = jsContextAt(src, at, jsx);
    const refuse = (why: string): RewritePlan => ({ kind: 'refused', reason: `line ${lineOf(src, at)}: ${why}` });
    const after = at + value.length;

    if (context.kind === 'comment') {
      src = src.slice(0, at) + reference + src.slice(after);
    } else if (context.kind === 'jsx-attribute') {
      return refuse('the string is the value of a JSX attribute, which takes an expression only inside {}');
    } else if (context.kind === 'jsx-text') {
      return refuse('the credential is in JSX text, which takes an expression only inside {}');
    } else if (context.kind === 'template') {
      const p = context.prev;
      const tagged = p >= 0 && (src[p] === ')' || src[p] === ']' ||
        (NAME_CHAR.test(src[p]) && !KEYWORDS_BEFORE_EXPRESSION.has(wordEndingAt(src, p))));
      if (tagged) return refuse('the credential is inside a tagged template literal');
      // A second reading, of the credential's line alone, must agree. The
      // lexer guesses at regular expressions, so one stray backtick above
      // could make a plain string look like template text.
      const lineStart = src.lastIndexOf('\n', at - 1) + 1;
      if (jsContextAt(src.slice(lineStart), at - lineStart, jsx).kind !== 'template') {
        return refuse('the credential is in a template literal that began on an earlier line, where its place cannot be read with certainty');
      }
      src = src.slice(0, at) + '${' + reference + '}' + src.slice(after);
    } else if (context.kind === 'string' && after < context.end) {
      const position = refusalForPosition(src, context.prev, context.end, jsx);
      if (position) return refuse(position);
      const prefix = src.slice(context.start + 1, at);
      const suffix = src.slice(after, context.end - 1);
      let expression = reference;
      if (prefix || suffix) {
        const head = asTemplateText(prefix);
        const tail = asTemplateText(suffix);
        if (head === null || tail === null) {
          return refuse('the string holds an octal escape, which a template literal cannot keep');
        }
        expression = '`' + head + '${' + reference + '}' + tail + '`';
      }
      src = src.slice(0, context.start) + expression + src.slice(context.end);
    } else {
      return refuse('the credential is not inside a string literal');
    }
  }

  return rewritten(content, src);
}
