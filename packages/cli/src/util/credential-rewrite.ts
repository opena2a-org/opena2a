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

const JS_EXTENSIONS = ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'];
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
 * reference, or the reason it is left alone.
 *
 * `ext` is the file's lower-case extension, with its dot.
 */
export function planCredentialRewrite(content: string, value: string, envVar: string, ext: string): RewritePlan {
  const reference = getEnvVarReplacement(envVar, ext, content);
  if (!reference || !value || !content.includes(value)) return { kind: 'none' };

  if (JS_EXTENSIONS.includes(ext)) return planJavaScript(content, value, reference);
  if (QUOTED_EXTENSIONS.includes(ext)) return planQuoted(content, value, reference);

  // For config files (YAML, JSON, .env, etc.), replace value inside quotes
  return rewritten(content, content.replace(value, () => reference));
}

function rewritten(before: string, after: string): RewritePlan {
  return after === before ? { kind: 'none' } : { kind: 'rewrite', content: after };
}

function lineOf(content: string, index: number): number {
  let line = 1;
  for (let i = content.indexOf('\n'); i !== -1 && i < index; i = content.indexOf('\n', i + 1)) line++;
  return line;
}

// --- Python, Go, Ruby, Java, Kotlin, Rust ---

/**
 * These languages take the reference as an expression, so the quotes around
 * the credential go with it. A string that holds other text beside the
 * credential would lose that text, and is refused.
 */
function planQuoted(content: string, value: string, reference: string): RewritePlan {
  for (const quote of ['"', "'"]) {
    const exact = quote + value + quote;
    if (content.includes(exact)) return rewritten(content, content.replace(exact, () => reference));
  }

  const at = content.indexOf(value);
  const lineStart = content.lastIndexOf('\n', at) + 1;
  const nextBreak = content.indexOf('\n', at);
  const before = content.slice(lineStart, at);
  const after = content.slice(at + value.length, nextBreak === -1 ? content.length : nextBreak);
  for (const quote of ['"', "'", '`']) {
    // An odd number of quotes before the value: it sits inside a string.
    if ((before.split(quote).length - 1) % 2 === 1 && after.includes(quote)) {
      return {
        kind: 'refused',
        reason: `line ${lineOf(content, at)}: the string holds other text beside the credential, which a rewrite to ${reference} would drop`,
      };
    }
  }

  // No enclosing quotes found (e.g. unquoted)
  return rewritten(content, content.replace(value, () => reference));
}

// --- JavaScript and TypeScript ---

type JsContext =
  /** Inside a '...' or "..." literal; `start` is its opening quote, `end` is past its closing one. */
  | { kind: 'string'; start: number; end: number }
  /** In the text of a template literal; `start` is its opening backtick. */
  | { kind: 'template'; start: number }
  | { kind: 'comment' }
  /** Anywhere else: code, a regular expression, JSX text. */
  | { kind: 'code' };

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

const NAME_CHAR = /[\w$]/;
const JSX_NAME_CHAR = /[\w$.:-]/;

function previousSignificant(src: string, index: number): number {
  let i = index - 1;
  while (i >= 0 && /\s/.test(src[i])) i--;
  return i;
}

function nextSignificant(src: string, index: number): number {
  let i = index;
  while (i < src.length && /\s/.test(src[i])) i++;
  return i;
}

function wordEndingAt(src: string, index: number): string {
  let i = index;
  while (i >= 0 && NAME_CHAR.test(src[i])) i--;
  return src.slice(i + 1, index + 1);
}

/**
 * What the character at `target` is part of. A small lexer: it knows strings,
 * template literals with their `${}` nesting, comments and regular
 * expressions, and nothing of the grammar above them.
 */
function jsContextAt(src: string, target: number): JsContext {
  // One entry per open template literal. `inText` is false while the lexer is
  // in the code of one of its `${}`; `braces` counts the `{` open in that code.
  const templates: Array<{ start: number; inText: boolean; braces: number }> = [];
  let i = 0;

  while (i < src.length) {
    const top = templates[templates.length - 1];
    const c = src[i];

    if (top && top.inText) {
      const step = c === '\\' || (c === '$' && src[i + 1] === '{') ? 2 : 1;
      if (target < i + step) return { kind: 'template', start: top.start };
      if (c === '`') templates.pop();
      else if (step === 2 && c === '$') { top.inText = false; top.braces = 0; }
      i += step;
      continue;
    }

    let end = i + 1;
    let kind: JsContext['kind'] = 'code';

    if (c === '/' && src[i + 1] === '/' && src[i - 1] !== ':') {
      // (`://` is a URL in JSX text, not a comment.)
      const stop = src.indexOf('\n', i);
      end = stop === -1 ? src.length : stop;
      kind = 'comment';
    } else if (c === '/' && src[i + 1] === '*') {
      const stop = src.indexOf('*/', i + 2);
      end = stop === -1 ? src.length : stop + 2;
      kind = 'comment';
    } else if (c === '"' || c === "'") {
      let j = i + 1;
      while (j < src.length && src[j] !== c && src[j] !== '\n') j += src[j] === '\\' ? 2 : 1;
      // A quote with no partner on its line is not a string (an apostrophe in JSX text).
      if (src[j] === c) {
        end = j + 1;
        if (target >= i && target < end) return { kind: 'string', start: i, end };
      }
    } else if (c === '`') {
      templates.push({ start: i, inText: true, braces: 0 });
    } else if (c === '{' && top) {
      top.braces++;
    } else if (c === '}' && top) {
      if (top.braces === 0) top.inText = true;
      else top.braces--;
    } else if (c === '/') {
      const p = previousSignificant(src, i);
      const startsRegex = p < 0 || BEFORE_REGEX.includes(src[p]) ||
        (NAME_CHAR.test(src[p]) && KEYWORDS_BEFORE_EXPRESSION.has(wordEndingAt(src, p)));
      if (startsRegex) {
        let j = i + 1;
        let inClass = false;
        while (j < src.length && src[j] !== '\n' && (inClass || src[j] !== '/')) {
          if (src[j] === '\\') j++;
          else if (src[j] === '[') inClass = true;
          else if (src[j] === ']') inClass = false;
          j++;
        }
        if (src[j] === '/') end = j + 1;
      }
    }

    if (target < end) return { kind };
    i = end;
  }

  return { kind: 'code' };
}

/**
 * Whether the `=` at `equals` joins a JSX attribute to its value. Walks back
 * over what a tag may hold before it (names, `=`, quoted values, `{}` values)
 * and answers yes when that reaches the `<Name` that opens the tag. It errs
 * towards yes: a yes refuses a rewrite, a wrong no would write broken code.
 */
function isJsxAttributeEquals(src: string, equals: number): boolean {
  let i = equals - 1;
  for (let steps = 0; i >= 0 && steps < 5000; steps++) {
    const c = src[i];
    if (/\s/.test(c) || c === '=') {
      i--;
    } else if (JSX_NAME_CHAR.test(c)) {
      while (i >= 0 && JSX_NAME_CHAR.test(src[i])) i--;
      if (i >= 0 && src[i] === '<') return true;
    } else if (c === '"' || c === "'") {
      const open = src.lastIndexOf(c, i - 1);
      if (open < 0) return false;
      i = open - 1;
    } else if (c === '}') {
      let depth = 0;
      for (; i >= 0; i--) {
        if (src[i] === '}') depth++;
        else if (src[i] === '{' && --depth === 0) break;
      }
      i--;
    } else {
      return false;
    }
  }
  return false;
}

/**
 * Why a literal that starts at `start` and ends before `end` cannot be
 * replaced by another expression, or null when it can. What may stand before
 * it is a short list on purpose: after anything else the replacement could be
 * read as a tagged template, or the "string" is JSX text and not a literal.
 */
function refusalForPosition(src: string, start: number, end: number): string | null {
  const p = previousSignificant(src, start);
  if (p < 0) return null;
  const c = src[p];
  const next = src[nextSignificant(src, end)];

  if (c === '=' && isJsxAttributeEquals(src, p)) {
    return 'the string is the value of a JSX attribute, which takes an expression only inside {}';
  }
  if ((c === '{' || c === ',') && next === ':') {
    return 'the string is a property name, which takes an expression only inside []';
  }
  const uncertain = 'the string is not where an expression can be read with certainty';
  // Quoted words in JSX text are followed by more text or by a tag.
  const sameLine = /^[ \t]*([\w$]+)/.exec(src.slice(end));
  if (next === '<' || (sameLine && !WORDS_AFTER_EXPRESSION.has(sameLine[1]))) return uncertain;
  if (BEFORE_EXPRESSION.includes(c)) return null;
  if (c === '>' && src[p - 1] === '=') return null;
  if (NAME_CHAR.test(c) && KEYWORDS_BEFORE_EXPRESSION.has(wordEndingAt(src, p))) return null;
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
 * - Anywhere the new expression would not be read as one (a JSX attribute, a
 *   property name, a tagged template, JSX text, a regular expression), and
 *   anywhere this file cannot tell (it has no parser, so it refuses what it
 *   is not sure of), the whole rewrite is refused.
 */
function planJavaScript(content: string, value: string, reference: string): RewritePlan {
  let src = content;
  // Each pass removes one occurrence, so the count bounds the loop.
  const occurrences = content.split(value).length - 1;

  for (let pass = 0; pass < occurrences; pass++) {
    const at = src.indexOf(value);
    if (at === -1) break;
    const context = jsContextAt(src, at);
    const refuse = (why: string): RewritePlan => ({ kind: 'refused', reason: `line ${lineOf(src, at)}: ${why}` });
    const after = at + value.length;

    if (context.kind === 'comment') {
      src = src.slice(0, at) + reference + src.slice(after);
    } else if (context.kind === 'template') {
      const p = previousSignificant(src, context.start);
      const tagged = p >= 0 && (src[p] === ')' || src[p] === ']' ||
        (NAME_CHAR.test(src[p]) && !KEYWORDS_BEFORE_EXPRESSION.has(wordEndingAt(src, p))));
      if (tagged) return refuse('the credential is inside a tagged template literal');
      // A second reading, of the credential's line alone, must agree. The
      // lexer knows no JSX and guesses at regular expressions, so one stray
      // backtick above could make a plain string look like template text.
      const lineStart = src.lastIndexOf('\n', at - 1) + 1;
      if (jsContextAt(src.slice(lineStart), at - lineStart).kind !== 'template') {
        return refuse('the credential is in a template literal that began on an earlier line, where its place cannot be read with certainty');
      }
      src = src.slice(0, at) + '${' + reference + '}' + src.slice(after);
    } else if (context.kind === 'string') {
      const position = refusalForPosition(src, context.start, context.end);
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
