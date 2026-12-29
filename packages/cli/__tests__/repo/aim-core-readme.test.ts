/**
 * packages/aim-core/README.md is the npm page of @opena2a/aim-core, the
 * library behind `opena2a identity create`. This suite fails when the page and
 * the package drift apart:
 *
 * 1. Exports: every public export of the entry point (src/index.ts, the source
 *    of the `main` and `types` the package.json publishes) has an entry under
 *    "Reference": a list item that opens with the name in a code span and goes
 *    on to say what it is for. The members of an exported namespace count as
 *    exports under their dotted name (`vault.VaultStore`).
 * 2. Names: every such entry, every name a code block imports from the
 *    package, and every function, method, type or camelCase name in a code span
 *    is one the package makes public.
 * 3. Examples: every `typescript` code block compiles under strict TypeScript
 *    against the package's source.
 * 4. Links: every link to a file of this repository, relative or on GitHub,
 *    resolves, and every `#anchor` is a heading of the page it points at.
 *    Other URLs are not fetched.
 * 5. Node.js: the version the page asks for is the one in package.json.
 * 6. Data directory: what the `AIMCore` entry says the class ties to its data
 *    directory is what a method of the class reads from it. `getVault()` does
 *    not, so the vault is not on that list.
 *
 * Every expected value is read from disk. No network, and no build: the source
 * is read by the TypeScript compiler, never imported from dist/.
 */
import { describe, it, expect } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import ts from 'typescript';

/** packages/cli/__tests__/repo/ -> four levels up is the repository root. */
const REPO_ROOT = path.resolve(__dirname, '..', '..', '..', '..');
const PKG_DIR = path.join(REPO_ROOT, 'packages', 'aim-core');
const SRC_DIR = path.join(PKG_DIR, 'src');
const ENTRY = path.join(SRC_DIR, 'index.ts');
const README_PATH = path.join(PKG_DIR, 'README.md');
const README = fs.readFileSync(README_PATH, 'utf-8');
const GITHUB_FILE = /^https:\/\/github\.com\/opena2a-org\/opena2a\/(?:blob|tree)\/main\//;

const PACKAGE_JSON = JSON.parse(fs.readFileSync(path.join(PKG_DIR, 'package.json'), 'utf-8')) as {
  name: string;
  main: string;
  types: string;
  engines: { node: string };
};

// ---------------------------------------------------------------------------
// Markdown

interface CodeBlock {
  /** 1-based line of the opening fence. */
  line: number;
  lang: string;
  code: string;
}

/** The text with every fenced code block removed, and the blocks. */
function parseMarkdown(markdown: string): { prose: string; blocks: CodeBlock[] } {
  const prose: string[] = [];
  const blocks: CodeBlock[] = [];
  let open: { lang: string; line: number; code: string[] } | undefined;
  markdown.split('\n').forEach((line, index) => {
    const fence = /^```\s*([\w-]*)/.exec(line);
    if (open && fence) {
      blocks.push({ line: open.line, lang: open.lang, code: open.code.join('\n') });
      open = undefined;
    } else if (open) {
      open.code.push(line);
    } else if (fence) {
      open = { lang: fence[1], line: index + 1, code: [] };
    } else {
      prose.push(line);
    }
  });
  if (open) throw new Error(`the code block opened on line ${open.line} is not closed`);
  return { prose: prose.join('\n'), blocks };
}

/** The prose under "## <title>", down to the next heading of that level. */
function section(markdown: string, title: string): string {
  const lines = parseMarkdown(markdown).prose.split('\n');
  const start = lines.indexOf(`## ${title}`);
  if (start === -1) throw new Error(`the page has no "## ${title}" heading`);
  const end = lines.findIndex((line, i) => i > start && /^##? /.test(line));
  return lines.slice(start + 1, end === -1 ? undefined : end).join('\n');
}

interface ReferenceEntry {
  /** The name the entry opens with, dotted for a namespace member. */
  name: string;
  /** The words after the code span that holds the name. */
  explanation: string;
}

/** The list items that open with a code span: "- `name(args)`: what it is for". */
function referenceEntries(text: string): ReferenceEntry[] {
  return [...text.matchAll(/^- `([A-Za-z_$][\w$]*(?:\.[\w$]+)*)[^`\n]*`(.*)$/gm)].map((m) => ({
    name: m[1],
    explanation: m[2].replace(/^[\s:]+/, '').trim(),
  }));
}

function codeSpans(markdown: string): string[] {
  return [...parseMarkdown(markdown).prose.matchAll(/`([^`\n]+)`/g)].map((m) => m[1]);
}

/** GitHub's heading anchors: lower case, punctuation dropped, spaces to hyphens. */
function anchorsOf(markdown: string): Set<string> {
  const headings = [...parseMarkdown(markdown).prose.matchAll(/^#{1,6}\s+(.*?)\s*$/gm)].map((m) => m[1]);
  return new Set(
    headings.map((h) =>
      h
        .toLowerCase()
        .replace(/[^\p{L}\p{N}\s_-]/gu, '')
        .replace(/\s/g, '-'),
    ),
  );
}

/** The links to files of this repository that do not resolve, as `target: reason`. */
function brokenLinks(markdown: string): string[] {
  const prose = parseMarkdown(markdown).prose.replace(/`[^`\n]+`/g, '');
  const targets = [
    ...[...prose.matchAll(/\]\(\s*<?([^)\s>]+)>?(?:\s+"[^"]*")?\s*\)/g)].map((m) => m[1]),
    ...[...prose.matchAll(/^\s*\[[^\]]+\]:\s*<?([^\s>]+)>?/gm)].map((m) => m[1]),
    ...[...prose.matchAll(/\b(?:href|src)="([^"]+)"/g)].map((m) => m[1]),
  ];
  const broken: string[] = [];
  for (const target of targets) {
    const onGitHub = GITHUB_FILE.test(target);
    if (!onGitHub && (/^[a-z][a-z0-9+.-]*:/i.test(target) || target.startsWith('//'))) continue;
    const [filePart, anchor] = target.replace(GITHUB_FILE, '').split('#', 2);
    const file = filePart
      ? path.resolve(onGitHub ? REPO_ROOT : PKG_DIR, decodeURIComponent(filePart))
      : README_PATH;
    if (!file.startsWith(REPO_ROOT + path.sep) || !fs.existsSync(file)) {
      broken.push(`${target}: no such file in the repository`);
    } else if (anchor !== undefined && file.endsWith('.md')) {
      const page = file === README_PATH ? markdown : fs.readFileSync(file, 'utf-8');
      if (!anchorsOf(page).has(anchor)) broken.push(`${target}: no heading with that anchor`);
    }
  }
  return broken;
}

// ---------------------------------------------------------------------------
// The package, as the TypeScript compiler sees it

/** The package's own compiler options, with its name resolved to its source. */
function compilerOptions(): ts.CompilerOptions {
  const { config } = ts.readConfigFile(path.join(PKG_DIR, 'tsconfig.json'), ts.sys.readFile);
  const { options } = ts.parseJsonConfigFileContent(config, ts.sys, PKG_DIR);
  return { ...options, noEmit: true, paths: { [PACKAGE_JSON.name]: [ENTRY] } };
}

interface PublicApi {
  /** Every export by name, namespace members under their dotted name. */
  exports: Set<string>;
  /** The exports, and the fields, methods and parameters their types name. */
  names: Set<string>;
}

function readPublicApi(): PublicApi {
  const program = ts.createProgram([ENTRY], compilerOptions());
  const checker = program.getTypeChecker();
  const entry = program.getSourceFile(ENTRY);
  const entrySymbol = entry && checker.getSymbolAtLocation(entry);
  if (!entrySymbol) throw new Error(`${ENTRY} is not a module`);

  const exports = new Set<string>();
  const names = new Set<string>();
  const seen = new Set<ts.Symbol>();

  /** Records the public names below a declaration in this package's source. */
  const collect = (symbol: ts.Symbol): void => {
    if (seen.has(symbol)) return;
    seen.add(symbol);
    for (const declaration of symbol.declarations ?? []) {
      if (!declaration.getSourceFile().fileName.startsWith(SRC_DIR + '/')) continue;
      const visit = (node: ts.Node): void => {
        if (ts.isBlock(node)) return; // a function body is not public
        if (
          ts.canHaveModifiers(node) &&
          ts.getModifiers(node)?.some((m) => m.kind === ts.SyntaxKind.PrivateKeyword)
        ) {
          return;
        }
        if (
          (ts.isPropertySignature(node) || ts.isPropertyDeclaration(node) || ts.isMethodDeclaration(node) || ts.isParameter(node)) &&
          ts.isIdentifier(node.name)
        ) {
          names.add(node.name.text);
        }
        if (ts.isTypeReferenceNode(node)) {
          const target = checker.getSymbolAtLocation(node.typeName);
          if (target) collect(target.flags & ts.SymbolFlags.Alias ? checker.getAliasedSymbol(target) : target);
        }
        // The value of a constant is data, not a declaration of names
        if (ts.isVariableDeclaration(node)) {
          if (node.type) visit(node.type);
          return;
        }
        ts.forEachChild(node, visit);
      };
      visit(declaration);
    }
  };

  const addExports = (module: ts.Symbol, prefix: string): void => {
    for (const exported of checker.getExportsOfModule(module)) {
      const target = exported.flags & ts.SymbolFlags.Alias ? checker.getAliasedSymbol(exported) : exported;
      exports.add(prefix + exported.name);
      names.add(exported.name);
      if (target.flags & ts.SymbolFlags.Module) addExports(target, `${prefix}${exported.name}.`);
      else collect(target);
    }
  };
  addExports(entrySymbol, '');
  return { exports, names };
}

/** The names of `api` that the reference has no explanation for. */
function unexplained(markdown: string, api: PublicApi): string[] {
  const explained = new Set(
    referenceEntries(section(markdown, 'Reference'))
      .filter((e) => e.explanation.split(/\s+/).length >= 5)
      .map((e) => e.name),
  );
  return [...api.exports].filter((name) => !explained.has(name));
}

/** Whether the package's source holds `text` as a string, as it does a file name. */
function isStringInSource(text: string): boolean {
  return fs
    .readdirSync(SRC_DIR, { recursive: true, encoding: 'utf-8' })
    .filter((file) => file.endsWith('.ts') && !file.endsWith('.test.ts'))
    .some((file) => fs.readFileSync(path.join(SRC_DIR, file), 'utf-8').includes(`'${text}'`));
}

/** What the page names as the package's and the package does not make public. */
function unknownNames(markdown: string, api: PublicApi): string[] {
  const unknown = new Set<string>();
  for (const { name } of referenceEntries(section(markdown, 'Reference'))) {
    if (!api.exports.has(name)) unknown.add(name);
  }
  for (const span of codeSpans(markdown)) {
    for (const [dotted] of span.matchAll(/(?<![\w$.])vault\.[A-Za-z_$][\w$]*/g)) {
      // `vault.enc` is a file, not a member of the namespace
      if (!api.exports.has(dotted) && !(span === dotted && isStringInSource(span))) unknown.add(dotted);
    }
    // Calls, wherever they stand in the span: `fn(...)`, `aim.fn(...)`, `new Class(...)`
    const called = [...span.matchAll(/([A-Za-z_$][\w$]*)\(/g)].map((m) => m[1]);
    // A span that is one name: a type (`AuditEvent`) or a camelCase name (`dataDir`)
    const alone = /^(?:[A-Z][A-Za-z\d]*[a-z][A-Za-z\d]*|[a-z][a-z\d]*[A-Z][A-Za-z\d]*)$/.test(span) ? [span] : [];
    for (const name of [...called, ...alone]) {
      if (!api.names.has(name) && !(name in globalThis)) unknown.add(name);
    }
  }
  return [...unknown];
}

/** The `AIMCore` method that does each thing the page may tie to the data directory. */
const METHOD_OF: Record<string, string> = {
  identity: 'getIdentity',
  'audit log': 'logEvent',
  policy: 'loadPolicy',
  'trust score': 'calculateTrust',
  signing: 'sign',
  reporting: 'enableReporting',
  vault: 'getVault',
};

/** The methods of `AIMCore` whose body reads `this.dataDir`. */
function methodsReadingDataDir(): Set<string> {
  const source = ts.createSourceFile(ENTRY, fs.readFileSync(ENTRY, 'utf-8'), ts.ScriptTarget.ES2022, true);
  const core = source.statements.find(
    (s): s is ts.ClassDeclaration => ts.isClassDeclaration(s) && s.name?.text === 'AIMCore',
  );
  if (!core) throw new Error(`${ENTRY} declares no class AIMCore`);
  const reading = new Set<string>();
  for (const member of core.members) {
    if (!ts.isMethodDeclaration(member) || !ts.isIdentifier(member.name) || !member.body) continue;
    const name = member.name.text;
    const visit = (node: ts.Node): void => {
      if (
        ts.isPropertyAccessExpression(node) &&
        node.expression.kind === ts.SyntaxKind.ThisKeyword &&
        node.name.text === 'dataDir'
      ) {
        reading.add(name);
      }
      ts.forEachChild(node, visit);
    };
    visit(member.body);
  }
  return reading;
}

/** What the `AIMCore` entry says the class ties to one data directory. */
function tiedToDataDir(markdown: string): string[] {
  const entry = referenceEntries(section(markdown, 'Reference')).find((e) => e.name === 'AIMCore');
  const list = /\bties (.+?) to one data directory/.exec(entry?.explanation ?? '');
  return list ? list[1].split(/\s*,\s*|\s+and\s+/).filter(Boolean) : [];
}

/** The parts of that list that no method of `AIMCore` reads from the data directory. */
function notInDataDir(markdown: string): string[] {
  const reading = methodsReadingDataDir();
  return tiedToDataDir(markdown).filter((part) => !reading.has(METHOD_OF[part] ?? ''));
}

/**
 * Compile every `typescript` block of the page as a module of its own. Returns
 * the diagnostics as `README.md:<line>: <message>`; an import of a name the
 * package does not export is one of them.
 */
function compileBlocks(markdown: string): string[] {
  const virtual = new Map<string, CodeBlock>();
  parseMarkdown(markdown)
    .blocks.filter((b) => b.lang === 'ts' || b.lang === 'typescript')
    .forEach((block, i) => virtual.set(path.join(PKG_DIR, `__readme_block_${i}.ts`), block));

  // ES modules, so that an example may use a top-level await
  const options: ts.CompilerOptions = {
    ...compilerOptions(),
    module: ts.ModuleKind.ES2022,
    moduleResolution: ts.ModuleResolutionKind.Bundler,
    target: ts.ScriptTarget.ES2022,
    rootDir: undefined,
  };
  const host = ts.createCompilerHost(options);
  const { fileExists, readFile, getSourceFile } = host;
  const text = (file: string): string | undefined => {
    const block = virtual.get(path.resolve(file));
    return block && `${block.code}\nexport {};\n`;
  };
  host.fileExists = (f) => text(f) !== undefined || fileExists.call(host, f);
  host.readFile = (f) => text(f) ?? readFile.call(host, f);
  host.getSourceFile = (f, language, ...rest) => {
    const code = text(f);
    return code === undefined
      ? getSourceFile.call(host, f, language, ...rest)
      : ts.createSourceFile(f, code, language, true);
  };
  const program = ts.createProgram([...virtual.keys()], options, host);
  const diagnostics = [
    ...program.getOptionsDiagnostics(),
    ...[...virtual.keys()].flatMap((file) => ts.getPreEmitDiagnostics(program, program.getSourceFile(file))),
  ];
  return [...new Set(diagnostics)].map((d) => {
    const message = ts.flattenDiagnosticMessageText(d.messageText, '\n');
    const block = d.file && virtual.get(path.resolve(d.file.fileName));
    if (!d.file || !block || d.start === undefined) return message;
    return `README.md:${block.line + 1 + d.file.getLineAndCharacterOfPosition(d.start).line}: ${message}`;
  });
}

// ---------------------------------------------------------------------------

const API = readPublicApi();

describe('packages/aim-core/README.md and the package agree', () => {
  it('reads the entry point the package.json publishes', () => {
    const { outDir, rootDir } = compilerOptions();
    const source = (built: string): string =>
      path.join(rootDir ?? '', path.relative(outDir ?? '', path.join(PKG_DIR, built)));
    expect(source(PACKAGE_JSON.main).replace(/\.js$/, '.ts')).toBe(ENTRY);
    expect(source(PACKAGE_JSON.types).replace(/\.d\.ts$/, '.ts')).toBe(ENTRY);
  });

  it('explains every public export under "Reference"', () => {
    expect(unexplained(README, API), 'exports with no "- `name`: what it is for" entry').toEqual([]);
  });

  it('explains each export once', () => {
    const names = referenceEntries(section(README, 'Reference')).map((e) => e.name);
    expect(names.filter((name, i) => names.indexOf(name) !== i)).toEqual([]);
  });

  it('names nothing the package does not make public', () => {
    expect(unknownNames(README, API)).toEqual([]);
  });

  it('shows code that compiles against the package source', () => {
    expect(compileBlocks(README)).toEqual([]);
  }, 120_000);

  it('links only to files of the repository that exist', () => {
    expect(brokenLinks(README)).toEqual([]);
  });

  it('asks for the Node.js version package.json asks for', () => {
    const stated = [...README.matchAll(/Node\.js (\d+) or later \(`([^`]+)`/g)];
    expect(stated.map((m) => m[2])).toEqual([PACKAGE_JSON.engines.node]);
    expect(PACKAGE_JSON.engines.node).toMatch(new RegExp(`^>=${stated[0][1]}\\.`));
  });

  it('ties to the data directory only what AIMCore reads from it', () => {
    expect(tiedToDataDir(README)).not.toEqual([]);
    expect(notInDataDir(README), 'said to be in the data directory, and not read from it').toEqual([]);
    // getVault() opens the default vault directory, and the page says so where it names the class
    expect(methodsReadingDataDir()).not.toContain('getVault');
    expect(tiedToDataDir(README)).not.toContain('vault');
  });
});

describe('the checks above fail when they should', () => {
  it('reads values, types and namespace members from the entry point', () => {
    for (const name of ['AIMCore', 'VERSION', 'sign', 'AuditEvent', 'ReporterOptions', 'vault', 'vault.VaultStore', 'vault.VaultFile']) {
      expect(API.exports, name).toContain(name);
    }
    // Functions of the source that the entry point does not export
    expect(API.names).not.toContain('getSecretKey');
    expect(API.names).not.toContain('hasLoggedActivity');
    // A private field of an exported class
    expect(API.names).not.toContain('cachedPolicy');
  });

  it('reports each export whose entry is taken out of the page', () => {
    for (const name of API.exports) {
      const without = README.split('\n').filter((line) => referenceEntries(line)[0]?.name !== name);
      expect(unexplained(without.join('\n'), API)).toEqual([name]);
    }
  });

  it('reports an entry that has a name and no explanation', () => {
    const bare = README.replace(/^(- `VERSION`).*$/m, '$1: the version.');
    expect(unexplained(bare, API)).toEqual(['VERSION']);
  });

  it('reports a name the package does not have', () => {
    const entry = '- `ghost(dataDir)`: not an export, said in enough words.';
    const withEntry = README.replace('\n## Reference\n', `\n## Reference\n\n${entry}\n`);
    expect(unknownNames(withEntry, API)).toEqual(['ghost']);

    const prose = 'Call `getSecretKey()`, `aim.rotateIdentity()` or `vault.openVault`, or see `GhostOptions` and `ghostField`.';
    expect(unknownNames(`${README}\n${prose}\n`, API).sort()).toEqual(
      ['GhostOptions', 'getSecretKey', 'ghostField', 'rotateIdentity', 'vault.openVault'].sort(),
    );
  });

  it('reports a part AIMCore does not keep in the data directory', () => {
    const before = README.replace('signing and reporting to one data directory', 'signing, reporting and vault to one data directory');
    expect(before).not.toBe(README);
    expect(notInDataDir(before)).toEqual(['vault']);
    // A part the test knows no method for is reported as well
    const other = README.replace('signing and reporting to one data directory', 'signing, reporting and secrets to one data directory');
    expect(notInDataDir(other)).toEqual(['secrets']);
  });

  it('reports an import of a name the package does not export', () => {
    const page = ['```typescript', `import { getSecretKey } from '${PACKAGE_JSON.name}';`, 'getSecretKey;', '```'].join('\n');
    const errors = compileBlocks(page);
    expect(errors).toHaveLength(1);
    expect(errors[0]).toMatch(/^README\.md:2: .*getSecretKey/);
  }, 120_000);

  it('reports links that do not resolve and leaves other sites alone', () => {
    const github = 'https://github.com/opena2a-org/opena2a/blob/main';
    const page = [
      '# Page',
      `[a](#page) [b](#nowhere) [c](src/index.ts) [d](./gone.md) [e](${github}/README.md) [f](${github}/gone.md)`,
      '[g](https://example.com/gone.md) [h]',
      '',
      '[h]: ../gone',
    ].join('\n');
    expect(brokenLinks(page)).toEqual([
      '#nowhere: no heading with that anchor',
      './gone.md: no such file in the repository',
      `${github}/gone.md: no such file in the repository`,
      '../gone: no such file in the repository',
    ]);
  });
});
