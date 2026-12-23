import { describe, it, expect } from 'vitest';
import * as vm from 'node:vm';
import { createHash } from 'node:crypto';
import ts from 'typescript';
import { planCredentialRewrite, type RewritePlan } from '../../src/util/credential-rewrite.js';

/**
 * A rewrite must leave the program building the same bytes it built before,
 * when the environment variable holds the credential: `"Bearer <key>"` once
 * became `process.env.X`, and the program then sent the key with no `Bearer `.
 *
 * Each fixture is run before and after its rewrite, in node:vm, and the
 * digest of what it builds is compared. Where no rewrite can keep the bytes
 * and still be read as an expression, the plan is a refusal that names the
 * line, and it carries no new text at all.
 */

// Made-up values, assembled here so that no token-shaped literal is in this file.
const KEY = 'sk-ant-' + 'api03-' + 'Zq7mW2'.repeat(8);
const OTHER = 'AI' + 'za' + 'Hd4Xy'.repeat(7);
const VAR = 'ANTHROPIC_API_KEY';
const OTHER_VAR = 'GOOGLE_API_KEY';

/** What a fixture builds: the value it assigns to `out`, and its digest. */
function run(source: string, env: Record<string, string>): { out: unknown; digest: string } {
  const sandbox: { out: unknown; process: { env: Record<string, string> } } = { out: undefined, process: { env } };
  vm.runInNewContext(source, sandbox);
  const out = JSON.parse(JSON.stringify(sandbox.out));
  return { out, digest: createHash('sha256').update(JSON.stringify(out)).digest('hex') };
}

function rewrite(source: string, value = KEY, envVar = VAR, ext = '.js'): string {
  const plan = planCredentialRewrite(source, value, envVar, ext);
  expect(plan.kind, plan.kind === 'refused' ? plan.reason : undefined).toBe('rewrite');
  return (plan as Extract<RewritePlan, { kind: 'rewrite' }>).content;
}

function refusal(source: string, ext = '.js'): string {
  const plan = planCredentialRewrite(source, KEY, VAR, ext);
  expect(plan.kind).toBe('refused');
  expect(plan).not.toHaveProperty('content');
  return (plan as Extract<RewritePlan, { kind: 'refused' }>).reason;
}

/** The fixture builds the same bytes from the vault as it did from its literal. */
function expectSameBytes(source: string): string {
  const after = rewrite(source);
  expect(after).not.toContain(KEY);
  const before = run(source, {});
  expect(JSON.stringify(before.out)).toContain(KEY);
  const fromVault = run(after, { [VAR]: KEY });
  expect(fromVault.out).toEqual(before.out);
  expect(fromVault.digest).toBe(before.digest);
  // The rewritten program reads the variable: another value gives other bytes.
  expect(run(after, { [VAR]: 'another-value' }).digest).not.toBe(before.digest);
  return after;
}

describe('a JavaScript rewrite keeps the text that shares a string with the credential', () => {
  it('keeps a prefix: "Bearer <key>"', () => {
    const after = expectSameBytes(`out = "Bearer ${KEY}";\n`);
    expect(after).toBe('out = `Bearer ${process.env.' + VAR + '}`;\n');
  });

  it('keeps a prefix as an object property value, the usual header shape', () => {
    const after = expectSameBytes(`const headers = { Authorization: 'Bearer ${KEY}', Accept: "text/plain" };\nout = headers;\n`);
    expect(after).toContain('Authorization: `Bearer ${process.env.' + VAR + '}`,');
    expect(after).toContain('Accept: "text/plain"');
  });

  it('keeps a suffix', () => {
    const after = expectSameBytes(`out = '${KEY}:x-oauth-basic';\n`);
    expect(after).toBe('out = `${process.env.' + VAR + '}:x-oauth-basic`;\n');
  });

  it('keeps a prefix and a suffix that hold quotes, backticks, escapes and ${', () => {
    expectSameBytes(`out = "say \\"hi\\" \`tick\` \${notAVariable} \\n\\t\\u0041 $${KEY}$ it's \\\\ done";\n`);
    expectSameBytes(`out = 'a "quoted" \\'word\\' \\0 ${KEY} \\x41\`';\n`);
  });

  it('still writes a bare reference for a string that is the credential alone', () => {
    const after = expectSameBytes(`const key = "${KEY}";\nout = key;\n`);
    expect(after).toBe(`const key = process.env.${VAR};\nout = key;\n`);
  });

  it('rewrites every place a duplicated credential stands, in one string or several', () => {
    const several = expectSameBytes(
      `const a = "${KEY}";\nconst b = 'Bearer ${KEY}';\nout = [a, b, "token ${KEY} end"];\n`,
    );
    expect(several.split(`process.env.${VAR}`).length - 1).toBe(3);
    const one = expectSameBytes(`out = "${KEY},${KEY};Bearer ${KEY}";\n`);
    expect(one).toBe('out = `${process.env.X},${process.env.X};Bearer ${process.env.X}`;\n'.split('X').join(VAR));
  });

  it('keeps each of several credentials that share one string', () => {
    const source = `out = "first=${KEY}&second=${OTHER}&end";\n`;
    const before = run(source, {});
    const afterFirst = rewrite(source);
    const afterBoth = rewrite(afterFirst, OTHER, OTHER_VAR);
    expect(afterBoth).not.toContain(KEY);
    expect(afterBoth).not.toContain(OTHER);
    expect(afterBoth).toBe('out = `first=${process.env.' + VAR + '}&second=${process.env.' + OTHER_VAR + '}&end`;\n');
    expect(run(afterBoth, { [VAR]: KEY, [OTHER_VAR]: OTHER }).digest).toBe(before.digest);
    // The other order ends at the same program.
    expect(rewrite(rewrite(source, OTHER, OTHER_VAR))).toBe(afterBoth);
  });

  it('puts the reference into a template literal that already holds the credential', () => {
    const after = expectSameBytes('const host = "api";\nout = `https://${host}.example/?key=' + KEY + '&v=${1 + 1}`;\n');
    expect(after).toContain('?key=${process.env.' + VAR + '}&v=${1 + 1}`');
  });

  it('rewrites a string that follows a keyword, an arrow or an operator', () => {
    expectSameBytes(`function f() { return "Bearer ${KEY}"; }\nout = f();\n`);
    expectSameBytes(`const f = () => "Bearer ${KEY}";\nout = f();\n`);
    expectSameBytes(`const scheme = "Bearer";\nout = scheme + " ${KEY}";\n`);
    expectSameBytes(`const o = { a: 1 }\nconst tail = 'x'\nconst key = "Bearer ${KEY}"\nout = key + tail;\n`);
    expectSameBytes(`out = [1 < 2, "Bearer ${KEY}"];\n`);
    expectSameBytes(`const re = /["']/;\nout = "Bearer ${KEY}".replace(re, "");\n`);
    expectSameBytes(`out = "Bearer ${KEY}" // the header\n`);
    expectSameBytes(`out = "Bearer ${KEY}" in {} ? 1 : "Bearer ${KEY}"\nvar next = 1\n`);
  });

  it('writes a bare reference into a comment, which no program reads', () => {
    const after = expectSameBytes(`// was "Bearer ${KEY}" once\nout = "Bearer ${KEY}"; /* '${KEY}' */\n`);
    expect(after).toContain(`// was "Bearer process.env.${VAR}" once`);
  });
});

describe('a JavaScript rewrite that cannot keep the bytes is refused, with its line', () => {
  it('refuses a JSX attribute, where neither a reference nor a template parses', () => {
    for (const value of [`"Bearer ${KEY}"`, `"${KEY}"`, `'Bearer ${KEY}'`]) {
      expect(refusal(`const a = 1;\nexport const el = <Client auth=${value} />;\n`)).toMatch(/^line 2: .*JSX attribute/);
      expect(refusal(`export const el = (\n  <Client\n    retries={3}\n    name="main"\n    {...rest}\n    enabled\n    auth=${value}\n  />\n);\n`, '.jsx'))
        .toMatch(/^line 7: .*JSX attribute/);
    }
  });

  it('refuses a property name', () => {
    expect(refusal(`out = { "Bearer ${KEY}": 1 };\n`)).toMatch(/^line 1: .*property name/);
    expect(refusal(`out = { a: 1,\n  "${KEY}": 1 };\n`)).toMatch(/^line 2: .*property name/);
    expect(refusal(`out = { "${KEY}"() { return 1; } };\n`)).toMatch(/^line 1: .*property name/);
    expect(refusal(`class A {\n  x = 1;\n  "${KEY}" = 2;\n}\nout = new A();\n`)).toMatch(/^line 3: .*property name/);
    expect(refusal(`interface A {\n  x: number;\n  "${KEY}": string;\n}\n`, '.ts')).toMatch(/^line 3: .*property name/);
    // A comparison and a ternary are neither.
    expectSameBytes(`const k = "x";\nout = [k == "${KEY}", "${KEY}" == k, "${KEY}" === k ? k : "${KEY}"];\n`);
  });

  it('refuses a tagged template literal', () => {
    expect(refusal('out = String.raw`Bearer ' + KEY + '`;\n')).toMatch(/^line 1: .*tagged template/);
  });

  it('refuses JSX text and anything else that is not a string literal', () => {
    expect(refusal(`export const el = <code>Bearer ${KEY}</code>;\n`)).toMatch(/^line 1: .*JSX text/);
    expect(refusal(`export const el = <code>curl -H "Authorization: Bearer ${KEY}"</code>;\n`)).toMatch(/^line 1: /);
    expect(refusal(`out = /Bearer ${KEY}/.source;\n`)).toMatch(/^line 1: .*not inside a string literal/);
  });

  it('refuses quoted words in JSX text, which are not a string literal', () => {
    expect(refusal(`export const el = <p>The header is: "Bearer ${KEY}"</p>;\n`)).toMatch(/^line 1: .*JSX text/);
    expect(refusal(`export const el = (\n  <p>\n    header: "Bearer ${KEY}"\n  </p>\n);\n`)).toMatch(/^line 3: .*JSX text/);
    expect(refusal(`export const el = <p>set it to: "${KEY}" and go</p>;\n`)).toMatch(/^line 1: .*JSX text/);
    expect(refusal(`export const el = <a>https://api.example/v1?key=${KEY}</a>;\n`)).toMatch(/^line 1: .*JSX text/);
  });

  it('refuses a string followed by a word or a tag, which code does not do', () => {
    expect(refusal(`out = "Bearer ${KEY}" and more\n`)).toMatch(/^line 1: .*with certainty/);
    expect(refusal(`out = x\n"Bearer ${KEY}"\n`)).toMatch(/^line 2: .*with certainty/);
  });

  it('refuses a template literal it cannot read on the credential\'s own line', () => {
    expect(refusal('out = `first line\n  Bearer ' + KEY + '\n`;\n')).toMatch(/^line 2: .*began on an earlier line/);
  });

  it('reads a backtick or an apostrophe in JSX text as text, and the code after the element as code', () => {
    const stray = 'export const el = <p>` here, don\'t</p>;\nconst header = "Bearer ' + KEY + '";\n';
    expect(rewrite(stray, KEY, VAR, '.jsx')).toBe('export const el = <p>` here, don\'t</p>;\nconst header = `Bearer ${process.env.' + VAR + '}`;\n');
  });

  it('refuses a string a template literal cannot hold', () => {
    expect(refusal(`out = "\\101 Bearer ${KEY}";\n`)).toMatch(/^line 1: .*octal escape/);
  });

  it('refuses the whole file when one of several places is refused', () => {
    const source = `out = "Bearer ${KEY}";\nexport const el = <Client auth="Bearer ${KEY}" />;\n`;
    expect(refusal(source)).toMatch(/^line 2: /);
  });

  it('never names the credential in a reason', () => {
    expect(refusal(`export const el = <Client auth="Bearer ${KEY}" />;\n`)).not.toContain(KEY);
  });
});

describe('the other languages whose quotes go with the credential', () => {
  it('rewrites a string that is the credential alone', () => {
    expect(rewrite(`key = "${KEY}"\n`, KEY, VAR, '.py')).toBe(`key = os.environ.get('${VAR}')\n`);
    expect(rewrite(`key := "${KEY}"\n`, KEY, VAR, '.go')).toBe(`key := os.Getenv("${VAR}")\n`);
  });

  it('refuses a string that holds other text, which the reference would drop', () => {
    expect(refusal(`a = "x"\nheader = "Bearer ${KEY}"\nb = "y"\n`, '.py')).toMatch(/^line 2: .*other text/);
    expect(refusal(`header = 'Bearer ${KEY}'\n`, '.rb')).toMatch(/^line 1: .*other text/);
    expect(refusal('header := `Bearer ' + KEY + '`\n', '.go')).toMatch(/^line 1: .*other text/);
  });

  it('does not take a neighbouring string on another line for the one that holds the credential', () => {
    const after = rewrite(`a = "x"\nkey = '${KEY}'\nb = "y"\n`, KEY, VAR, '.py');
    expect(after).toBe(`a = "x"\nkey = os.environ.get('${VAR}')\nb = "y"\n`);
  });
});

describe('files that take the reference as text are rewritten as before', () => {
  it('replaces the value in YAML and shell', () => {
    expect(rewrite(`key: "${KEY}"\n`, KEY, VAR, '.yaml')).toBe(`key: "\${${VAR}}"\n`);
    expect(rewrite(`export KEY=${KEY}\n`, KEY, VAR, '.sh')).toBe(`export KEY=$${VAR}\n`);
  });

  it('plans nothing for a value the file does not hold', () => {
    expect(planCredentialRewrite('out = 1;\n', KEY, VAR, '.js')).toEqual({ kind: 'none' });
  });
});

describe('JSX is read as JSX: its text and its attributes are never rewritten', () => {
  it('refuses quoted words in JSX text whatever stands before and after them', () => {
    for (const text of [
      `The header is: "Bearer ${KEY}".`,
      `Use one of "x", "Bearer ${KEY}", or none.`,
      `(the header is "Bearer ${KEY}")`,
      `key = "${KEY}";`,
      `a ? "${KEY}" : b`,
    ]) {
      for (const ext of ['.js', '.jsx', '.tsx']) {
        expect(refusal(`export const el = <p>${text}</p>;\n`, ext)).toMatch(/^line 1: .*JSX text/);
        expect(refusal(`export function El() {\n  return (\n    <div>\n      <p>\n        ${text}\n      </p>\n    </div>\n  );\n}\n`, ext))
          .toMatch(/^line 5: .*JSX text/);
      }
    }
    expect(refusal(`export const el = <><b>x</b> then: "Bearer ${KEY}".</>;\n`)).toMatch(/^line 1: .*JSX text/);
    expect(refusal(`export const el = <p>{count} keys, first: "Bearer ${KEY}".</p>;\n`)).toMatch(/^line 1: .*JSX text/);
    expect(refusal(`export const el = <p>// was "${KEY}" once</p>;\n`)).toMatch(/^line 1: .*JSX text/);
  });

  it('refuses an attribute in a tag that holds a comment, a generic or a spread', () => {
    for (const value of [`"Bearer ${KEY}"`, `"${KEY}"`, `'${KEY}'`]) {
      expect(refusal(`export const el = (\n  <Client\n    // the key\n    auth=${value}\n  />\n);\n`)).toMatch(/^line 4: .*JSX attribute/);
      expect(refusal(`export const el = <Client /* the key */ auth=${value} />;\n`)).toMatch(/^line 1: .*JSX attribute/);
      expect(refusal(`export const el = <Select<string> value=${value} />;\n`, '.tsx')).toMatch(/^line 1: .*JSX attribute/);
      expect(refusal(`export const el = <Select<Map<string, number>> size={1} value=${value}>x</Select>;\n`, '.tsx'))
        .toMatch(/^line 1: .*JSX attribute/);
      expect(refusal(`export const el = <a.b on={() => 1 > 0} {...rest} href=${value}></a.b>;\n`)).toMatch(/^line 1: .*JSX attribute/);
      expect(refusal(`export const el = <p><b>x</b><Client auth=${value} /></p>;\n`)).toMatch(/^line 1: .*JSX attribute/);
    }
  });

  it('still rewrites a string inside the {} of a tag or of its children, and code after the element', () => {
    const attr = rewrite(`export const el = <Client auth={"Bearer ${KEY}"} />;\n`, KEY, VAR, '.jsx');
    expect(attr).toBe('export const el = <Client auth={`Bearer ${process.env.' + VAR + '}`} />;\n');
    const child = rewrite(`export const el = <p>it's: {"Bearer ${KEY}"}.</p>;\n`, KEY, VAR, '.tsx');
    expect(child).toBe('export const el = <p>it\'s: {`Bearer ${process.env.' + VAR + '}`}.</p>;\n');
    const later = rewrite(`const el = <p>don't <br/> {a < b ? <i>x</i> : null}</p>;\nconst header = "Bearer ${KEY}";\n`, KEY, VAR, '.jsx');
    expect(later).toContain('const header = `Bearer ${process.env.' + VAR + '}`;');
  });

  it('does not take a comparison or a TypeScript generic for a tag', () => {
    expectSameBytes(`const a = 1, b = 2;\nconst lt = a <b;\nout = [lt, "Bearer ${KEY}"];\n`);
    const ts = `const pick = <T>(x: T): T => x;\nconst list: Array<string> = [];\nexport const header = pick<string>("Bearer ${KEY}");\n`;
    expect(rewrite(ts, KEY, VAR, '.ts')).toContain('pick<string>(`Bearer ${process.env.' + VAR + '}`);');
    const tsx = `const pick = <T,>(x: T): T => x;\nconst same = <T extends string>(x: T): T => x;\nexport const header = pick("Bearer ${KEY}");\n`;
    expect(rewrite(tsx, KEY, VAR, '.tsx')).toContain('pick(`Bearer ${process.env.' + VAR + '}`);');
    expect(rewrite(`export const header = <string>"Bearer ${KEY}";\n`, KEY, VAR, '.ts')).toBe('export const header = <string>`Bearer ${process.env.' + VAR + '}`;\n');
    const typed = `type Fn = <T>(x: T) => void;\nconst n: number = 1;\nexport const header = "Bearer ${KEY}";\n`;
    expect(rewrite(typed, KEY, VAR, '.tsx')).toContain('header = `Bearer ${process.env.' + VAR + '}`;');
  });

  it('rewrites .mts and .cts as the TypeScript they are', () => {
    for (const ext of ['.mts', '.cts', '.mjs', '.cjs']) {
      expect(rewrite(`export const header = "Bearer ${KEY}";\n`, KEY, VAR, ext)).toBe('export const header = `Bearer ${process.env.' + VAR + '}`;\n');
    }
  });
});

describe('a file with JSX parses after its rewrite as it did before, or is refused', () => {
  /** The number of syntax errors the TypeScript parser finds in the source. */
  function syntaxErrors(source: string, ext: string): number {
    const result = ts.transpileModule(source, {
      fileName: 'fixture' + ext,
      reportDiagnostics: true,
      compilerOptions: { jsx: ts.JsxEmit.Preserve, target: ts.ScriptTarget.ES2022 },
    });
    return (result.diagnostics ?? []).length;
  }

  const refused: Array<[string, string]> = [
    ['.jsx', `const el = cond && (\n  <p>Key: "${KEY}".</p>\n);\n`],
    ['.jsx', `const el = <div>{a ? (\n <p>Key, "${KEY}", ok.</p>\n) : null}</div>;\n`],
    ['.jsx', `const el = <Btn icon={<Icon name="${KEY}" />} />;\n`],
    ['.jsx', `const el = <p><br />"${KEY}", ok</p>;\n`],
    ['.js', `function A() {\n  return ( // why\n    <p>= "${KEY}".</p>\n  );\n}\n`],
    ['.js', `const A = () =>\n  <p>x: "${KEY}".</p>;\n`],
    ['.js', `const el = this.props.x < 3 ? <a>t ("${KEY}").</a> : null;\n`],
    ['.js', `const re = /"/;\nconst el = <p>a: "${KEY}".</p>;\n`],
    ['.js', `const x = a / b; const el = <p>, "${KEY}".</p>; const y = a / b;\n`],
    ['.jsx', `const el = <p>a/b: "${KEY}", c/d &amp; it's</p>;\n`],
    ['.tsx', `const el = <Trans>Hello <b>{name}</b>, your key: "${KEY}".</Trans>;\n`],
    ['.tsx', `const el = <Table<Row> rows={rows}>text: "${KEY}", x</Table>;\n`],
    ['.tsx', `const a = <T,>(x: T) => <p>t: "${KEY}".</p>;\n`],
    ['.tsx', `const y = x as Foo<Bar>;\nconst el = <p>{y}: "${KEY}".</p>;\n`],
    ['.jsx', `const el = (\n  <>\n    <A />\n    <B x={1}>\n      <C>,"${KEY}",</C>\n    </B>\n  </>\n);\n`],
    ['.jsx', `const el = <svg:rect xlink:href="a"><my-el data-a='b'>: "${KEY}";</my-el></svg:rect>;\n`],
    ['.jsx', `const el = <a.b.c>= "${KEY}";</a.b.c>;\n`],
    ['.jsx', `const el = <pre>\n  fetch(url, {"{"} headers: {"{"} Authorization: "Bearer ${KEY}" {"}"} {"}"})\n</pre>;\n`],
  ];

  const rewrittenOnes: Array<[string, string]> = [
    ['.js', `if (a < b && c > d) { k = "Bearer ${KEY}"; }\n`],
    ['.js', `for(var i=0;i<n;i++){h="Bearer ${KEY}"}\n`],
    ['.tsx', `const o = { k: "${KEY}" } satisfies Record<string, string>;\nconst el = <p style={{ content: '"${KEY}"' }}>x</p>;\n`],
    ['.tsx', `function f<T extends string>(x: T): Promise<Array<T>> { return g<T>(x, "Bearer ${KEY}"); }\n`],
    ['.tsx', `const el = <p>it's ok</p>;\nexport const h = { Authorization: "Bearer ${KEY}" };\nexport const el2 = <i>{h.Authorization.length > 2 ? 'a' : 'b'}</i>;\n`],
    ['.tsx', `function A(): JSX.Element {\n  const [s, setS] = React.useState<string>("Bearer ${KEY}");\n  return (\n    <div className="x" onClick={() => setS('y')}>\n      {s.length > 3 && <span>it's {s}</span>}\n      <input value={s} disabled />\n    </div>\n  );\n}\n`],
    ['.ts', `const a = x < y ? "Bearer ${KEY}" : z > w ? 'a' : 'b';\nconst m: Map<string, string> = new Map();\n`],
    ['.jsx', `const el = <input value={v} onChange={e => set(e.target.value)} placeholder={"Bearer ${KEY}"} />;\n`],
    ['.jsx', `const el = <ul>{[1, 2].map(i => <li key={i}>{i} / 2</li>)}<li>{"Bearer ${KEY}"}</li></ul>;\n`],
  ];

  it.each(refused)('%s is refused: %j', (ext, source) => {
    expect(syntaxErrors(source, ext)).toBe(0);
    expect(refusal(source, ext)).toMatch(/JSX (text|attribute)/);
  });

  it.each(rewrittenOnes)('%s is rewritten into code that parses: %j', (ext, source) => {
    expect(syntaxErrors(source, ext)).toBe(0);
    const after = rewrite(source, KEY, VAR, ext);
    expect(after).not.toContain(KEY);
    expect(syntaxErrors(after, ext)).toBe(0);
    // Nothing but the strings that held the key changed: the references taken out, the rest is the source.
    expect(after.split('${process.env.' + VAR + '}').join(KEY).split('process.env.' + VAR).join(`"${KEY}"`).replace(/[`'"]/g, '"'))
      .toBe(source.replace(/[`'"]/g, '"'));
  });

  it('counts a syntax error where there is one, so the checks above can fail', () => {
    expect(syntaxErrors('const el = <Client auth=`a` />;\n', '.jsx')).toBeGreaterThan(0);
  });
});

describe('a comment between a string and what stands before it is not what stands before it', () => {
  it('rewrites a string under a comment line, as it did before', () => {
    const first = expectSameBytes(`out = [\n  // the first key\n  "${KEY}",\n  /* the header */ "Bearer ${KEY}",\n];\n`);
    expect(first).toContain(`  process.env.${VAR},\n`);
    expectSameBytes(`out = // set below\n  "Bearer ${KEY}";\n`);
    expectSameBytes(`out = { a: /* the key */ "${KEY}" /* done */ };\n`);
    expectSameBytes('const tail = "x";\nout = /* not a tag */ `Bearer ' + KEY + '` + tail;\n');
  });

  it('still refuses a property name and a tagged template with a comment in between', () => {
    expect(refusal(`out = { /* name */ "${KEY}" /* is */ : 1 };\n`)).toMatch(/^line 1: .*property name/);
    expect(refusal('out = String.raw /* tag */ `Bearer ' + KEY + '`;\n')).toMatch(/^line 1: .*tagged template/);
  });
});

describe('the other languages: every place is rewritten, or the file is refused', () => {
  const PY = `os.environ.get('${VAR}')`;

  it('rewrites every string that is the credential alone', () => {
    expect(rewrite(`a = "${KEY}"\nb = '${KEY}'\nc = "${KEY}"\n`, KEY, VAR, '.py')).toBe(`a = ${PY}\nb = ${PY}\nc = ${PY}\n`);
    expect(rewrite(`a := "${KEY}"\nb := "${KEY}"\n`, KEY, VAR, '.go')).toBe(`a := os.Getenv("${VAR}")\nb := os.Getenv("${VAR}")\n`);
  });

  it('refuses the file when the credential also stands in a string with other text', () => {
    for (const ext of ['.py', '.rb', '.go', '.java', '.kt', '.rs']) {
      expect(refusal(`a = "${KEY}"\nheader = "Bearer ${KEY}"\n`, ext)).toMatch(/^line 2: .*other text/);
      expect(refusal(`header = "Bearer ${KEY}"\na = "${KEY}"\n`, ext)).toMatch(/^line 1: .*other text/);
    }
  });

  it('refuses a credential in a string of several lines', () => {
    expect(refusal(`text = """\nAuthorization: Bearer ${KEY}\n"""\n`, '.py')).toMatch(/^line 2: .*other text/);
    expect(refusal(`text = '''\n${KEY}\n'''\n`, '.py')).toMatch(/^line 2: .*other text/);
    expect(refusal(`text = """\ncurl https://api.example -H "x-api-key: ${KEY}"\n"""\n`, '.py')).toMatch(/^line 2: /);
    expect(refusal(`text = """\n{"key": "${KEY}"}\n"""\n`, '.py')).toMatch(/^line 2: .*other text/);
    expect(refusal('text := `\nAuthorization: Bearer ' + KEY + '\n`\n', '.go')).toMatch(/^line 2: .*other text/);
    expect(refusal('text := `\n{"key": "' + KEY + '"}\n`\n', '.go')).toMatch(/^line 2: .*other text/);
    expect(refusal(`String text = """\n    {"key": "${KEY}"}\n    """;\n`, '.java')).toMatch(/^line 2: .*other text/);
    expect(refusal(`val text = """\n    key=${KEY}\n"""\n`, '.kt')).toMatch(/^line 2: .*other text/);
    expect(refusal(`let text = r#"\n{"key": "${KEY}"}\n"#;\n`, '.rs')).toMatch(/^line 2: .*other text/);
    expect(refusal(`let text = "first\n  ${KEY}";\n`, '.rs')).toMatch(/^line 2: .*other text/);
    expect(refusal(`text = <<~EOS\n  key: "${KEY}"\nEOS\n`, '.rb')).toMatch(/^line 2: .*other text/);
    expect(refusal(`text = [<<~A, <<-'B']\n  one\nA\n  "${KEY}"\n  B\n`, '.rb')).toMatch(/^line 4: .*other text/);
    // `list <<item` appends; it opens no heredoc, and what follows is code.
    expect(rewrite(`list <<item\nkey = "${KEY}"\n`, KEY, VAR, '.rb')).toBe(`list <<item\nkey = ENV['${VAR}']\n`);
    expect(rewrite(`text = <<~EOS\n  body\nEOS\nkey = "${KEY}"\n`, KEY, VAR, '.rb')).toBe(`text = <<~EOS\n  body\nEOS\nkey = ENV['${VAR}']\n`);
  });

  it('refuses quotes around the credential that are part of a longer string', () => {
    expect(refusal(`body = '{"key": "${KEY}"}'\n`, '.py')).toMatch(/^line 1: .*other text/);
    expect(refusal(`body = "{'key': '${KEY}'}"\n`, '.rb')).toMatch(/^line 1: .*other text/);
    expect(refusal(`body := "{\\"key\\": \\"${KEY}\\"}"\n`, '.go')).toMatch(/^line 1: .*other text/);
  });

  it('refuses a string with a prefix, a string joined to its neighbour, and a credential outside any string', () => {
    expect(refusal(`key = b"${KEY}"\n`, '.py')).toMatch(/^line 1: .*prefix/);
    expect(refusal(`key = f'${KEY}'\n`, '.py')).toMatch(/^line 1: .*prefix/);
    expect(refusal(`header = "Bearer " "${KEY}"\n`, '.py')).toMatch(/^line 1: .*joined/);
    expect(refusal(`header = ("${KEY}"\n  ":x")\n`, '.py')).toMatch(/^line 1: .*joined/);
    expect(refusal(`key = ${KEY}\n`, '.py')).toMatch(/^line 1: .*not inside a string literal/);
  });

  it('writes a bare reference into a comment, and reads a comment mark inside a string as text', () => {
    expect(rewrite(`# was "Bearer ${KEY}"\nkey = "${KEY}"\n`, KEY, VAR, '.py')).toBe(`# was "Bearer ${PY}"\nkey = ${PY}\n`);
    expect(rewrite(`// was ${KEY}\n/* and "${KEY}" */\nkey := "${KEY}"\n`, KEY, VAR, '.go'))
      .toBe(`// was os.Getenv("${VAR}")\n/* and "os.Getenv("${VAR}")" */\nkey := os.Getenv("${VAR}")\n`);
    expect(rewrite(`url = "https://example.test/#top"\nkey = "${KEY}"\n`, KEY, VAR, '.py')).toBe(`url = "https://example.test/#top"\nkey = ${PY}\n`);
    expect(refusal(`url = "https://example.test/?key=${KEY}"\n`, '.go')).toMatch(/^line 1: .*other text/);
    expect(rewrite(`fn f<'a>(x: &'a str) -> &'a str { x }\nlet c = '"';\nlet key = "${KEY}";\n`, KEY, VAR, '.rs'))
      .toContain(`let key = std::env::var("${VAR}").unwrap_or_default();`);
  });
});

describe('files that take the reference as text: every place is rewritten', () => {
  it('replaces each occurrence in YAML, not the first alone', () => {
    expect(rewrite(`a: "${KEY}"\nb: "Bearer ${KEY}"\n`, KEY, VAR, '.yaml')).toBe(`a: "\${${VAR}}"\nb: "Bearer \${${VAR}}"\n`);
  });
});
