import { describe, it, expect } from 'vitest';
import * as vm from 'node:vm';
import { createHash } from 'node:crypto';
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
  });

  it('refuses a tagged template literal', () => {
    expect(refusal('out = String.raw`Bearer ' + KEY + '`;\n')).toMatch(/^line 1: .*tagged template/);
  });

  it('refuses JSX text and anything else that is not a string literal', () => {
    expect(refusal(`export const el = <code>Bearer ${KEY}</code>;\n`)).toMatch(/^line 1: .*not inside a string literal/);
    expect(refusal(`export const el = <code>curl -H "Authorization: Bearer ${KEY}"</code>;\n`)).toMatch(/^line 1: /);
    expect(refusal(`out = /Bearer ${KEY}/.source;\n`)).toMatch(/^line 1: .*not inside a string literal/);
  });

  it('refuses quoted words in JSX text, which are not a string literal', () => {
    expect(refusal(`export const el = <p>The header is: "Bearer ${KEY}"</p>;\n`)).toMatch(/^line 1: .*with certainty/);
    expect(refusal(`export const el = (\n  <p>\n    header: "Bearer ${KEY}"\n  </p>\n);\n`)).toMatch(/^line 3: .*with certainty/);
    expect(refusal(`export const el = <p>set it to: "${KEY}" and go</p>;\n`)).toMatch(/^line 1: .*with certainty/);
    expect(refusal(`export const el = <a>https://api.example/v1?key=${KEY}</a>;\n`)).toMatch(/^line 1: .*not inside a string literal/);
  });

  it('refuses a template literal it cannot read on the credential\'s own line', () => {
    // A backtick in JSX text: what follows is a plain string, whatever the lexer made of it.
    const stray = 'export const el = <p>` here</p>;\nconst header = "Bearer ' + KEY + '";\n';
    expect(refusal(stray)).toMatch(/^line 2: .*began on an earlier line/);
    expect(refusal('out = `first line\n  Bearer ' + KEY + '\n`;\n')).toMatch(/^line 2: .*began on an earlier line/);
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
