import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

import { identity } from '../../src/commands/identity.js';

// One policy in both formats: nothing is allowed by default, and db:read is
// allowed to the plugin "reports" alone. Every name here is made up.
const YAML_POLICY = [
  'version: "1"',
  'defaultAction: deny',
  'rules:',
  '  - capability: "db:read"',
  '    action: allow',
  '    plugins:',
  '      - reports',
  '',
].join('\n');

const JSON_POLICY = JSON.stringify({
  version: '1',
  defaultAction: 'deny',
  rules: [{ capability: 'db:read', action: 'allow', plugins: ['reports'] }],
});

const EXPECTED_POLICY = {
  version: '1',
  defaultAction: 'deny',
  rules: [{ capability: 'db:read', action: 'allow', plugins: ['reports'] }],
};

describe('identity policy --file', () => {
  let home: string;
  let work: string;
  let stdout: string;
  let stderr: string;
  let savedHome: string | undefined;

  /** Run one identity command and return its exit code with what it printed. */
  async function run(options: Parameters<typeof identity>[0]): Promise<{ code: number; out: string; err: string }> {
    stdout = '';
    stderr = '';
    const code = await identity(options);
    return { code, out: stdout, err: stderr };
  }

  function writeFile(name: string, content: string): string {
    const file = path.join(work, name);
    fs.writeFileSync(file, content, 'utf-8');
    return file;
  }

  async function load(name: string, content: string): Promise<{ code: number; out: string; err: string }> {
    return run({ subcommand: 'policy', file: writeFile(name, content), format: 'json' });
  }

  /** The policy as `identity policy` reads it back from the store. */
  async function storedPolicy(): Promise<unknown> {
    const shown = await run({ subcommand: 'policy', format: 'json' });
    expect(shown.code).toBe(0);
    return JSON.parse(shown.out);
  }

  /** What `identity check` decides for a capability and a plugin. */
  async function allowed(capability: string, plugin?: string): Promise<boolean> {
    const checked = await run({ subcommand: 'check', capability, plugin, format: 'json' });
    return (JSON.parse(checked.out) as { allowed: boolean }).allowed;
  }

  const storedPolicyFile = (): string => path.join(home, 'aim-core', 'policy.yaml');

  beforeEach(() => {
    // The policy store is a directory of this test's own: nothing under the
    // real home directory is read or written.
    home = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-policy-home-'));
    work = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-policy-work-'));
    savedHome = process.env.OPENA2A_HOME;
    process.env.OPENA2A_HOME = home;
    stdout = '';
    stderr = '';
    vi.spyOn(process.stdout, 'write').mockImplementation((chunk: string | Uint8Array) => {
      stdout += String(chunk);
      return true;
    });
    vi.spyOn(process.stderr, 'write').mockImplementation((chunk: string | Uint8Array) => {
      stderr += String(chunk);
      return true;
    });
  });

  afterEach(() => {
    vi.restoreAllMocks();
    if (savedHome === undefined) delete process.env.OPENA2A_HOME;
    else process.env.OPENA2A_HOME = savedHome;
    fs.rmSync(home, { recursive: true, force: true });
    fs.rmSync(work, { recursive: true, force: true });
  });

  describe('a rule that names its plugins', () => {
    for (const [name, content] of [
      ['policy.yaml', YAML_POLICY],
      ['policy.yml', YAML_POLICY],
      ['policy.json', JSON_POLICY],
    ] as const) {
      it(`${name}: the rule keeps its plugin list and applies to that plugin alone`, async () => {
        const loaded = await load(name, content);
        expect(loaded.err).toBe('');
        expect(loaded.code).toBe(0);
        expect(JSON.parse(loaded.out)).toMatchObject({ loaded: true, rules: 1 });

        expect(await storedPolicy()).toEqual(EXPECTED_POLICY);
        expect(await allowed('db:read', 'reports')).toBe(true);
        expect(await allowed('db:read', 'other')).toBe(false);
        expect(await allowed('db:read')).toBe(false);
        expect(await allowed('db:write', 'reports')).toBe(false);
      });
    }

    it('YAML and JSON store the same policy', async () => {
      expect((await load('policy.yaml', YAML_POLICY)).code).toBe(0);
      const fromYaml = fs.readFileSync(storedPolicyFile(), 'utf-8');
      expect((await load('policy.json', JSON_POLICY)).code).toBe(0);
      const fromJson = fs.readFileSync(storedPolicyFile(), 'utf-8');
      expect(fromYaml).toBe(fromJson);
    });

    it.each([
      ['a list on one line', 'plugins: [reports, billing]'],
      ['a list at the indent of its key', 'plugins:\n    - reports\n    - billing'],
      ['quoted names', 'plugins:\n      - "reports"\n      - \'billing\''],
      ['a comment after the key', 'plugins: # who may read\n      - reports\n      - billing'],
    ])('YAML with %s reads the same list', async (_label, plugins) => {
      const content = `defaultAction: deny\nrules:\n  - capability: "db:read"\n    action: allow\n    ${plugins}\n`;
      expect((await load('policy.yaml', content)).code).toBe(0);
      expect(await storedPolicy()).toEqual({
        version: '1',
        defaultAction: 'deny',
        rules: [{ capability: 'db:read', action: 'allow', plugins: ['reports', 'billing'] }],
      });
      expect(await allowed('db:read', 'billing')).toBe(true);
      expect(await allowed('db:read', 'other')).toBe(false);
    });

    it('YAML reads every name as the text written, quoted or not', async () => {
      const content = [
        'defaultAction: deny',
        'rules:',
        '  - capability: net:*',
        '    action: allow',
        '    plugins:',
        '      - 123',
        '      - yes',
        '      - "null"',
        '',
      ].join('\n');
      expect((await load('policy.yaml', content)).code).toBe(0);
      expect(await storedPolicy()).toEqual({
        version: '1',
        defaultAction: 'deny',
        rules: [{ capability: 'net:*', action: 'allow', plugins: ['123', 'yes', 'null'] }],
      });
      expect(await allowed('net:fetch', '123')).toBe(true);
      expect(await allowed('net:fetch', 'yes')).toBe(true);
      expect(await allowed('net:fetch', 'true')).toBe(false);
    });

    it('without --format json it prints the file, the default and the number of rules', async () => {
      const file = writeFile('policy.yaml', YAML_POLICY);
      const loaded = await run({ subcommand: 'policy', file });
      expect(loaded.code).toBe(0);
      expect(loaded.err).toBe('');
      expect(loaded.out).toContain('Policy loaded');
      expect(loaded.out).toContain(file);
      expect(loaded.out).toMatch(/Default: deny/);
      expect(loaded.out).toMatch(/Rules: {3}1/);
      expect(await allowed('db:read', 'other')).toBe(false);
    });

    it('a deny rule for one plugin leaves the others to the rules after it', async () => {
      const yamlPolicy = [
        'defaultAction: deny',
        'rules:',
        '  - capability: "net:*"',
        '    effect: deny',
        '    plugins:',
        '      - sandboxed',
        '  - capability: "net:*"',
        '    action: allow',
        '',
      ].join('\n');
      const jsonPolicy = JSON.stringify({
        defaultAction: 'deny',
        rules: [
          { capability: 'net:*', effect: 'deny', plugins: ['sandboxed'] },
          { capability: 'net:*', action: 'allow' },
        ],
      });
      for (const [name, content] of [['policy.yaml', yamlPolicy], ['policy.json', jsonPolicy]] as const) {
        expect((await load(name, content)).code).toBe(0);
        expect(await storedPolicy()).toEqual({
          version: '1',
          defaultAction: 'deny',
          rules: [
            { capability: 'net:*', action: 'deny', plugins: ['sandboxed'] },
            { capability: 'net:*', action: 'allow' },
          ],
        });
        expect(await allowed('net:fetch', 'sandboxed')).toBe(false);
        expect(await allowed('net:fetch', 'other')).toBe(true);
      }
    });
  });

  describe('a file that is not read exactly', () => {
    const rule = (extra: Record<string, unknown>): string =>
      JSON.stringify({ defaultAction: 'deny', rules: [{ capability: 'db:read', action: 'allow', ...extra }] });
    const yamlRule = (...lines: string[]): string =>
      ['defaultAction: deny', 'rules:', '  - capability: "db:read"', '    action: allow', ...lines, ''].join('\n');

    const refused: Array<[label: string, file: string, content: string, says: RegExp]> = [
      ['YAML: plugins given as one name', 'p.yaml', yamlRule('    plugins: reports'), /rule 1.*plugins.*list/],
      ['YAML: plugins left empty', 'p.yaml', yamlRule('    plugins:'), /rule 1.*plugins.*list/],
      ['YAML: an empty plugins list', 'p.yaml', yamlRule('    plugins: []'), /rule 1.*plugins.*at least one/],
      ['YAML: a plugin that is itself a list', 'p.yaml', yamlRule('    plugins:', '      - [reports]'), /rule 1.*plugins/],
      ['YAML: a plugin that is a mapping', 'p.yaml', yamlRule('    plugins:', '      - name: reports'), /rule 1.*plugins/],
      ['YAML: an unknown rule key', 'p.yaml', yamlRule('    plugin: reports'), /rule 1.*"plugin"/],
      ['YAML: an unknown top-level key', 'p.yaml', `default: deny\n${yamlRule()}`, /"default"/],
      ['YAML: rules that is a mapping', 'p.yaml', 'rules:\n  capability: "db:read"\n  action: allow\n', /rules.*list/],
      ['YAML: a rule that is a bare name', 'p.yaml', 'rules:\n  - db:read\n', /rule 1/],
      ['YAML: a rule with no capability', 'p.yaml', 'rules:\n  - action: allow\n', /rule 1.*capability/],
      ['YAML: a rule with no action', 'p.yaml', 'rules:\n  - capability: "db:read"\n', /rule 1.*action/],
      ['YAML: an action that is neither allow nor deny', 'p.yaml', 'rules:\n  - capability: "db:read"\n    action: permit\n', /rule 1.*action/],
      ['YAML: action and effect that disagree', 'p.yaml', yamlRule('    effect: deny'), /rule 1.*action.*effect/],
      ['YAML: a defaultAction that is neither allow nor deny', 'p.yaml', 'defaultAction: permit\nrules: []\n', /defaultAction/],
      ['YAML: the same key twice', 'p.yaml', yamlRule('    plugins: [reports]', '    plugins: [other]'), /not valid YAML/],
      ['YAML: two documents', 'p.yaml', `${YAML_POLICY}---\n${YAML_POLICY}`, /not valid YAML/],
      ['YAML: text that does not parse', 'p.yaml', 'rules: [\n', /not valid YAML/],
      ['YAML: an empty file', 'p.yaml', '', /mapping/],
      ['YAML: a list at the top', 'p.yaml', '- capability: "db:read"\n  action: allow\n', /mapping/],
      ['JSON: plugins given as one name', 'p.json', rule({ plugins: 'reports' }), /rule 1.*plugins.*list/],
      ['JSON: plugins set to null', 'p.json', rule({ plugins: null }), /rule 1.*plugins.*list/],
      ['JSON: an empty plugins list', 'p.json', rule({ plugins: [] }), /rule 1.*plugins.*at least one/],
      ['JSON: a plugin that is a number', 'p.json', rule({ plugins: [7] }), /rule 1.*plugins/],
      ['JSON: an unknown rule key', 'p.json', rule({ plugin: 'reports' }), /rule 1.*"plugin"/],
      ['JSON: an unknown top-level key', 'p.json', JSON.stringify({ default: 'deny', rules: [] }), /"default"/],
      ['JSON: rules that is an object', 'p.json', JSON.stringify({ rules: { capability: 'db:read', action: 'allow' } }), /rules.*list/],
      ['JSON: a rule with no capability', 'p.json', JSON.stringify({ rules: [{ action: 'allow' }] }), /rule 1.*capability/],
      ['JSON: a rule that is null', 'p.json', JSON.stringify({ rules: [null] }), /rule 1/],
      ['JSON: a list at the top', 'p.json', JSON.stringify([{ capability: 'db:read', action: 'allow' }]), /mapping/],
      ['JSON: a __proto__ key at the top', 'p.json', '{"__proto__": {"defaultAction": "allow"}, "rules": []}', /"__proto__"/],
      ['JSON: a __proto__ key in a rule', 'p.json', '{"rules": [{"__proto__": {"capability": "*", "action": "allow"}}]}', /rule 1.*"__proto__"/],
      ['YAML: a __proto__ key at the top', 'p.yaml', '__proto__:\n  defaultAction: allow\nrules: []\n', /"__proto__"/],
      ['YAML: a merge key in a rule', 'p.yaml', 'base: &base\n  action: allow\nrules:\n  - capability: "db:read"\n    <<: *base\n', /"base"/],
      ['YAML: a tagged value', 'p.yaml', yamlRule('    plugins: !!set {reports}'), /not valid YAML/],
      ['JSON: null', 'p.json', 'null', /mapping/],
      ['JSON: text that does not parse', 'p.json', '{ "rules": [', /not valid JSON/],
    ];

    it.each(refused)('%s: refused, and the policy in use stays as it was', async (_label, file, content, says) => {
      expect((await load('before.json', JSON_POLICY)).code).toBe(0);
      const before = fs.readFileSync(storedPolicyFile(), 'utf-8');

      const result = await load(file, content);

      expect(result.code).toBe(1);
      expect(result.out).toBe('');
      expect(result.err).toMatch(/^Policy not loaded: /);
      expect(result.err).toMatch(says);
      expect(result.err).toContain('The policy in use is unchanged.');
      expect(fs.readFileSync(storedPolicyFile(), 'utf-8')).toBe(before);
      expect(await storedPolicy()).toEqual(EXPECTED_POLICY);
      expect(await allowed('db:read', 'other')).toBe(false);
    });

    it('a refused file creates no policy where there was none', async () => {
      const result = await load('p.yaml', yamlRule('    plugins: reports'));
      expect(result.code).toBe(1);
      expect(fs.existsSync(storedPolicyFile())).toBe(false);
    });

    it('the second rule at fault is named by its place in the list', async () => {
      const content = 'rules:\n  - capability: "db:read"\n    action: allow\n  - capability: "db:write"\n    action: allow\n    plugins: reports\n';
      const result = await load('p.yaml', content);
      expect(result.code).toBe(1);
      expect(result.err).toMatch(/rule 2/);
    });

    it('a key from the file is printed without its control characters', async () => {
      const result = await load('p.json', JSON.stringify({ 'bad\u001b[31m\nkey': 1 }));
      expect(result.code).toBe(1);
      expect(result.err).not.toContain('\u001b');
      expect(result.err.trimEnd().split('\n')).toHaveLength(2);
    });

    it('a file that is neither .json nor .yaml/.yml is refused and replaces nothing', async () => {
      expect((await load('before.json', JSON_POLICY)).code).toBe(0);
      const before = fs.readFileSync(storedPolicyFile(), 'utf-8');
      const result = await load('policy.txt', YAML_POLICY);
      expect(result.code).toBe(1);
      expect(result.err).toContain('Unsupported file format');
      expect(fs.readFileSync(storedPolicyFile(), 'utf-8')).toBe(before);
    });
  });

  describe('what a policy may leave out', () => {
    it('version and defaultAction fall back to "1" and deny in both formats', async () => {
      for (const [name, content] of [
        ['p.yaml', 'rules:\n  - capability: "db:read"\n    action: allow\n'],
        ['p.json', JSON.stringify({ rules: [{ capability: 'db:read', action: 'allow' }] })],
      ] as const) {
        expect((await load(name, content)).code).toBe(0);
        expect(await storedPolicy()).toEqual({
          version: '1',
          defaultAction: 'deny',
          rules: [{ capability: 'db:read', action: 'allow' }],
        });
        expect(await allowed('db:read', 'other')).toBe(true);
        expect(await allowed('db:write', 'other')).toBe(false);
      }
    });

    it('a version written as a number is the same version in both formats', async () => {
      expect((await load('p.yaml', 'version: 1\ndefaultAction: allow\nrules: []\n')).code).toBe(0);
      const fromYaml = await storedPolicy();
      expect((await load('p.json', JSON.stringify({ version: 1, defaultAction: 'allow', rules: [] }))).code).toBe(0);
      expect(await storedPolicy()).toEqual(fromYaml);
      expect(fromYaml).toEqual({ version: '1', defaultAction: 'allow', rules: [] });
    });
  });
});
