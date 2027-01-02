import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

// An agent's identity is a key pair. A second `opena2a identity create` in a
// place that already holds one must not write new keys over it: everything
// signed or registered with the first identity would stop verifying. The CLI
// has no flag that asks for replacement, so the stored keys stay byte for
// byte as they are on every second run, and the run says that an identity
// already exists and that it was kept, or that the run was refused.
//
// Exit codes of a second run, as pinned below:
//   0  the identity is there and was kept (same name, another name, an
//      unknown flag such as --force)
//   1  refused: another --type than the recorded one, or an identity file
//      aim-core cannot load and would replace with a new key pair (it cannot
//      be read, it is not JSON, or it is the JSON null)
//
// HOME, USERPROFILE and OPENA2A_HOME name a temporary directory of each test,
// so the home of the machine is never read or written. Usage events are off
// (OPENA2A_TELEMETRY=off), no login or server connection is stored and no
// --server is given: nothing is sent.

vi.mock('../../src/util/auth.js', () => ({
  loadAuth: () => null,
  saveAuth: () => {
    throw new Error('saveAuth must not run in this test');
  },
  isAuthValid: () => false,
}));

vi.mock('../../src/util/aim-client.js', async (importOriginal) => {
  const mod = await importOriginal<typeof import('../../src/util/aim-client.js')>();
  return {
    ...mod,
    loadServerConfig: () => null,
    saveServerConfig: () => {
      throw new Error('saveServerConfig must not run in this test');
    },
  };
});

import { identity } from '../../src/commands/identity.js';

type IdentityOptions = Parameters<typeof identity>[0];
interface Ran {
  code: number | null;
  out: string;
  err: string;
}

const KEPT = 'Kept as it is: no new keys were written.';
const REFUSED = 'Refused: the file was kept as it is and no new keys were written.';

/** Every file under dir, as sorted paths relative to it. */
function filesUnder(dir: string): string[] {
  const found: string[] = [];
  const walk = (at: string): void => {
    for (const entry of fs.readdirSync(at, { withFileTypes: true })) {
      const full = path.join(at, entry.name);
      if (entry.isDirectory()) walk(full);
      else found.push(path.relative(dir, full));
    }
  };
  walk(dir);
  return found.sort();
}

/**
 * The spellings of the private key in an identity file that an output must
 * not carry: the stored secret key and its 32-byte seed, as base64,
 * base64url and hex. The second half of the stored secret key is the public
 * key, which create does print, so the seed is matched on its own.
 */
function privateKeyForms(identityJson: string): string[] {
  const secretKey = (JSON.parse(identityJson) as { secretKey: string }).secretKey;
  const secret = Buffer.from(secretKey, 'base64');
  expect(secret.length).toBe(64);
  const seed = secret.subarray(0, 32);
  return [
    secretKey,
    secret.toString('base64url'),
    secret.toString('hex'),
    // 42 characters are the whole of the first 31 bytes of the seed.
    seed.toString('base64').slice(0, 42),
    seed.toString('base64url').slice(0, 42),
    seed.toString('hex'),
  ];
}

function expectNoPrivateKey(runs: Ran[], forms: string[]): void {
  expect(forms.length).toBeGreaterThan(0);
  for (const ran of runs) {
    const printed = ran.out + ran.err;
    expect(printed).not.toMatch(/secret ?key|private ?key/i);
    for (const form of forms) {
      expect(printed.includes(form) || printed.toLowerCase().includes(form.toLowerCase())).toBe(false);
    }
  }
}

/**
 * The files aim-core cannot load and would write a new key pair over, and
 * what the refusal says about each.
 */
const UNREADABLE: Array<{ label: string; spoil: (original: Buffer) => Buffer; says: string }> = [
  {
    label: 'the same identity behind a byte-order mark',
    spoil: (original) => Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), original]),
    says: 'it is not valid JSON',
  },
  {
    label: 'a file cut short',
    spoil: (original) => original.subarray(0, original.length - 20),
    says: 'it is not valid JSON',
  },
  { label: 'the JSON null', spoil: () => Buffer.from('null'), says: 'it holds no identity' },
];

// ---------------------------------------------------------------------------
// The built CLI, run as a person runs it.
// ---------------------------------------------------------------------------

describe('opena2a identity create, where an identity already exists (from the build)', () => {
  const CLI_PATH = path.resolve(__dirname, '../../dist/index.js');
  let root: string;
  let home: string;
  let env: NodeJS.ProcessEnv;
  let runs: Ran[];
  let forms: string[];

  const identityFile = (): string => path.join(home, '.opena2a', 'aim-core', 'identity.json');
  const bytes = (): Buffer => fs.readFileSync(identityFile());
  const stored = (): Record<string, unknown> => JSON.parse(bytes().toString('utf-8')) as Record<string, unknown>;

  function cli(...args: string[]): Ran {
    const res = spawnSync(process.execPath, [CLI_PATH, ...args], {
      cwd: path.join(root, 'project'),
      encoding: 'utf8',
      timeout: 60_000,
      input: '',
      env,
    });
    const ran = { code: res.status, out: res.stdout ?? '', err: res.stderr ?? '' };
    runs.push(ran);
    return ran;
  }

  /** The first run: `identity create --name first`. Returns the file it wrote. */
  function firstCreate(...more: string[]): { ran: Ran; before: Buffer; files: string[] } {
    const ran = cli('identity', 'create', '--name', 'first', ...more);
    expect(ran.code, ran.err).toBe(0);
    const before = bytes();
    forms = privateKeyForms(before.toString('utf-8'));
    return { ran, before, files: filesUnder(home) };
  }

  beforeEach(() => {
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-create-existing-cli-'));
    home = path.join(root, 'home');
    fs.mkdirSync(path.join(root, 'project'), { recursive: true });
    fs.mkdirSync(home, { recursive: true });
    runs = [];
    forms = [];
    // Built from scratch, not from process.env: no login, server or key of
    // the shell that runs the test reaches the commands.
    env = {
      PATH: process.env.PATH,
      HOME: home,
      USERPROFILE: home,
      OPENA2A_HOME: path.join(home, '.opena2a'),
      TMPDIR: root,
      NODE_OPTIONS: '',
      NO_COLOR: '1',
      OPENA2A_TELEMETRY: 'off',
      OPENA2A_AUTH_FORCE_FILE: '1',
      XDG_CONFIG_HOME: path.join(home, '.config'),
      CI: 'true',
    };
  });

  afterEach(() => {
    try {
      // (4) No run of any test here printed the private key.
      expectNoPrivateKey(runs, forms);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it('a first create writes an identity with a key pair and exits 0', () => {
    expect(fs.existsSync(CLI_PATH)).toBe(true);
    expect(fs.existsSync(identityFile())).toBe(false);

    const { ran, before, files } = firstCreate();
    expect(ran.out).toContain('Identity created');
    expect(ran.out).not.toContain('already exists');
    expect(ran.out).toMatch(/^ {2}Name: {8}first$/m);

    const doc = stored();
    expect(doc.agentName).toBe('first');
    const secret = Buffer.from(String(doc.secretKey), 'base64');
    const pub = Buffer.from(String(doc.publicKey), 'base64');
    expect(pub.length).toBe(32);
    expect(secret.subarray(32).equals(pub)).toBe(true);
    expect(ran.out).toContain(`Agent ID:    ${String(doc.agentId)}`);
    if (process.platform !== 'win32') {
      expect(fs.statSync(identityFile()).mode & 0o777).toBe(0o600);
    }

    // The private key is in the identity file and nowhere else under the home.
    expect(files).toContain(path.join('.opena2a', 'aim-core', 'identity.json'));
    const holders = files.filter((f) => fs.readFileSync(path.join(home, f)).includes(forms[0]));
    expect(holders).toEqual([path.join('.opena2a', 'aim-core', 'identity.json')]);
    expect(before.length).toBeGreaterThan(0);
  }, 120_000);

  it('a second create with the same name keeps the keys, says so, and exits 0', () => {
    const { before, files } = firstCreate();

    const again = cli('identity', 'create', '--name', 'first');
    expect(again.code, again.err).toBe(0);
    expect(again.out).toContain('Identity already exists');
    expect(again.out).toContain(KEPT);
    expect(again.out).not.toContain('Identity created');
    expect(again.out).not.toContain('was not applied');
    expect(again.out).toContain(`Agent ID:    ${String(stored().agentId)}`);

    expect(bytes().equals(before)).toBe(true);
    expect(filesUnder(home)).toEqual(files);
  }, 120_000);

  it('a second create with another name keeps the keys and the name, says so, and exits 0', () => {
    const { before, files } = firstCreate();

    for (const args of [['--name', 'second'], ['second']]) {
      const other = cli('identity', 'create', ...args);
      expect(other.code, other.err).toBe(0);
      expect(other.out).toContain('Identity already exists');
      expect(other.out).toContain(KEPT);
      expect(other.out).toContain('The name "second" was not applied: the identity keeps the name "first".');
      expect(other.out).toMatch(/^ {2}Name: {8}first$/m);
      expect(other.out).not.toContain('Identity created');
      expect(bytes().equals(before)).toBe(true);
    }

    // The alias of create, and the JSON form of the answer.
    const init = cli('identity', 'init', '--name', 'third');
    expect(init.code, init.err).toBe(0);
    expect(init.out).toContain('Identity already exists');
    expect(init.out).toContain(KEPT);

    const json = cli('identity', 'create', '--name', 'second', '--format', 'json');
    expect(json.code, json.err).toBe(0);
    const doc = JSON.parse(json.out) as Record<string, unknown>;
    expect(doc).toMatchObject({ created: false, agentName: 'first', agentId: stored().agentId, publicKey: stored().publicKey });
    expect(doc).not.toHaveProperty('secretKey');

    expect(bytes().equals(before)).toBe(true);
    // No second identity was written beside the first.
    expect(filesUnder(home)).toEqual(files);
  }, 180_000);

  it('has no flag that asks for replacement: a flag that sounds like one changes nothing', () => {
    const { before, files } = firstCreate();

    const help = cli('identity', 'create', '--help');
    expect(help.code).toBe(0);
    expect(help.out).not.toMatch(/--(force|overwrite|replace|regenerate|rotate)\b/);

    for (const flag of ['--force', '--overwrite', '--replace', '--regenerate', '--yes', '-f']) {
      const forced = cli('identity', 'create', '--name', 'second', flag);
      expect(forced.code, `${flag}: ${forced.err}`).toBe(0);
      expect(forced.out, flag).toContain('Identity already exists');
      expect(forced.out, flag).toContain(KEPT);
      expect(bytes().equals(before), flag).toBe(true);
    }
    expect(filesUnder(home)).toEqual(files);
  }, 240_000);

  it('a second create with --type records the type only, and refuses another type with exit 1', () => {
    const { before } = firstCreate();
    const first = stored();

    // The one second run that rewrites the file: it adds the type and
    // leaves the key pair, the ID, the name and the creation time alone.
    const typed = cli('identity', 'create', '--name', 'second', '--type', 'custom');
    expect(typed.code, typed.err).toBe(0);
    expect(typed.out).toContain('Identity already exists');
    expect(typed.out).toContain(KEPT);
    expect(stored()).toEqual({ ...first, agentType: 'custom' });
    const withType = bytes();
    expect(withType.equals(before)).toBe(false);

    const otherType = cli('identity', 'create', '--name', 'first', '--type', 'claude');
    expect(otherType.code).toBe(1);
    expect(otherType.err).toContain('The identity that already exists has the type custom; --type claude was not applied.');
    expect(otherType.out).toBe('');
    expect(bytes().equals(withType)).toBe(true);
  }, 180_000);

  for (const { label, spoil, says } of UNREADABLE) {
    it(`refuses with exit 1, and writes no keys, over an identity file that cannot be read: ${label}`, () => {
      const { before } = firstCreate();
      const spoiled = spoil(before);
      fs.writeFileSync(identityFile(), spoiled);
      const files = filesUnder(home);

      for (const args of [['--name', 'first'], ['--name', 'second'], ['--name', 'first', '--type', 'custom'], ['--name', 'first', '--format', 'json']]) {
        const refused = cli('identity', 'create', ...args);
        expect(refused.code, args.join(' ')).toBe(1);
        // The path is printed as OPENA2A_HOME names it, symbolic links not
        // followed: a temporary folder behind a link (/var/folders on macOS)
        // reads here as it was given.
        expect(refused.err).toContain(`An identity file already exists at ${identityFile()}, but ${says}.`);
        expect(refused.err).toContain(REFUSED);
        expect(refused.out).toBe('');
        expect(bytes().equals(spoiled)).toBe(true);
      }
      expect(filesUnder(home)).toEqual(files);
    }, 240_000);
  }

  it('writes no keys over an identity file that holds JSON without a key', () => {
    // aim-core loads such a file as the identity, so nothing replaces it;
    // what create answers for it is not pinned here.
    const { before } = firstCreate();
    const keyless = Buffer.from('{"agentName":"first"}');
    fs.writeFileSync(identityFile(), keyless);
    const files = filesUnder(home);

    for (const args of [['--name', 'first'], ['--name', 'second'], ['--name', 'first', '--type', 'custom'], ['--name', 'first', '--format', 'json']]) {
      cli('identity', 'create', ...args);
      expect(bytes().equals(keyless), args.join(' ')).toBe(true);
    }
    expect(filesUnder(home)).toEqual(files);
    expect(before.equals(keyless)).toBe(false);
  }, 240_000);

  it.skipIf(process.platform === 'win32' || process.getuid?.() === 0)(
    'refuses with exit 1, and writes no keys, over an identity file this user may not read',
    () => {
      const { before, files } = firstCreate();
      fs.chmodSync(identityFile(), 0o000);
      try {
        const refused = cli('identity', 'create', '--name', 'first');
        expect(refused.code).toBe(1);
        expect(refused.err).toContain('An identity file already exists at');
        expect(refused.err).toContain('but it cannot be read (EACCES).');
        expect(refused.err).toContain(REFUSED);
        expect(refused.out).toBe('');
      } finally {
        fs.chmodSync(identityFile(), 0o600);
      }
      expect(bytes().equals(before)).toBe(true);
      expect(filesUnder(home)).toEqual(files);
    },
    120_000,
  );

  it('no run prints the private key, in text, in JSON or with --verbose', () => {
    const { ran: first } = firstCreate('--verbose');
    expect(first.out).toContain('Identity created');

    cli('identity', 'create', '--name', 'first', '--verbose');
    cli('identity', 'create', '--name', 'second', '--verbose');
    const json = cli('identity', 'create', '--name', 'first', '--format', 'json', '--verbose');
    expect(Object.keys(JSON.parse(json.out) as object).sort()).toEqual(['agentId', 'agentName', 'created', 'createdAt', 'publicKey']);

    // A first run that answers in JSON, in a home of its own.
    fs.rmSync(path.join(home, '.opena2a'), { recursive: true, force: true });
    const fresh = cli('identity', 'create', '--name', 'first', '--format', 'json');
    expect(fresh.code, fresh.err).toBe(0);
    expect(JSON.parse(fresh.out)).toMatchObject({ created: true, agentName: 'first' });
    const freshForms = privateKeyForms(bytes().toString('utf-8'));

    expect(runs.length).toBe(5);
    expectNoPrivateKey(runs, [...forms, ...freshForms]);
  }, 240_000);
});

// ---------------------------------------------------------------------------
// The command function, as the neighbouring tests run it: a change to the
// source shows here without a build.
// ---------------------------------------------------------------------------

describe('identity create, where an identity already exists (the command function)', () => {
  const ENV = ['HOME', 'USERPROFILE', 'OPENA2A_HOME', 'OPENA2A_TELEMETRY', 'OPENA2A_INTERNAL_API_KEY'] as const;
  let home: string;
  let saved: Record<string, string | undefined>;
  let stdout: string;
  let stderr: string;
  let runs: Ran[];

  const identityFile = (): string => path.join(home, '.opena2a', 'aim-core', 'identity.json');
  const bytes = (): Buffer => fs.readFileSync(identityFile());

  async function run(options: IdentityOptions): Promise<Ran> {
    stdout = '';
    stderr = '';
    const code = await identity(options);
    const ran = { code, out: stdout, err: stderr };
    runs.push(ran);
    return ran;
  }

  beforeEach(() => {
    home = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-create-existing-home-'));
    saved = {};
    for (const name of ENV) saved[name] = process.env[name];
    process.env.HOME = home;
    process.env.USERPROFILE = home;
    process.env.OPENA2A_HOME = path.join(home, '.opena2a');
    process.env.OPENA2A_TELEMETRY = 'off';
    delete process.env.OPENA2A_INTERNAL_API_KEY;
    runs = [];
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
    // Nothing is sent: a request from the command would fail the test.
    vi.stubGlobal('fetch', () => {
      throw new Error('identity create must not send a request in this test');
    });
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
    for (const name of ENV) {
      if (saved[name] === undefined) delete process.env[name];
      else process.env[name] = saved[name];
    }
    fs.rmSync(home, { recursive: true, force: true });
  });

  it('keeps the stored keys byte for byte on a second create, with the same name and with another, and exits 0', async () => {
    const first = await run({ subcommand: 'create', name: 'first' });
    expect(first.code, first.err).toBe(0);
    expect(first.out).toContain('Identity created');
    const before = bytes();
    const files = filesUnder(home);

    const same = await run({ subcommand: 'create', name: 'first' });
    expect(same.code).toBe(0);
    expect(same.out).toContain('Identity already exists');
    expect(same.out).toContain(KEPT);
    expect(same.out).not.toContain('was not applied');
    expect(bytes().equals(before)).toBe(true);

    const other = await run({ subcommand: 'create', name: 'second' });
    expect(other.code).toBe(0);
    expect(other.out).toContain('Identity already exists');
    expect(other.out).toContain(KEPT);
    expect(other.out).toContain('The name "second" was not applied: the identity keeps the name "first".');
    expect(bytes().equals(before)).toBe(true);

    const positional = await run({ subcommand: 'create', args: ['second'], format: 'json' });
    expect(positional.code).toBe(0);
    expect(JSON.parse(positional.out)).toMatchObject({ created: false, agentName: 'first' });
    expect(bytes().equals(before)).toBe(true);

    expect(filesUnder(home)).toEqual(files);
    expectNoPrivateKey(runs, privateKeyForms(before.toString('utf-8')));
  });

  for (const { label, spoil, says } of UNREADABLE) {
    it(`refuses with exit 1, and writes no keys, over an identity file that cannot be read: ${label}`, async () => {
      expect((await run({ subcommand: 'create', name: 'first' })).code).toBe(0);
      const before = bytes();
      const spoiled = spoil(before);
      fs.writeFileSync(identityFile(), spoiled);
      const files = filesUnder(home);

      for (const options of [{ name: 'first' }, { name: 'second' }, { name: 'first', type: 'custom' }, { name: 'first', format: 'json' }]) {
        const refused = await run({ subcommand: 'create', ...options });
        expect(refused.code).toBe(1);
        expect(refused.err).toContain(`An identity file already exists at ${identityFile()}, but ${says}.`);
        expect(refused.err).toContain(REFUSED);
        expect(refused.out).toBe('');
        expect(bytes().equals(spoiled)).toBe(true);
      }
      expect(filesUnder(home)).toEqual(files);
      expectNoPrivateKey(runs, privateKeyForms(before.toString('utf-8')));
    });
  }
});
