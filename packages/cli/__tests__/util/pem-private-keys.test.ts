import { describe, it, expect, vi, afterEach } from 'vitest';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import {
  findEmbeddedPrivateKeys,
  scanEmbeddedPrivateKeys,
} from '../../src/util/pem-private-keys.js';
import { protect } from '../../src/commands/protect.js';

/**
 * No key material is committed here: keys are generated at run time with
 * crypto.generateKeyPairSync, and the marker text for the labels Node cannot
 * emit (OPENSSH, DSA, PGP) is assembled from parts.
 */
const DASHES = '-'.repeat(5);
const begin = (label: string) => `${DASHES}BEGIN ${label}${DASHES}`;
const end = (label: string) => `${DASHES}END ${label}${DASHES}`;

function rsaPem(type: 'pkcs1' | 'pkcs8', extra: Record<string, string> = {}): string {
  const { privateKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 1024,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type, format: 'pem', ...extra },
  });
  return privateKey;
}

function ecPem(): string {
  const { privateKey } = crypto.generateKeyPairSync('ec', {
    namedCurve: 'prime256v1',
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'sec1', format: 'pem' },
  });
  return privateKey;
}

/** A block of `label` around random base64 lines, as an armored key looks. */
function relabelled(label: string): string {
  const body = crypto.randomBytes(300).toString('base64').match(/.{1,64}/g)!.join('\n');
  return `${begin(label)}\n${body}\n${end(label)}\n`;
}

const dirs: string[] = [];
function tempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-pem-'));
  dirs.push(dir);
  return dir;
}

afterEach(() => {
  vi.restoreAllMocks();
  for (const d of dirs.splice(0)) fs.rmSync(d, { recursive: true, force: true });
});

describe('findEmbeddedPrivateKeys', () => {
  it.each([
    ['PKCS#8', () => rsaPem('pkcs8'), 'PRIVATE KEY'],
    ['PKCS#1 RSA', () => rsaPem('pkcs1'), 'RSA PRIVATE KEY'],
    ['SEC1 EC', ecPem, 'EC PRIVATE KEY'],
    ['encrypted PKCS#8', () => rsaPem('pkcs8', { cipher: 'aes-256-cbc', passphrase: crypto.randomBytes(8).toString('hex') }), 'ENCRYPTED PRIVATE KEY'],
    ['OpenSSH', () => relabelled('OPENSSH PRIVATE KEY'), 'OPENSSH PRIVATE KEY'],
    ['DSA', () => relabelled('DSA PRIVATE KEY'), 'DSA PRIVATE KEY'],
    ['PGP armor', () => relabelled('PGP PRIVATE KEY BLOCK'), 'PGP PRIVATE KEY BLOCK'],
  ])('finds a multi-line %s block in a template literal', (_name, make, label) => {
    const pem = make();
    const src = `const a = 1;\nconst key = \`${pem}\`;\nmodule.exports = key;\n`;
    const found = findEmbeddedPrivateKeys(src, 'app.js');
    expect(found).toHaveLength(1);
    expect(found[0].keyType).toBe(label);
    expect(found[0].line).toBe(2);
    expect(found[0].findingId).toBe('CRED-PEM-INLINE');
    expect(found[0].severity).toBe('critical');
  });

  it('finds a key written on one line with \\n escapes', () => {
    const escaped = rsaPem('pkcs1').trimEnd().split('\n').join('\\n');
    const src = `const key = "${escaped}";\n`;
    const found = findEmbeddedPrivateKeys(src, 'app.js');
    expect(found).toHaveLength(1);
    expect(found[0].keyType).toBe('RSA PRIVATE KEY');
  });

  it('finds each of two blocks in one file', () => {
    const src = `const a = \`${rsaPem('pkcs8')}\`;\nconst b = \`${ecPem()}\`;\n`;
    expect(findEmbeddedPrivateKeys(src, 'keys.ts').map(f => f.keyType)).toEqual(['PRIVATE KEY', 'EC PRIVATE KEY']);
  });

  it('never carries the key value in a finding', () => {
    const pem = rsaPem('pkcs8');
    const body = pem.split('\n')[1];
    const found = findEmbeddedPrivateKeys(`const k = \`${pem}\`;`, 'a.js');
    expect(JSON.stringify(found)).not.toContain(body);
  });

  it('does not flag code that only names the markers', () => {
    const label = 'RSA PRIVATE KEY';
    const parser = [
      `const BEGIN = '${begin(label)}';`,
      `if (text.startsWith(BEGIN) && text.includes('${end(label)}')) parse(text);`,
    ].join('\n');
    expect(findEmbeddedPrivateKeys(parser, 'parse.js')).toEqual([]);
  });

  it('does not flag a BEGIN marker with no END marker', () => {
    const pem = rsaPem('pkcs8');
    const truncated = pem.slice(0, pem.indexOf(DASHES + 'END'));
    expect(findEmbeddedPrivateKeys(`const k = \`${truncated}\`;`, 'a.js')).toEqual([]);
  });

  it('does not flag a public key or a certificate', () => {
    const { publicKey } = crypto.generateKeyPairSync('rsa', {
      modulusLength: 1024,
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });
    expect(findEmbeddedPrivateKeys(`const k = \`${publicKey}\`;`, 'a.js')).toEqual([]);
    expect(findEmbeddedPrivateKeys(relabelled('CERTIFICATE'), 'a.js')).toEqual([]);
  });
});

describe('scanEmbeddedPrivateKeys', () => {
  it('reports a key in a source file and leaves .pem files to the key-file scan', () => {
    const dir = tempDir();
    const pem = rsaPem('pkcs8');
    fs.writeFileSync(path.join(dir, 'server.js'), `const key = \`${pem}\`;\n`);
    fs.writeFileSync(path.join(dir, 'server.pem'), pem);
    const found = scanEmbeddedPrivateKeys(dir);
    expect(found.map(f => path.basename(f.filePath))).toEqual(['server.js']);
  });
});

describe('protect on an embedded private key', () => {
  it('reports at least one finding for a .js file holding a full PEM private key, status MANUAL', async () => {
    const dir = tempDir();
    fs.writeFileSync(path.join(dir, 'package.json'), '{"name": "pem-test"}');
    const file = path.join(dir, 'sign.js');
    const original = `const privateKey = \`${rsaPem('pkcs1')}\`;\nmodule.exports = { privateKey };\n`;
    fs.writeFileSync(file, original);

    let out = '';
    vi.spyOn(process.stdout, 'write').mockImplementation((chunk: string | Uint8Array) => {
      out += String(chunk);
      return true;
    });
    vi.spyOn(process.stderr, 'write').mockImplementation(() => true);

    const code = await protect({ targetDir: dir, format: 'json', dryRun: true, skipLiveness: true });
    const report = JSON.parse(out.slice(out.indexOf('{')));

    expect(report.embeddedKeys.length).toBeGreaterThanOrEqual(1);
    expect(report.embeddedKeys[0]).toMatchObject({
      findingId: 'CRED-PEM-INLINE',
      keyType: 'RSA PRIVATE KEY',
      location: 'sign.js:1',
      status: 'MANUAL',
    });
    expect(report.verificationPassed).toBe(false);
    expect(code).toBe(1);
    // Reported, not migrated: the source is untouched.
    expect(fs.readFileSync(file, 'utf-8')).toBe(original);
  });
});
