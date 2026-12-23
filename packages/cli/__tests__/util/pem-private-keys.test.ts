import { describe, it, expect, afterEach } from 'vitest';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { findEmbeddedPrivateKeys, scanEmbeddedPrivateKeys } from '../../src/util/pem-private-keys.js';

/**
 * No key is committed in this file. Every key is generated when the test
 * runs and thrown away with it, and the marker lines of the labels Node does
 * not emit (OPENSSH, DSA, PGP) are assembled from parts around random bytes.
 */
const DASHES = '-'.repeat(5);
const begin = (label: string) => `${DASHES}BEGIN ${label}${DASHES}`;
const end = (label: string) => `${DASHES}END ${label}${DASHES}`;

function generated(kind: 'pkcs8' | 'rsa' | 'ec' | 'encrypted'): string {
  const publicKeyEncoding = { type: 'spki', format: 'pem' } as const;
  if (kind === 'pkcs8') {
    return crypto.generateKeyPairSync('ed25519', {
      publicKeyEncoding,
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    }).privateKey;
  }
  if (kind === 'ec') {
    return crypto.generateKeyPairSync('ec', {
      namedCurve: 'prime256v1',
      publicKeyEncoding,
      privateKeyEncoding: { type: 'sec1', format: 'pem' },
    }).privateKey;
  }
  return crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding,
    privateKeyEncoding: kind === 'rsa'
      ? { type: 'pkcs1', format: 'pem' }
      : { type: 'pkcs8', format: 'pem', cipher: 'aes-256-cbc', passphrase: crypto.randomBytes(16).toString('hex') },
  }).privateKey;
}

/** A block of `label` around random base64 lines, the shape of an armored key. */
function armored(label: string, endLabel = label): string {
  const body = crypto.randomBytes(240).toString('base64').match(/.{1,64}/g)!.join('\n');
  return `${begin(label)}\n${body}\n${end(endLabel)}\n`;
}

const dirs: string[] = [];
function project(files: Record<string, string>): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-pemkey-'));
  dirs.push(dir);
  for (const [name, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
    fs.writeFileSync(path.join(dir, name), content);
  }
  return dir;
}

afterEach(() => {
  for (const dir of dirs.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
});

describe('findEmbeddedPrivateKeys', () => {
  it.each([
    ['PKCS#8', () => generated('pkcs8'), 'PRIVATE KEY'],
    ['PKCS#1 RSA', () => generated('rsa'), 'RSA PRIVATE KEY'],
    ['SEC1 EC', () => generated('ec'), 'EC PRIVATE KEY'],
    ['encrypted PKCS#8', () => generated('encrypted'), 'ENCRYPTED PRIVATE KEY'],
    ['OpenSSH', () => armored('OPENSSH PRIVATE KEY'), 'OPENSSH PRIVATE KEY'],
    ['DSA', () => armored('DSA PRIVATE KEY'), 'DSA PRIVATE KEY'],
    ['OpenPGP armor', () => armored('PGP PRIVATE KEY BLOCK'), 'PGP PRIVATE KEY BLOCK'],
    ['PGP without BLOCK', () => armored('PGP PRIVATE KEY'), 'PGP PRIVATE KEY'],
  ])('finds a %s block written over several lines', (_name, make, label) => {
    const source = `const a = 1;\nconst key = \`${make()}\`;\nmodule.exports = key;\n`;
    expect(findEmbeddedPrivateKeys(source)).toEqual([{ line: 2, label }]);
  });

  it('finds a key written on one line with \\n escapes', () => {
    const escaped = generated('rsa').trimEnd().split('\n').join('\\n');
    const source = `// config\n\nconst key = "${escaped}";\n`;
    expect(findEmbeddedPrivateKeys(source)).toEqual([{ line: 3, label: 'RSA PRIVATE KEY' }]);
  });

  it('finds the private_key of a service account JSON document', () => {
    const json = JSON.stringify({ type: 'service_account', private_key: generated('pkcs8') }, null, 2);
    expect(findEmbeddedPrivateKeys(json)).toEqual([{ line: 3, label: 'PRIVATE KEY' }]);
  });

  it('finds each block of a file and gives each its own line', () => {
    const first = generated('pkcs8');
    const source = `const a = \`${first}\`;\nconst b = \`${generated('ec')}\`;\n`;
    expect(findEmbeddedPrivateKeys(source)).toEqual([
      { line: 1, label: 'PRIVATE KEY' },
      { line: first.split('\n').length + 1, label: 'EC PRIVATE KEY' },
    ]);
  });

  it('returns the place and the label, never the key', () => {
    const pem = generated('ec');
    const serialized = JSON.stringify(findEmbeddedPrivateKeys(`const key = \`${pem}\`;\n`));
    for (const bodyLine of pem.split('\n').filter(l => l && !l.startsWith(DASHES))) {
      expect(serialized).not.toContain(bodyLine);
    }
  });

  it('does not report code that only names the markers', () => {
    const parser = [
      `const BEGIN = '${begin('PRIVATE KEY')}';`,
      `const END = '${end('PRIVATE KEY')}';`,
      `function isPrivateKey(pem) { return pem.startsWith(BEGIN) && pem.trimEnd().endsWith(END); }`,
      `const body = pem.replace('${begin('RSA PRIVATE KEY')}', '').replace('${end('RSA PRIVATE KEY')}', '');`,
    ].join('\n');
    expect(findEmbeddedPrivateKeys(parser)).toEqual([]);
  });

  it('does not report a placeholder between the markers', () => {
    expect(findEmbeddedPrivateKeys(`${begin('PRIVATE KEY')}\\n<your key here>\\n${end('PRIVATE KEY')}`)).toEqual([]);
  });

  it('does not report a block with no END line, or the END line of another label', () => {
    const unterminated = armored('RSA PRIVATE KEY').replace(end('RSA PRIVATE KEY'), '');
    expect(findEmbeddedPrivateKeys(unterminated)).toEqual([]);
    expect(findEmbeddedPrivateKeys(armored('RSA PRIVATE KEY', 'EC PRIVATE KEY'))).toEqual([]);
  });

  it('does not report a public key or a certificate', () => {
    const { publicKey } = crypto.generateKeyPairSync('ec', {
      namedCurve: 'prime256v1',
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'sec1', format: 'pem' },
    });
    expect(findEmbeddedPrivateKeys(publicKey + armored('CERTIFICATE'))).toEqual([]);
  });

  it('pairs an END line with the nearest BEGIN line before it', () => {
    const source = `// starts with ${begin('PRIVATE KEY')}\n${generated('pkcs8')}`;
    expect(findEmbeddedPrivateKeys(source)).toEqual([{ line: 2, label: 'PRIVATE KEY' }]);
  });

  it('reads a file made of markers alone in one pass', () => {
    // A megabyte of BEGIN lines with no END: a scan that searched to the end
    // of the text from every BEGIN would take minutes here.
    const hostile = `${begin('RSA PRIVATE KEY')}\n`.repeat(32_000);
    expect(hostile.length).toBeGreaterThan(1_000_000);
    const started = Date.now();
    expect(findEmbeddedPrivateKeys(hostile)).toEqual([]);
    expect(findEmbeddedPrivateKeys(hostile + armored('RSA PRIVATE KEY'))).toEqual([{ line: 32_001, label: 'RSA PRIVATE KEY' }]);
    expect(Date.now() - started).toBeLessThan(5_000);
  });
});

describe('scanEmbeddedPrivateKeys', () => {
  it('reports a key in a .js file with its path, line and finding fields', () => {
    const pem = generated('rsa');
    const dir = project({ 'src/signer.js': `'use strict';\nconst key = \`${pem}\`;\n` });
    const found = scanEmbeddedPrivateKeys(dir);
    expect(found).toHaveLength(1);
    expect(found[0]).toMatchObject({
      filePath: path.join(dir, 'src', 'signer.js'),
      line: 2,
      findingId: 'CRED-PEMKEY',
      severity: 'critical',
      label: 'RSA PRIVATE KEY',
    });
    expect(found[0].title).toContain('RSA PRIVATE KEY');
    for (const bodyLine of pem.split('\n').filter(l => l && !l.startsWith(DASHES))) {
      expect(JSON.stringify(found)).not.toContain(bodyLine);
    }
  });

  it('reports keys in Python, YAML and extensionless files', () => {
    const dir = project({
      'deploy.py': `KEY = """${generated('ec')}"""\n`,
      'config.yaml': `key: |\n${generated('pkcs8').split('\n').map(l => `  ${l}`).join('\n')}\n`,
      'id_rsa': armored('OPENSSH PRIVATE KEY'),
    });
    expect(scanEmbeddedPrivateKeys(dir).map(f => path.basename(f.filePath)).sort()).toEqual(['config.yaml', 'deploy.py', 'id_rsa']);
  });

  it('leaves a .key or .pem file to the key file finding, and reads a .crt file', () => {
    const dir = project({
      'server.key': generated('rsa'),
      'server.pem': generated('ec'),
      'bundle.crt': generated('pkcs8'),
    });
    expect(scanEmbeddedPrivateKeys(dir).map(f => path.basename(f.filePath))).toEqual(['bundle.crt']);
  });

  it('skips the folders the credential scan skips', () => {
    const dir = project({
      'node_modules/lib/key.js': `module.exports = \`${generated('pkcs8')}\`;\n`,
      'fixtures/key.js': `module.exports = \`${generated('pkcs8')}\`;\n`,
    });
    expect(scanEmbeddedPrivateKeys(dir)).toEqual([]);
  });

  it('writes nothing to the scanned tree', () => {
    const source = `const key = \`${generated('pkcs8')}\`;\n`;
    const dir = project({ 'app.js': source });
    scanEmbeddedPrivateKeys(dir);
    expect(fs.readdirSync(dir)).toEqual(['app.js']);
    expect(fs.readFileSync(path.join(dir, 'app.js'), 'utf-8')).toBe(source);
  });
});
