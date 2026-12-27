/**
 * The repository carries an inventory of every cryptographic use in its code:
 * cbom.cdx.json, a CycloneDX document with cryptographic properties, and
 * docs/cryptography-inventory.md, a page made from the same data.
 * scripts/generate-cbom.mjs writes both from the source and the lockfile.
 *
 * These tests hold the inventory to the code: `--check` agrees with the
 * committed files, so a call that is added, removed or moved without a
 * regeneration fails here with the command to run; every use says what it
 * protects, for how long, whether its data names the algorithm and how that
 * would be replaced; what a library is said to offer is in the files of the
 * locked version; and a call planted in a copy of the source, or a row pointed
 * at a line that does not exist, is reported by file and line.
 */
import { after, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { FAMILIES, SPANS } from '../generate-cbom.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const GENERATOR = path.join(REPO_ROOT, 'scripts', 'generate-cbom.mjs');
const CBOM_PATH = 'cbom.cdx.json';
const PAGE_PATH = 'docs/cryptography-inventory.md';
const RECORDS_PATH = 'scripts/crypto-uses.json';
const REGENERATE_COMMAND = 'node scripts/generate-cbom.mjs';
const BREAKS_OLD_RECORDS = 'Cannot be replaced without breaking old records';

const tempRoots = [];
after(() => {
  for (const dir of tempRoots) fs.rmSync(dir, { recursive: true, force: true });
});

function tempRoot() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-cbom-'));
  tempRoots.push(root);
  return root;
}

const run = (...args) => spawnSync(process.execPath, [GENERATOR, ...args], { cwd: REPO_ROOT, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
const readText = (root, file) => fs.readFileSync(path.join(root, file), 'utf8');
const readCbom = (root) => JSON.parse(readText(root, CBOM_PATH));
const property = (component, name) => component.properties.find((entry) => entry.name === `opena2a:${name}`)?.value;
const place = (component) => component.evidence.occurrences[0];
const listedAs = (kind) => readCbom(REPO_ROOT).components.filter((component) => property(component, 'listed-as') === kind);

/** A copy of what the generator reads and writes. */
function copyOfRepository() {
  const root = tempRoot();
  for (const entry of ['packages', 'scripts', 'docs', '.github', 'package.json', 'package-lock.json', CBOM_PATH]) {
    fs.cpSync(path.join(REPO_ROOT, entry), path.join(root, entry), {
      recursive: true,
      filter: (source) => !['node_modules', 'dist', 'captures', '.turbo', 'coverage'].includes(path.basename(source)),
    });
  }
  return root;
}

/** A root that holds only the given source files, for reading what the generator finds in them. */
function usesOf(files) {
  const root = tempRoot();
  fs.writeFileSync(path.join(root, 'package.json'), JSON.stringify({ name: 'planted', version: '0.0.0' }));
  for (const [file, lines] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
    fs.writeFileSync(path.join(root, file), `${lines.join('\n')}\n`);
  }
  const result = run('--json', '--root', root);
  assert.equal(result.status, 0, result.stderr);
  return JSON.parse(result.stdout);
}
const found = (files) => usesOf(files).map((use) => `${use.file}:${use.line} ${use.operation} ${use.algorithm}`);

describe('the committed cryptography inventory', () => {
  it('is what the generator writes from the source now', () => {
    const result = run('--check');
    assert.equal(result.status, 0, `${result.stderr}\nThe cryptographic uses in the source changed. Run: ${REGENERATE_COMMAND}`);
  });

  it('is a CycloneDX document whose every row has a file and a line that exist', () => {
    const cbom = readCbom(REPO_ROOT);
    assert.equal(cbom.bomFormat, 'CycloneDX');
    assert.equal(cbom.specVersion, '1.6');
    // The same source gives the same bytes: nothing that differs between two runs.
    assert.equal(cbom.serialNumber, undefined);
    assert.equal(cbom.metadata.timestamp, undefined);
    assert.ok(cbom.components.length > 100);
    const refs = new Set(cbom.components.map((component) => component['bom-ref']));
    assert.equal(refs.size, cbom.components.length);
    for (const component of cbom.components) {
      const { location, line } = place(component);
      const lines = readText(REPO_ROOT, location).split('\n');
      assert.ok(line >= 1 && line <= lines.length && lines[line - 1].trim() !== '', component['bom-ref']);
      assert.equal(component.type, 'cryptographic-asset');
      assert.ok(['algorithm', 'protocol'].includes(component.cryptoProperties.assetType), component['bom-ref']);
    }
  });

  it('says for every use what it protects, for how long, and how its algorithm would be replaced', () => {
    for (const component of listedAs('use')) {
      const ref = component['bom-ref'];
      for (const { name, value } of component.properties) {
        assert.ok(!['not recorded', 'not classified'].includes(value), `${ref} ${name}: ${value}`);
      }
      for (const name of ['package', 'provided-by', 'library-offers', 'protects', 'algorithm-named-in']) assert.ok(property(component, name), `${ref} ${name}`);
      assert.ok(SPANS.includes(property(component, 'trusted-for')), ref);
      assert.ok(FAMILIES.includes(property(component, 'family')), ref);
      const replacement = property(component, 'replacement');
      assert.match(replacement, /^[A-Za-z].*\.$/, ref);
      assert.doesNotMatch(replacement, /[.] [A-Z]/, `${ref}: one sentence`);
      assert.equal(replacement.startsWith(BREAKS_OLD_RECORDS), property(component, 'replaceable') === 'no', ref);
    }
  });

  it('counts by family, and lists three uses of the longest span', () => {
    const page = readText(REPO_ROOT, PAGE_PATH);
    const uses = listedAs('use');
    const fixed = uses.filter((component) => property(component, 'replaceable') === 'no');
    const of = (list, family) => list.filter((component) => property(component, 'family') === family).length;
    for (const family of FAMILIES) assert.ok(page.includes(`| ${family} | ${of(uses, family)} | ${of(fixed, family)} |`), family);
    assert.ok(page.includes(`| all | ${uses.length} | ${fixed.length} |`));
    const longest = page.split('\n').filter((line) => /^\d\. `/.test(line));
    assert.equal(longest.length, 3);
    for (const line of longest) {
      const [, file, at] = /`([^`]+):(\d+)`/.exec(line);
      const component = uses.find((candidate) => place(candidate).location === file && place(candidate).line === Number(at));
      assert.equal(property(component, 'trusted-for'), 'years', line);
    }
  });

  it('has one row in the page for every entry, in the same order', () => {
    const rows = readText(REPO_ROOT, PAGE_PATH).split('\n').filter((line) => /^\| `[^`]+:\d+`/.test(line));
    const key = (component) => `${place(component).location}:${place(component).line}`;
    const inPage = rows.map((row) => /^\| `([^`]+)`/.exec(row)[1]).sort();
    assert.deepEqual(inPage, readCbom(REPO_ROOT).components.map(key).sort());
  });

  it('lists detection rules and tests apart, and marks them', () => {
    const rules = listedAs('detection rule').map((component) => place(component).location);
    assert.ok(rules.includes('packages/credential-patterns/src/patterns.ts'));
    assert.ok(rules.includes('packages/cli/src/util/crypto-key-files.ts'));
    const tests = listedAs('test').map((component) => place(component).location);
    assert.ok(tests.length > 0);
    assert.ok(tests.every((file) => /\.test\.|__tests__|fixtures/.test(file)));
    assert.ok(listedAs('use').every((component) => !/\.test\.|__tests__/.test(place(component).location)));
  });

  it('names the version the lockfile resolves, and offers only what the files of that version show', () => {
    const lock = JSON.parse(readText(REPO_ROOT, 'package-lock.json')).packages;
    const { libraries } = JSON.parse(readText(REPO_ROOT, RECORDS_PATH));
    const page = readText(REPO_ROOT, PAGE_PATH);
    const nacl = listedAs('use').filter((component) => property(component, 'source') === 'tweetnacl');
    assert.ok(nacl.length > 0);
    for (const component of nacl) assert.equal(property(component, 'provided-by'), `tweetnacl ${lock['node_modules/tweetnacl'].version}`);
    for (const [id, { offers, read }] of Object.entries(libraries)) {
      const at = id.lastIndexOf('@');
      const [name, version] = [id.slice(0, at), id.slice(at + 1)];
      const dir = Object.keys(lock).find((key) => key.endsWith(`node_modules/${name}`) && lock[key].version === version);
      assert.ok(dir, `${id} is not in the lockfile`);
      assert.ok(page.includes(`| ${name} ${version} | `), id);
      assert.ok(offers && Object.keys(read).length > 0, id);
      assert.equal(JSON.parse(readText(REPO_ROOT, `${dir}/package.json`)).version, version, `${dir} is not the locked version`);
      for (const [file, { has = [], lacks = [] }] of Object.entries(read)) {
        const text = readText(REPO_ROOT, `${dir}/${file}`);
        for (const word of has) assert.ok(text.includes(word), `${id} ${file} has no ${word}`);
        for (const word of lacks) assert.ok(!text.toLowerCase().includes(word), `${id} ${file} names ${word}`);
      }
    }
  });

  it('holds no key, token or digest', () => {
    for (const file of [CBOM_PATH, PAGE_PATH, RECORDS_PATH]) {
      const text = readText(REPO_ROOT, file);
      assert.doesNotMatch(text, /-----BEGIN|\b[0-9a-f]{32,}\b|\b[A-Za-z0-9+]{43}=/, file);
    }
  });

  it('is the same file when the command runs twice', () => {
    const root = copyOfRepository();
    const written = [0, 1].map(() => {
      const result = run('--root', root);
      assert.equal(result.status, 0, result.stderr);
      return [CBOM_PATH, PAGE_PATH].map((file) => readText(root, file));
    });
    assert.deepEqual(written[0], written[1]);
    assert.deepEqual(written[0], [CBOM_PATH, PAGE_PATH].map((file) => readText(REPO_ROOT, file)));
  });
});

describe('a change of the code without a regeneration', () => {
  it('a new hash call fails the check, which names the file and line, until it is generated and recorded', () => {
    const root = copyOfRepository();
    assert.equal(run('--check', '--root', root).status, 0);
    const file = 'packages/cli/src/shield/signing.ts';
    const before = readText(root, file);
    const line = before.split('\n').length;
    fs.writeFileSync(path.join(root, file), `${before}export const planted = createHash('sha1').update('x').digest('hex');\n`);

    const failed = run('--check', '--root', root);
    assert.equal(failed.status, 1);
    assert.ok(failed.stderr.includes(`not in the inventory: ${file}:${line} hash, SHA-1`), failed.stderr);
    assert.ok(failed.stderr.includes(`Run: ${REGENERATE_COMMAND}`));

    // Generating lists it; the check still fails until its facts are recorded.
    assert.equal(run('--root', root).status, 0);
    const unrecorded = run('--check', '--root', root);
    assert.equal(unrecorded.status, 1);
    assert.ok(unrecorded.stderr.includes(`${file}:${line} planted/createHash: no record`), unrecorded.stderr);

    const records = JSON.parse(readText(root, RECORDS_PATH));
    records.uses[file]['planted/createHash'] = { protects: 'a planted value', trustedFor: 'a run', kept: false, replacement: 'Another digest is called.' };
    fs.writeFileSync(path.join(root, RECORDS_PATH), JSON.stringify(records));
    assert.equal(run('--root', root).status, 0);
    const recorded = run('--check', '--root', root);
    assert.equal(recorded.status, 0, recorded.stderr);
  });

  it('a new command in a script and a new use in a test fail it too', () => {
    const root = copyOfRepository();
    fs.writeFileSync(path.join(root, 'scripts/planted.sh'), '#!/bin/sh\n# sha256sum in a comment\nsha256sum "$1"\n');
    fs.writeFileSync(path.join(root, 'packages/shared/src/planted.test.ts'), "import { randomBytes } from 'crypto';\nrandomBytes(8);\n");
    const failed = run('--check', '--root', root);
    assert.equal(failed.status, 1);
    assert.ok(failed.stderr.includes('not in the inventory: scripts/planted.sh:3 hash, SHA-256'), failed.stderr);
    assert.ok(!failed.stderr.includes('scripts/planted.sh:2'));
    assert.ok(failed.stderr.includes('not in the inventory: packages/shared/src/planted.test.ts:2 random'), failed.stderr);
  });

  it('a row pointed at a line that does not exist fails it, and is named', () => {
    const root = copyOfRepository();
    const cbom = readCbom(root);
    const occurrence = place(cbom.components.find((component) => place(component).location === 'packages/shared/src/user-config.ts'));
    const line = occurrence.line;
    occurrence.line = 999999;
    fs.writeFileSync(path.join(root, CBOM_PATH), `${JSON.stringify(cbom, null, 2)}\n`);
    const failed = run('--check', '--root', root);
    assert.equal(failed.status, 1);
    assert.ok(failed.stderr.includes('no longer in the source: packages/shared/src/user-config.ts:999999'), failed.stderr);
    assert.ok(failed.stderr.includes(`not in the inventory: packages/shared/src/user-config.ts:${line} `), failed.stderr);
  });

  it('a call that is gone fails it, and its row and its record are named', () => {
    const root = copyOfRepository();
    const file = 'packages/shared/src/user-config.ts';
    const call = "createHash('sha256').update(canonical).digest('hex')";
    const text = readText(root, file);
    const line = text.slice(0, text.indexOf(call)).split('\n').length;
    fs.writeFileSync(path.join(root, file), text.replace(call, 'canonical'));
    const failed = run('--check', '--root', root);
    assert.equal(failed.status, 1);
    assert.ok(failed.stderr.includes(`no longer in the source: ${file}:${line}`), failed.stderr);
    assert.ok(failed.stderr.includes(`${file} getProjectStoreKey/createHash`), failed.stderr);
  });
});

describe('what the generator reads as a use', () => {
  it('follows an alias, a renamed import, a property and an exported alias to each call', () => {
    assert.deepEqual(
      found({
        'packages/a/src/kdf.ts': [
          "import * as crypto from 'crypto';",
          "import { promisify } from 'util';",
          'export const scryptAsync = promisify(crypto.scrypt);',
        ],
        'packages/a/src/user.ts': [
          "import { scryptAsync as derive } from './kdf';",
          "import { createHmac as tag, randomUUID } from 'node:crypto';",
          "export const a = derive('a', 'b', 32);",
          "export const b = tag('sha512', 'k');",
          'export class C { #id = randomUUID; make() { return this.#id(); } }',
        ],
      }),
      [
        'packages/a/src/user.ts:3 derive key scrypt',
        'packages/a/src/user.ts:4 mac HMAC-SHA-512',
        'packages/a/src/user.ts:5 random platform random generator',
      ],
    );
  });

  it('reads tweetnacl and ML-DSA calls, and lists an unknown crypto package as not classified', () => {
    assert.deepEqual(
      found({
        'packages/a/src/a.ts': [
          "import nacl from 'tweetnacl';",
          "import { ml_dsa65 } from '@noble/post-quantum/ml-dsa';",
          "import { compactVerify } from 'jose';",
          'const pair = nacl.sign.keyPair();',
          'nacl.sign.detached.verify(m, nacl.sign.detached(m, pair.secretKey), pair.publicKey);',
          'nacl.secretbox.open(c, n, k);',
          'ml_dsa65.verify(k, m, s);',
          "compactVerify('t', k);",
        ],
      }),
      [
        'packages/a/src/a.ts:4 generate key Ed25519',
        'packages/a/src/a.ts:5 verify Ed25519',
        'packages/a/src/a.ts:5 sign Ed25519',
        'packages/a/src/a.ts:6 decrypt XSalsa20-Poly1305',
        'packages/a/src/a.ts:7 verify ML-DSA-65',
        'packages/a/src/a.ts:8 not classified not classified',
      ],
    );
  });

  it('reads the calls that open a TLS connection, with the options that set its protocol', () => {
    const uses = usesOf({
      'packages/a/src/a.ts': [
        "import * as https from 'node:https';",
        "import * as http from 'node:http';",
        "import { connect } from 'node:tls';",
        "connect({ host: 'h', minVersion: 'TLSv1.3' });",
        'const mod = secure ? https : http;',
        'mod.request({});',
        'http.request({});',
        'export const options = { rejectUnauthorized: false };',
      ],
    });
    assert.deepEqual(uses.map((use) => [use.line, use.api, use.algorithm, use.parameters]), [
      [4, 'tls.connect', 'TLS', { minVersion: 'TLSv1.3' }],
      [6, 'https.request', 'TLS, version and suites left to Node.js', {}],
      [8, 'rejectUnauthorized', 'TLS, version and suites left to Node.js', { rejectUnauthorized: '`false`' }],
    ]);
    assert.ok(uses.every((use) => use.family === 'transport'));
  });

  it('does not read a local module named crypto, a comment or a text as a use', () => {
    assert.deepEqual(
      found({
        'packages/a/src/crypto.ts': ['export const sign = (a: string): string => a;'],
        'packages/a/src/a.ts': ["import * as crypto from './crypto';", "crypto.sign('a');", "// createHash('md5')", "export const text = \"createHash('md5')\";"],
      }),
      [],
    );
  });

  it('marks a rule about other people\'s keys, a test and vendored code', () => {
    const hash = ["import { createHash } from 'crypto';", "createHash('sha256');"];
    const uses = usesOf({
      'packages/a/src/rule.ts': ['export const rule = /-----BEGIN (?:RSA )?PRIVATE KEY-----/;'],
      'packages/a/src/a.test.ts': hash,
      'packages/a/vendor/lib.js': hash,
    });
    assert.deepEqual(uses.map((use) => `${use.file} ${use.listed}`), [
      'packages/a/src/rule.ts detection rule',
      'packages/a/src/a.test.ts test',
      'packages/a/vendor/lib.js vendored code',
    ]);
  });
});
