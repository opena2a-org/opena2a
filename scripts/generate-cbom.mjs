#!/usr/bin/env node

/**
 * generate-cbom.mjs: writes the inventory of every cryptographic use in this
 * repository, as a CycloneDX document with cryptographic properties
 * (cbom.cdx.json) and as a page for a reader (docs/cryptography-inventory.md).
 *
 * Usage: node scripts/generate-cbom.mjs            write both files
 *        node scripts/generate-cbom.mjs --check    write nothing; exit 1 when
 *                                                  a committed file differs
 *        node scripts/generate-cbom.mjs --json     print the uses, write nothing
 *        ... --root <dir>                          read and write under <dir>
 *
 * The form is the one of opena2a-org/secretless-ai, so the two inventories
 * read side by side. The scan of TypeScript and JavaScript is that program's;
 * this repository adds the packages of the workspace, the versions of the
 * lockfile, transports, shell and workflow commands, and the uses listed apart.
 *
 * What is read from TypeScript and JavaScript, with the TypeScript parser:
 *
 *   - every call into the platform crypto module (`crypto`, `node:crypto`, the
 *     global Web Crypto object), whether through a namespace import, a named
 *     import, `require`, a destructured binding, or an alias. An alias is a
 *     name whose initializer mentions a crypto function without calling it,
 *     as in `const scryptAsync = promisify(crypto.scrypt)`: each call of the
 *     alias is one use, at the line of the call. An exported alias is
 *     followed into the files that import it, and a function kept in a
 *     property (`this.kdf = promisify(crypto.scrypt)`, `{ kdf: crypto.scrypt }`)
 *     is followed to every call of a property of that name in its file. A
 *     mention that is neither a call nor such a declaration is listed itself,
 *     so no function leaves through a value this program does not follow;
 *   - every call into a crypto dependency (tweetnacl, @noble/post-quantum) and
 *     of the signing functions of @opena2a/aim-core, from the tables below, and
 *     every call of a name imported from any other package whose purpose is
 *     cryptography, listed as not classified until a table names it;
 *   - every call that opens a TLS connection itself (`tls.connect`,
 *     `https.request` and the like), with the protocol and suite options it
 *     sets, and any other place that sets one of those options. `fetch` takes
 *     no such option; its calls are counted and not listed;
 *   - every text or pattern that recognises key material of other people,
 *     listed apart as a detection rule;
 *   - the file, the line, the enclosing function, the algorithm and the
 *     parameters the call states.
 *
 * Shell scripts and workflow files are read line by line for the commands that
 * hash, sign or verify (`sha256sum`, `openssl`, `npm publish --provenance`).
 *
 * The version of a library is the one package-lock.json resolves for the
 * package that calls it.
 *
 * What a parser cannot see is what a result protects, how long that must stay
 * trusted, whether the data it lands in names the algorithm, and how the
 * algorithm would be replaced. Those facts are read from
 * scripts/crypto-uses.json, keyed by file, enclosing function and function
 * called, never by line. `--check` fails on a use with no record there, and on
 * a record that matches no use. The uses listed apart need no record.
 *
 * The same source gives the same bytes: no timestamp, no serial number, no
 * network, uses in the order of file, line and column.
 *
 * scripts/__tests__/crypto-inventory.test.mjs runs `--check`, so a crypto call
 * that is added, removed or moved without a regeneration fails
 * `npm run test:scripts`.
 */

import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

/** Where the files are committed, relative to the root of the repository. */
export const CBOM_PATH = 'cbom.cdx.json';
export const TABLE_PATH = 'docs/cryptography-inventory.md';
export const USES_PATH = 'scripts/crypto-uses.json';

/** The command that writes both files again, printed when `--check` fails. */
export const REGENERATE_COMMAND = 'node scripts/generate-cbom.mjs';

/**
 * The CycloneDX version that introduced `cryptoProperties`. The fields used
 * are `cryptoProperties.assetType`, `algorithmProperties` (primitive,
 * parameterSetIdentifier, curve, mode, cryptoFunctions, executionEnvironment,
 * implementationPlatform) and `evidence.occurrences` (location, line, offset,
 * symbol, additionalContext). What the specification has no field for is a
 * `opena2a:` property of the component. A transport is an asset of the type
 * `protocol`, with `protocolProperties`.
 */
const SPEC_VERSION = '1.6';

const NOT_RECORDED = 'not recorded';
const NOT_CLASSIFIED = 'not classified';
const NOT_VERIFIED = 'not verified';

/** Directories that hold no source: installed, built or temporary files. */
const SKIPPED_DIRS = new Set(['node_modules', 'dist', 'coverage', '.turbo', '__snapshots__']);

/** Where the source of the repository is. */
const SOURCE_DIRS = ['packages', 'scripts', 'docs', '.github'];

const PARSED_FILE = /\.(ts|tsx|mts|cts|js|jsx|mjs|cjs)$/;
const COMMAND_FILE = /\.(sh|bash|ya?ml)$/;

const LISTED = {
  program: 'use',
  detection: 'detection rule',
  test: 'test',
  vendored: 'vendored code',
};

/** Whether a file is code the repository wrote and runs, a test, or a copy of other people's code. */
function listingOf(file) {
  if (/(^|\/)(vendor|vendored|third[-_]party)\//.test(file) || /\.min\.[cm]?js$/.test(file)) return LISTED.vendored;
  if (/(^|\/)(__tests__|tests?|fixtures|test-fixtures|__fixtures[^/]*)\//.test(file)) return LISTED.test;
  if (/\.(test|spec|test-support)\.[cm]?[jt]sx?$/.test(file)) return LISTED.test;
  return LISTED.program;
}

function listFiles(root) {
  const found = [];
  const walk = (rel) => {
    const abs = path.join(root, rel);
    if (!fs.existsSync(abs)) return;
    for (const entry of fs.readdirSync(abs, { withFileTypes: true })) {
      const child = `${rel}/${entry.name}`;
      if (entry.isDirectory()) {
        if (!SKIPPED_DIRS.has(entry.name)) walk(child);
      } else if (entry.isFile() && !/\.d\.[cm]?ts$/.test(entry.name) && (PARSED_FILE.test(entry.name) || COMMAND_FILE.test(entry.name))) {
        found.push(child);
      }
    }
  };
  for (const dir of SOURCE_DIRS) walk(dir);
  return found.sort();
}

// ---------------------------------------------------------------------------
// The platform crypto module
// ---------------------------------------------------------------------------

/** A table's own entry for a key, so `constructor` and `toString` find nothing. */
const own = (table, key) => (Object.hasOwn(table, key) ? table[key] : undefined);

const PLATFORM_MODULES = new Set(['crypto', 'node:crypto']);

/** Members of the module that are not functions doing cryptography. */
const NOT_A_USE = new Set([
  'constants', 'webcrypto', 'subtle', 'getHashes', 'getCiphers', 'getCurves', 'getFips', 'setFips',
  'getCipherInfo', 'setEngine', 'secureHeapUsed',
]);

/** operation, CycloneDX primitive, CycloneDX cryptoFunctions, for each function. */
const PLATFORM = {
  createHash: ['hash', 'hash', ['digest']],
  hash: ['hash', 'hash', ['digest']],
  createHmac: ['mac', 'mac', ['tag']],
  createCipheriv: ['encrypt', 'block-cipher', ['encrypt']],
  createDecipheriv: ['decrypt', 'block-cipher', ['decrypt']],
  createSign: ['sign', 'signature', ['sign']],
  createVerify: ['verify', 'signature', ['verify']],
  sign: ['sign', 'signature', ['sign']],
  verify: ['verify', 'signature', ['verify']],
  scrypt: ['derive key', 'kdf', ['keyderive']],
  scryptSync: ['derive key', 'kdf', ['keyderive']],
  pbkdf2: ['derive key', 'kdf', ['keyderive']],
  pbkdf2Sync: ['derive key', 'kdf', ['keyderive']],
  hkdf: ['derive key', 'kdf', ['keyderive']],
  hkdfSync: ['derive key', 'kdf', ['keyderive']],
  argon2: ['derive key', 'kdf', ['keyderive']],
  argon2Sync: ['derive key', 'kdf', ['keyderive']],
  generateKeyPair: ['generate key', 'other', ['keygen']],
  generateKeyPairSync: ['generate key', 'other', ['keygen']],
  generateKey: ['generate key', 'other', ['keygen']],
  generateKeySync: ['generate key', 'other', ['keygen']],
  randomBytes: ['random', 'drbg', ['generate']],
  randomFill: ['random', 'drbg', ['generate']],
  randomFillSync: ['random', 'drbg', ['generate']],
  randomInt: ['random', 'drbg', ['generate']],
  randomUUID: ['random', 'drbg', ['generate']],
  getRandomValues: ['random', 'drbg', ['generate']],
  createPublicKey: ['read key', 'other', ['other']],
  createPrivateKey: ['read key', 'other', ['other']],
  createSecretKey: ['read key', 'other', ['other']],
  timingSafeEqual: ['compare', 'other', ['other']],
  publicEncrypt: ['encrypt', 'pke', ['encrypt']],
  privateDecrypt: ['decrypt', 'pke', ['decrypt']],
  privateEncrypt: ['sign', 'pke', ['sign']],
  publicDecrypt: ['verify', 'pke', ['verify']],
  diffieHellman: ['agree key', 'key-agree', ['other']],
  createECDH: ['agree key', 'key-agree', ['other']],
  createDiffieHellman: ['agree key', 'key-agree', ['other']],
  createDiffieHellmanGroup: ['agree key', 'key-agree', ['other']],
  getDiffieHellman: ['agree key', 'key-agree', ['other']],
  encapsulate: ['encapsulate key', 'kem', ['encapsulate']],
  decapsulate: ['decapsulate key', 'kem', ['decapsulate']],
  'subtle.digest': ['hash', 'hash', ['digest']],
  'subtle.sign': ['sign', 'signature', ['sign']],
  'subtle.verify': ['verify', 'signature', ['verify']],
  'subtle.encrypt': ['encrypt', 'other', ['encrypt']],
  'subtle.decrypt': ['decrypt', 'other', ['decrypt']],
  'subtle.deriveKey': ['derive key', 'kdf', ['keyderive']],
  'subtle.deriveBits': ['derive key', 'kdf', ['keyderive']],
  'subtle.generateKey': ['generate key', 'other', ['keygen']],
  'subtle.importKey': ['read key', 'other', ['other']],
  'subtle.exportKey': ['write key', 'other', ['other']],
  'subtle.wrapKey': ['encrypt', 'other', ['encrypt']],
  'subtle.unwrapKey': ['decrypt', 'other', ['decrypt']],
};

// ---------------------------------------------------------------------------
// Crypto dependencies: the calls this code makes, and what the dependency's
// own type declarations say each one does. Nothing here is read from inside
// the dependency.
// ---------------------------------------------------------------------------

const NOBLE_PQ = '@noble/post-quantum';
const NOBLE_METHODS = {
  keygen: ['generate key', ['keygen']],
  sign: ['sign', ['sign']],
  verify: ['verify', ['verify']],
  encapsulate: ['encapsulate key', ['encapsulate']],
  decapsulate: ['decapsulate key', ['decapsulate']],
  getPublicKey: ['read key', ['other']],
};
const NOBLE_ALGORITHM = /\b(ml_dsa|ml_kem|slh_dsa)_?([0-9a-z_]+)\b/;

/**
 * Packages whose whole purpose is cryptography. A call of anything imported
 * from one is a use, listed as not classified until a table above names it.
 */
const CRYPTO_PACKAGE =
  /^(@noble\/|@scure\/|@stablelib\/|@peculiar\/|tweetnacl|libsodium|sodium-native|sodium-plus|node-forge|jose$|jose\/|jsonwebtoken|jws$|bcrypt|argon2|crypto-js|elliptic|openpgp|hash-wasm|js-sha|sha\.js|md5$|scrypt-js|pbkdf2$|hkdf$|secp256k1|ed25519|mlkem|pqc|hash\.js|bn\.js$)/;

/** operation, algorithm, CycloneDX primitive and functions, parameters, for each tweetnacl function. */
const NACL = 'tweetnacl';
const NACL_CALLS = {
  sign: ['sign', 'Ed25519', 'signature', ['sign'], { curve: 'Ed25519' }],
  'sign.open': ['verify', 'Ed25519', 'signature', ['verify'], { curve: 'Ed25519' }],
  'sign.detached': ['sign', 'Ed25519', 'signature', ['sign'], { curve: 'Ed25519' }],
  'sign.detached.verify': ['verify', 'Ed25519', 'signature', ['verify'], { curve: 'Ed25519' }],
  'sign.keyPair': ['generate key', 'Ed25519', 'signature', ['keygen'], { curve: 'Ed25519' }],
  'sign.keyPair.fromSeed': ['read key', 'Ed25519', 'signature', ['keygen'], { curve: 'Ed25519', from: 'a 32-byte seed' }],
  'sign.keyPair.fromSecretKey': ['read key', 'Ed25519', 'signature', ['other'], { curve: 'Ed25519' }],
  box: ['encrypt', 'X25519, XSalsa20-Poly1305', 'pke', ['encrypt'], { curve: 'X25519' }],
  'box.open': ['decrypt', 'X25519, XSalsa20-Poly1305', 'pke', ['decrypt'], { curve: 'X25519' }],
  'box.before': ['agree key', 'X25519, HSalsa20', 'key-agree', ['keyderive'], { curve: 'X25519', keyBits: 256 }],
  'box.keyPair': ['generate key', 'X25519', 'key-agree', ['keygen'], { curve: 'X25519' }],
  'box.keyPair.fromSecretKey': ['read key', 'X25519', 'key-agree', ['other'], { curve: 'X25519' }],
  scalarMult: ['agree key', 'X25519', 'key-agree', ['keyderive'], { curve: 'X25519' }],
  'scalarMult.base': ['read key', 'X25519', 'key-agree', ['other'], { curve: 'X25519' }],
  secretbox: ['encrypt', 'XSalsa20-Poly1305', 'ae', ['encrypt'], { keyBits: 256, nonceBits: 192 }],
  'secretbox.open': ['decrypt', 'XSalsa20-Poly1305', 'ae', ['decrypt'], { keyBits: 256, nonceBits: 192 }],
  hash: ['hash', 'SHA-512', 'hash', ['digest'], { digestBits: 512 }],
  randomBytes: ['random', 'platform random generator', 'drbg', ['generate'], {}],
  verify: ['compare', 'constant-time comparison', 'other', ['other'], {}],
  lowlevel: ['convert key', 'Ed25519 to X25519', 'other', ['other'], { curve: 'X25519', by: 'field arithmetic of this file' }],
};

/** Functions of a package of this workspace that sign, verify or make a key, called from another package. */
const AIM = { algorithm: 'Ed25519', primitive: 'signature', parameters: { curve: 'Ed25519' }, receiver: /^(aim|aimCore|mod|core)$/i };
const DEPENDENCY_CALLS = {
  '@opena2a/aim-core': {
    getIdentity: { ...AIM, operation: 'read or generate key', functions: ['keygen'] },
    getOrCreateIdentity: { ...AIM, operation: 'read or generate key', functions: ['keygen'] },
    createIdentity: { ...AIM, operation: 'generate key', functions: ['keygen'] },
    sign: { ...AIM, operation: 'sign', functions: ['sign'] },
    verify: { ...AIM, operation: 'verify', functions: ['verify'] },
  },
};

// ---------------------------------------------------------------------------
// Transports: the calls that open a TLS connection, and the options that set
// its protocol versions, suites and certificate check.
// ---------------------------------------------------------------------------

const TRANSPORT_MODULES = new Set(['tls', 'node:tls', 'https', 'node:https', 'http2', 'node:http2']);
const TRANSPORT_CALLS = {
  tls: ['connect', 'createServer', 'createSecureContext', 'TLSSocket'],
  https: ['request', 'get', 'createServer', 'Server', 'Agent'],
  http2: ['connect', 'createSecureServer'],
};
const PROTOCOL_OPTIONS = ['minVersion', 'maxVersion', 'secureProtocol', 'ciphers', 'ecdhCurve', 'sigalgs', 'rejectUnauthorized', 'honorCipherOrder'];
const TRANSPORT_OPTIONS = [...PROTOCOL_OPTIONS, 'ALPNProtocols'];

// ---------------------------------------------------------------------------
// Rules that recognise key material of other people
// ---------------------------------------------------------------------------

const KEY_TEXT = /-----BEGIN .*PRIVATE KEY|\bid_(rsa|ed25519|ecdsa|dsa)\b/;
const KEY_EXTENSION = /^\.(key|pem|p12|pfx|ppk|jks|keystore|crt|cer|der)$|\\\.\(?(\?:)?(pem|p12|pfx|jks|ppk)\b/;

// ---------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------

/** pattern, name, operation, algorithm, primitive, functions, parameters, for each command that does cryptography. */
const COMMANDS = [
  [/\bsha256sum\b/, 'sha256sum', 'hash', 'SHA-256', 'hash', ['digest'], { digestBits: 256 }],
  [/\bshasum\b.*-a\s*256\b/, 'shasum', 'hash', 'SHA-256', 'hash', ['digest'], { digestBits: 256 }],
  [/\bshasum\b(?!.*-a\s*256\b)/, 'shasum', 'hash', NOT_CLASSIFIED, 'hash', ['digest'], {}],
  [/\bsha(1|224|384|512)sum\b/, 'shasum', 'hash', NOT_CLASSIFIED, 'hash', ['digest'], {}],
  [/\bmd5(sum)?\b/, 'md5sum', 'hash', 'MD5', 'hash', ['digest'], { digestBits: 128 }],
  [/\bnpm\b.*--provenance\b/, 'npm publish --provenance', 'sign', 'not named by the command', 'signature', ['sign'], {}],
  [/\bnpm audit signatures\b/, 'npm audit signatures', 'verify', 'not named by the command', 'signature', ['verify'], {}],
  [/\bcosign\s+(sign|attest)/, 'cosign sign', 'sign', 'not named by the command', 'signature', ['sign'], {}],
  [/\bcosign\s+verify/, 'cosign verify', 'verify', 'not named by the command', 'signature', ['verify'], {}],
  [/\battest-build-provenance\b|\bgh attestation\b/, 'attestation', NOT_CLASSIFIED, 'not named by the command', 'signature', ['unknown'], {}],
  [/\bopenssl\s+[a-z]/, 'openssl', NOT_CLASSIFIED, NOT_CLASSIFIED, 'unknown', ['unknown'], {}],
  [/\bssh-keygen\b/, 'ssh-keygen', 'generate key', NOT_CLASSIFIED, 'signature', ['keygen'], {}],
  [/(^|\s)gpg2?\s+-/, 'gpg', NOT_CLASSIFIED, NOT_CLASSIFIED, 'unknown', ['unknown'], {}],
];

const commandUse = ([, name, operation, algorithm, primitive, functions, parameters]) => ({
  source: `command ${name.split(' ')[0]}`,
  api: name,
  call: name,
  operation,
  algorithm,
  primitive,
  functions,
  parameters: { ...parameters },
});

/** The uses of a shell script or a workflow file. A line that starts with `#` is a comment. */
function commandUses(file, text) {
  const found = [];
  let symbol = '(script)';
  const lines = text.split('\n');
  lines.forEach((line, index) => {
    if (/^\s*#/.test(line)) return;
    const named = /\.sh$|\.bash$/.test(file) ? /^\s*(?:function\s+)?([\w-]+)\s*\(\)/.exec(line) : /^\s*-?\s*name:\s*(.+?)\s*$/.exec(line);
    if (named) symbol = named[1].replace(/^['"]|['"]$/g, '');
    for (const command of COMMANDS) {
      const match = command[0].exec(line);
      // A step name or an echoed sentence mentions a command and runs none.
      if (!match || /^\s*-?\s*name:/.test(line) || (/^\s*echo\b/.test(line) && !/\$\(|\|/.test(line))) continue;
      found.push({ file, line: index + 1, column: match.index + 1, symbol, ...commandUse(command) });
    }
  });
  return found;
}

// ---------------------------------------------------------------------------
// Reading one file
// ---------------------------------------------------------------------------

function unwrap(node) {
  let current = node;
  while (
    current &&
    (ts.isParenthesizedExpression(current) ||
      ts.isAsExpression(current) ||
      ts.isNonNullExpression(current) ||
      ts.isTypeAssertionExpression(current) ||
      (ts.isSatisfiesExpression && ts.isSatisfiesExpression(current)) ||
      ts.isAwaitExpression(current))
  ) {
    current = current.expression;
  }
  return current;
}

function isFunctionLike(node) {
  return (
    ts.isFunctionDeclaration(node) ||
    ts.isFunctionExpression(node) ||
    ts.isArrowFunction(node) ||
    ts.isMethodDeclaration(node) ||
    ts.isConstructorDeclaration(node) ||
    ts.isGetAccessorDeclaration(node) ||
    ts.isSetAccessorDeclaration(node)
  );
}

/** The module a `require('x')` or `import('x')` expression loads, or null. */
function loadedModule(node) {
  const expr = unwrap(node);
  if (!expr || !ts.isCallExpression(expr) || expr.arguments.length < 1) return null;
  const isRequire = ts.isIdentifier(expr.expression) && expr.expression.text === 'require';
  const isImport = expr.expression.kind === ts.SyntaxKind.ImportKeyword;
  const arg = expr.arguments[0];
  if ((isRequire || isImport) && ts.isStringLiteralLike(arg)) return arg.text;
  return null;
}

function memberName(node) {
  if (ts.isPropertyAccessExpression(node)) return node.name.text;
  if (ts.isElementAccessExpression(node) && ts.isStringLiteralLike(node.argumentExpression)) {
    return node.argumentExpression.text;
  }
  return null;
}

class FileScan {
  constructor(file, text) {
    this.file = file;
    const kind = /\.[cm]?js$/.test(file) ? ts.ScriptKind.JS : ts.ScriptKind.TS;
    this.source = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, kind);
    this.text = text;
    /** identifiers bound to the platform crypto module */
    this.namespaces = new Set();
    /** identifiers bound to its `subtle` object */
    this.subtles = new Set();
    /** identifier -> { fn, via } for a crypto function reachable by a bare name */
    this.functions = new Map();
    /** property name -> { fn, via } for a crypto function kept in a property */
    this.properties = new Map();
    /** the declarations that only give a crypto function another name */
    this.aliasNodes = new Set();
    /** identifier -> repository path, for `import * as x from './local'` */
    this.localNamespaces = new Map();
    /** [local name, imported name, specifier] of named imports of local modules */
    this.localImports = [];
    /** exported name -> local name */
    this.exported = new Map();
    /** identifier -> package, for a name imported from a crypto package */
    this.packageBindings = new Map();
    /** identifier -> `tls`, `https` or `http2` */
    this.transports = new Map();
    /** identifier -> `tls.connect` and the like, for a named import */
    this.transportFunctions = new Map();
    this.fetchCalls = 0;
    this.modules = new Set();
    this.importsPlatform = false;
    this.collectStatic();
  }

  collectStatic() {
    const visit = (node) => {
      if (ts.isImportDeclaration(node) && ts.isStringLiteralLike(node.moduleSpecifier)) {
        const spec = node.moduleSpecifier.text;
        this.modules.add(spec);
        const clause = node.importClause;
        const platform = PLATFORM_MODULES.has(spec);
        if (platform) this.importsPlatform = true;
        if (clause && !clause.isTypeOnly && TRANSPORT_MODULES.has(spec)) this.bindTransport(clause, spec.replace('node:', ''));
        if (clause && !clause.isTypeOnly && CRYPTO_PACKAGE.test(spec)) {
          if (clause.name) this.packageBindings.set(clause.name.text, spec);
          const bindings = clause.namedBindings;
          if (bindings && ts.isNamespaceImport(bindings)) this.packageBindings.set(bindings.name.text, spec);
          else if (bindings) for (const element of bindings.elements) this.packageBindings.set(element.name.text, spec);
        }
        if (clause && !clause.isTypeOnly) {
          if (clause.name && platform) this.namespaces.add(clause.name.text);
          const bindings = clause.namedBindings;
          if (bindings && ts.isNamespaceImport(bindings)) {
            if (platform) this.namespaces.add(bindings.name.text);
            else if (spec.startsWith('.')) this.localNamespaces.set(bindings.name.text, spec);
          } else if (bindings && ts.isNamedImports(bindings)) {
            for (const element of bindings.elements) {
              const imported = (element.propertyName ?? element.name).text;
              if (platform) this.bindMember(element.name.text, imported);
              else if (spec.startsWith('.')) this.localImports.push([element.name.text, imported, spec]);
            }
          }
        }
      } else if (ts.isImportTypeNode(node) && ts.isLiteralTypeNode(node.argument) && ts.isStringLiteralLike(node.argument.literal)) {
        this.modules.add(node.argument.literal.text);
      } else if (ts.isCallExpression(node)) {
        const spec = loadedModule(node);
        if (spec) this.modules.add(spec);
      } else if (
        ts.isExportDeclaration(node) && node.exportClause && ts.isNamedExports(node.exportClause) &&
        node.moduleSpecifier && ts.isStringLiteralLike(node.moduleSpecifier) && PLATFORM_MODULES.has(node.moduleSpecifier.text)
      ) {
        // `export { scrypt as kdf } from 'crypto'`: the name is followed into its importers.
        for (const element of node.exportClause.elements) {
          const local = `export:${element.name.text}`;
          if (this.bindMember(local, (element.propertyName ?? element.name).text)) this.exported.set(element.name.text, local);
        }
      } else if (ts.isExportDeclaration(node) && node.exportClause && ts.isNamedExports(node.exportClause) && !node.moduleSpecifier) {
        for (const element of node.exportClause.elements) {
          this.exported.set(element.name.text, (element.propertyName ?? element.name).text);
        }
      } else if (ts.isVariableStatement(node) && node.modifiers?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword)) {
        for (const declaration of node.declarationList.declarations) {
          if (ts.isIdentifier(declaration.name)) this.exported.set(declaration.name.text, declaration.name.text);
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(this.source);
    // The global Web Crypto object, where no import gives `crypto` another meaning.
    this.globalCrypto =
      !this.namespaces.has('crypto') && !this.functions.has('crypto') && !this.localNamespaces.has('crypto') &&
      !this.localImports.some(([name]) => name === 'crypto');
  }

  bindTransport(clause, module) {
    if (clause.name) this.transports.set(clause.name.text, module);
    const bindings = clause.namedBindings;
    if (bindings && ts.isNamespaceImport(bindings)) this.transports.set(bindings.name.text, module);
    else if (bindings) {
      for (const element of bindings.elements) {
        if (!element.isTypeOnly) this.transportFunctions.set(element.name.text, `${module}.${(element.propertyName ?? element.name).text}`);
      }
    }
  }

  /** `tls`, `https` or `http2` when an expression is that module, or may be it: `secure ? https : http`. */
  transportModule(node) {
    const expr = unwrap(node);
    if (!expr) return null;
    if (ts.isIdentifier(expr)) return this.transports.get(expr.text) ?? null;
    if (ts.isConditionalExpression(expr)) return this.transportModule(expr.whenTrue) ?? this.transportModule(expr.whenFalse);
    const loaded = loadedModule(expr);
    return loaded !== null && TRANSPORT_MODULES.has(loaded) ? loaded.replace('node:', '') : null;
  }

  /** `tls.connect` and the like for a call that opens or accepts a TLS connection, or null. */
  transportCall(node) {
    const callee = unwrap(node.expression);
    if (!callee) return null;
    if (ts.isIdentifier(callee)) {
      const name = this.transportFunctions.get(callee.text);
      if (!name) return null;
      const [module, member] = name.split('.');
      return TRANSPORT_CALLS[module].includes(member) ? name : null;
    }
    const member = memberName(callee);
    const module = member === null ? null : this.transportModule(callee.expression);
    return module !== null && TRANSPORT_CALLS[module].includes(member) ? `${module}.${member}` : null;
  }

  /** `name` is the member `member` of the platform module. */
  bindMember(name, member) {
    if (member === 'webcrypto') return this.addTo(this.namespaces, name);
    if (member === 'subtle') return this.addTo(this.subtles, name);
    if (NOT_A_USE.has(member)) return false;
    if (this.functions.has(name)) return false;
    this.functions.set(name, { fn: member, via: null });
    return true;
  }

  addTo(set, name) {
    if (set.has(name)) return false;
    set.add(name);
    return true;
  }

  isNamespace(node) {
    const expr = unwrap(node);
    if (!expr) return false;
    if (ts.isIdentifier(expr)) {
      if (this.namespaces.has(expr.text)) return true;
      return expr.text === 'crypto' && this.globalCrypto === true && !this.declaresCrypto();
    }
    const spec = loadedModule(expr);
    if (spec && PLATFORM_MODULES.has(spec)) return true;
    const member = memberName(expr);
    if (member === 'webcrypto') return this.isNamespace(expr.expression);
    if (member === 'crypto') {
      const owner = unwrap(expr.expression);
      return ts.isIdentifier(owner) && ['globalThis', 'global', 'self', 'window'].includes(owner.text);
    }
    return false;
  }

  /** Whether the file itself declares a variable or parameter named `crypto`. */
  declaresCrypto() {
    if (this.cryptoDeclared === undefined) {
      let declared = false;
      const visit = (node) => {
        if (declared) return;
        if ((ts.isVariableDeclaration(node) || ts.isParameter(node)) && ts.isIdentifier(node.name) && node.name.text === 'crypto') {
          const init = node.initializer;
          if (!init || !this.isNamespaceInitializer(init)) declared = true;
        }
        ts.forEachChild(node, visit);
      };
      visit(this.source);
      this.cryptoDeclared = declared;
    }
    return this.cryptoDeclared;
  }

  isNamespaceInitializer(init) {
    const spec = loadedModule(init);
    return spec !== null && PLATFORM_MODULES.has(spec);
  }

  isSubtle(node) {
    const expr = unwrap(node);
    if (!expr) return false;
    if (ts.isIdentifier(expr)) return this.subtles.has(expr.text);
    return memberName(expr) === 'subtle' && this.isNamespace(expr.expression);
  }

  /**
   * The crypto function an expression names without calling it: `crypto.scrypt`,
   * `subtle.digest`, a bound name, or one of those with `.bind(...)`. Null for
   * any other expression.
   */
  functionNamed(node) {
    const expr = unwrap(node);
    if (!expr) return null;
    if (ts.isIdentifier(expr)) {
      const bound = this.functions.get(expr.text);
      if (!bound) return null;
      const how = bound.via && bound.via !== expr.text ? `${expr.text}, made with ${bound.via}` : expr.text;
      return { fn: bound.fn, via: expr.text === bound.fn && !bound.via ? null : how, alias: expr.text };
    }
    const member = memberName(expr);
    if (member !== null) {
      if (this.isNamespace(expr.expression)) return NOT_A_USE.has(member) ? null : { fn: member, via: null };
      if (this.isSubtle(expr.expression)) return { fn: `subtle.${member}`, via: null };
      const owner = unwrap(expr.expression);
      if (ts.isIdentifier(owner) && this.localNamespaces.has(owner.text)) {
        const target = this.resolveLocal?.(this.localNamespaces.get(owner.text));
        const local = target?.exported.get(member);
        const bound = local ? target.functions.get(local) : undefined;
        if (bound) return { fn: bound.fn, via: bound.via ?? member, alias: `${owner.text}.${member}` };
      }
    }
    return null;
  }

  /**
   * The crypto functions an expression mentions without calling them, not
   * looking inside function bodies: `promisify(crypto.scrypt)` mentions scrypt.
   */
  mentions(node, found = []) {
    const visit = (current, calleeOf) => {
      if (isFunctionLike(current)) return;
      const named = this.functionNamed(current);
      if (named && unwrap(current) === current) {
        if (!calleeOf) found.push({ ...named, node: current });
        return;
      }
      if (ts.isCallExpression(current) || ts.isNewExpression(current)) {
        const callee = this.calleeOf(current);
        if (callee) {
          // A call is a use of its own; its arguments are read on.
          for (const arg of current.arguments ?? []) visit(arg, false);
          return;
        }
      }
      ts.forEachChild(current, (child) => visit(child, false));
    };
    visit(node, false);
    return found;
  }

  /** The crypto function a call calls, or null. */
  calleeOf(call) {
    const callee = unwrap(call.expression);
    if (!callee) return null;
    const direct = this.functionNamed(callee);
    if (direct) return direct;
    const member = memberName(callee);
    if (member === 'call' || member === 'apply') {
      const target = this.functionNamed(callee.expression);
      if (target) return { ...target, via: target.via ?? `.${member}` };
    }
    if (member !== null && this.properties.has(member)) {
      const kept = this.properties.get(member);
      return { fn: kept.fn, via: kept.via ? `the property ${member}, made with ${kept.via}` : `the property ${member}` };
    }
    // `promisify(crypto.scrypt)(...)`, `crypto.scrypt.bind(crypto)(...)`
    if (ts.isCallExpression(callee)) {
      const inner = this.mentionsInCall(callee);
      if (inner) return { ...inner, via: inner.via ?? this.textOf(callee.expression) };
    }
    return null;
  }

  mentionsInCall(call) {
    if (this.calleeOf(call)) return null;
    const callee = unwrap(call.expression);
    if (memberName(callee) === 'bind') {
      const target = this.functionNamed(callee.expression);
      if (target) return target;
    }
    for (const arg of call.arguments) {
      const named = this.functionNamed(arg);
      if (named) return named;
    }
    return null;
  }

  textOf(node) {
    return node.getText(this.source).replace(/\s+/g, ' ');
  }

  /** One round of following bindings; true when a new name was bound. */
  bindRound() {
    let changed = false;
    for (const [local, imported, spec] of this.localImports) {
      if (this.functions.has(local)) continue;
      const target = this.resolveLocal?.(spec);
      const name = target?.exported.get(imported);
      const bound = name ? target.functions.get(name) : undefined;
      if (bound) {
        this.functions.set(local, { fn: bound.fn, via: bound.via ?? imported });
        changed = true;
      }
    }
    const bind = (nameNode, init) => {
      if (!init) return;
      const value = unwrap(init);
      const loaded = loadedModule(value);
      if (loaded !== null && CRYPTO_PACKAGE.test(loaded)) {
        const names = ts.isIdentifier(nameNode)
          ? [nameNode.text]
          : ts.isObjectBindingPattern(nameNode)
            ? nameNode.elements.filter((element) => ts.isIdentifier(element.name)).map((element) => element.name.text)
            : [];
        for (const name of names) {
          if (!this.packageBindings.has(name)) {
            this.packageBindings.set(name, loaded);
            changed = true;
          }
        }
        return;
      }
      if (ts.isIdentifier(nameNode)) {
        const name = nameNode.text;
        const transport = this.transportModule(value);
        if (transport !== null && !this.transports.has(name)) {
          this.transports.set(name, transport);
          changed = true;
          return;
        }
        if (this.isNamespace(value) && !(ts.isIdentifier(value) && value.text === name)) {
          if (this.addTo(this.namespaces, name)) changed = true;
          return;
        }
        if (this.isSubtle(value)) {
          if (this.addTo(this.subtles, name)) changed = true;
          return;
        }
        if (isFunctionLike(value) || this.functions.has(name)) return;
        if (ts.isCallExpression(value) && this.calleeOf(value)) return;
        const mentioned = this.mentions(value)[0];
        if (mentioned) {
          const via = ts.isCallExpression(value) ? this.textOf(value.expression) : null;
          if (this.onlyRenames(value, mentioned)) this.aliasNodes.add(nameNode);
          this.functions.set(name, { fn: mentioned.fn, via: mentioned.via ?? via });
          changed = true;
        }
      } else if (ts.isObjectBindingPattern(nameNode)) {
        const fromNamespace = this.isNamespace(value);
        const fromSubtle = this.isSubtle(value);
        if (!fromNamespace && !fromSubtle) return;
        for (const element of nameNode.elements) {
          if (!ts.isIdentifier(element.name)) continue;
          const property = element.propertyName ?? element.name;
          const member = ts.isIdentifier(property) || ts.isStringLiteralLike(property) ? property.text : null;
          if (member === null) continue;
          if (fromSubtle) {
            if (!this.functions.has(element.name.text)) {
              this.functions.set(element.name.text, { fn: `subtle.${member}`, via: null });
              changed = true;
            }
          } else if (this.bindMember(element.name.text, member)) {
            changed = true;
          }
        }
      }
    };
    const keep = (holder, nameNode, init) => {
      const name =
        ts.isIdentifier(nameNode) || ts.isStringLiteralLike(nameNode) || ts.isPrivateIdentifier(nameNode) ? nameNode.text : null;
      const value = init ? unwrap(init) : undefined;
      if (name === null || !value || isFunctionLike(value) || this.properties.has(name)) return;
      if ((ts.isCallExpression(value) || ts.isNewExpression(value)) && this.calleeOf(value)) return;
      const mentioned = this.mentions(value)[0];
      if (!mentioned) return;
      const via = ts.isCallExpression(value) ? this.textOf(value.expression) : null;
      if (this.onlyRenames(value, mentioned)) this.aliasNodes.add(holder);
      this.properties.set(name, { fn: mentioned.fn, via: mentioned.via ?? via });
      changed = true;
    };
    const visit = (node) => {
      if (ts.isVariableDeclaration(node)) bind(node.name, node.initializer);
      else if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
        const left = unwrap(node.left);
        if (ts.isIdentifier(left)) bind(left, node.right);
        else if (ts.isPropertyAccessExpression(left)) keep(node, left.name, node.right);
        else if (ts.isElementAccessExpression(left)) keep(node, left.argumentExpression, node.right);
      } else if (ts.isPropertyDeclaration(node) || ts.isPropertyAssignment(node)) {
        keep(node, node.name, node.initializer);
      }
      ts.forEachChild(node, visit);
    };
    visit(this.source);
    return changed;
  }

  /**
   * Whether an initializer holds the function itself, bound or promisified.
   * Any other expression may call the function there, so its line is listed
   * as a use as well as followed.
   */
  onlyRenames(value, mentioned) {
    if (mentioned.node === value) return true;
    if (!ts.isCallExpression(value) || this.mentionsInCall(value) === null) return false;
    return /(^|\.)promisify$/.test(this.textOf(value.expression)) || memberName(unwrap(value.expression)) === 'bind';
  }

  // -------------------------------------------------------------------------

  position(node) {
    const { line, character } = this.source.getLineAndCharacterOfPosition(node.getStart(this.source));
    return { line: line + 1, column: character + 1 };
  }

  /** The nearest named function, method or class around a node. */
  symbolOf(node) {
    for (let current = node.parent; current; current = current.parent) {
      if ((ts.isFunctionDeclaration(current) || ts.isMethodDeclaration(current)) && current.name) {
        const own = current.name.getText(this.source);
        const owner = ts.isMethodDeclaration(current) && ts.isClassLike(current.parent) && current.parent.name
          ? `${current.parent.name.text}.` : '';
        return owner + own;
      }
      if (ts.isConstructorDeclaration(current) && ts.isClassLike(current.parent) && current.parent.name) {
        return `${current.parent.name.text}.constructor`;
      }
      if ((ts.isArrowFunction(current) || ts.isFunctionExpression(current)) && current.parent) {
        const holder = current.parent;
        if (ts.isVariableDeclaration(holder) && ts.isIdentifier(holder.name)) return holder.name.text;
        if (ts.isPropertyAssignment(holder) || ts.isPropertyDeclaration(holder)) return holder.name.getText(this.source);
      }
      if (ts.isPropertyDeclaration(current) && ts.isClassLike(current.parent) && current.parent.name) {
        return `${current.parent.name.text}.${current.name.getText(this.source)}`;
      }
      if (ts.isVariableDeclaration(current) && ts.isIdentifier(current.name) && ts.isSourceFile(current.parent?.parent?.parent ?? current)) {
        return current.name.text;
      }
    }
    return '(module)';
  }

  /** A literal the code states, the value of a constant of this file, or the expression. */
  valueOf(node, depth = 0) {
    const expr = unwrap(node);
    if (!expr) return { known: false, text: '' };
    if (ts.isStringLiteralLike(expr)) return { known: true, value: expr.text };
    if (ts.isNumericLiteral(expr)) return { known: true, value: Number(expr.text.replace(/_/g, '')) };
    if (expr.kind === ts.SyntaxKind.NullKeyword) return { known: true, value: null };
    if (ts.isIdentifier(expr) && expr.text === 'undefined') return { known: true, value: null };
    if (ts.isIdentifier(expr) && depth < 4) {
      const init = this.constantInitializer(expr.text);
      if (init) {
        const resolved = this.valueOf(init, depth + 1);
        if (resolved.known) return resolved;
      }
    }
    return { known: false, text: this.textOf(expr) };
  }

  constantInitializer(name) {
    if (!this.constants) {
      this.constants = new Map();
      for (const statement of this.source.statements) {
        if (!ts.isVariableStatement(statement)) continue;
        if (!(statement.declarationList.flags & ts.NodeFlags.Const)) continue;
        for (const declaration of statement.declarationList.declarations) {
          if (ts.isIdentifier(declaration.name) && declaration.initializer) {
            this.constants.set(declaration.name.text, declaration.initializer);
          }
        }
      }
    }
    return this.constants.get(name);
  }

  shown(value) {
    return value.known ? value.value : `\`${value.text}\``;
  }

  optionsOf(node, names) {
    const out = {};
    const expr = node ? unwrap(node) : undefined;
    if (!expr) return out;
    if (!ts.isObjectLiteralExpression(expr)) {
      out.options = `\`${this.textOf(expr)}\``;
      return out;
    }
    for (const property of expr.properties) {
      if (!ts.isPropertyAssignment(property)) continue;
      const key = property.name.getText(this.source);
      if (names.includes(key)) out[key] = this.shown(this.valueOf(property.initializer));
    }
    return out;
  }

  // -------------------------------------------------------------------------

  /** The algorithm and parameters a call into the platform module states. */
  describePlatform(fn, args) {
    const arg = (index) => (args[index] ? this.valueOf(args[index]) : { known: true, value: null });
    const base = fn.replace(/Sync$/, '');
    const parameters = {};
    let algorithm = null;
    switch (base) {
      case 'createHash':
      case 'hash':
      case 'createHmac': {
        const digest = arg(0);
        const name = digest.known ? digestName(digest.value) : `\`${digest.text}\``;
        algorithm = base === 'createHmac' ? `HMAC-${name}` : name;
        if (digest.known) Object.assign(parameters, digestParameters(digest.value));
        break;
      }
      case 'createCipheriv':
      case 'createDecipheriv': {
        const cipher = arg(0);
        if (cipher.known) {
          const parsed = cipherParameters(cipher.value);
          algorithm = parsed.algorithm;
          Object.assign(parameters, parsed.parameters);
        } else {
          algorithm = `\`${cipher.text}\``;
        }
        Object.assign(parameters, this.optionsOf(args[3], ['authTagLength']));
        break;
      }
      case 'createSign':
      case 'createVerify': {
        const name = arg(0);
        algorithm = name.known ? String(name.value) : `\`${name.text}\``;
        break;
      }
      case 'sign':
      case 'verify': {
        const digest = arg(0);
        if (!digest.known) parameters.digest = `\`${digest.text}\``;
        else if (digest.value !== null) parameters.digest = digestName(digest.value);
        break;
      }
      case 'scrypt': {
        algorithm = 'scrypt';
        parameters.keyBytes = this.shown(arg(2));
        Object.assign(parameters, this.optionsOf(args[3], ['N', 'r', 'p', 'cost', 'blockSize', 'parallelization']));
        break;
      }
      case 'pbkdf2': {
        const digest = arg(4);
        algorithm = `PBKDF2-HMAC-${digest.known ? digestName(digest.value) : `\`${digest.text}\``}`;
        parameters.iterations = this.shown(arg(2));
        parameters.keyBytes = this.shown(arg(3));
        break;
      }
      case 'hkdf': {
        const digest = arg(0);
        algorithm = `HKDF-${digest.known ? digestName(digest.value) : `\`${digest.text}\``}`;
        parameters.keyBytes = this.shown(arg(4));
        break;
      }
      case 'argon2': {
        algorithm = String(this.shown(arg(0)));
        Object.assign(parameters, this.optionsOf(args[1], ['memory', 'passes', 'parallelism', 'tagLength']));
        break;
      }
      case 'generateKeyPair':
      case 'generateKey': {
        const type = arg(0);
        algorithm = type.known ? keyTypeName(type.value) : `\`${type.text}\``;
        if (type.known && /^(ed|x)(25519|448)$/i.test(String(type.value))) parameters.curve = keyTypeName(type.value);
        Object.assign(parameters, this.optionsOf(args[1], ['modulusLength', 'namedCurve', 'length']));
        break;
      }
      case 'randomBytes': {
        algorithm = 'platform random generator';
        parameters.bytes = this.shown(arg(0));
        break;
      }
      case 'randomFill':
      case 'randomInt':
      case 'randomUUID':
      case 'getRandomValues':
        algorithm = 'platform random generator';
        break;
      case 'timingSafeEqual':
        algorithm = 'constant-time comparison';
        break;
      case 'createECDH': {
        algorithm = 'ECDH';
        parameters.curve = this.shown(arg(0));
        break;
      }
      case 'publicEncrypt':
      case 'privateDecrypt':
      case 'privateEncrypt':
      case 'publicDecrypt':
        algorithm = 'RSA';
        break;
      default:
        if (fn.startsWith('subtle.')) {
          const index = fn === 'subtle.importKey' || fn === 'subtle.unwrapKey' ? 2 : 0;
          const spec = args[index] ? unwrap(args[index]) : undefined;
          if (spec && ts.isObjectLiteralExpression(spec)) {
            const read = this.optionsOf(spec, ['name', 'hash', 'length', 'namedCurve', 'iterations', 'modulusLength']);
            if (read.name !== undefined) algorithm = String(read.name);
            delete read.name;
            Object.assign(parameters, read);
          } else if (spec) {
            algorithm = String(this.shown(this.valueOf(spec)));
          }
        }
    }
    return { algorithm, parameters };
  }

  /** Every use in this file, in source order. */
  uses() {
    const found = [];
    const add = (node, use) => {
      found.push({ file: this.file, ...this.position(node), symbol: this.symbolOf(node), ...use });
    };
    const aliasDeclarations = this.aliasNodes;

    const platformUse = (node, named, args, form) => {
      const row = own(PLATFORM, named.fn);
      const { algorithm, parameters } = this.describePlatform(named.fn, args);
      add(node, {
        source: 'platform crypto module',
        api: named.fn,
        call: form === 'mention' ? `${named.fn} (named, not called here)` : named.via ? `${named.fn} through ${named.via}` : named.fn,
        operation: row ? row[0] : NOT_CLASSIFIED,
        primitive: row ? row[1] : 'unknown',
        functions: row ? row[2] : ['unknown'],
        algorithm,
        parameters,
      });
    };

    const nobleLoaded = [...this.modules].some((spec) => spec.startsWith(NOBLE_PQ));
    const dependencyTables = Object.entries(DEPENDENCY_CALLS).filter(([name]) =>
      [...this.modules].some((spec) => spec === name || spec.startsWith(`${name}/`)),
    );

    const recognised = new Set();
    const visit = (node) => {
      if (this.recognisesKeys(node) && listingOf(this.file) === LISTED.program) {
        const { line } = this.position(node);
        if (!recognised.has(line)) {
          recognised.add(line);
          add(node, {
            listed: LISTED.detection,
            source: 'this file',
            api: 'text',
            call: 'a text or pattern compared with files of the scanned project',
            operation: 'recognise key material',
            primitive: 'other',
            functions: ['other'],
            algorithm: 'none',
            parameters: {},
          });
        }
      }
      this.transportUse(node, add);
      if (ts.isCallExpression(node) || ts.isNewExpression(node)) {
        if (/^(globalThis\.)?fetch$/.test(this.textOf(node.expression))) this.fetchCalls += 1;
        const command = this.commandOf(node);
        if (command) add(node, command);
        const named = this.calleeOf(node);
        if (named) {
          platformUse(node, named, node.arguments ?? [], 'call');
          for (const arg of node.arguments ?? []) visit(arg);
          // A chain such as createHash(..).update(..) is read through its receiver.
          return;
        }
        const callee = unwrap(node.expression);
        const member = callee ? memberName(callee) : null;
        if (callee && this.packageOf(callee) === NACL) {
          this.naclUse(add, node, callee);
          for (const arg of node.arguments ?? []) visit(arg);
          return;
        }
        if (callee && member === null && this.packageOf(callee)) this.packageUse(add, node, callee);
        if (member !== null) {
          const receiver = this.textOf(callee.expression);
          const algorithm = nobleLoaded && own(NOBLE_METHODS, member) ? this.nobleAlgorithm(callee.expression) : null;
          if (algorithm) {
            const [operation, functions] = NOBLE_METHODS[member];
            add(node, {
              source: NOBLE_PQ,
              api: `${algorithm.object}.${member}`,
              call: `${receiver}.${member}`,
              operation,
              primitive: algorithm.primitive,
              functions,
              algorithm: algorithm.name,
              parameters: { parameterSet: algorithm.name },
            });
          } else if (this.packageOf(callee)) {
            this.packageUse(add, node, callee);
          } else {
            for (const [dependency, table] of dependencyTables) {
              const row = own(table, member);
              if (!row || (row.receiver && !row.receiver.test(receiver))) continue;
              add(node, {
                source: dependency,
                api: member,
                call: `${receiver}.${member}`,
                operation: row.operation,
                primitive: row.primitive,
                functions: row.functions,
                algorithm: row.algorithm,
                parameters: { ...row.parameters },
              });
            }
          }
        }
      } else if (memberName(node) === 'lowlevel' && this.packageOf(node.expression) === NACL) {
        this.naclUse(add, node, node);
      } else if (!isFunctionLike(node)) {
        const named = this.functionNamed(node);
        if (named && unwrap(node) === node) {
          const parent = node.parent;
          const isCallee = parent && (ts.isCallExpression(parent) || ts.isNewExpression(parent)) && parent.expression === node;
          const declares = this.declaringAlias(node, aliasDeclarations);
          const isName =
            parent &&
            ((ts.isVariableDeclaration(parent) && parent.name === node) ||
              (ts.isBindingElement(parent)) ||
              ts.isImportSpecifier(parent) ||
              ts.isExportSpecifier(parent) ||
              (ts.isPropertyAccessExpression(parent) && parent.name === node) ||
              (ts.isBinaryExpression(parent) && parent.left === node) ||
              ts.isTypeQueryNode(parent) ||
              ts.isShorthandPropertyAssignment(parent) === false && ts.isPropertyAssignment(parent) && parent.name === node);
          if (!isCallee && !declares && !isName && !this.inType(node)) {
            platformUse(node, named, [], 'mention');
            return;
          }
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(this.source);
    return found;
  }

  recognisesKeys(node) {
    if (ts.isRegularExpressionLiteral(node) || ts.isStringLiteralLike(node)) return KEY_TEXT.test(node.text) || KEY_EXTENSION.test(node.text);
    // The tail of `${name}.key` is a path this code makes, so only key text counts there.
    if (ts.isTemplateHead(node) || ts.isTemplateMiddle(node) || ts.isTemplateTail(node)) return KEY_TEXT.test(node.text);
    return false;
  }

  /** `openssl` and the like started as a child process, or null. */
  commandOf(node) {
    const callee = unwrap(node.expression);
    const name = callee && (ts.isIdentifier(callee) ? callee.text : memberName(callee));
    if (!name || !/^(spawn|exec)/.test(name) || !node.arguments?.length) return null;
    const first = this.valueOf(node.arguments[0]);
    if (!first.known) return null;
    const args = node.arguments[1] ? unwrap(node.arguments[1]) : undefined;
    const words = args && ts.isArrayLiteralExpression(args) ? args.elements.map((element) => String(this.valueOf(element).value ?? '')) : [];
    const line = [String(first.value), ...words].join(' ');
    if (/^openssl( version)?$/.test(line)) return words[0] === 'version' ? null : commandUse(COMMANDS.find((c) => c[1] === 'openssl'));
    const command = COMMANDS.find(([pattern]) => pattern.test(line));
    return command ? commandUse(command) : null;
  }

  naclUse(add, node, callee) {
    const text = this.textOf(callee);
    const api = memberName(callee) === 'lowlevel' ? 'lowlevel' : text.replace(/^\(?[\w$]+[^.]*\)?\./, '');
    const row = own(NACL_CALLS, api);
    const [operation, algorithm, primitive, functions, parameters] = row ?? [NOT_CLASSIFIED, NOT_CLASSIFIED, 'unknown', ['unknown'], {}];
    const shown = api === 'randomBytes' ? { bytes: this.shown(this.valueOf(node.arguments[0])) } : parameters;
    add(node, { source: NACL, api, call: `nacl.${api}`, operation, algorithm, primitive, functions, parameters: { ...shown } });
  }

  /** A call that opens a TLS connection, or another place that sets one of its options. */
  transportUse(node, add) {
    const listed = (at, api, options) => {
      const set = PROTOCOL_OPTIONS.filter((name) => name in options);
      add(at, {
        source: 'platform tls module',
        api,
        call: api,
        operation: 'open or accept a TLS connection',
        primitive: 'other',
        functions: ['other'],
        algorithm: set.some((name) => name !== 'rejectUnauthorized') ? 'TLS' : 'TLS, version and suites left to Node.js',
        parameters: options,
        transport: true,
      });
    };
    if (ts.isCallExpression(node) || ts.isNewExpression(node)) {
      const api = this.transportCall(node);
      if (!api) return;
      const options = {};
      for (const arg of node.arguments ?? []) {
        if (ts.isObjectLiteralExpression(unwrap(arg))) Object.assign(options, this.optionsOf(arg, TRANSPORT_OPTIONS));
      }
      listed(node, api, options);
      return;
    }
    const name =
      ts.isPropertyAssignment(node) || ts.isShorthandPropertyAssignment(node)
        ? node.name.getText(this.source).replace(/^['"]|['"]$/g, '')
        : ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.EqualsToken
          ? memberName(unwrap(node.left))
          : null;
    if (name !== 'NODE_TLS_REJECT_UNAUTHORIZED' && !PROTOCOL_OPTIONS.includes(name)) return;
    const object = node.parent;
    const holder = object && ts.isObjectLiteralExpression(object) ? object.parent : null;
    if (holder && (ts.isCallExpression(holder) || ts.isNewExpression(holder)) && this.transportCall(holder)) return;
    const value = ts.isPropertyAssignment(node) ? node.initializer : ts.isBinaryExpression(node) ? node.right : node.name;
    listed(node, name, { [name]: this.shown(this.valueOf(value)) });
  }

  /** The crypto package a callee expression starts from, or undefined. */
  packageOf(callee) {
    let root = unwrap(callee);
    while (root && (ts.isPropertyAccessExpression(root) || ts.isElementAccessExpression(root) || ts.isCallExpression(root))) {
      root = unwrap(root.expression);
    }
    return root && ts.isIdentifier(root) ? this.packageBindings.get(root.text) : undefined;
  }

  packageUse(add, node, callee) {
    const text = this.textOf(callee);
    const algorithm = this.nobleAlgorithm(callee);
    add(node, {
      source: this.packageOf(callee),
      api: text,
      call: text,
      operation: NOT_CLASSIFIED,
      primitive: 'unknown',
      functions: ['unknown'],
      algorithm: algorithm ? algorithm.name : NOT_CLASSIFIED,
      parameters: {},
    });
  }

  inType(node) {
    for (let current = node.parent; current; current = current.parent) {
      if (ts.isTypeNode(current)) return true;
      if (ts.isStatement(current)) return false;
    }
    return false;
  }

  /** Whether a mention sits in the initializer that makes a name an alias. */
  declaringAlias(node, aliasDeclarations) {
    for (let current = node.parent; current; current = current.parent) {
      if (isFunctionLike(current)) return false;
      if (aliasDeclarations.has(current)) return true;
      if (ts.isVariableDeclaration(current)) return aliasDeclarations.has(current.name) || ts.isObjectBindingPattern(current.name);
      if (ts.isBinaryExpression(current) && current.operatorToken.kind === ts.SyntaxKind.EqualsToken && aliasDeclarations.has(unwrap(current.left))) return true;
      if (ts.isStatement(current)) return false;
    }
    return false;
  }

  /** The @noble/post-quantum algorithm object a receiver expression leads to. */
  nobleAlgorithm(receiver) {
    const read = (text) => {
      const match = NOBLE_ALGORITHM.exec(text);
      if (!match) return null;
      const kinds = { ml_dsa: ['ML-DSA', 'signature'], ml_kem: ['ML-KEM', 'kem'], slh_dsa: ['SLH-DSA', 'signature'] };
      const [label, primitive] = kinds[match[1]];
      return { object: match[0], name: `${label}-${match[2].replace(/_/g, '-').toUpperCase()}`, primitive };
    };
    const text = this.textOf(receiver);
    const direct = read(text);
    if (direct) return direct;
    let root = unwrap(receiver);
    while (root && (ts.isCallExpression(root) || ts.isPropertyAccessExpression(root))) root = unwrap(root.expression);
    if (!root || !ts.isIdentifier(root)) return null;
    let declared = null;
    const visit = (node) => {
      if (declared) return;
      if ((ts.isFunctionDeclaration(node) || ts.isVariableDeclaration(node)) && node.name && ts.isIdentifier(node.name) && node.name.text === root.text) {
        const body = ts.isFunctionDeclaration(node) ? node.body : node.initializer;
        if (body) declared = read(body.getText(this.source).replace(/\/\/.*$/gm, ''));
      }
      ts.forEachChild(node, visit);
    };
    visit(this.source);
    return declared;
  }
}

const DIGESTS = {
  sha1: ['SHA-1', 160], 'sha-1': ['SHA-1', 160], sha224: ['SHA-224', 224], sha256: ['SHA-256', 256],
  'sha-256': ['SHA-256', 256], sha384: ['SHA-384', 384], 'sha-384': ['SHA-384', 384], sha512: ['SHA-512', 512],
  'sha-512': ['SHA-512', 512], md5: ['MD5', 128], 'sha3-256': ['SHA3-256', 256], 'sha3-512': ['SHA3-512', 512],
};

function digestName(value) {
  const known = own(DIGESTS, String(value).toLowerCase());
  return known ? known[0] : String(value);
}

function digestParameters(value) {
  const known = own(DIGESTS, String(value).toLowerCase());
  return known ? { digestBits: known[1] } : {};
}

function cipherParameters(value) {
  const match = /^([a-z0-9]+?)-?(128|192|256)?-([a-z0-9]+)$/i.exec(String(value));
  if (!match) return { algorithm: String(value), parameters: {} };
  const parameters = {};
  if (match[2]) parameters.keyBits = Number(match[2]);
  parameters.mode = match[3].toUpperCase();
  return { algorithm: String(value).toUpperCase(), parameters };
}

function keyTypeName(value) {
  const names = { ed25519: 'Ed25519', ed448: 'Ed448', x25519: 'X25519', x448: 'X448', rsa: 'RSA', 'rsa-pss': 'RSA-PSS', ec: 'EC', dsa: 'DSA', dh: 'DH', hmac: 'HMAC', aes: 'AES' };
  return own(names, String(value).toLowerCase()) ?? String(value);
}

// ---------------------------------------------------------------------------
// The whole program
// ---------------------------------------------------------------------------

function resolveSpecifier(fromFile, spec, scans) {
  const base = path.posix.normalize(path.posix.join(path.posix.dirname(fromFile), spec));
  const stem = base.replace(/\.[cm]?js$/, '');
  for (const candidate of [base, `${stem}.ts`, `${stem}.mts`, `${stem}.mjs`, `${stem}.js`, `${base}/index.ts`]) {
    if (scans.has(candidate)) return scans.get(candidate);
  }
  return undefined;
}

const LISTING_ORDER = Object.values(LISTED);

/** The uses of the source under `root`, without the recorded facts, and the number of `fetch` calls. */
function read(root) {
  const scans = new Map();
  const uses = [];
  for (const file of listFiles(root)) {
    const text = fs.readFileSync(path.join(root, file), 'utf8');
    if (PARSED_FILE.test(file)) scans.set(file, new FileScan(file, text));
    else uses.push(...commandUses(file, text));
  }
  for (const [file, fileScan] of scans) {
    fileScan.resolveLocal = (spec) => resolveSpecifier(file, spec, scans);
  }
  for (let round = 0; round < 8; round++) {
    let changed = false;
    for (const fileScan of scans.values()) if (fileScan.bindRound()) changed = true;
    if (!changed) break;
  }
  let fetchCalls = 0;
  for (const [file, fileScan] of scans) {
    uses.push(...fileScan.uses());
    if (listingOf(file) === LISTED.program) fetchCalls += fileScan.fetchCalls;
  }
  for (const use of uses) use.listed = use.listed ?? listingOf(use.file);
  uses.sort(
    (a, b) =>
      LISTING_ORDER.indexOf(a.listed) - LISTING_ORDER.indexOf(b.listed) ||
      (a.file < b.file ? -1 : a.file > b.file ? 1 : a.line - b.line || a.column - b.column),
  );
  return { uses, fetchCalls };
}

export function scan(root = REPO_ROOT) {
  return read(root).uses;
}

const readJson = (file, fallback) => (fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, 'utf8')) : fallback);

/** The package a file belongs to: its directory and its name, or the repository's own tooling. */
function packageOfFile(root, file, names) {
  const match = /^packages\/([^/]+)\//.exec(file);
  if (!match) return { dir: '', name: TOOLING };
  const dir = `packages/${match[1]}`;
  if (!names.has(dir)) names.set(dir, readJson(path.join(root, dir, 'package.json'), {}).name ?? dir);
  return { dir, name: names.get(dir) };
}

const TOOLING = 'repository tooling';

/** The entry of package-lock.json that `name` resolves to from a directory: the nearest node_modules above it. */
function lockedEntry(lock, dir, name) {
  for (let at = dir; ; at = path.posix.dirname(at)) {
    const top = at === '' || at === '.';
    const key = `${top ? '' : `${at}/`}node_modules/${name}`;
    const entry = lock.packages?.[key];
    if (entry) return entry;
    if (top) return null;
  }
}

/** The library that provides a use, with its version, and what the pinned files of it offer. */
function providerOf(use, dir, lock, engines, libraries) {
  const unpinned = 'not verified: no lockfile pins it';
  if (use.source === 'platform crypto module' || use.source === 'platform tls module') {
    return { by: `Node.js ${engines ?? '(version not stated)'}, ${use.source}`, offers: unpinned };
  }
  if (use.source.startsWith('command ')) return { by: `${use.source}, version of the machine that runs it`, offers: unpinned };
  if (use.source === 'this file') return { by: 'this file', offers: 'does not apply' };
  const entry = lockedEntry(lock, dir, use.source);
  if (!entry) return { by: `${use.source}, version not in the lockfile`, offers: 'not verified' };
  if (entry.link) return { by: `${use.source}, in this repository`, offers: 'see the uses listed for that package' };
  return { by: `${use.source} ${entry.version}`, offers: libraries[`${use.source}@${entry.version}`]?.offers ?? 'not verified' };
}

const POST_QUANTUM = /\b(ML-DSA|ML-KEM|SLH-DSA)\b/;

export const FAMILIES = [
  'classical signature', 'post-quantum', 'hybrid', 'key agreement', 'symmetric', 'hash', 'key derivation', 'random',
  'comparison', 'transport', 'not named by the command',
];

function familyOf(use) {
  if (use.transport) return 'transport';
  if (use.operation === 'recognise key material') return 'none';
  if (/not named by the command/.test(use.algorithm)) return 'not named by the command';
  if (use.kind !== 'classical only') return use.kind;
  if (use.operation === 'random') return 'random';
  if (use.operation === 'compare') return 'comparison';
  if (use.operation === 'derive key') return 'key derivation';
  if (use.operation === 'hash') return 'hash';
  if (/X25519|X448|ECDH|^DH/.test(use.algorithm)) return 'key agreement';
  if (/Ed25519|Ed448|RSA|DSA|^EC$/.test(use.algorithm)) return 'classical signature';
  if (/^(mac|encrypt|decrypt)$/.test(use.operation)) return 'symmetric';
  return NOT_CLASSIFIED;
}

/** How long what a use protects must stay trusted, shortest first. */
export const SPANS = ['a request', 'a run', 'a session', 'until rewritten', 'a release', 'years'];

const BREAKS_OLD_RECORDS = 'Cannot be replaced without breaking old records';

/** The uses of the source under `root`, each with its recorded facts. */
export function inventory(root = REPO_ROOT) {
  const { uses, fetchCalls } = read(root);
  const facts = readJson(path.join(root, USES_PATH), {});
  const records = facts.uses ?? {};
  const libraries = facts.libraries ?? {};
  const lock = readJson(path.join(root, 'package-lock.json'), {});
  const engines = readJson(path.join(root, 'package.json'), {}).engines?.node;
  const names = new Map();
  const matched = new Set();
  for (const use of uses) {
    const owner = packageOfFile(root, use.file, names);
    use.package = owner.name;
    const provider = providerOf(use, owner.dir, lock, engines, libraries);
    use.providedBy = provider.by;
    use.libraryOffers = provider.offers;
    const key = `${use.symbol}/${use.api}`;
    use.key = key;
    if (use.listed !== LISTED.program) {
      if (use.algorithm === null) use.algorithm = 'set by the key';
      use.kind = use.listed === LISTED.detection ? 'none' : POST_QUANTUM.test(use.algorithm) ? 'post-quantum' : 'classical only';
      use.family = familyOf(use);
      use.protects = {
        [LISTED.detection]: 'nothing: a rule that finds key files and keys of other people',
        [LISTED.test]: 'nothing: values made for a test',
        [LISTED.vendored]: 'not read: a copy of code of other people',
      }[use.listed];
      use.namedIn = 'does not apply';
      use.replaceable = 'does not apply';
      use.trustedFor = 'does not apply';
      use.replacement = 'does not apply';
      continue;
    }
    const record = records[use.file]?.[key];
    if (record) matched.add(`${use.file} ${key}`);
    if (use.algorithm === null) {
      use.algorithm = record?.keyAlgorithm ? record.keyAlgorithm : 'set by the key';
      if (record?.keyAlgorithm) use.parameters = { ...use.parameters, algorithmFrom: 'the key; the call names none' };
    }
    use.protects = record?.protects ?? NOT_RECORDED;
    if (!record) {
      use.namedIn = NOT_RECORDED;
      use.replaceable = NOT_RECORDED;
    } else if (record.namedIn) {
      use.namedIn = `named in ${record.namedIn}`;
      use.replaceable = 'yes';
    } else if (record.unknown) {
      use.namedIn = record.unknown;
      use.replaceable = NOT_VERIFIED;
    } else if (use.operation === 'random') {
      use.namedIn = record.why ?? 'random bytes read the same whichever generator made them';
      use.replaceable = 'yes';
    } else if (use.operation === 'compare') {
      use.namedIn = 'a comparison produces no data';
      use.replaceable = 'yes';
    } else if (record.kept === false) {
      use.namedIn = record.why ?? 'nothing made here is read back after the process ends';
      use.replaceable = 'yes';
    } else {
      use.namedIn = record.why ?? 'the data does not name the algorithm';
      use.replaceable = 'no';
    }
    use.kind = record?.kind ?? (POST_QUANTUM.test(use.algorithm) ? 'post-quantum' : 'classical only');
    use.family = record?.family ?? familyOf(use);
    use.trustedFor = record?.trustedFor ?? NOT_RECORDED;
    use.replacement =
      record?.replacement ??
      (!record ? NOT_RECORDED : use.operation === 'random' ? 'Another generator can be called in its place at once.' : NOT_RECORDED);
  }
  const stale = [];
  for (const [file, byKey] of Object.entries(records)) {
    for (const key of Object.keys(byKey)) if (!matched.has(`${file} ${key}`)) stale.push(`${file} ${key}`);
  }
  const problems = [];
  for (const use of uses) {
    if (use.listed !== LISTED.program) continue;
    const at = `${use.file}:${use.line} ${use.key}`;
    if (use.protects === NOT_RECORDED) {
      problems.push(`${at}: no record`);
      continue;
    }
    if ([use.algorithm, use.operation, use.family].includes(NOT_CLASSIFIED)) problems.push(`${at}: not classified`);
    if (!SPANS.includes(use.trustedFor)) problems.push(`${at}: trustedFor is not one of ${SPANS.join(', ')}`);
    if (use.replacement === NOT_RECORDED) problems.push(`${at}: no replacement`);
    else if (use.replacement.startsWith(BREAKS_OLD_RECORDS) !== (use.replaceable === 'no')) {
      problems.push(`${at}: replacement says "${BREAKS_OLD_RECORDS}" exactly when the data does not name the algorithm`);
    }
  }
  const longest = (facts.longest ?? []).map((entry) => {
    const found = uses.filter((use) => use.listed === LISTED.program && use.file === entry.file && use.key === entry.use);
    if (found.length === 0) problems.push(`longest: ${entry.file} ${entry.use} matches no use`);
    const top = Math.max(...uses.map((use) => SPANS.indexOf(use.trustedFor)));
    if (found.some((use) => SPANS.indexOf(use.trustedFor) < top)) problems.push(`longest: ${entry.file} ${entry.use} is not of the longest span`);
    return { ...entry, found };
  });
  return { uses, stale, problems, longest, fetchCalls, lockedLibraries: lockedLibraries(lock, libraries) };
}

/** Every cryptographic library of the lockfile, called by this code or not. */
function lockedLibraries(lock, libraries) {
  const rows = new Map();
  for (const [at, entry] of Object.entries(lock.packages ?? {})) {
    const index = at.lastIndexOf('node_modules/');
    if (index < 0 || entry.link) continue;
    const name = at.slice(index + 'node_modules/'.length);
    if (!CRYPTO_PACKAGE.test(name)) continue;
    const id = `${name}@${entry.version}`;
    rows.set(id, { name, version: entry.version, offers: libraries[id]?.offers ?? 'not verified' });
  }
  return [...rows.values()].sort((a, b) => (`${a.name} ${a.version}` < `${b.name} ${b.version}` ? -1 : 1));
}

function parametersText(parameters) {
  return Object.entries(parameters)
    .map(([name, value]) => `${name}=${value}`)
    .join(', ');
}

/** The CycloneDX document for a list of uses and a package.json. */
export function buildCbom(uses, manifest) {
  const rootRef = `pkg:npm/${manifest.name}@${manifest.version}`;
  const components = uses.map((use) => {
    const algorithmProperties = {
      primitive: use.primitive,
      executionEnvironment: 'software-plain-ram',
      implementationPlatform: 'generic',
      cryptoFunctions: use.functions,
    };
    const size = use.parameters.keyBits ?? use.parameters.digestBits ?? use.parameters.parameterSet;
    if (size !== undefined) algorithmProperties.parameterSetIdentifier = String(size);
    const curve = use.parameters.curve ?? use.parameters.namedCurve;
    if (curve !== undefined) algorithmProperties.curve = String(curve);
    if (use.parameters.mode !== undefined) {
      const mode = String(use.parameters.mode).toLowerCase();
      algorithmProperties.mode = ['cbc', 'ecb', 'ccm', 'gcm', 'cfb', 'ofb', 'ctr'].includes(mode) ? mode : 'other';
      if (mode === 'gcm' || mode === 'ccm') algorithmProperties.primitive = 'ae';
    }
    const properties = [
      { name: 'opena2a:listed-as', value: use.listed },
      { name: 'opena2a:package', value: use.package },
      { name: 'opena2a:operation', value: use.operation },
      { name: 'opena2a:source', value: use.source },
      { name: 'opena2a:provided-by', value: use.providedBy },
      { name: 'opena2a:library-offers', value: use.libraryOffers },
      { name: 'opena2a:parameters', value: parametersText(use.parameters) },
      { name: 'opena2a:protects', value: use.protects },
      { name: 'opena2a:kind', value: use.kind },
      { name: 'opena2a:family', value: use.family },
      { name: 'opena2a:trusted-for', value: use.trustedFor },
      { name: 'opena2a:algorithm-named-in', value: use.namedIn },
      { name: 'opena2a:replaceable', value: use.replaceable },
      { name: 'opena2a:replacement', value: use.replacement },
    ];
    return {
      type: 'cryptographic-asset',
      'bom-ref': `crypto:${use.file}:${use.line}:${use.column}`,
      name: use.algorithm,
      cryptoProperties: use.transport
        ? { assetType: 'protocol', protocolProperties: { type: 'tls' } }
        : { assetType: 'algorithm', algorithmProperties },
      evidence: {
        occurrences: [
          { location: use.file, line: use.line, offset: use.column, symbol: use.symbol, additionalContext: use.call },
        ],
      },
      properties,
    };
  });
  return {
    $schema: `http://cyclonedx.org/schema/bom-${SPEC_VERSION}.schema.json`,
    bomFormat: 'CycloneDX',
    specVersion: SPEC_VERSION,
    version: 1,
    metadata: {
      component: { type: 'application', 'bom-ref': rootRef, name: manifest.name, version: manifest.version, purl: rootRef },
    },
    components,
    dependencies: [{ ref: rootRef, dependsOn: components.map((component) => component['bom-ref']) }],
  };
}

function cell(text) {
  return String(text).replace(/\\/g, '\\\\').replace(/\|/g, '\\|').replace(/</g, '&lt;').replace(/\s+/g, ' ');
}

const row = (...cells) => `| ${cells.map(cell).join(' | ')} |`;
const count = (list, test) => list.filter(test).length;

function algorithmText(use) {
  const parameters = parametersText(use.parameters);
  return `${use.algorithm}${parameters ? ` (${parameters})` : ''}; called as \`${use.call}\``;
}

/** The page for a reader, made from the same uses as the CycloneDX document. */
export function buildTable({ uses, longest, fetchCalls, lockedLibraries: locked }) {
  const listed = (kind) => uses.filter((use) => use.listed === kind);
  const own = listed(LISTED.program);
  const fixed = own.filter((use) => use.replaceable === 'no');
  const packages = [...new Set(own.map((use) => use.package))].sort((a, b) => (a === TOOLING) - (b === TOOLING) || (a < b ? -1 : 1));
  const setsProtocol = count(own, (use) => use.transport && PROTOCOL_OPTIONS.some((name) => name in use.parameters));
  const lines = [
    '# Cryptography inventory',
    '',
    '<!-- Generated by scripts/generate-cbom.mjs. Do not edit: run `node scripts/generate-cbom.mjs`. -->',
    '',
    'This page lists every place the code of this repository signs, verifies, encrypts, decrypts, hashes,',
    'derives a key, makes random bytes, reads a key, compares in constant time or opens a TLS connection',
    'itself. It is written by `node scripts/generate-cbom.mjs`, which reads the source and',
    '`package-lock.json`, and `npm run test:scripts` fails when the page or the list behind it is out of',
    'date. The same list, in CycloneDX form with cryptographic properties, is',
    '[`cbom.cdx.json`](../cbom.cdx.json) at the root of the repository.',
    '',
    'The page states what this code calls. It makes no statement about the strength of an algorithm or',
    'about any standard or regulation.',
    '',
    '## Summary',
    '',
    `${own.length} uses in code that runs. ${count(own, (use) => use.replaceable === 'yes')} replaceable, ${fixed.length} not, ` +
      `${count(own, (use) => use.replaceable === NOT_VERIFIED)} not verified. ` +
      `Listed apart: ${listed(LISTED.detection).length} detection rules, ${listed(LISTED.test).length} uses in tests, ` +
      `${listed(LISTED.vendored).length} in vendored code.`,
    '',
    row('Family', 'Uses', 'Hard-coded, with no way out'),
    '| --- | --- | --- |',
    ...FAMILIES.map((family) => row(family, count(own, (use) => use.family === family), count(fixed, (use) => use.family === family))),
    row('all', own.length, fixed.length),
    '',
    '"Hard-coded, with no way out" counts the uses whose stored or sent data depends on one algorithm and',
    'does not name it: replacing the algorithm breaks the old records.',
    '',
    row('Package', 'Uses', 'Hard-coded, with no way out'),
    '| --- | --- | --- |',
    ...packages.map((name) => row(name, count(own, (use) => use.package === name), count(fixed, (use) => use.package === name))),
    '',
    row('Must stay trusted for', 'Uses'),
    '| --- | --- |',
    ...[...SPANS].reverse().map((span) => row(span, count(own, (use) => use.trustedFor === span))),
    '',
    'The three uses that protect something for the longest, chosen by hand among those marked `years`:',
    '',
    ...longest.map(
      ({ why, found }, index) => `${index + 1}. ${found.map((use) => `\`${use.file}:${use.line}\``).join(', ')} (${found[0]?.algorithm}): ${why}`,
    ),
    '',
    `Transport: ${count(own, (use) => use.transport)} calls open a TLS connection themselves, and ${setsProtocol === 0 ? 'none' : setsProtocol} of them sets a protocol`,
    `version, a cipher suite or the certificate check. ${fetchCalls} further calls of \`fetch\` name no protocol or suite;`,
    'Node.js chooses both. They are counted here and have no row.',
    '',
    '## Cryptographic libraries in the lockfile',
    '',
    'What each one offers is read from the files of the locked version. Node.js itself is in no lockfile,',
    'so what its crypto module offers is not verified here.',
    '',
    row('Library', 'Calls in this code', 'Post-quantum or hybrid functions'),
    '| --- | --- | --- |',
    ...locked.map((library) =>
      row(`${library.name} ${library.version}`, count(own, (use) => use.providedBy === `${library.name} ${library.version}`), library.offers),
    ),
    '',
    '## How to read the tables',
    '',
    '- **Where**: the file and line of the call, and the function or workflow step it sits in.',
    '- **Operation** and **Algorithm and parameters**: read from the call. A value in backticks is an',
    '  expression the code computes at run time. `algorithmFrom=the key` means the call names no',
    '  algorithm and the key decides it.',
    '- **Protects**: what the result is used for.',
    '- **Kind**: `classical only`, `post-quantum`, or `hybrid` when a classical and a post-quantum',
    '  algorithm are required together over the same data.',
    '- **Replaceable**: `yes` when the data the call produces names the algorithm, so a reader of old',
    '  data can tell which algorithm made it, or when nothing the call makes is read back later.',
    '  `no` when stored or sent data depends on the algorithm and does not name it. A format version',
    '  that no code reads does not count as a name. `not verified` when the format is not in this',
    '  repository. The reason is in the same cell.',
    '- **Provided by**: the library, with the version `package-lock.json` resolves for that package.',
    '- **Trusted for**: how long what is protected must stay trusted. `until rewritten` is a file or',
    '  value that lasts until a later command writes it again.',
    '- **How it would be replaced**: one sentence.',
    '',
    'Protects, Trusted for, Replaceable and the last column are recorded by hand in',
    '`scripts/crypto-uses.json`, one record for each function that holds a call, because they are facts',
    'about the data and not about the call. A call with no record shows `not recorded`, and',
    '`npm run test:scripts` fails on it.',
    '',
    `## The ${own.length} uses`,
    '',
  ];
  for (const name of packages) {
    lines.push(
      `### ${name}`,
      '',
      '| Where | Operation | Algorithm and parameters | Protects | Kind | Replaceable | Provided by | Trusted for | How it would be replaced |',
      '| --- | --- | --- | --- | --- | --- | --- | --- | --- |',
    );
    for (const use of own.filter((candidate) => candidate.package === name)) {
      lines.push(
        row(
          `\`${use.file}:${use.line}\` in \`${use.symbol}\``,
          use.operation,
          algorithmText(use),
          use.protects,
          use.kind,
          use.replaceable === NOT_RECORDED ? NOT_RECORDED : `${use.replaceable}: ${use.namedIn}`,
          use.providedBy,
          use.trustedFor,
          use.replacement,
        ),
      );
    }
    lines.push('');
  }
  lines.push(
    '## Listed apart',
    '',
    'These protect nothing of this program, so they carry no record. Text in a test that only looks like',
    'a key is not a use and is not listed.',
    '',
  );
  const apart = [
    [LISTED.detection, 'Detection rules about the keys of other people'],
    [LISTED.test, 'Tests and their fixtures'],
    [LISTED.vendored, 'Vendored code'],
  ];
  for (const [kind, title] of apart) {
    const rows = listed(kind);
    lines.push(`### ${title}: ${rows.length}`, '');
    if (rows.length === 0) {
      lines.push('None found.', '');
      continue;
    }
    lines.push('| Where | Operation | Algorithm and parameters | Provided by |', '| --- | --- | --- | --- |');
    for (const use of rows) lines.push(row(`\`${use.file}:${use.line}\``, use.operation, algorithmText(use), use.providedBy));
    lines.push('');
  }
  return lines.join('\n');
}

/** The bytes of both files for the source under `root`. */
export function generate(root = REPO_ROOT) {
  const result = inventory(root);
  const manifest = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
  return {
    ...result,
    files: {
      [CBOM_PATH]: `${JSON.stringify(buildCbom(result.uses, manifest), null, 2)}\n`,
      [TABLE_PATH]: buildTable(result),
    },
  };
}

/** What of the committed files disagrees with the source, one line each. */
function differences(root, uses, files) {
  const lines = [];
  for (const [name, expected] of Object.entries(files)) {
    const target = path.join(root, name);
    const committed = fs.existsSync(target) ? fs.readFileSync(target, 'utf8') : null;
    if (committed !== expected) lines.push(`${name} is ${committed === null ? 'missing' : 'out of date'}.`);
  }
  if (lines.length === 0) return lines;
  const listed = new Set();
  try {
    for (const component of JSON.parse(fs.readFileSync(path.join(root, CBOM_PATH), 'utf8')).components) {
      for (const { location, line, offset } of component.evidence.occurrences) listed.add(`${location}:${line}:${offset}`);
    }
  } catch {
    // A missing or unreadable file lists nothing; every use is then reported.
  }
  const current = new Set(uses.map((use) => `${use.file}:${use.line}:${use.column}`));
  for (const use of uses) {
    if (!listed.has(`${use.file}:${use.line}:${use.column}`)) {
      lines.push(`  not in the inventory: ${use.file}:${use.line} ${use.operation}, ${use.algorithm} (${use.call})`);
    }
  }
  for (const at of listed) if (!current.has(at)) lines.push(`  no longer in the source: ${at}`);
  return lines;
}

function main(argv) {
  const rootFlag = argv.indexOf('--root');
  const root = rootFlag >= 0 ? path.resolve(argv[rootFlag + 1] ?? '') : REPO_ROOT;
  const { uses, stale, problems, files } = generate(root);
  if (argv.includes('--json')) {
    process.stdout.write(`${JSON.stringify(uses, null, 2)}\n`);
    return 0;
  }
  const facts = [];
  if (stale.length > 0) {
    facts.push(
      `${USES_PATH} holds records that match no cryptographic use in the source:`,
      ...stale.map((entry) => `  ${entry}`),
      'Remove each, or rename it to the function that now holds the call.',
    );
  }
  if (problems.length > 0) facts.push(`${USES_PATH} is incomplete:`, ...problems.map((entry) => `  ${entry}`));
  if (argv.includes('--check')) {
    const changed = differences(root, uses, files);
    if (changed.length > 0) changed.push(`Run: ${REGENERATE_COMMAND}`);
    const report = [...changed, ...facts];
    if (report.length > 0) process.stderr.write(`${report.join('\n')}\n`);
    return report.length > 0 ? 1 : 0;
  }
  for (const [name, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(root, name)), { recursive: true });
    fs.writeFileSync(path.join(root, name), content);
  }
  process.stdout.write(`Wrote ${CBOM_PATH} and ${TABLE_PATH}: ${uses.length} cryptographic uses.\n`);
  if (facts.length > 0) process.stdout.write(`${facts.join('\n')}\n`);
  return 0;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = main(process.argv.slice(2));
}
