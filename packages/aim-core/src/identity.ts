import * as nacl from 'tweetnacl';
import * as fs from 'fs';
import * as path from 'path';
import { logEvent } from './audit';
import type { AIMIdentity, StoredIdentity } from './types';

const IDENTITY_FILE = 'identity.json';

/** Derive a short agent ID from an Ed25519 public key */
function deriveAgentId(publicKey: Uint8Array): string {
  // Use first 12 bytes of public key, base64url-encoded, prefixed with "aim_"
  const idBytes = publicKey.slice(0, 12);
  const b64 = Buffer.from(idBytes)
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');
  return `aim_${b64}`;
}

/** Generate a new Ed25519 keypair and store it */
export function createIdentity(dataDir: string, agentName: string): StoredIdentity {
  const keypair = nacl.sign.keyPair();

  const identity: StoredIdentity = {
    agentId: deriveAgentId(keypair.publicKey),
    publicKey: Buffer.from(keypair.publicKey).toString('base64'),
    secretKey: Buffer.from(keypair.secretKey).toString('base64'),
    agentName,
    createdAt: new Date().toISOString(),
  };

  // The same directory holds the audit log; whichever write creates it makes it owner-only.
  fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  const identityPath = path.join(dataDir, IDENTITY_FILE);
  const tmpPath = identityPath + '.tmp.' + process.pid;
  // The file holds the secret key, so it is created owner-only (0o600) by the call that
  // creates it: an exclusive create (O_CREAT|O_EXCL) with an explicit mode, not a write
  // followed by a chmod, so there is no window in which a umask-derived mode exposes the key.
  // The umask can only clear bits from 0o600, never add them. Because the create is
  // exclusive, the key is never written through a file or symlink someone else put at the
  // temp path: that fails with EEXIST instead. A stale temp file from an earlier interrupted
  // run is removed first so that a normal retry succeeds.
  fs.rmSync(tmpPath, { force: true });
  fs.writeFileSync(tmpPath, JSON.stringify(identity, null, 2), {
    encoding: 'utf-8',
    mode: 0o600,
    flag: 'wx',
  });
  fs.renameSync(tmpPath, identityPath);

  recordIdentityCreated(dataDir, identity.agentId);

  return identity;
}

/**
 * Append the `identity_created` event of AIP section 9.1 to the audit log in dataDir, so the
 * log of an identity starts with its creation. The event carries the `type` and `agentId` keys
 * of that section beside the keys every other event in this log has, with the agent ID as its
 * target. It holds no key material.
 *
 * The identity is already on disk when this runs. A log that cannot be written (a read-only
 * directory, a full disk) does not undo that or make the new identity unusable, so the failure
 * is not thrown: the caller gets the identity it asked for, and the next event is tried afresh.
 */
function recordIdentityCreated(dataDir: string, agentId: string): void {
  try {
    logEvent(dataDir, {
      type: 'identity_created',
      agentId,
      plugin: 'aim-core',
      action: 'identity_created',
      target: agentId,
      result: 'allowed',
    });
  } catch {
    // see above: the identity stands without its first log line
  }
}

/** Load an existing identity from disk */
export function loadIdentity(dataDir: string): StoredIdentity | null {
  const filePath = path.join(dataDir, IDENTITY_FILE);
  if (!fs.existsSync(filePath)) {
    return null;
  }

  try {
    const raw = fs.readFileSync(filePath, 'utf-8');
    return JSON.parse(raw) as StoredIdentity;
  } catch {
    return null;
  }
}

/**
 * Load the identity for a check that must not take a key it could not read for no key at all.
 * Returns null only when dataDir holds no identity file. A file that is there and cannot be
 * read, or that does not hold a public key, throws; the error of a failed read keeps its `code`.
 */
export function readIdentity(dataDir: string): StoredIdentity | null {
  const filePath = path.join(dataDir, IDENTITY_FILE);
  let raw: string;
  try {
    raw = fs.readFileSync(filePath, 'utf-8');
  } catch (err) {
    const cause = err as NodeJS.ErrnoException;
    if (cause.code === 'ENOENT') return null;
    const error: NodeJS.ErrnoException = new Error(`${IDENTITY_FILE} in ${dataDir} cannot be read: ${cause.message}`);
    if (cause.code) error.code = cause.code;
    throw error;
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    parsed = null;
  }
  if (typeof parsed !== 'object' || parsed === null || typeof (parsed as { publicKey?: unknown }).publicKey !== 'string') {
    throw new Error(`${IDENTITY_FILE} in ${dataDir} does not hold an agent key`);
  }
  return parsed as StoredIdentity;
}

/**
 * Whether dataDir holds a readable identity. Never creates one: unlike
 * getOrCreateIdentity, asking has no side effect on disk. A missing or
 * unreadable identity file both answer false, the same two cases in which
 * getOrCreateIdentity would create a new identity.
 */
export function hasIdentity(dataDir: string): boolean {
  return loadIdentity(dataDir) !== null;
}

/** Get or create the agent's identity. Returns the public-facing identity (no secret key). */
export function getOrCreateIdentity(dataDir: string, agentName: string): AIMIdentity {
  let stored = loadIdentity(dataDir);
  if (!stored) {
    stored = createIdentity(dataDir, agentName);
  }

  // Return public identity only (strip secret key)
  return {
    agentId: stored.agentId,
    publicKey: stored.publicKey,
    agentName: stored.agentName,
    createdAt: stored.createdAt,
  };
}

/** Get the Ed25519 secret key as Uint8Array (for signing operations) */
export function getSecretKey(dataDir: string): Uint8Array | null {
  const stored = loadIdentity(dataDir);
  if (!stored) return null;
  return Buffer.from(stored.secretKey, 'base64');
}

/** Get the Ed25519 public key as Uint8Array (for verification) */
export function getPublicKey(dataDir: string): Uint8Array | null {
  const stored = loadIdentity(dataDir);
  if (!stored) return null;
  return Buffer.from(stored.publicKey, 'base64');
}
