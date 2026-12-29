import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import * as fs from 'fs';
import * as path from 'path';
import * as os from 'os';
import { createIdentity, loadIdentity, getOrCreateIdentity, getSecretKey, getPublicKey, hasIdentity, setAgentType } from './identity';
import { readAuditLog } from './audit';

describe('identity', () => {
  let tmpDir: string;

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aim-core-test-'));
  });

  afterEach(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  // AIP section 9.1: the audit log of an identity starts with an identity_created event that
  // has the keys `type`, `agentId` and `timestamp`.
  describe('identity_created audit event', () => {
    const rawLines = (): Array<Record<string, unknown>> =>
      fs
        .readFileSync(path.join(tmpDir, 'audit.jsonl'), 'utf-8')
        .split('\n')
        .filter(Boolean)
        .map((line) => JSON.parse(line) as Record<string, unknown>);

    it('createIdentity appends one identity_created event for the new agent ID', () => {
      const before = Date.now();
      const identity = createIdentity(tmpDir, 'test-agent');

      const lines = rawLines();
      expect(lines).toHaveLength(1);
      expect(lines[0].type).toBe('identity_created');
      expect(lines[0].agentId).toBe(identity.agentId);
      expect(typeof lines[0].timestamp).toBe('string');
      expect(new Date(lines[0].timestamp as string).getTime()).toBeGreaterThanOrEqual(before - 1000);
    });

    it('the event also has the keys every other event in the log has', () => {
      const identity = createIdentity(tmpDir, 'test-agent');

      expect(readAuditLog(tmpDir)).toEqual([
        {
          timestamp: expect.any(String),
          type: 'identity_created',
          agentId: identity.agentId,
          plugin: 'aim-core',
          action: 'identity_created',
          target: identity.agentId,
          result: 'allowed',
          // The chain fields every line of the log carries: the first line, signed with the new key
          seq: 1,
          prevHash: '0'.repeat(64),
          sig: expect.any(String),
        },
      ]);
    });

    it('the event holds no key material', () => {
      const identity = createIdentity(tmpDir, 'test-agent');

      const log = fs.readFileSync(path.join(tmpDir, 'audit.jsonl'), 'utf-8');
      expect(log).not.toContain(identity.secretKey);
      expect(log).not.toContain(identity.publicKey);
    });

    it('the log is owner-only, like the identity file beside it', () => {
      createIdentity(tmpDir, 'test-agent');

      if (process.platform !== 'win32') {
        expect(fs.statSync(path.join(tmpDir, 'audit.jsonl')).mode & 0o777).toBe(0o600);
      }
    });

    it('getOrCreateIdentity logs the creation once, and nothing when it loads the stored identity', () => {
      const first = getOrCreateIdentity(tmpDir, 'test-agent');
      getOrCreateIdentity(tmpDir, 'test-agent');
      getOrCreateIdentity(tmpDir, 'another-name');

      const lines = rawLines();
      expect(lines.map((line) => line.type)).toEqual(['identity_created']);
      expect(lines[0].agentId).toBe(first.agentId);
    });

    it('an identity that replaces the stored one gets an event of its own, after the first', () => {
      const first = createIdentity(tmpDir, 'test-agent');
      const second = createIdentity(tmpDir, 'test-agent');

      expect(rawLines().map((line) => [line.type, line.agentId])).toEqual([
        ['identity_created', first.agentId],
        ['identity_created', second.agentId],
      ]);
    });

    it('reading an identity writes no event: hasIdentity and loadIdentity leave no log behind', () => {
      expect(hasIdentity(tmpDir)).toBe(false);
      expect(loadIdentity(tmpDir)).toBeNull();
      expect(fs.existsSync(path.join(tmpDir, 'audit.jsonl'))).toBe(false);
    });

    it('a log that cannot be written does not stop the identity from being created', () => {
      // A directory where the log file belongs: every append to it fails.
      fs.mkdirSync(path.join(tmpDir, 'audit.jsonl'));

      const identity = createIdentity(tmpDir, 'test-agent');

      expect(loadIdentity(tmpDir)?.agentId).toBe(identity.agentId);
      expect(getSecretKey(tmpDir)).toHaveLength(64);
    });
  });

  describe('hasIdentity', () => {
    it('is false for an empty dataDir and leaves it empty', () => {
      expect(hasIdentity(tmpDir)).toBe(false);
      expect(fs.readdirSync(tmpDir)).toEqual([]);
    });

    it('is false for a missing dataDir and does not create it', () => {
      const missing = path.join(tmpDir, 'missing');
      expect(hasIdentity(missing)).toBe(false);
      expect(fs.existsSync(missing)).toBe(false);
    });

    it('is true once an identity exists', () => {
      createIdentity(tmpDir, 'test-agent');
      expect(hasIdentity(tmpDir)).toBe(true);
    });

    it('is false for an unreadable identity file, which getOrCreateIdentity would replace', () => {
      fs.writeFileSync(path.join(tmpDir, 'identity.json'), '{not json');
      expect(hasIdentity(tmpDir)).toBe(false);
    });
  });

  describe('createIdentity', () => {
    it('generates a valid Ed25519 identity', () => {
      const id = createIdentity(tmpDir, 'test-agent');

      expect(id.agentId).toMatch(/^aim_/);
      expect(id.agentName).toBe('test-agent');
      expect(id.publicKey).toBeTruthy();
      expect(id.secretKey).toBeTruthy();
      expect(id.createdAt).toBeTruthy();

      // Public key should be 32 bytes (base64)
      const pubKeyBytes = Buffer.from(id.publicKey, 'base64');
      expect(pubKeyBytes.length).toBe(32);

      // Secret key should be 64 bytes (base64)
      const secKeyBytes = Buffer.from(id.secretKey, 'base64');
      expect(secKeyBytes.length).toBe(64);
    });

    it('writes identity.json to disk', () => {
      createIdentity(tmpDir, 'test-agent');
      const filePath = path.join(tmpDir, 'identity.json');
      expect(fs.existsSync(filePath)).toBe(true);

      const raw = JSON.parse(fs.readFileSync(filePath, 'utf-8'));
      expect(raw.agentName).toBe('test-agent');
      expect(raw.agentId).toMatch(/^aim_/);
    });

    it('creates the directory if it does not exist', () => {
      const nested = path.join(tmpDir, 'deep', 'nested');
      createIdentity(nested, 'test-agent');
      expect(fs.existsSync(path.join(nested, 'identity.json'))).toBe(true);
    });
  });

  describe('loadIdentity', () => {
    it('returns null when no identity exists', () => {
      expect(loadIdentity(tmpDir)).toBeNull();
    });

    it('loads a previously created identity', () => {
      const created = createIdentity(tmpDir, 'test-agent');
      const loaded = loadIdentity(tmpDir);

      expect(loaded).not.toBeNull();
      expect(loaded!.agentId).toBe(created.agentId);
      expect(loaded!.publicKey).toBe(created.publicKey);
      expect(loaded!.secretKey).toBe(created.secretKey);
    });
  });

  describe('getOrCreateIdentity', () => {
    it('creates identity on first call', () => {
      const id = getOrCreateIdentity(tmpDir, 'test-agent');
      expect(id.agentId).toMatch(/^aim_/);
      expect(id.agentName).toBe('test-agent');
      // Should not include secretKey
      expect((id as unknown as Record<string, unknown>).secretKey).toBeUndefined();
    });

    it('returns same identity on subsequent calls', () => {
      const first = getOrCreateIdentity(tmpDir, 'test-agent');
      const second = getOrCreateIdentity(tmpDir, 'test-agent');
      expect(first.agentId).toBe(second.agentId);
      expect(first.publicKey).toBe(second.publicKey);
    });
  });

  describe('agent type', () => {
    const identityPath = () => path.join(tmpDir, 'identity.json');
    const onDisk = () => JSON.parse(fs.readFileSync(identityPath(), 'utf-8')) as Record<string, unknown>;

    it('createIdentity stores the type in identity.json, and every read returns it', () => {
      const created = createIdentity(tmpDir, 'test-agent', 'custom');

      expect(created.agentType).toBe('custom');
      expect(onDisk().agentType).toBe('custom');
      expect(loadIdentity(tmpDir)?.agentType).toBe('custom');
      expect(getOrCreateIdentity(tmpDir, 'test-agent').agentType).toBe('custom');
    });

    it('an identity created without a type has no agentType key', () => {
      createIdentity(tmpDir, 'test-agent');

      expect(onDisk()).not.toHaveProperty('agentType');
      expect(getOrCreateIdentity(tmpDir, 'test-agent')).not.toHaveProperty('agentType');
    });

    it('getOrCreateIdentity stores the type only when it creates the identity', () => {
      expect(getOrCreateIdentity(tmpDir, 'test-agent', 'claude').agentType).toBe('claude');
      expect(getOrCreateIdentity(tmpDir, 'test-agent', 'custom').agentType).toBe('claude');
      expect(onDisk().agentType).toBe('claude');
    });

    it('setAgentType changes the type and no other field, returns no secret key and logs nothing', () => {
      createIdentity(tmpDir, 'test-agent');
      // A field this version does not know is kept too
      fs.writeFileSync(identityPath(), JSON.stringify({ ...onDisk(), later: 1 }), { mode: 0o600 });
      const before = onDisk();

      const updated = setAgentType(tmpDir, 'langchain');

      expect(updated.agentType).toBe('langchain');
      expect(updated).not.toHaveProperty('secretKey');
      expect(onDisk()).toEqual({ ...before, agentType: 'langchain' });
      expect(readAuditLog(tmpDir)).toHaveLength(1);
      expect(fs.readdirSync(tmpDir).filter((name) => name.includes('.tmp.'))).toEqual([]);
      if (process.platform !== 'win32') {
        expect(fs.statSync(identityPath()).mode & 0o777).toBe(0o600);
      }
    });

    it('setAgentType throws without an identity and creates none', () => {
      expect(() => setAgentType(tmpDir, 'custom')).toThrow('No identity found');
      expect(fs.readdirSync(tmpDir)).toEqual([]);
    });

    it('setAgentType throws on an identity file it cannot read and leaves it as it is', () => {
      fs.writeFileSync(identityPath(), '{not json');
      expect(() => setAgentType(tmpDir, 'custom')).toThrow('does not hold an agent key');
      expect(fs.readFileSync(identityPath(), 'utf-8')).toBe('{not json');
    });
  });

  describe('getSecretKey / getPublicKey', () => {
    it('returns null when no identity exists', () => {
      expect(getSecretKey(tmpDir)).toBeNull();
      expect(getPublicKey(tmpDir)).toBeNull();
    });

    it('returns keys after identity creation', () => {
      createIdentity(tmpDir, 'test-agent');

      const sk = getSecretKey(tmpDir);
      expect(sk).not.toBeNull();
      expect(sk!.length).toBe(64);

      const pk = getPublicKey(tmpDir);
      expect(pk).not.toBeNull();
      expect(pk!.length).toBe(32);
    });
  });
});

it('round-trips an identity through the real fs at 0o600 under umask 022', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aim-core-test-ac3-'));
  const previousUmask = process.umask(0o022);
  try {
    const created = createIdentity(dir, 'test-agent');
    const loaded = loadIdentity(dir);

    expect(loaded).not.toBeNull();
    expect(loaded!.agentId).toBe(created.agentId);
    expect(loaded!.publicKey).toBe(created.publicKey);
    expect(loaded!.secretKey).toBe(created.secretKey);
    expect(loaded!.agentName).toBe(created.agentName);
    expect(loaded!.createdAt).toBe(created.createdAt);
    expect(fs.statSync(path.join(dir, 'identity.json')).mode & 0o777).toBe(0o600);
  } finally {
    process.umask(previousUmask);
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
