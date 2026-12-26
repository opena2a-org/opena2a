import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import * as fs from 'fs';
import * as path from 'path';
import * as os from 'os';
import { calculateTrust } from './trust';
import { createIdentity } from './identity';
import { savePolicy } from './policy';
import { logEvent } from './audit';

describe('trust', () => {
  let tmpDir: string;

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aim-core-trust-'));
  });

  afterEach(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('returns 0 trust for empty dataDir', () => {
    const score = calculateTrust(tmpDir, false);
    expect(score.overall).toBe(0);
    expect(score.factors.identity).toBe(0);
    expect(score.factors.capabilities).toBe(0);
    expect(score.factors.auditLog).toBe(0);
    expect(score.calculatedAt).toBeTruthy();
  });

  it('scores identity factor when identity exists', () => {
    const score = calculateTrust(tmpDir, true);
    expect(score.factors.identity).toBe(1.0);
    expect(score.overall).toBe(0.2); // identity weight = 0.20
  });

  it('scores capabilities factor when policy exists', () => {
    savePolicy(tmpDir, { version: '1', defaultAction: 'deny', rules: [] });
    const score = calculateTrust(tmpDir, false);
    expect(score.factors.capabilities).toBe(1.0);
    expect(score.overall).toBe(0.15); // capabilities weight = 0.15
  });

  it('scores auditLog factor when audit log exists', () => {
    logEvent(tmpDir, { plugin: 'test', action: 'act', target: 't', result: 'allowed' });
    const score = calculateTrust(tmpDir, false);
    expect(score.factors.auditLog).toBe(1.0);
    expect(score.overall).toBe(0.1); // auditLog weight = 0.10
  });

  // createIdentity appends an identity_created event by itself. It says an identity exists,
  // which the identity factor already scores, so it is not what the audit-log factor counts.
  it('does not score auditLog for a log that holds only identity_created events', () => {
    createIdentity(tmpDir, 'new-agent');
    createIdentity(tmpDir, 'new-agent');
    expect(fs.readFileSync(path.join(tmpDir, 'audit.jsonl'), 'utf-8').trim().split('\n')).toHaveLength(2);

    const score = calculateTrust(tmpDir, true);
    expect(score.factors.auditLog).toBe(0);
    expect(score.overall).toBe(0.2); // identity alone, as before the event was written
  });

  it('scores auditLog once the agent logs an event after its identity_created event', () => {
    createIdentity(tmpDir, 'new-agent');
    logEvent(tmpDir, { plugin: 'test', action: 'db:read', target: 'customers', result: 'allowed' });

    const score = calculateTrust(tmpDir, true);
    expect(score.factors.auditLog).toBe(1.0);
    expect(score.overall).toBe(0.3);
  });

  it('scores auditLog for an event far into a log that starts with identity_created events', () => {
    // More creation events than one read of the log holds, then one event of the agent's own.
    const created = JSON.stringify({ timestamp: new Date().toISOString(), type: 'identity_created', agentId: 'aim_x' });
    fs.writeFileSync(path.join(tmpDir, 'audit.jsonl'), `${created}\n`.repeat(2000));
    expect(calculateTrust(tmpDir, true).factors.auditLog).toBe(0);

    logEvent(tmpDir, { plugin: 'test', action: 'act', target: 'é'.repeat(100), result: 'denied' });
    expect(calculateTrust(tmpDir, true).factors.auditLog).toBe(1.0);
  });

  it('scores auditLog for a log line that is not JSON, as it did before', () => {
    fs.writeFileSync(path.join(tmpDir, 'audit.jsonl'), 'not json');
    expect(calculateTrust(tmpDir, false).factors.auditLog).toBe(1.0);
  });

  it('scores plugin hints', () => {
    const score = calculateTrust(tmpDir, false, {
      secretsManaged: true,
      configSigned: true,
      skillsVerified: true,
      networkControlled: true,
      heartbeatMonitored: true,
    });

    expect(score.factors.secretsManaged).toBe(1.0);
    expect(score.factors.configSigned).toBe(1.0);
    expect(score.factors.skillsVerified).toBe(1.0);
    expect(score.factors.networkControlled).toBe(1.0);
    expect(score.factors.heartbeatMonitored).toBe(1.0);
    // Sum of plugin hint weights: 0.15 + 0.10 + 0.10 + 0.10 + 0.10 = 0.55
    expect(score.overall).toBe(0.55);
  });

  it('returns 1.0 when everything is active', () => {
    createIdentity(tmpDir, 'full-agent');
    savePolicy(tmpDir, { version: '1', defaultAction: 'deny', rules: [] });
    logEvent(tmpDir, { plugin: 'test', action: 'act', target: 't', result: 'allowed' });

    const score = calculateTrust(tmpDir, true, {
      secretsManaged: true,
      configSigned: true,
      skillsVerified: true,
      networkControlled: true,
      heartbeatMonitored: true,
    });

    expect(score.overall).toBe(1.0);
  });
});
