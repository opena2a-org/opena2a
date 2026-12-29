# @opena2a/aim-core

[![npm version](https://img.shields.io/npm/v/@opena2a/aim-core.svg)](https://www.npmjs.com/package/@opena2a/aim-core)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)

Lightweight agent identity library. Ed25519 identity, local audit log, capability policy, and trust scoring. No server required.

Part of the [HackMyAgent](https://github.com/opena2a-org/hackmyagent) security toolkit.

## Install

```bash
npm install @opena2a/aim-core
```

## Quick Start

```typescript
import { AIMCore } from '@opena2a/aim-core';

// Identity, audit log and policy are stored in dataDir (default: ~/.opena2a/aim-core)
const aim = new AIMCore({ agentName: 'my-agent' });

// Ed25519 identity (generated and persisted on the first call)
const identity = aim.getOrCreateIdentity();
console.log(identity.publicKey); // base64-encoded Ed25519 public key

// Sign, then verify against the public key (base64 string or Uint8Array)
const message = Buffer.from('hello');
const signature = aim.sign(message);
console.log(aim.verify(message, signature, identity.publicKey)); // => true

// Audit logging
aim.logEvent({
  plugin: 'my-agent',
  action: 'tool_call',
  target: 'read_file',
  result: 'allowed',
  metadata: { path: '/etc/config' },
});
const events = aim.readAuditLog({ limit: 10 }); // the 10 most recent events

// Capability policy: rules are checked in order and the first match wins;
// a capability that matches no rule gets defaultAction
aim.savePolicy({
  version: '1',
  defaultAction: 'deny',
  rules: [
    { capability: 'db:read', action: 'allow' },
    { capability: 'net:*', action: 'deny' },
  ],
});
console.log(aim.checkCapability('db:read'));   // => true
console.log(aim.checkCapability('net:fetch')); // => false
console.log(aim.checkCapability('db:write'));  // => false

// Trust scoring: a 0-100 score from eight weighted factors, each 0 or 1,
// plus up to 5 bonus points from five extended hints (capped at 100)
const trust = aim.calculateTrust();
console.log(trust.score); // => 45
console.log(trust.grade); // => 'moderate'
console.log(trust.factors);
// => { identity: 1, capabilities: 1, auditLog: 1, secretsManaged: 0,
//      configSigned: 0, skillsVerified: 0, networkControlled: 0, heartbeatMonitored: 0 }
```

The identity, the policy file and the audit log give the 45 above. The audit log counts once it holds an event of your own: the `identity_created` event that creating an identity appends does not raise the score. The other five factors are reported by your code through `setTrustHints()`: `aim.setTrustHints({ secretsManaged: true })` adds 15 points to the next `calculateTrust()`, and `configSigned`, `skillsVerified`, `networkControlled` and `heartbeatMonitored` add 10 each.

Five extended hints add a bonus on top of the eight factors: `sessionsProtected`, `promptsGuarded`, `daemonHardened`, `dlpEnabled` and `runtimeProtected`. Each one adds 1 point, so all five add up to 5 points. They do not appear in `trust.factors`, and the score never exceeds 100. For example, `aim.setTrustHints({ dlpEnabled: true, runtimeProtected: true })` adds 2 points.

## API

| Method | Description |
|--------|-------------|
| `getOrCreateIdentity()` | Load the identity from `dataDir`, creating an Ed25519 keypair on the first call |
| `hasIdentity()` | Whether an identity exists in `dataDir`, without creating one |
| `setAgentType(agentType)` | Store the agent type of the existing identity, in place of the one it has; the key pair stays as it is |
| `sign(data)` | Sign bytes with the agent's private key |
| `verify(data, signature, publicKey)` | Verify a signature against a public key (base64 string or `Uint8Array`) |
| `logEvent(event)` | Append `{ plugin, action, target, result, metadata? }` to the local audit log |
| `readAuditLog(options?)` | Read audit log entries (`limit` keeps the most recent, `since` takes an ISO timestamp) |
| `verifyAuditLog()` | Check the chain and the signatures of the local audit log; returns the first line that fails |
| `loadPolicy(inline?)` | Load the capability policy from `dataDir`, or build one from `{ allow, deny, default }` |
| `savePolicy(policy)` | Save a capability policy to `dataDir` |
| `checkCapability(capability, plugin?)` | Check a capability against the policy rules |
| `calculateTrust()` | Compute the 0-100 trust score and its eight factors |
| `setTrustHints(hints)` | Report the factors the library cannot observe itself |

Lower-level functions are exported as well (`createIdentity`, `loadIdentity`, `getOrCreateIdentity`, `hasIdentity`, `setAgentType`, `sign`, `verify`, `logEvent`, `readAuditLog`, `verifyAuditLog`, `loadPolicy`, `savePolicy`, `checkCapability`, `calculateTrust`); each takes the data directory, the policy or the key as an explicit argument.

## Audit log format

`logEvent()` appends one JSON line to `audit.jsonl` in `dataDir`. The fields `timestamp`, `plugin`, `action`, `target`, `result` and `metadata` are followed by three more:

| Field | Meaning |
|-------|---------|
| `seq` | Position of the line in the chain, counted from 1 |
| `prevHash` | SHA-256 (hex) of the bytes of the previous line; 64 zeros on the first line of a log |
| `sig` | Ed25519 signature (base64) by the agent key over the line without `sig` |

A line written before the agent has a key carries `seq` and `prevHash` and no `sig`. Reading the last line and appending the new one happen under one lock (a file named `audit.lock.*` in `dataDir`, removed after each write), so two processes that write to the same log keep one chain. The log rotates at 50 MB and keeps five old files; the first line of a new file carries the hash of the last line of the old one.

```typescript
const check = aim.verifyAuditLog();
if (!check.ok) {
  // The first line that fails: its file, its position in that file,
  // the seq it carries and what did not match
  console.error(check.failure);
}
```

`verifyAuditLog()` reads the rotated files that are still there, oldest first, then `audit.jsonl`, and stops at the first line that fails. The result holds:

| Field | Meaning |
|-------|---------|
| `ok` | `true` when no line failed |
| `failure` | `{ file, line, seq?, reason }` for the first line that failed |
| `lines` | Lines read |
| `signed` | Chained lines whose `sig` matched the agent key in `dataDir` |
| `unsigned` | Chained lines without `sig`, written before the agent had a key |
| `beforeChain` | Lines without `seq` and `prevHash`, written before the chain began |
| `predecessorMissing` | `true` when the oldest file continues from a file that is gone; it is checked from its own first line |
| `notes` | The same in words, and whether the log was read without the lock |

A line without `sig` fails when a signed line comes before it, or when `dataDir` holds an agent key and the line is dated after the key was created or one of the two dates cannot be read. A line without `seq` and `prevHash` fails when it follows a chained line.

`verifyAuditLog()` passes over what is not there: a `dataDir`, a log file or an identity file that does not exist. A directory, log file or identity file that is there and cannot be read makes it throw, so it gives no result for a log it did not read. `logEvent()` throws in the same way, and adds no line, when the log is there and its last line cannot be read. When `dataDir` takes no lock file (a read-only directory), or the wait for the lock runs out, `verifyAuditLog()` reads the log without the lock and says so in `notes`. Logs written by earlier versions stay readable: `readAuditLog()` returns their lines as before.

## Storage

Identity, audit log and policy live in `dataDir`, which defaults to `$OPENA2A_HOME/aim-core`, or `~/.opena2a/aim-core` when `OPENA2A_HOME` is unset. The identity file holds the private key and is created with mode 600; pass a `dataDir` outside the project tree. It also holds the agent type as `agentType` when one is given: `new AIMCore({ agentName, agentType: 'custom' })` stores it when that instance creates the identity, and `getIdentity()` returns it. The type is informational: it is stored as given and not verified. Creating an identity appends one event to the audit log, `audit.jsonl`: its `type` is `identity_created`, its `agentId` and `target` are the new agent ID, its `plugin` is `aim-core`, and it holds no key. The vault (`getVault()`) lives in `vault/` under the same root. A vault an earlier release created at `~/.aim/vault` stays in use until the new directory exists, unless `OPENA2A_HOME` is set.

## License

Apache-2.0
