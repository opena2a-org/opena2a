# @opena2a/aim-core

[![npm version](https://img.shields.io/npm/v/@opena2a/aim-core.svg)](https://www.npmjs.com/package/@opena2a/aim-core)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)

Lightweight agent identity library. Ed25519 identity, local audit log, capability policy, and trust scoring. No server required.

This is the library behind `opena2a identity create` and the other local `opena2a identity` commands ([command reference](../../docs/commands.md)). Use the CLI to give an agent an identity from a terminal; use this package to do it from your own code.

Everything is kept in files on your machine. The package sends nothing over the network unless you turn on [reporting](#reporting-to-a-server).

## Install

```bash
npm install @opena2a/aim-core
```

Needs Node.js 18 or later (`>=18.0.0` in `package.json`). The package is CommonJS with type declarations, and `import` from an ES module works as well.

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

`new AIMCore(options)` takes an `AIMCoreOptions` object and has these methods. Everything else the package exports is under [Reference](#reference).

| Method | Description |
|--------|-------------|
| `getIdentity()` | The same as `getOrCreateIdentity()` |
| `getOrCreateIdentity()` | Load the identity from `dataDir`, creating an Ed25519 keypair on the first call |
| `hasIdentity()` | Whether an identity exists in `dataDir`, without creating one |
| `setAgentType(agentType)` | Store the agent type of the existing identity, in place of the one it has; the key pair stays as it is |
| `sign(data)` | Sign bytes with the agent's private key; throws when there is no identity yet |
| `verify(data, signature, publicKey)` | Verify a signature against a public key (base64 string or `Uint8Array`) |
| `logEvent(event)` | Append `{ plugin, action, target, result, metadata? }` to the local audit log |
| `readAuditLog(options?)` | Read audit log entries (`limit` keeps the most recent, `since` takes an ISO timestamp) |
| `verifyAuditLog()` | Check the chain and the signatures of the local audit log; returns the first line that fails |
| `loadPolicy(inline?)` | Load the capability policy from `dataDir`, or build one from `{ allow, deny, default }` for this instance only: it is not written to disk, and its `allow` rules are checked before its `deny` rules |
| `savePolicy(policy)` | Save a capability policy to `dataDir` |
| `checkCapability(capability, plugin?)` | Check a capability against the policy rules. The policy is read from disk once; call `loadPolicy()` to pick up a changed file |
| `calculateTrust()` | Compute the 0-100 trust score and its eight factors |
| `setTrustHints(hints)` | Report the factors the library cannot observe itself; hints add to the ones set before |
| `enableReporting(options?)` | Start sending logged events to `serverUrl`; see [Reporting to a server](#reporting-to-a-server) |
| `enableAggregation(windowMs?)` | Merge repeated events before they are reported |
| `shutdown()` | Stop reporting and aggregation, after one last attempt to send what is waiting; returns a promise |
| `getDataDir()` | The data directory this instance uses |
| `getVault()` | A `vault.VaultStore` for the default vault directory; see [Vault](#vault) |

## Audit log format

`logEvent()` appends one JSON line to `audit.jsonl` in `dataDir`. The fields `timestamp`, `plugin`, `action`, `target`, `result` and `metadata` are followed by three more:

| Field | Meaning |
|-------|---------|
| `seq` | Position of the line in the chain, counted from 1 |
| `prevHash` | SHA-256 (hex) of the bytes of the previous line; 64 zeros on the first line of a log |
| `sig` | Ed25519 signature (base64) by the agent key over the line without `sig` |

A line written before the agent has a key carries `seq` and `prevHash` and no `sig`. Reading the last line and appending the new one happen under one lock (a file named `audit.lock.*` in `dataDir`, removed after each write), so two processes that write to the same log keep one chain. The log rotates at 50 MB and keeps five old files; the first line of a new file carries the hash of the last line of the old one.

`logEvent()` writes `metadata` as you give it. It does not look for secrets: pass the object through `maskMetadata()` first when it can hold any.

```typescript
import { AIMCore } from '@opena2a/aim-core';

const aim = new AIMCore({ agentName: 'my-agent' });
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

## Reporting to a server

Reporting is off until you call `enableReporting()` on an `AIMCore` that was given a `serverUrl`; without one the call throws. From then on each event you log is also queued and sent, `metadata` included, by `POST` to `/v1/audit/events` on that server.

```typescript
import { AIMCore } from '@opena2a/aim-core';

const aim = new AIMCore({ agentName: 'my-agent', serverUrl: 'https://aim.example.com' });
aim.enableReporting({ apiToken: process.env.AIM_API_TOKEN });
aim.logEvent({ plugin: 'my-agent', action: 'tool_call', target: 'read_file', result: 'allowed' });
await aim.shutdown();
```

- The token is sent as an `Authorization: Bearer` header. Use an `https:` URL: an `http:` one is accepted, and sends the token and the events unencrypted.
- Events go out every 30 seconds, or as soon as 50 are waiting. Events that could not be sent stay in `report-queue.jsonl` in `dataDir` and are tried again, also by the next process that reports from the same directory. The queue holds 1000 events; past that the oldest are dropped. The local audit log is not affected.
- `enableAggregation()` merges events with the same `plugin`, `action`, `target` and `result` into one reported event with a count. It changes what is reported, not the local log, and reports nothing unless `enableReporting()` is on as well.
- Reporting and aggregation each run a timer that keeps the process alive. Call `shutdown()` when you are done.

## Vault

The `vault` export stores credentials encrypted on disk, under a key derived from the agent's identity key. Whoever can read both `identity.json` and the vault file can decrypt what is in it.

```typescript
import { AIMCore, loadIdentity, vault } from '@opena2a/aim-core';

const aim = new AIMCore({ agentName: 'my-agent' });
const { agentId } = aim.getIdentity();
const stored = loadIdentity(aim.getDataDir());
if (!stored) throw new Error('No identity');
const secretKey = Buffer.from(stored.secretKey, 'base64');

const store = aim.getVault();
if (store.exists()) store.unlock(secretKey);
else store.init(agentId, secretKey);

const token = Buffer.from('example-token');
store.storeCredential('github', token);
vault.zeroize(token); // storeCredential() leaves your copy as it is

const credential = store.resolveCredential('github');
// use the credential, then wipe it
vault.zeroize(credential);
store.lock();
```

`getVault()` always uses the default vault directory (see [Storage](#storage)), whatever `dataDir` is. To keep a vault elsewhere, use `new vault.VaultStore(vaultDir)`.

`VaultStore` checks no policy and writes no audit line. To have both, describe each credential with `vault.createNamespace()` and read it with `vault.resolveWithPolicy()`.

## Reference

Every export of the package. A function that takes a `dataDir` and has the name of an `AIMCore` method does the same work for the directory you pass; use it when you do not want an `AIMCore` instance.

### Entry point

- `AIMCore`: the class most callers need. It ties identity, audit log, policy, trust score, signing and reporting to one data directory; its methods are listed under [API](#api). The vault is not among them: `getVault()` opens the default vault directory, whatever `dataDir` is (see [Vault](#vault)).
- `AIMCoreOptions`: the type of the options of `new AIMCore()`. `agentName` is required; `dataDir`, `serverUrl` and `agentType` are optional.
- `VERSION`: the version of this package as a string, for a log line or a bug report.

### Identity

- `createIdentity(dataDir, agentName, agentType?)`: generates a new key pair, writes it to `identity.json` and returns it as a `StoredIdentity`, secret key included. It replaces an identity that is already there, so call it only when you want a new key; otherwise use `getOrCreateIdentity()`.
- `loadIdentity(dataDir)`: reads the `StoredIdentity`, or returns `null` when there is none or the file cannot be read. Use it when you need the secret key, for example to open a vault.
- `getOrCreateIdentity(dataDir, agentName, agentType?)`: returns the `AIMIdentity` in the directory and creates one when there is none. An identity file that cannot be read or parsed counts as none and is replaced by a new key.
- `hasIdentity(dataDir)`: tells whether the directory holds a readable identity, without creating one. Ask this before a call that would create it.
- `setAgentType(dataDir, agentType)`: stores or replaces the type of an existing identity and keeps its key. Throws when there is no identity.
- `AIMIdentity`: the type of the public part of an identity: `agentId`, `publicKey` (base64), `agentName`, `agentType?` and `createdAt`. It holds no secret, so it can be shown or sent.
- `StoredIdentity`: the type of `AIMIdentity` plus `secretKey` (base64, 64 bytes). Do not log it or send it.

### Signing

- `sign(data, secretKey)`: returns the 64-byte Ed25519 signature of some bytes. Takes the 64-byte secret key as bytes; use it when you hold the key yourself instead of an `AIMCore`.
- `verify(data, signature, publicKey)`: tells whether a signature matches. Needs only the public key (base64 string or bytes), so the receiving side can call it with no identity of its own. Throws when the signature is not 64 bytes or the key is not 32.

### Audit log

- `logEvent(dataDir, event)`: appends one event to the audit log and returns it as written. `plugin`, `action` and `target` are cut at 4096 characters, and `metadata` is replaced by a note when the event is larger than 1 MB.
- `readAuditLog(dataDir, options?)`: returns the events in `audit.jsonl`, oldest first, or an empty array when there is no log. Rotated files are not read. Throws when a line is not JSON.
- `hasAuditLog(dataDir)`: tells whether `audit.jsonl` exists and is not empty. Creating an identity writes the first line, so `true` does not mean the agent has logged anything itself.
- `verifyAuditLog(dataDir)`: checks the chain and the signatures; see [Audit log format](#audit-log-format). Call it before you rely on a log as evidence.
- `AuditEvent`: the type of one line of the log, as `readAuditLog()` returns it.
- `AuditEventInput`: the type of the event you pass to `logEvent()`: an `AuditEvent` without `timestamp`, `seq`, `prevHash` and `sig`, which are filled in for you.
- `AuditReadOptions`: the type of the options of `readAuditLog()`: `limit` keeps the most recent events, `since` keeps those later than an ISO timestamp.
- `AuditVerifyResult`: the type of what `verifyAuditLog()` returns. Read `ok` first, then `failure` and `notes`.
- `AuditVerifyFailure`: the type of `failure` in that result: the `file` and `line` that failed, its `seq` when it has one, and the `reason` in words.

### Capability policy

- `loadPolicy(dataDir)`: reads `policy.yaml`. When the file is missing or cannot be parsed it returns a policy that denies everything. That default is one shared object: copy it before you change it.
- `savePolicy(dataDir, policy)`: writes `policy.yaml`, replacing the one that is there. Use it to set up or change what an agent may do.
- `checkCapability(policy, capability, plugin?)`: tells whether a loaded policy allows a capability. It only answers; your code has to refuse the action.
- `hasPolicy(dataDir)`: tells whether `policy.yaml` exists, so you can tell a saved policy from the default. It does not check what is in the file.
- `CapabilityPolicy`: the type of a policy: `version`, `defaultAction` (`allow` or `deny`) and the ordered `rules`.
- `CapabilityRule`: the type of one rule. `capability` is an exact name, `*` for everything, or a prefix ending in `:*` such as `db:*`; a `*` anywhere else is an ordinary character. With `plugins` set, the rule applies only when `checkCapability()` is given one of those plugin names.

### Trust score

- `calculateTrust(dataDir, hasIdentity, hints?)`: computes the score for a directory. You say whether there is an identity; the policy file and the audit log are looked up. The `AIMCore` method fills in all three arguments.
- `TrustScore`: the type of the result: `score` (0-100), `overall` (the same from 0 to 1), `grade`, `factors` and `calculatedAt`. The grade is `strong` from 80, `good` from 60, `moderate` from 40, `improving` from 20 and `needs-attention` below that.
- `TrustFactors`: the type of `factors`: the eight weighted factors, each 0 or 1. Read it to see what is missing from a score.
- `TrustHints`: the type of the hints you pass to `setTrustHints()`, all optional booleans. The library takes them as given and does not check them.

### Sensitive data detection

- `scanText(text, options?)`: finds personal data and credentials in a string and returns a `DLPScanResult`. Use it before text leaves your process. `options` takes your own `patterns` and `policy`.
- `maskMetadata(metadata, policy?)`: returns a copy of an object with the sensitive parts of its string values masked, nested objects included. Strings inside arrays are not scanned. Use it on `metadata` before `logEvent()`.
- `mask(value, pattern?)`: masks one value the way a pattern asks for, or returns `[REDACTED]` without a pattern. Use it when you already know the value is sensitive.
- `maskAll(text, patterns)`: masks every match of the given patterns and returns `maskedText` and the list of `replacements`, which hold the original values. It applies no policy; use `scanText()` when you want one.
- `ALL_PATTERNS`: the built-in patterns, `PII_PATTERNS` and `SECRET_PATTERNS` together. `scanText()` uses it by default; spread it into a new array to add a pattern of your own.
- `PII_PATTERNS`: the patterns for personal data: US social security, phone and passport numbers, email addresses, credit card numbers, IBANs and IPv4 addresses.
- `SECRET_PATTERNS`: the patterns for credentials: API keys and tokens of Anthropic, OpenAI, AWS, GitHub, Google Cloud, Slack and Stripe, private key headers, JSON Web Tokens and password assignments.
- `getDLPAction(pattern, dlpPolicy?)`: returns `allow`, `mask` or `block` for a pattern: the policy's entry for that pattern, else for its category, else the default action. Use it when you run patterns yourself.
- `defaultDLPPolicy()`: returns the policy used when you pass none: credentials `block`, personal and financial data `mask`, infrastructure (IPv4 addresses) `allow`. Start from it to write your own, and replace `categories` with a new object: the returned one is shared.
- `DLPPattern`: the type of a pattern. Its `regex` must have the `g` flag and must not match the empty string, or a scan does not end. `maskStrategy` is `full`, `partial` (keeps the first and last four characters) or `hash`.
- `DLPMatch`: the type of one finding: the pattern, `severity`, `category`, position, and the text as `original` and `masked`. Do not log `original`.
- `DLPScanResult`: the type of what `scanText()` returns: `detected`, `matches`, `maskedText` and `action`. What the policy allows is left out of `matches`. An `action` of `blocked` is advice: the library stops nothing, and your code decides.
- `DLPPolicy`: the type of a policy for scans: `enabled`, `defaultAction` and optional overrides in `categories` and `patterns`.

### Reporting

- `AIMServerReporter`: the class behind `enableReporting()`. Use it directly to send events you do not log locally, or to set the batch and queue sizes: `enqueue()` adds an event, `start()` and `stop()` run the timer, `flush()` sends now and returns how many were sent.
- `ReporterOptions`: the type of its options: `serverUrl`, `agentId` and `dataDir` are required; `apiToken`, `flushIntervalMs` (30000), `maxBatchSize` (50) and `maxQueueSize` (1000) are optional.
- `EventAggregator`: the class behind `enableAggregation()`. Use it to merge repeated events before you handle them yourself: `add()` takes an event, `setFlushHandler()` receives the merged ones. The constructor takes the window in milliseconds, 60000 by default.

### Vault members

- `vault`: the namespace that holds everything below, values and types alike, as in `vault.VaultStore`. Import it when an agent has to keep credentials.

Storage:

- `vault.VaultStore`: the class for one vault directory. `init()` creates the vault and `unlock()` opens an existing one, each with the 64-byte secret key; `storeCredential()`, `rotateCredential()`, `resolveCredential()`, `listCredentials()` and `deleteCredential()` work on credentials; `lock()` wipes the key from memory; `destroy()` deletes the vault file for good. `unlock()` does not notice a wrong key: `resolveCredential()` throws then.
- `vault.VaultFile`: the type of the vault file on disk, `vault.enc`. The credentials in it are encrypted; the namespace names, `agentId` and dates are not.
- `vault.EncryptedBlob`: the type of one encrypted credential in that file, with its `nonce` and a `version` that goes up each time the credential is stored again.

Namespaces, which say what a credential is for (kept in `namespaces.json` in the vault directory, so create the vault with `init()` first):

- `vault.createNamespace(vaultDir, options)`: adds a namespace and returns it. Needed before `vault.resolveWithPolicy()` can release a credential of that name. Throws when the ID is taken.
- `vault.listNamespaces(vaultDir)`: returns all namespaces, revoked ones included, for an overview.
- `vault.getNamespace(vaultDir, id)`: returns one namespace, or `null` when it does not exist.
- `vault.updateNamespace(vaultDir, id, updates)`: changes the description, operations or URL patterns. Throws when the namespace does not exist or is revoked.
- `vault.revokeNamespace(vaultDir, id)`: makes `vault.resolveWithPolicy()` refuse the namespace from now on; there is no call to undo it. The credential stays in the vault until you call `deleteCredential()`. Returns `false` when it was revoked already.
- `vault.CreateNamespaceOptions`: the type of the options of `vault.createNamespace()`, all required: `id`, `description`, `agentId`, `operations` and `urlPatterns`.
- `vault.UpdateNamespaceOptions`: the type of the changes for `vault.updateNamespace()`; a field you leave out keeps its value.
- `vault.VaultNamespace`: the type of a namespace. `operations` is enforced by `vault.resolveWithPolicy()`; `urlPatterns` and `agentId` are only stored.
- `vault.NamespaceStatus`: the type of a namespace's `status`: `active` or `revoked`.
- `vault.VaultOperation`: the type of an operation a namespace can allow: `read`, `write`, `delete` or `admin`.

Reading a credential under policy:

- `vault.createResolutionRequest(namespace, operation, agentId, edSecretKey)`: builds and signs a request for a credential. Make a new one for each read.
- `vault.resolveWithPolicy(request, context)`: checks the signature, the age of the request (30 seconds at most), the namespace, the operation and, when you pass a checker, the capability `vault:resolve:<namespace>`; then decrypts the credential and writes a line to the vault's audit log. A refusal is a result with `success: false`, not an exception, but a signature that is not 64 bytes throws. Within the 30 seconds the same request can be used again.
- `vault.VaultResolutionRequest`: the type of a signed request. The signature covers the namespace, the operation and the `nonce`, not the `agentId`.
- `vault.ResolutionContext`: the type of what `vault.resolveWithPolicy()` needs besides the request: `vaultDir`, an unlocked `store`, the agent's `edPublicKey` as bytes and an optional `checkCapability` function. Without that function the capability check is skipped.
- `vault.VaultResolutionResult`: the type of the answer: `success`, then `credential` and `version`, or `error`. Wipe `credential` with `vault.zeroize()` after use.

Vault audit log (`vault-audit.jsonl` in the vault directory; its lines are not chained or signed):

- `vault.logVaultEvent(vaultDir, event)`: appends an event. Only `vault.resolveWithPolicy()` logs by itself, so call this when you store, rotate or delete a credential and want a record.
- `vault.readVaultAudit(vaultDir, options?)`: returns the logged events, oldest first, or an empty array when there is no log.
- `vault.VaultAuditEvent`: the type of one logged event: who, which namespace, which operation, and a `result` of `granted`, `denied` or `error`.
- `vault.VaultAuditEventInput`: the type of the event you pass to `vault.logVaultEvent()`: the same without `timestamp`.
- `vault.VaultAuditReadOptions`: the type of the options of `vault.readVaultAudit()`: `limit`, `since` and `namespace`.
- `vault.VaultAuditOperation`: the type of the operation names an event can carry, such as `resolve`, `store`, `rotate` and `namespace:revoke`.

Cryptography, which `VaultStore` calls for you; use these only to build a store of your own:

- `vault.generateEphemeralKeypair()`: makes the X25519 key pair a new vault key is derived from. Keep the public key and wipe the secret one.
- `vault.deriveVaultKey(edSecretKey, ephemeralPublicKey)`: computes the 32-byte vault key from the agent's secret key and that public key.
- `vault.encrypt(plaintext, key)`: encrypts bytes with XSalsa20-Poly1305 and returns `ciphertext` and a random `nonce`; you need both to decrypt.
- `vault.decrypt(ciphertext, nonce, key)`: returns the plaintext, and throws when the key is wrong or the data was changed.
- `vault.zeroize(data)`: overwrites a byte array with zeros. Call it on a credential or key when you are done; copies made elsewhere, strings included, are not reached.
- `vault.ed25519PublicKeyToX25519(edPublicKey)`: converts a public signing key to the matching X25519 key, for encrypting to an agent whose identity you know.
- `vault.ed25519SecretKeyToX25519(edSecretKey)`: converts a 64-byte signing key to its X25519 secret key, the other half of that conversion.

## License

Apache-2.0
