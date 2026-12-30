# @opena2a/registry-client

A small HTTP client for the trust endpoints of the [OpenA2A Registry](https://api.oa2a.org). It does three things: it asks the registry what it knows about one package, it asks about many packages in one request, and it publishes a scan result, signed or unsigned. Every failed request is reported as one of two typed errors, so the caller can decide what to do next without reading message text.

**Use this package directly** if you are writing a Node.js tool or service that needs the registry's answer as data: a scanner, a CI step, a bot. `opena2a-cli` and `hackmyagent` both depend on it.

**Use the `opena2a` CLI instead** if you want to look a package up from a terminal: `opena2a trust <pkg>` (the command comes with `npm install -g opena2a-cli`). The CLI knows where the registry is, reads your OpenA2A configuration and prints the answer. This library does none of that: it has no default registry URL, reads no configuration file and prints nothing.

It needs Node.js 18 or later (`>=18.0.0` in `package.json`). It uses the `fetch` that Node.js provides and has one dependency, `tweetnacl`, for signing.

## Install

```bash
npm install @opena2a/registry-client
```

The packages in this repository that depend on it pin an exact version, with no caret. To do the same, install with `npm install --save-exact @opena2a/registry-client`.

This package is ESM-only (`"type": "module"`). Consumers must use ESM (`"type": "module"` in their `package.json`, or `.mjs`/`.mts` files).

## Usage

```ts
import { RegistryClient, PackageNotFoundError } from "@opena2a/registry-client";

const client = new RegistryClient({
  baseUrl: "https://api.oa2a.org",
  userAgent: "my-cli/1.2.3",
});

try {
  const answer = await client.checkTrust("@modelcontextprotocol/server-filesystem");
  console.log(answer.trustLevel, answer.verdict);
} catch (err) {
  if (err instanceof PackageNotFoundError) {
    console.log(`Not in registry: ${err.packageName}`);
  } else {
    throw err;
  }
}
```

### Batch lookups

```ts
const batch = await client.batchQuery([
  { name: "react" },
  { name: "@modelcontextprotocol/server-filesystem", type: "mcp_server" },
]);
console.log(batch.meta.found, "of", batch.meta.total, "found");
```

### Publish scan results

```ts
const result = await client.publishScan({
  name: "my-pkg",
  score: 95,
  maxScore: 100,
  findings: [],
  tool: "hackmyagent",
  toolVersion: "0.18.0",
  scanTimestamp: new Date().toISOString(),
});
```

Unsigned publishes are recorded by the registry as `community` (the safe default).

### First-party provenance signing

To self-tag a privileged provenance class (`first_party_scanner | ci | partner`), pass a
`FirstPartySigner` as the second argument to `publishScan`. The signer stamps
`source`/`nonce`/`signedAt`/`signature`/`publicKey` over the registry's strong canonical
(`name|version|score|maxScore|source|nonce|signedAt`). The registry honors the claimed
`source` only when the signing key is on its `FIRST_PARTY_SCANNER_PUBKEYS` allowlist and
the signature, single-use nonce, and freshness window all check out — otherwise it fails
closed and records the scan as `community` (no error).

```ts
import { RegistryClient, firstPartySignerFromEnv, FirstPartySigner } from "@opena2a/registry-client";

// Recommended: build the signer from a secret in the environment (never commit the key).
// Returns undefined when the env var is unset, so end-user runs publish as community.
// A value that is set but not a usable key also returns undefined, unless `strict: true`,
// which throws. The variable is deleted from the environment after it is read, so child
// processes do not inherit the key (`removeFromEnv: false` keeps it).
const signer = firstPartySignerFromEnv({
  keyEnv: "MY_SCANNER_SIGNING_KEY", // base64/hex Ed25519 32-byte seed or 64-byte secret key
  source: "first_party_scanner",
  strict: true,
});

const res = await client.publishScan(submission, signer);
console.log(res.signing); // "signed" or "unsigned: <reason>"

// Or construct directly from a raw key (e.g. for tests):
const direct = new FirstPartySigner({ secretKey: seed32, source: "ci" });
console.log(direct.publicKey); // base64 — register this in FIRST_PARTY_SCANNER_PUBKEYS
```

A signer's key cannot be printed or serialised: `JSON.stringify` and `util.inspect` show only
`publicKey` and `source`. The signer refuses to sign an unknown `source`, a score or maxScore that
is not a safe non-negative integer, a non-integer `signedAt`, and a nonce shorter than 16 characters.
`publishScan` never fails because signing failed: it publishes unsigned and says why in
`PublishResponse.signing`.

`signedAt` is stamped in Unix seconds; each `sign()` mints a fresh single-use nonce. The
tweetnacl signature is byte-compatible with the registry's Go `crypto/ed25519` verifier.

## Reference

The entry point exports seven values and no constants. The types it exports are listed at the end of this section.

| Export | Kind | Use it to |
|---|---|---|
| `RegistryClient` | class | look packages up and publish scan results |
| `FirstPartySigner` | class | sign a publish with an Ed25519 key you hold |
| `firstPartySignerFromEnv` | function | build a signer from a key in an environment variable |
| `decodeSecretKey` | function | turn a base64 or hex key into bytes |
| `strongCanonical` | function | build the exact string a signature covers |
| `PackageNotFoundError` | error class | tell "the registry has no such package" apart from other failures; see [Errors](#errors) |
| `RegistryApiError` | error class | handle every other failed request by its `code`; see [Errors](#errors) |

### `RegistryClient`

`new RegistryClient(options)` takes one `RegistryClientOptions` object and returns a client. Make one and reuse it: each client holds its own cache.

| Option | Required | Default | Meaning |
|---|---|---|---|
| `baseUrl` | yes | none | Where the registry is, for example `https://api.oa2a.org`. Must be an `http:` or `https:` URL with no query string, no fragment and no user name or password. See [Requests, hosts and limits](#requests-hosts-and-limits). |
| `userAgent` | yes | none | Sent as the `User-Agent` header of every request, in the form `<tool>/<version>`, for example `my-cli/1.2.3`. No line break or other control character. |
| `timeoutMs` | no | `10000` | Time limit for one whole call, in milliseconds: a number from 1 to 2147483647. |
| `cache` | no | `true` | Keep answers of `checkTrust` and `batchQuery` in memory. |
| `cacheTtlMs` | no | `60000` | How long a cached answer is reused, in milliseconds: a number, 0 or more. |
| `fetch` | no | the global `fetch` | A replacement `fetch`, for tests. |

The constructor checks every option and throws a `TypeError` whose message names the option at fault, so a mistyped option fails where it is written and not later as a `timeout` or `network` error on every call. It throws when:

- `baseUrl` or `userAgent` is missing, empty or not a string;
- `baseUrl` is not a URL, is not `http:` or `https:`, or contains a query string, a fragment, or a user name or password (the message does not repeat the URL in that last case);
- `userAgent` contains a line break or another control character;
- `timeoutMs` is not a finite number from 1 to 2147483647 (a string such as `"5000"` is refused, not converted);
- `cacheTtlMs` is not a finite number, or is below 0;
- `cache` is not a boolean, or `fetch` is not a function.

No request is made at construction.

The client has four methods.

**`client.checkTrust(name, type?)`** — look one package up.

- Takes the package name (a non-empty string of at most 512 characters with no control characters) and, optionally, a package type such as `"mcp_server"`, which is sent to the registry as given.
- Returns a promise of a `TrustAnswer`. The registry's fields are passed through unchanged: `name`, `trustLevel`, `trustScore`, `verdict` and, when the registry sends them, `packageId`, `type`, `packageType`, `scanStatus`, `communityScans`, `cveCount`, `recommendation`, `dependencies` (a `DependencyInfo`, whose `riskSummary` is a `DependencyRiskSummary`), `confidence` and `lastScannedAt`. The client adds one field, `found`: `true` when the answer has a `packageId` that is not the all-zero UUID.
- The client never computes a trust level or score. It only checks them: a `trustLevel` that is present must be an integer from 0 to 4, and a `trustScore` that is present must be a number from 0 to 100. The registry may send the score as a 0-1 fraction or on a 0-100 scale; the client does not convert it. An answer that leaves either field out is accepted, so at run time the field can be `undefined` or `null` although its type is `number`.
- An answer must have a `name` that is a string. A success status whose body has none, such as `{}`, is not an answer: the call rejects with `invalid_response` and nothing is cached, so it is never read as `found: false`.
- Rejects with `PackageNotFoundError` when the registry answers 404, and with `RegistryApiError` for every other failure. An answer can also arrive with `found: false`, so check `found` as well as catching the error.
- Use it when you have one package to decide about. A repeated call with the same name and type inside the cache time is answered from memory without a request.

**`client.batchQuery(packages)`** — look many packages up in one request.

- Takes an array of `PackageQuery` objects: `{ name, type?, ecosystem? }`, where `ecosystem` is `"npm"` or `"pypi"`. Each name is checked as in `checkTrust`. The whole array goes out in one request; the client does not split it.
- Returns a promise of a `BatchResponse`: `results`, an array of `TrustAnswer` checked and given `found` as above, and `meta` with `total` (the registry's count), `found` (the results with `found: true`, counted by the client) and `notFound` (`total` minus `found`).
- Never rejects with `PackageNotFoundError`: packages the registry does not know are counted in `meta`, not thrown. A 404 here means the endpoint itself was not found, and rejects with a `RegistryApiError` whose code is `not_found`.
- Use it for a dependency list or any set of more than a few packages. The cache treats the same set of packages in a different order as the same question, and gives the results back in the order of the query that asks. That holds when the registry sent one result for each package; an answer with fewer or more results is reused only for a query in the same order.

**`client.publishScan(submission, signer?)`** — send a scan result to the registry.

- Takes a `ScanSubmission`: `name`, `score`, `maxScore`, `findings` (an array of `ScanFinding`), `tool`, `toolVersion` and `scanTimestamp` are required; `version`, `type`, `projectType`, `ecosystem`, `verdict` and `durationMs` are optional. So are `source`, `nonce`, `signedAt`, `signature` and `publicKey`, the five fields a signer fills in: leave them out, because a signer overwrites them and without one they are sent as you set them. The client does not check the submission; it sends it as given. The optional second argument is a `FirstPartySigner`.
- Returns a promise of a `PublishResponse`: whatever the registry answered (`accepted`, and when sent `publishId`, `packageId`, `consensusStatus`, `weight`, `idempotent`) plus `signing`, which the client sets to `"signed"` or to `"unsigned: <reason>"`. `"signed"` means a signature was sent, not that the registry honored it.
- Never cached. The only check on the answer is that it is a JSON object, so read `accepted` before treating the publish as done.
- Use it after your tool has scanned a package and you want to contribute the result to the registry.

**`client.clearCache()`** — takes nothing and returns nothing. It drops every cached answer of this client. Use it in a long-running process when the next lookup must reach the registry, for example right after a publish.

### `FirstPartySigner`

`new FirstPartySigner(options)` takes a `FirstPartySignerOptions` object and returns a signer.

| Option | Required | Meaning |
|---|---|---|
| `secretKey` | yes | A `Uint8Array` holding an Ed25519 32-byte seed or a 64-byte secret key (seed followed by public key). |
| `source` | yes | The provenance class to claim, a `PrivilegedSource`: `"first_party_scanner"`, `"ci"` or `"partner"`. A `ScanSource` is one of these or `"community"`; a signer cannot claim `"community"`, which needs no signature. |
| `generateNonce` | no | Replaces the nonce generator, for tests. The default is a new UUID for each signature. |
| `now` | no | Replaces the clock, for tests. Returns Unix time in seconds. |

The constructor throws an `Error` when the key is not 32 or 64 bytes long, when `source` is not one of the three classes, and when a 64-byte key does not match the public key it carries.

- `signer.publicKey` is the public key in base64. Give it to the registry operator: a signature counts only when this key is on the registry's allowlist.
- `signer.sign(scan)` takes a `SignableScan` (`{ name, version?, score, maxScore }`) and returns a `FirstPartyProvenance`: `{ source, nonce, signedAt, signature, publicKey }`. It throws an `Error` instead of signing when `name`, `version` or the nonce contains a pipe, a newline or a control character, and in the cases listed under [First-party provenance signing](#first-party-provenance-signing).
- `signer.toJSON()` takes nothing and returns `{ publicKey, source }`. It is what `JSON.stringify` writes for a signer, so the key is never in the output.

Use it when you run a scanner or CI publisher whose key the registry operator has allowlisted. You rarely call `sign` yourself: pass the signer to `publishScan`, which calls it and merges the result into the submission.

### `firstPartySignerFromEnv`

`firstPartySignerFromEnv(options)` takes a `SignerFromEnvOptions` object and returns a `FirstPartySigner`, or `undefined` when there is no usable key.

| Option | Required | Default | Meaning |
|---|---|---|---|
| `source` | yes | none | The provenance class to claim, as for `FirstPartySigner`. |
| `keyEnv` | no | `OPENA2A_FIRST_PARTY_KEY` | The name of the environment variable that holds the key, in base64 or hex. |
| `strict` | no | `false` | Throw when the variable holds something that is not a usable key. An unset or empty variable still returns `undefined`. |
| `removeFromEnv` | no | `true` | Delete the variable once it has been read, usable or not, so child processes do not inherit it. A second call for the same variable then finds it unset. |
| `env` | no | `process.env` | The environment to read, for tests. |

Use it in CI or a scheduled job, where the key is a secret of the runner. The same code then runs unchanged on a machine with no key: it gets `undefined`, passes that to `publishScan`, and the scan is published unsigned. Without `strict: true` a mistyped key is silent in the same way, so set `strict: true` wherever a signature is expected.

### `decodeSecretKey`

`decodeSecretKey(raw)` takes a string and returns the key bytes as a `Uint8Array` of 32 or 64 bytes, or `null` when the string is empty or only whitespace. It reads hex of exactly 64 or 128 characters, or standard base64 with or without padding. URL-safe base64 is not accepted. Anything else throws an `Error` with the message `decodeSecretKey: expected a base64 or hex Ed25519 32-byte seed or 64-byte secret key`.

Use it when the key comes from somewhere other than an environment variable, such as a secrets manager or a file, and pass the result as `secretKey` to `FirstPartySigner`.

### `strongCanonical`

`strongCanonical(scan, source, nonce, signedAt)` takes a `SignableScan`, a `ScanSource`, a nonce string and a Unix time in seconds, and returns the string a first-party signature covers: the seven fields joined with `|`, with an empty field where `version` is not set. It checks nothing; `FirstPartySigner.sign` does the checking before it calls this.

```ts
import { strongCanonical } from "@opena2a/registry-client";

console.log(
  strongCanonical(
    { name: "my-pkg", version: "1.2.0", score: 95, maxScore: 100 },
    "ci",
    "5b0c1b7e-6f0a-4d0e-9a57-0d2f3c1e8a11",
    1765243965,
  ),
);
```

```text
my-pkg|1.2.0|95|100|ci|5b0c1b7e-6f0a-4d0e-9a57-0d2f3c1e8a11|1765243965
```

Use it to check a signature yourself or to test a verifier. Publishing does not need it.

### Types

These are exported as types only, for TypeScript callers.

| Type | What it describes |
|---|---|
| `RegistryClientOptions` | The argument of `new RegistryClient()`. |
| `TrustAnswer` | The answer for one package. |
| `DependencyInfo` | `TrustAnswer.dependencies`: `totalDeps`, `vulnerableDeps`, `minTrustLevel`, `minTrustScore`, `maxDepth` and, optionally, `direct`, `transitive` and `riskSummary`. |
| `DependencyRiskSummary` | `DependencyInfo.riskSummary`: the `blocked`, `warning` and `safe` counts. |
| `PackageQuery` | One entry of the array given to `batchQuery`. |
| `BatchResponse` | What `batchQuery` returns. |
| `ScanSubmission` | The first argument of `publishScan`. |
| `ScanFinding` | One entry of `ScanSubmission.findings`: `checkId`, `name`, `severity`, `passed`, `message` and, optionally, `category` and `attackClass`. |
| `PublishResponse` | What `publishScan` returns. |
| `RegistryErrorCode` | The values `RegistryApiError.code` can take. |
| `FirstPartySignerOptions` | The argument of `new FirstPartySigner()`. |
| `SignerFromEnvOptions` | The argument of `firstPartySignerFromEnv()`. |
| `SignableScan` | The four fields of a scan that a signature covers. |
| `FirstPartyProvenance` | What `FirstPartySigner.sign()` returns. |
| `PrivilegedSource` | `"first_party_scanner"`, `"ci"` or `"partner"`. |
| `ScanSource` | A `PrivilegedSource` or `"community"`. |

## Errors

A call to `checkTrust`, `batchQuery` or `publishScan` that fails once its input has passed the checks rejects with one of the two classes below. The client never retries, so a retry is the caller's decision. Decide by `code`, not by the message. The message is written for a person: it says what happened and what to do, and it is safe to show to a user as it is. The message of an HTTP failure starts with `Registry API returned <status>`; the registry's own reason is in `body`.

### `PackageNotFoundError`

What happened: the registry answered 404 to `checkTrust`. Only `checkTrust` throws it. It carries `packageName`, the name that was asked for, and `code`, which is always `"not_found"`. `new PackageNotFoundError(name)` builds one, for a test that stands in for the client.

What to do: treat the package as unknown to the registry. Do not retry; the answer will be the same. Check the spelling of the name, and the `type` if you passed one. Every 404 to `checkTrust` becomes this error, so if every package comes back not found, the `baseUrl` is probably wrong.

### `RegistryApiError`

What happened: any other failure. `new RegistryApiError(message, code, statusCode?, body?, details?)` builds one, for a test that stands in for the client; `details` is an object that may hold `retryAfterSeconds` and `cause`. It carries:

- `code`, a `RegistryErrorCode`: one of the values in the table below.
- `statusCode`, when the registry sent an HTTP status.
- `body`, when that status was not a success: the first 2048 bytes of the registry's answer, with `... [truncated]` added when there was more.
- `retryAfterSeconds`, when a failed answer had a `Retry-After` header the client could read: the wait the registry asks for, in whole seconds. The header may give seconds or a date; a date is turned into seconds from now, a date in the past is `0`, and the value is never more than 86400 (one day). It is `undefined` when the header is absent or unreadable. The client does not wait: it reports the number and the caller decides.
- `cause`, for `network`: the error the runtime raised. The runtime's own message is often only `fetch failed`; the client reads the reason from that error and puts it in the message, as in `Registry network error while connecting to localhost:8080: the connection was refused (ECONNREFUSED); check that the registry is running at that address and that the port in baseUrl is right`. The message tells apart a refused connection, a host name that was not found, a TLS certificate that was not accepted, a connection that was reset, a connection attempt that timed out and a host that could not be reached. For any other reason it repeats what the runtime said.

| `code` | What happened | What to do next |
|---|---|---|
| `bad_request` | The registry answered 400. | Fix the input. `body` holds the registry's reason. Do not retry unchanged. |
| `unauthorized` | The registry answered 401. | The client sends no credentials, so there is none to correct. Check that `baseUrl` is the registry you mean and whether a proxy or gateway in between asks for a login. `body` holds the text of the answer. |
| `forbidden` | The registry answered 403. | As for `unauthorized`. Read `body` for the reason. |
| `not_found` | `batchQuery` or `publishScan` got a 404: the endpoint is not there. | Check `baseUrl`. A retry will not help. |
| `request_timeout` | The registry answered 408: it gave up waiting for the request to arrive. | Retry. If it repeats, check the connection between this machine and the registry. |
| `conflict` | The registry answered 409: the request conflicts with what the registry already holds. | Read `body` for the reason. Do not retry unchanged. |
| `payload_too_large` | The registry answered 413: the request body is larger than it accepts. | Send less in one call: fewer packages to `batchQuery`, or fewer findings to `publishScan`. |
| `unprocessable` | The registry answered 422: it read the request and refused its content. | Fix the input. `body` holds the registry's reason. Do not retry unchanged. |
| `rate_limited` | The registry answered 429. | Wait, then retry: for `retryAfterSeconds` seconds when it is set, otherwise for a time you choose. Ask less often, or use `batchQuery` in place of many `checkTrust` calls. |
| `client_error` | The registry answered with any other status from 400 to 499. | Read `statusCode` and `body`. The request was at fault, so do not retry unchanged. |
| `server_error` | The registry answered 500 or above. | Retry later, after `retryAfterSeconds` seconds when it is set. `body` holds the text of the answer. |
| `network` | No answer arrived: the name did not resolve, the connection was refused or dropped, or TLS failed. `statusCode` is not set, unless the connection broke while the answer was being read. | Read the message: it names the reason and what to check. `cause` holds the runtime's error. Then retry. |
| `timeout` | The call took longer than `timeoutMs`, counting the reading of the answer. `statusCode` is not set. | Retry, or set a larger `timeoutMs`. |
| `invalid_response` | The registry answered, but not with something the client can use: a success status whose body was larger than the size limit, was not JSON, or did not have the expected shape or value ranges; or a status below 400 that is not a success, such as a redirect that was not followed. | Do not use the answer. Check that `baseUrl` points at the registry itself: a proxy or login page that answers 200 with HTML ends here. A retry rarely helps. |

```ts
import { PackageNotFoundError, RegistryApiError } from "@opena2a/registry-client";

const RETRY_LATER = new Set(["network", "timeout", "request_timeout", "rate_limited", "server_error"]);

try {
  await client.checkTrust(name);
} catch (err) {
  if (err instanceof PackageNotFoundError) {
    // Unknown to the registry.
  } else if (err instanceof RegistryApiError && RETRY_LATER.has(err.code)) {
    // Worth another attempt after a pause: the one the registry asked for, or your own.
    const waitSeconds = err.retryAfterSeconds ?? 5;
    console.error(`${err.message} (next attempt in ${waitSeconds} s)`);
  } else {
    throw err;
  }
}
```

### Errors that are not typed

Two kinds of failure happen before any request and use the built-in classes.

- `TypeError`, from the constructor (see above); from `checkTrust` and `batchQuery` when a package name is empty, longer than 512 characters or contains a control character, or when a `type` contains a control character; from `batchQuery` when its argument is not an array of objects; and from `publishScan` when the submission cannot be written as JSON. The message starts with `RegistryClient:` and names what was wrong. Fix the input.
- `Error`, from `FirstPartySigner`, `decodeSecretKey` and `firstPartySignerFromEnv` with `strict: true`, when a key or a field to sign is not usable. The message starts with `FirstPartySigner:` or `decodeSecretKey:` and names the field. Fix the key or the field. `publishScan` catches the signer's error itself and publishes unsigned.

## Requests, hosts and limits

**Host.** The client has no default host. It talks only to the `baseUrl` you give it, and reads no environment variable or file to find one. The public OpenA2A Registry is at `https://api.oa2a.org`; that is the URL the `opena2a` CLI uses when its configuration names no other. To use another registry, such as a private one or a local test server, pass its URL as `baseUrl`. A path in `baseUrl` is kept as a prefix and trailing slashes are dropped. A query string, a fragment, or a user name or password in `baseUrl` is refused by the constructor. `http:` is accepted as well as `https:`, so nothing but your `baseUrl` keeps requests encrypted. The client sets no redirect option, so redirects are followed the way `fetch` follows them by default.

**What a request sends.** Each method makes one request:

| Method | Request | Carries |
|---|---|---|
| `checkTrust` | `GET <baseUrl>/api/v1/trust/query` | The package name and, if given, the type, in the query string, with `includeProfile=true` and `includeDeps=true`. |
| `batchQuery` | `POST <baseUrl>/api/v1/trust/batch` | A JSON body `{ "packages": [...] }` holding the array you passed. |
| `publishScan` | `POST <baseUrl>/api/v1/trust/publish` | The submission you passed as a JSON body, with the five signature fields added when a signer signed it. |

The client sets three headers: `Accept: application/json`, `User-Agent` with the value you passed, and `Content-Type: application/json` on the two POST requests. It adds no credentials, no token and nothing that identifies the machine or the user. The `fetch` implementation adds its own transport headers, such as `Host` and `Accept-Encoding`. The client writes nothing to the console or to disk.

**Time limit.** 10 seconds (`10000` ms) for each call unless you set `timeoutMs`. The limit covers the whole call, from sending the request to reading the last byte of the answer, so a registry that sends headers and then stalls still ends in `timeout`.

**Size limits on an answer.** A successful answer is read up to 1 MiB (1,048,576 bytes) for `checkTrust` and `publishScan`, and up to 10 MiB (10,485,760 bytes) for `batchQuery`. When an answer is larger, reading stops at the limit and the call rejects with `invalid_response`. The body of a failed answer is read up to 2048 bytes and kept on the error as `body`.

**Cache.** Answers of `checkTrust` and `batchQuery` are kept in memory for 60 seconds (`cacheTtlMs`) inside each client. Failures are not cached, and `publishScan` is never cached. Set `cache: false` to turn it off. Each client keeps at most 1000 `checkTrust` answers and 50 `batchQuery` answers; when a new answer arrives at the limit, expired answers are dropped first and then the one stored longest ago. The cache holds its own copy of each answer and hands out a fresh copy on every hit, so changing an object you were given does not change what the next call returns.

**Retries.** There are none. One call makes one request. When the registry sends a `Retry-After` header with a failed answer, the client reports it as `retryAfterSeconds` on the error and leaves the waiting to the caller.

## License

Apache-2.0
