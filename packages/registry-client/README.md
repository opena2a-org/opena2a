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

The package is published as ES modules only (`"type": "module"`, with no CommonJS build), so load it with `import`.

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

The registry records an unsigned publish as `community` (the safe default), whatever `source` it carries.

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
`publicKey` and `source`. A signer cannot be built for an unknown `source`. It refuses to sign a
score or maxScore that is not a safe non-negative integer, a `signedAt` that is not a non-negative
integer, and a nonce that is not a string of at least 16 characters.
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
| `baseUrl` | yes | none | Where the registry is, for example `https://api.oa2a.org`. Must be an `http:` or `https:` URL. See [Requests, hosts and limits](#requests-hosts-and-limits). |
| `userAgent` | yes | none | Sent as the `User-Agent` header of every request, in the form `<tool>/<version>`, for example `my-cli/1.2.3`. |
| `timeoutMs` | no | `10000` | Time limit for one whole call, in milliseconds. |
| `cache` | no | `true` | Keep answers of `checkTrust` and `batchQuery` in memory. |
| `cacheTtlMs` | no | `60000` | How long a cached answer is reused, in milliseconds. |
| `fetch` | no | the global `fetch` | A replacement `fetch`, for tests. |

The constructor throws a `TypeError` when `baseUrl` or `userAgent` is missing or empty, when `baseUrl` is not a URL, and when it is not `http:` or `https:`. No request is made at construction.

The client has four methods.

**`client.checkTrust(name, type?)`** — look one package up.

- Takes the package name (a non-empty string of at most 512 characters with no control characters) and, optionally, a package type such as `"mcp_server"`, which is sent to the registry as given; an empty `type` is not sent.
- Returns a promise of a `TrustAnswer`. The registry's fields are passed through unchanged: `name`, `trustLevel`, `trustScore`, `verdict` and, when the registry sends them, `packageId`, `type`, `packageType`, `scanStatus`, `communityScans`, `cveCount`, `recommendation`, `dependencies` (a `DependencyInfo`, whose `riskSummary` is a `DependencyRiskSummary`), `confidence` and `lastScannedAt`. The client adds one field, `found`: `true` when the answer has a `packageId` that is not the all-zero UUID. The meaning of the other fields is the registry's: this package does not define what each trust level, score or verdict stands for, and does not read them beyond the checks below.
- The client never computes a trust level or score. It only checks them: a `packageId` that is present must be a string, a `trustLevel` that is present must be an integer from 0 to 4, and a `trustScore` that is present must be a number from 0 to 100. The registry may send the score as a 0-1 fraction or on a 0-100 scale; the client does not convert it. An answer that leaves either field out is accepted, so at run time the field can be `undefined` or `null` although its type is `number`.
- Rejects with `PackageNotFoundError` when the registry answers 404, and with `RegistryApiError` for every other failed request (see [Errors](#errors)). An answer can also arrive with `found: false`, so check `found` as well as catching the error.
- Use it when you have one package to decide about. A repeated call with the same name and type inside the cache time is answered from memory without a request.

**`client.batchQuery(packages)`** — look many packages up in one request.

- Takes an array of `PackageQuery` objects: `{ name, type?, ecosystem? }`, where `ecosystem` is `"npm"` or `"pypi"`. Each name is checked as in `checkTrust`. The whole array goes out in one request; the client does not split it.
- Returns a promise of a `BatchResponse`: `results`, an array of `TrustAnswer` checked and given `found` as above, and `meta` with `total` (the registry's count), `found` (the results with `found: true`, counted by the client) and `notFound` (`total` minus `found`). When the registry's `total` is not a non-negative integer, or is smaller than the client's `found`, the call rejects with `invalid_response`.
- Never rejects with `PackageNotFoundError`: packages the registry does not know are counted in `meta`, not thrown. A 404 here means the endpoint itself was not found, and rejects with a `RegistryApiError` whose code is `not_found`.
- Use it for a dependency list or any set of more than a few packages. The cache treats the same set of packages in a different order as the same question.

**`client.publishScan(submission, signer?)`** — send a scan result to the registry.

- Takes a `ScanSubmission`: `name`, `score`, `maxScore`, `findings` (an array of `ScanFinding`), `tool`, `toolVersion` and `scanTimestamp` are required; `version`, `type`, `projectType`, `ecosystem`, `verdict`, `durationMs`, `source`, `nonce`, `signedAt`, `signature` and `publicKey` are optional. The client does not check the submission; it sends it as given. The optional second argument is a `FirstPartySigner`; when it signs, the five signature fields it returns replace any the submission carried.
- Returns a promise of a `PublishResponse`: whatever the registry answered (`accepted`, and when sent `publishId`, `packageId`, `consensusStatus`, `weight`, `idempotent`) plus `signing`, which the client sets to `"signed"` or to `"unsigned: <reason>"`. `"signed"` means a signature was sent, not that the registry honored it. The client reads none of the registry's fields, and this package does not define what `consensusStatus`, `weight` or `idempotent` mean; they are passed through as the registry sent them.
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

A `source` that is not one of the three classes is treated like an unusable key: `undefined`, or an `Error` under `strict: true`. It is not checked when the variable is unset or empty.

Use it in CI or a scheduled job, where the key is a secret of the runner. The same code then runs unchanged on a machine with no key: it gets `undefined`, passes that to `publishScan`, and the scan is published unsigned. Without `strict: true` a mistyped key is silent in the same way, so set `strict: true` wherever a signature is expected.

### `decodeSecretKey`

`decodeSecretKey(raw)` takes a string and returns the key bytes as a `Uint8Array` of 32 or 64 bytes, or `null` when the string is empty or only whitespace. Surrounding whitespace is ignored. It reads hex of exactly 64 or 128 characters, or standard base64 with or without padding that decodes to 32 or 64 bytes; a string that could be either is read as hex. URL-safe base64 is not accepted. Anything else throws an `Error` with the message `decodeSecretKey: expected a base64 or hex Ed25519 32-byte seed or 64-byte secret key`.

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

A call to `checkTrust`, `batchQuery` or `publishScan` that fails once its input has passed the checks and the request has been built rejects with one of the two classes below. The client never retries, so a retry is the caller's decision. Read `code`, not the message: the message of an HTTP failure is only `Registry API returned <status>`, and the detail is in `statusCode` and `body`.

### `PackageNotFoundError`

What happened: the registry answered 404 to `checkTrust`. Only `checkTrust` throws it. It carries `packageName`, the name that was asked for, and `code`, which is always `"not_found"`.

What to do: treat the package as unknown to the registry. Do not retry; the answer will be the same. Check the spelling of the name, and the `type` if you passed one. Every 404 to `checkTrust` becomes this error, so if every package comes back not found, the `baseUrl` is probably wrong.

### `RegistryApiError`

What happened: any other failure. It carries `code` (a `RegistryErrorCode`), `statusCode` when the registry sent an HTTP status, and `body` when that status was not a success and the answer could be read in time: the first 2048 bytes of the registry's answer, with `... [truncated]` added when there was more. When the answer to a failed request cannot be read, because the connection broke or the time limit passed while reading it, the error for its status is still thrown, without `body`.

| `code` | What happened | What to do next |
|---|---|---|
| `bad_request` | The registry answered 400. | Fix the input. `body` holds the registry's reason. Do not retry unchanged. |
| `unauthorized` | The registry answered 401. | The client sends no credentials, so there is none to correct. Check that `baseUrl` is the registry you mean and whether a proxy or gateway in between asks for a login. `body` holds the text of the answer. |
| `forbidden` | The registry answered 403. | As for `unauthorized`. Read `body` for the reason. |
| `not_found` | `batchQuery` or `publishScan` got a 404: the endpoint is not there. | Check `baseUrl`. A retry will not help. |
| `rate_limited` | The registry answered 429. | Wait, then retry. Ask less often, or use `batchQuery` in place of many `checkTrust` calls. The error does not carry the response headers, so choose the wait yourself. |
| `server_error` | The registry answered 500 or above, or any other status that is not a success and has no code of its own (409, for example). | Read `statusCode`. For 500 and above, retry later. For anything else, read `body`. |
| `network` | No answer arrived: the name did not resolve, the connection was refused or dropped, or TLS failed. Any other error `fetch` throws ends here as well, such as one for a `userAgent` that is not a valid header value; the message then starts with `Registry network error:` and holds the error's message. `statusCode` is not set, unless the connection broke while a successful answer was being read. | Check the network and `baseUrl`, then retry. |
| `timeout` | The call took longer than `timeoutMs` before a status arrived, or while a successful answer was being read. `statusCode` is not set. | Retry, or set a larger `timeoutMs`. |
| `invalid_response` | The registry answered with a success status, but the answer was larger than the size limit, was not JSON, or did not have the expected shape or value ranges. | Do not use the answer. Check that `baseUrl` points at the registry itself: a proxy or login page that answers 200 with HTML ends here. A retry rarely helps. |

```ts
import { PackageNotFoundError, RegistryApiError } from "@opena2a/registry-client";

const RETRY_LATER = new Set(["network", "timeout", "rate_limited", "server_error"]);

try {
  await client.checkTrust(name);
} catch (err) {
  if (err instanceof PackageNotFoundError) {
    // Unknown to the registry.
  } else if (err instanceof RegistryApiError && RETRY_LATER.has(err.code)) {
    // Worth another attempt after a pause.
  } else {
    throw err;
  }
}
```

### Errors that are not typed

These failures happen before any request and use the built-in classes.

- `TypeError`, from the constructor (see above) and from `checkTrust` and `batchQuery` when a package name is empty, longer than 512 characters or contains a control character, or when a `type` contains a control character. Fix the input.
- The error of `JSON.stringify` (a `TypeError`), from `batchQuery` and `publishScan` when what you passed cannot be turned into JSON, for example because it holds a `BigInt` or refers to itself. Fix the input.
- `Error`, from `FirstPartySigner`, `decodeSecretKey` and `firstPartySignerFromEnv` with `strict: true`, when a key or a field to sign is not usable. The message starts with `FirstPartySigner:` or `decodeSecretKey:` and names the field. Fix the key or the field. `publishScan` catches the signer's error itself and publishes unsigned.

## Requests, hosts and limits

**Host.** The client has no default host. It talks only to the `baseUrl` you give it, and reads no environment variable or file to find one. The public OpenA2A Registry is at `https://api.oa2a.org`; that is the URL the `opena2a` CLI uses when its configuration names no other. To use another registry, such as a private one or a local test server, pass its URL as `baseUrl`. A path in `baseUrl` is kept as a prefix and trailing slashes are dropped; do not add a query string. `http:` is accepted as well as `https:`, so nothing but your `baseUrl` keeps requests encrypted. The client sets no redirect option, so redirects are followed the way `fetch` follows them by default.

**What a request sends.** Each method makes one request:

| Method | Request | Carries |
|---|---|---|
| `checkTrust` | `GET <baseUrl>/api/v1/trust/query` | The package name and, if given, the type, in the query string, with `includeProfile=true` and `includeDeps=true`. |
| `batchQuery` | `POST <baseUrl>/api/v1/trust/batch` | A JSON body `{ "packages": [...] }` holding the array you passed. |
| `publishScan` | `POST <baseUrl>/api/v1/trust/publish` | The submission you passed as a JSON body, with the five signature fields added when a signer signed it. |

The client sets three headers: `Accept: application/json`, `User-Agent` with the value you passed, and `Content-Type: application/json` on the two POST requests. It adds no credentials, no token and nothing that identifies the machine or the user. The `fetch` implementation adds its own transport headers, such as `Host` and `Accept-Encoding`. The client writes nothing to the console or to disk.

**Time limit.** 10 seconds (`10000` ms) for each call unless you set `timeoutMs`. The limit covers the whole call, from sending the request to reading the last byte of the answer, so a registry that sends a success status and then stalls still ends in `timeout`. When the status was not a success, the call ends at the limit with the error for that status, without `body`. An answer from the cache does not count.

**Size limits on an answer.** A successful answer is read up to 1 MiB (1,048,576 bytes) for `checkTrust` and `publishScan`, and up to 10 MiB (10,485,760 bytes) for `batchQuery`. When an answer is larger, reading stops at the limit and the call rejects with `invalid_response`. The body of a failed answer is read up to 2048 bytes and kept on the error as `body`. These limits are applied while reading the answer's stream; a replacement `fetch` that returns a `Response` with no readable `body` is read whole with `json()` (or `text()` on a failure, kept up to 2048 characters), with no size limit.

**Cache.** Answers of `checkTrust` and `batchQuery` are kept in memory for 60 seconds (`cacheTtlMs`) inside each client. Failures are not cached, and `publishScan` is never cached. Set `cache: false` to turn it off. The cache has no size limit: an expired answer is dropped only when it is next asked for or when you call `clearCache()`, so a long-running process that asks about many different packages keeps them all until then. A cached answer is the same object each time, so changing it changes what later calls return.

**Retries.** There are none. One call makes one request.

## License

Apache-2.0. See [LICENSE](LICENSE).
