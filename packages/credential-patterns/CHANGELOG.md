# Changelog

All notable changes to `@opena2a/credential-patterns` will be documented in this file.

## 0.2.0 — 2026-11-30

A minor release, as the versioning rule in the README asks of a pattern that
matches more or less than before: `aws-access` matches more, and the
`heroku`, `fly-io`, `gitlab`, `gitlab-runner` and `dockerhub` patterns match
less. Consumers that pin the catalog take the change at their next pin.

### `aws-access` matches access key IDs of 16 to 128 characters (opena2a-org/secretless-ai#135)

The IAM API gives `AccessKeyId` a length of 16 to 128 characters. The pattern
matched exactly `AKIA` and 16 more, so a shorter key was not seen and a
longer one was cut at 20 characters. It now matches `AKIA` and 12 to 124 more.

Up to 20 characters the body is read as before. Past 20 it stops where a
placeholder word (each `PLACEHOLDER_INDICATORS` entry written in `[0-9A-Z]`:
`EXAMPLE`, `PLACEHOLDER`, `XXX`, `FAKE`, `DUMMY`, `SAMPLE`, `TODO`) or the
next `AKIA` begins, and it stops at 20 characters when such a word begins
inside the first 20 and runs past them. That keeps the boundary the
20-character pattern had wherever something is glued to a key:

- A key followed directly by a placeholder word (`AKIA<16>EXAMPLE`), or by
  the rest of one (a key ending `F` followed by `AKE`), matches without the
  word. The key is reported whether or not the caller passes the pattern
  to `isKnownExample`. If the body read on past 20, the whole value would
  hold the word and the key would be set aside.
- A key written directly after an example key (`AKIA…EXAMPLE` then `AKIA…`)
  is still a match of its own, and `findRealMatch` returns it. If the body
  read on, both would be one match holding `EXAMPLE` and set aside.
- An example key, and a value with a placeholder word in its first 20
  characters, are still set aside.

`aws-sts` (`ASIA`) is unchanged.

The vendor-format sweep covers `aws-access` at 16, 17, 20 and 128 characters,
and `github-refresh` alongside the other GitHub prefixes. New tests check each
of the cases above, with and without the pattern passed, for every
placeholder word in the list. They fail if the body is a plain
`[0-9A-Z]{12,124}`.

### A run of words after HRKU-, fo1_, glpat-, GR1348941 or dckr_pat_ is not a token

The `heroku`, `fly-io`, `gitlab`, `gitlab-runner` and `dockerhub` patterns
do not match when the run after the prefix is two or more lowercase words
joined by `-` or `_`, such as a file name that holds the prefix
(`docs/glpat-rotation-runbook-for-the-platform-team.md`). Their bodies take
`_` and `-`, so such a run matched as soon as it passed the length floor, and
`findRealMatch` reported it. The run is read to its end, so the match cannot
stop early to get past the check, and for at most 255 characters, the longest
file name common file systems allow, so a line that repeats a prefix stays
linear-time; a longer lowercase run is matched as before. A real token, whose
body is random base62 or base64url text with capital letters or digits,
still matches, and so does a single lowercase run with no separator. Ids,
names, `envPrefix` and categories are unchanged, and
`CREDENTIAL_PREFIX_QUICK_CHECK` still extracts each prefix.

## 0.1.4 — 2026-11-25

### The PyPI rule matches only tokens that carry the pypi.org or test.pypi.org prefix

The `pypi` pattern matches only a token that carries the pypi.org or
test.pypi.org macaroon prefix after `pypi-`, where it matched any `pypi-`
followed by fifty or more name characters, including unit and file names that
hold `pypi-` and a long kebab-case run. Its id, name, `envPrefix` and category
are unchanged, and `CREDENTIAL_PREFIX_QUICK_CHECK` still extracts `pypi-`.
Consumers that pin the catalog take the change at their next pin.

### `isKnownExample` reads only the matched value

A full-format token on a line whose comment says "example" is reported: the
placeholder decision reads only the matched value. Before, a match was hidden
when its line held `example` anywhere, in any case, and also either held one
of `//`, `#`, `/*`, `<!--`, `-->`, `'''` or `"""` anywhere (a URL's `//`
included) or began with a doc-comment `*`, so `findRealMatch` skipped it and a
scanner built on it reported the line clean. A consumer's scan now reports a
token it hid before.
The value rules are unchanged and still hide documentation values:
`KNOWN_EXAMPLE_KEYS`, a `PLACEHOLDER_INDICATORS` word inside the value, a value
of at least 20 characters with at most 6 distinct characters, and a localhost
connection string with a demo password. `isKnownExample` keeps its `line`
parameter, so no caller changes.

### Patterns match the token formats vendors issue today (opena2a-org/secretless-ai#135)

Four patterns had a fixed length or shape that tokens issued today do not
have, so a file holding a live token was read and reported clean. Each pattern
below matches more than before. Nothing that matched before stops matching,
and no pattern was removed. `CREDENTIAL_PATTERNS` grows from 57 to 59 entries.

- **`azure` matches the 88-character Storage account key.** Azure Storage
  account keys are 512-bit; base64 of 64 bytes is 88 characters ending in
  `==`. The pattern expected `=` at character 44, so a real Storage key never
  matched. The 44-character shape (Service Bus and Event Hubs
  `SharedAccessKey`) still matches. Both still need the `AccountKey` /
  `SharedAccessKey` / `azure_*` key name in front, so an
  `"integrity": "sha512-…=="` value of the same shape stays clean.
- **`slack` matches user tokens (`xoxp-`) and secrets longer than 24
  characters.** A third numeric group is accepted, and the secret has a
  24-character floor and no maximum, so the match covers the whole token.
- **New `github-user-to-server` pattern for `ghu_` GitHub App user access
  tokens**, which nothing matched before.
- **`github-pat`, `github-oauth`, `github-app` and `github-user-to-server`
  take bodies of 36 characters or more.** GitHub says tokens will likely grow
  and to plan for up to 255 characters; a body pinned at 36 left a longer
  token's tail outside the match. `github-refresh` already had no maximum.
- **New `square-access-token` pattern for Square `EAAA` access tokens**
  (64 characters, the length of Square's documented example). `EAAA` is also
  four ordinary base64 characters, so the token must stand alone: no base64 or
  base64url character, `=` included, directly before or after it. Image data
  in a `data:` URI and `sha512-` integrity strings stay clean. A token written
  directly after `=` (`SQUARE_ACCESS_TOKEN=EAAA…`, unquoted) is not matched;
  quoted, after `:` or a space, or after `Bearer ` it is.
- `CREDENTIAL_PREFIX_QUICK_CHECK` now includes `ghu_` and `EAAA`.
- Each pattern's comment cites the vendor page its format comes from.
- Unchanged: `newrelic` (no vendor-documented body length), `telegram-bot`
  (its 35-character segment is correct) and `github-refresh`.
- **`isKnownExample(line, match, pattern?)` takes the pattern as an optional
  third argument, and `findRealMatch` passes it.** A body written as a floor
  takes a placeholder word that directly follows the token into the match
  (`xoxb-…-<24 characters>sample` is one `slack` match; with the pinned
  length it was the token, and the word stayed outside), and the
  whole-value placeholder test then dropped the token. With the pattern given,
  a placeholder word that follows a value which is a complete match on its own
  no longer marks that value as a placeholder; the part in front of the word
  still has to pass the other allowlist rules (known example, low entropy,
  comment marker). For `slack`, `github-pat`, `github-oauth`, `github-app`
  and `github-user-to-server`, whose body is a fixed length followed by an
  open run, the token may also end inside the word: when the word begins
  inside the fixed length and runs past it (`xoxb-…-<23 characters>x` then
  `xx`, `ghp_<34 characters>sa` then `mple`), the shortest prefix that is a
  complete match on its own is taken as the token, so that value is kept too,
  as it was when the first four had a pinned length. A placeholder word that
  lies wholly inside the fixed length, at its start or further in, suppresses
  the match as before. For every other pattern the part in front of the word
  has to be a complete match on its own whenever the match holds the word.
  `gitlab` and `discord-webhook` end in a part with a minimum length and no
  maximum, so their match runs on through a word written in characters that
  part allows, and such a word that begins before that part reaches its
  minimum length, such as `glpat-<10 characters>just-for-testing` or
  `…/api/webhooks/<id>/your_webhook_token`, suppresses the match as before.
  `npm`, `github-fine` and `sendgrid` end in a part of fixed length, so their
  match stops at that length: a word that begins inside that part and runs
  past it leaves only its start in the match, and the match is returned as
  before unless that start contains a placeholder word of its own. Without
  the third argument the result is unchanged.

Tests sweep every changed pattern at its minimum length, one over, and well
over, check that the match reaches the end of the value, and check that a
base64 blob holding the prefix, the pattern's own source, a `${VAR}` reference
and a placeholder-marked value produce no finding. The source-literal guard
covers the `ghu_`, `EAAA` and three-group `xoxp-` shapes.

## 0.1.3 — 2026-07-22

### `CONFIG_FILES`

- **Added `.mcp.json`** — the Claude Code project-scope MCP config. It sits at the
  project root and is committed to repos, making it a high-risk home for plaintext
  `env` credentials, yet no consumer scanned it (found by the secretless-ai 0.20.0
  release test: a planted Anthropic key in `.mcp.json` survived `scan`, `mcp-status`,
  `status`, and a PASS from `verify`).
- **Fixed the `.curse/mcp.json` typo to `.cursor/mcp.json`** — Cursor's project MCP
  config was unreachable since the entry was introduced; `.curse/` matches nothing.
- **Added `.mcp/config.json`, `.claude/settings.local.json`, and
  `.windsurf/mcp.json`** — MCP/agent config locations the org's tools already
  enumerate elsewhere (opena2a-cli `ai-config`/`detect`, secretless MCP discovery)
  but the shared scan list lacked.

### Database connection-string precision

- **`mongodb`, `postgres`, `mysql`, and `redis` now flag only URIs that embed a
  secret.** Previously any URI ≥ 10 chars matched, so the canonical
  credential-free MCP server layout (`"args":
  ["postgresql://localhost:5432/mydb"]`) produced a CRITICAL "PostgreSQL
  Connection String" finding with nothing secret in it. A URI now matches when
  it carries a userinfo password (`user:pass@`, `:pass@`), a
  `password=`/`pwd=`/`sslpassword=` query param (case-insensitive), or — redis
  only — any single userinfo token (`redis://your-password@host`): pre-ACL Redis has
  no usernames, so a lone token there is a password, not topology. For
  `postgres`/`mysql`/`mongodb`, username-only URIs (`postgres://user@host`) are
  a deliberate non-match: no password, no secret.
- **Plain `mongodb://` URIs are now covered** — the old pattern only matched
  `mongodb+srv://`, so `mongodb://root:pass@host/admin` was never detected.
- **Matches cannot cross JSON string boundaries** — the character classes
  exclude quotes and commas, so minified content like
  `{"cache":"redis://localhost:6379","owner":"ops@corp.io"}` neither
  false-positives nor gets destructively over-masked by `replace()`-based
  redaction consumers.
- **Env-var-interpolated passwords are not secrets** — the user/password
  classes exclude `$ { } | ;`, so `postgres://app:${POSTGRES_PASSWORD}@db`
  (the recommended secure shape), `$VAR` forms, markdown-table cells, and
  compound `;`-joined env lines no longer read as literal credentials. Hosts
  deliberately keep `$ { }`: a real password next to an interpolated host
  (`redis://:realpass@${REDIS_HOST}:6379`) still flags. The redis single-token
  rule carves out the literal `default@` (the standard Redis 6+ ACL username);
  other username-only redis URIs still flag on the safe side, since a lone
  userinfo token is indistinguishable from a pre-ACL password.
- **`CREDENTIAL_PREFIX_QUICK_CHECK` derives `redis` from `rediss?`, not
  `rediss`** — the prefix extractor kept the char an optional quantifier
  applies to, so consumers' `${VAR}`-line skip dropped plain `redis://` lines
  before the pattern ever ran: `redis://:realpass@${REDIS_HOST}:6379` was a
  silent miss. The extractor now trims a trailing `X?` char, with a regression
  test pinning `redis://` recognition.
- **Every run is length-bounded** (user ≤ 64, password ≤ 256, host/query ≤ 512
  chars), keeping scan time linear on scheme-stuffed one-line files
  (adversarially measured: 220 KB of repeated `postgres://` dropped from
  multi-second quadratic scans to ~30 ms); the ReDoS perf suite gains
  scheme-literal-prefixed inputs, which the previous inputs never exercised.
  Known edges, accepted: a password containing a raw unencoded `&`, `,`,
  quote, `$`, `{`, `}`, `|`, or `;` is missed or masked only partially
  (percent-encoded forms are caught), format-string templates
  (`postgres://%s:%s@%s`) still match, and secrets placed beyond ~512 chars
  into a single URI's query string are not matched.

## 0.1.2 — 2026-06-08

Name-gated AWS secret-access-key detection (ports hackmyagent's scanner rule to the shared catalog).

### New pattern

- **`aws-secret` (AWS Secret Access Key).** AWS secret keys are 40-char `[A-Za-z0-9/+]` values with no distinctive prefix, so a value-only regex would flood on every base64 blob/hash. This pattern is **name-gated**: it matches the 40-char value only when `aws … secret|private … key` or the AWS-specific full phrase `secret[_ ]access[_ ]key` precedes it (the latter catches JS-SDK `secretAccessKey` and Terraform `secret_access_key` with no nearby `aws`). The value is captured in group 1; `match[0]` includes the name token, so `.replace`-based maskers over-mask the name (fail-safe). A forward capture group is used rather than a lookbehind because a variable-width lookbehind exceeded the package's 50 ms ReDoS perf budget.

### `isKnownExample`

- **Value-aware.** Now reads the captured value (`match[1] ?? match[0]`) so the example/placeholder checks apply to the secret value of a name-gated match, not the `name = value` whole. Value-only patterns (no group 1) are unchanged.
- **Low-entropy floor.** A name-gated value of ≥20 chars with ≤6 distinct characters (e.g. `0000…`, `DEADBEEF…`) is treated as a placeholder. A real ≥20-char secret never has so few distinct characters, so genuine keys are unaffected. The `wJalr…EXAMPLEKEY` docs secret remains covered by `KNOWN_EXAMPLE_KEYS`, and `xxx`/`example`/… by `PLACEHOLDER_INDICATORS`.

## 0.1.1 — 2026-04-30

False-positive suppression release driven by `secretless-ai status` dogfooding inside the `hackmyagent` repo (4/4 reported findings were tutorial fixtures, JSDoc comments, or block-comment context that the 0.1.0 allowlist branches did not cover).

### Allowlist additions in `isKnownExample`

- **Block-comment marker recognition.** The comment-marker example branch now also fires on `/*`, `<!--`, `-->`, `'''`, `"""`, and JSDoc-continuation lines (regex `^\s*\*`). The original `//` and `#` markers continue to fire. The `example`-token gate is preserved — a comment without an explicit `example` keyword still flags real credentials.
- **Localhost + demo-password DB connection strings.** `<protocol>://user:password@host` URLs whose host is `localhost` or `127.0.0.1` AND whose password is one of `{password, password123, secret, admin, root, demo, test, changeme}` are now treated as known examples. Anchored host check defeats `localhost.evil.com` bypass attempts; production hostnames with weak passwords still fire (the finding is preserved, not silenced).
- **Bare `'fake'` placeholder.** `PLACEHOLDER_INDICATORS` now contains a bare `'fake'` substring (replacing the previous `'fake_'` and `'fake-'`). Catches `sk-proj-fake1234567890abcdefghij` style values where no underscore or dash followed `fake`.

### Code hygiene (issue #127)

- `isKnownExample` comment-marker branch reduced — the inner re-check of `lineLC.includes('example')` was redundant under the outer `&&` and unreachable for `placeholder` / `fake`. Replaced with a single `isExampleInComment` helper.
- ReDoS test expanded from one shape to ten (empty, single char, 1k/10k repeated `a`, 10k `/`, 10k after each common prefix `sk-`/`AKIA`/`ghp_`, 10k newlines, mixed long). Every pattern stays under 50ms on every input.
- Multi-real per-category test added (`findRealMatch`) — one fixture per pattern category (ai-ml / cloud / communication / developer / payment / database / auth / monitoring) asserts the `/g` promotion iterates past an allowlisted match to find a real one. A future regex edit that breaks `/g` is caught with a precise per-category diagnostic.

### Adversarial review fixes (caught pre-merge)

- **Demo-password match is case-insensitive.** `Password123` (capitalized) in a tutorial fixture now allowlists; the case-sensitive Set lookup that shipped in the first draft would have missed it.
- **IPv6 loopback `[::1]` allowlists alongside `localhost` and `127.0.0.1`.** Tutorial fixtures using IPv6 loopback are no longer flagged as real credentials. `[::2]` and other non-loopback IPv6 addresses still fire.

### Test count

165 → 227 (+62).

### Known limitation (carried over from 0.1.0)

The comment-marker example branch fires on substring presence anywhere on the line, not on actual comment context. A real credential whose value or surrounding text contains `//`, `/*`, `<!--`, `-->`, `'''`, `"""`, or a JSDoc-continuation glyph AND the word `example` somewhere on the same line will be allowlisted. This was already true in 0.1.0 (via `://` matching `//` plus `example` in hostnames). 0.1.1 expanded the marker set; the substring-match model is unchanged. A future release will replace the substring check with structural comment-context detection.

### Deferred

- The `~6 verified-against-official-docs allowlist additions` from issue #127 are deferred. Each candidate requires verification against AWS / OpenAI / GitHub doc pages and a per-pattern test; that scope did not fit this release window. Tracking continues in #127.

## 0.1.0 — 2026-04-29

Initial release. Pure relocation of the credential pattern catalog from `secretless-ai` (`src/patterns.ts` and `findRealMatch` / `isKnownExample` from `src/scan.ts`). No regex changes, no semantic changes — every input that matched in `secretless-ai 0.16.2` continues to match here.

### Exports

- `CREDENTIAL_PATTERNS` — 56 patterns across ai-ml, cloud, communication, developer, payment, database, auth, and monitoring categories.
- `CREDENTIAL_PREFIX_QUICK_CHECK` — auto-generated prefilter regex.
- `KNOWN_EXAMPLE_KEYS`, `PLACEHOLDER_INDICATORS` — allowlist data.
- `SECRET_FILE_PATTERNS`, `CONFIG_FILES`, `SOURCE_FILE_EXTENSIONS`, `SOURCE_SKIP_DIRS` — file-system scan rules.
- `findRealMatch`, `isKnownExample` — match-with-allowlist helpers.
- `CredentialPattern` — pattern interface type.

### Provenance

`0.1.0` is a manual one-shot bootstrap publish (`npm publish --access public`). From `0.1.1` onward the package publishes via npm Trusted Publishing through `.github/workflows/release.yml`, which attaches SLSA v1 attestations.

### Consumers (planned)

- `secretless-ai 0.17.0` (PR 2) — replaces local `src/patterns.ts` with this package.
- `hackmyagent` (PR 3) — replaces `src/plugins/credvault.ts`'s parallel pattern copy and switches `src/plugins/secretless.ts` from runtime `import('secretless-ai')` to a compile-time dep on this package.
