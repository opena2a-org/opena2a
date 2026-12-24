# Post-incident review

`opena2a identity integrate`, run once in a project directory, writes `.opena2a/agent.yaml` there and copies what the OpenA2A tools have recorded into one local audit log. No decorator in your agent code, and no server is needed. The identity itself is described under [Give an agent an identity](commands.md#give-an-agent-an-identity).

Nothing copies a tool's record into the log at the moment the tool writes it. The copy is an import. `opena2a identity sync` runs one. `opena2a identity audit` runs one before it prints the local log, unless the project was integrated with `--no-auto-sync`. Both act on the current directory, or on the one `--dir` names. In a directory where integrate has not run, sync stops with exit code 1 and audit prints the log without importing. So when something goes wrong, import first, then read:

```bash
opena2a identity sync
# in the directory where you ran integrate: imports what the tools have
# recorded since the last import and prints how many entries it wrote

opena2a identity audit --limit 200
# the 200 most recent entries (10 without --limit), oldest first, one per
# line: time in UTC, action, target, result, [plugin]

jq 'select(.result == "denied")' ~/.opena2a/aim-core/audit.jsonl
# the entries whose result is denied, read from the log file

jq 'select(.metadata.verdict == "deny")' ~/.opena2a/aim-core/audit.jsonl
# the Shield policy denies recorded under enforce: their result is allowed
```

With an agent connected to an AIM server (`opena2a identity connect`) and a credential stored for that server, `opena2a identity audit` prints the server's audit log instead: it imports nothing and does not show the local log. Add `--verbose` and it goes on to the local log after the server's, importing as described above. If the request to the server fails, it prints a warning and the local log. `opena2a identity sync` and the `jq` lines read and write the local file either way.

## What an entry holds

Each line of the file is one JSON object.

| Field | What it holds |
|---|---|
| `timestamp` | When the entry was written to this log, ISO 8601 in UTC. For an imported entry that is the time of the import, not the time the tool recorded the event. |
| `action` | What happened. An imported entry's action starts with the tool's name. |
| `target` | What it happened to, for example a command, a host or a file path. |
| `result` | `allowed`, `denied` or `error`. What each means depends on the tool: see the next table. |
| `plugin` | Where the entry came from: one of the tools below, `opena2a-cli` for an identity command's own entry, such as `identity.attach` from integrate, or `cli` for an entry written by hand with `opena2a identity log`, unless its `--plugin` names another. |
| `metadata` | An object the import adds. An entry written with `opena2a identity log` has none. |

The entries are in the order they were written, which for imported entries is the order of the imports. The log itself has no hash chain or signature: nothing in the file shows whether a line was changed or removed later.

## What each tool's entries say

| `plugin` | Imported from | `action` | `result` | `metadata` keys |
|---|---|---|---|---|
| `shield` | `~/.opena2a/shield/events.jsonl`, the Shield event log. ConfigGuard writes its events there too, and they are imported under this plugin. | `shield.` and the Shield event's action, for example `shield.command.monitored` | `denied` when the Shield event's outcome is `blocked`, `allowed` for every other outcome | `sourceEventId`, `severity`, `category`, `outcome`, and `verdict` when the Shield event has one |
| `arp` | `.opena2a/arp/events.jsonl` in the project | `arp.`, the event's source and its category, for example `arp.process.violation` | `denied` for the categories `violation` and `threat`, `error` for `anomaly`, `allowed` for any other | `sourceEventId`, `severity`, `description`, `classifiedBy` |
| `hma` | `.opena2a/hma/last-scan.json` in the project, or `.opena2a/hma/scan-results.json` when that is absent | `hma.` and the finding's check ID | `denied` for a finding of severity `critical` or `high`, `error` for any other severity | `sourceEventId`, `severity`, `description`, `remediation` |
| `configguard` | `.opena2a/guard/signatures.json` in the project, which `opena2a guard sign` writes: one entry per signature in it | `configguard.sign` | `allowed` | `sourceEventId`, `hash`, `signedAt`, `signedBy` |
| `secretless` | `.secretless.json` in the project, or `~/.secretless/config.json` when that is absent: one entry saying the file exists | `secretless.configured` | `allowed` | `sourceEventId`, `backend`, `secretCount` |

A key is absent from `metadata` when the tool's record has no value for it. No `opena2a` command writes the two HackMyAgent scan files or the two Secretless files today, so those two rows produce entries only when something else has put such a file there.

`result` is not the same thing in every row, so `select(.result == "denied")` is not the list of what was stopped:

- It misses the Shield policy denies. `opena2a shield evaluate`, which the shell hook runs before each command, cannot see whether the shell went on to run the command, so under `mode: enforce` it records a deny as outcome `monitored` with verdict `deny`. The import turns that into `result: "allowed"` with `metadata.verdict: "deny"`; select those with `.metadata.verdict == "deny"`. Under `monitor` and `adaptive` a match of a deny rule has no verdict: it is `result: "allowed"` with action `shield.command.monitored`.
- It includes every HackMyAgent finding of severity `critical` or `high` and every ARP violation or threat, and the entry does not say whether anything was blocked.

`metadata.sourceEventId` is what the import uses to recognise a record it has already written. For Shield and ARP it is the `id` of the event in the tool's own log, which also holds the time the tool recorded it. For the other tools the import builds it: `guard-`, the file path, `-` and the signing time for ConfigGuard; `secretless-config-` and the path of the configuration file for Secretless; and, for a HackMyAgent finding that has no `id` of its own, `hma-`, the check ID, `-` and the file. A ConfigGuard entry keeps the signing time in `metadata.signedAt`.

A Shield event at or after a break in the event log's hash chain is not imported: sync prints how many it left out and `opena2a shield selfcheck` inspects the log.

## The file

The audit log lives at `~/.opena2a/aim-core/audit.jsonl`, or at `$OPENA2A_HOME/aim-core/audit.jsonl` when `OPENA2A_HOME` is set. The file is readable and writable by its owner only (mode 600, in a directory of mode 700), and the CLI only appends to it.

Rotation at 50 MB: a write that finds the file larger than that renames it to `audit.jsonl.` followed by the time in milliseconds, the process ID and eight random hex digits, and starts a new `audit.jsonl`. The 5 newest renamed files are kept and older ones are deleted. `opena2a identity audit` and the `jq` lines above read `audit.jsonl` only, so after a rotation read the renamed files as well. The first import after a rotation writes the tools' records again as new entries, because the import looks for `metadata.sourceEventId` in `audit.jsonl` alone, and there only in its last 10,000 entries. Two entries with the same `metadata.sourceEventId` are one record.

Forward to Splunk or Sentinel via the standard tail-and-forward pattern, following the file by name because rotation renames it, and as the user who owns it.

Encryption at rest is filesystem-level. The JSONL stores unencrypted so `grep` and `jq` work without ceremony. For compliance use cases, encrypt `~/.opena2a/` with FileVault on macOS, LUKS on Linux, or BitLocker on Windows, or ship to a KMS-backed log aggregator.
