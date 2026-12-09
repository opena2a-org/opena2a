# Post-incident review

Run `opena2a identity integrate` once in your project and the OpenA2A tools there feed one local audit log: every later `opena2a identity audit`, `opena2a identity trust` or `opena2a identity sync` run in that project first imports the new events of Shield, ARP, HackMyAgent, ConfigGuard and Secretless, then reads the log. No decorator in your agent code. No server. When something goes wrong, run these in the project directory (or add `--dir` and its path):

```bash
opena2a identity audit --limit 200
# the 200 most recent entries, oldest first, in one table: what the
# integrated tools reported and what opena2a logged itself, each with
# its time, action, target, result and source.

jq 'select(.result == "denied")' ~/.opena2a/aim-core/audit.jsonl
# just the denies, read from the log file
```

With no `--limit`, `opena2a identity audit` shows the last 10 entries. The jq line reads the file as it stands and imports nothing, so run `opena2a identity audit` or `opena2a identity sync` first to bring in the tools' latest events. If this identity is connected to an AIM server, `opena2a identity audit` shows the server's log instead; add `--verbose` to see the local log after it.

## Where each entry comes from

| Source | Read from | `plugin` | `action` | `result` is `denied` when |
|---|---|---|---|---|
| Shield | `~/.opena2a/shield/events.jsonl` | `shield` | `shield.<action>` | Shield blocked the action; a policy deny that Shield only monitored reads `allowed`, with `verdict` set to `deny` in `metadata` |
| ARP | `.opena2a/arp/events.jsonl` in the project | `arp` | `arp.<source>.<category>` | the category is `violation` or `threat`; `anomaly` gives `error` |
| HackMyAgent | `.opena2a/hma/last-scan.json` in the project | `hma` | `hma.<checkId>` | the finding is `critical` or `high`; any other severity gives `error` |
| ConfigGuard | `.opena2a/guard/signatures.json` in the project | `configguard` | `configguard.sign` | never: one `allowed` entry per signed file |
| Secretless | `.secretless.json` in the project, else `~/.secretless/config.json` | `secretless` | `secretless.configured` | never: one `allowed` entry for the config file, with its backend and number of secrets, not one per credential use |
| `opena2a identity integrate` | | `opena2a-cli` | `identity.attach` | never |
| `opena2a identity log --action db:write --target customers --result denied` | | `cli`, or the value of `--plugin` | the value of `--action` | the value of `--result` is `denied` |

An event is imported once: a later import skips the events already in the log. The first `opena2a identity integrate` turns on all five tools, so a tool you set up afterwards is picked up without running it again. The [command list](commands.md#give-an-agent-an-identity) has the other identity commands.

## What an entry holds

Each line of the log is one JSON object with these fields:

- `timestamp`: when the entry was written, in ISO 8601 UTC. An imported event carries the time of the import, not the time the tool recorded it.
- `action`: what happened (see the [table](#where-each-entry-comes-from)).
- `target`: what it happened to: a file, a command, a host or a config path.
- `result`: `allowed`, `denied` or `error`.
- `plugin`: where the entry came from (see the [table](#where-each-entry-comes-from)).
- `metadata`: on imported events only. It holds `sourceEventId`, the event's id in the tool it came from, and what that tool adds, such as `severity` from Shield, ARP and HackMyAgent.

The `identity log` line in the table writes this entry: `{"timestamp":"2026-12-09T02:48:11.360Z","action":"db:write","target":"customers","result":"denied","plugin":"cli"}`

## Where the log lives

The audit log lives at `~/.opena2a/aim-core/audit.jsonl`, or at `$OPENA2A_HOME/aim-core/audit.jsonl` when `OPENA2A_HOME` is set; Shield's own event log stays at `~/.opena2a/shield/events.jsonl` either way. The folder is created readable by its owner only (mode 700) and the file likewise (mode 600). Append-only: entries are added, never edited. When a write finds the file over 50 MB, it first renames the file to `audit.jsonl.<time>.<pid>.<random>` and starts a new one; the five most recent renamed files are kept and older ones are deleted. `opena2a identity audit` and the jq line read only the current file. Forward to Splunk or Sentinel via the standard tail-and-forward pattern, following the file by name so that a rotation does not end the forward.

Encryption at rest is filesystem-level. The JSONL stores unencrypted so `grep` and `jq` work without ceremony. For compliance use cases, encrypt `~/.opena2a/` with FileVault on macOS, LUKS on Linux, or BitLocker on Windows, or ship to a KMS-backed log aggregator.
