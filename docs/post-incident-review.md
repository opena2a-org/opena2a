# Post-incident review

Run `opena2a identity integrate` once in a project: it wires Secretless, ConfigGuard, ARP, HackMyAgent and Shield to the local agent identity, records the selection in `.opena2a/agent.yaml` in that project and copies the events those tools have recorded so far into a single local audit log. From then on, each time `opena2a identity audit` reads that log in that project, it first copies the tools' new events into it; `opena2a identity trust` and `opena2a identity check-trust` copy them as well, before they score. After `opena2a identity integrate --no-auto-sync` none of the three does: `opena2a identity sync` copies them then. The copy leaves some events out and repeats others: see "What the copy leaves out, and what it repeats" below before you count events. No decorator in your agent code. No server. When something goes wrong:

```bash
opena2a identity audit --limit 200
# The 200 most recent lines of the log in one table, in the order they
# were written: ARP runtime events, HackMyAgent scan findings,
# ConfigGuard signatures, the Secretless configuration and Shield
# events, beside the events the CLI logged itself. Without --limit,
# the 10 most recent. While the agent is connected to an AIM server
# this prints the server's log instead: see below.

jq 'select(.result == "denied")' ~/.opena2a/aim-core/audit.jsonl
# The lines whose `result` is `denied`, read from the log file: a line
# written with `opena2a identity log --result denied`, a critical or
# high HackMyAgent finding, an ARP violation or threat, and an event
# Shield's log records as `blocked`. A finding and an ARP event are in
# this list though nothing was denied, and a command a Shield policy
# denied is not in it: the next line prints those.

jq 'select(.plugin == "shield" and .metadata.verdict == "deny")' ~/.opena2a/aim-core/audit.jsonl
# The commands a Shield policy in mode `enforce` denied. Their `result`
# is `allowed`, so the line above prints none of them.

tail -n 1 ~/.opena2a/aim-core/audit.jsonl
# one line of the log; this one was written by `opena2a identity log`:
# {"timestamp":"2026-12-29T16:13:30.928Z","action":"db:write","target":"customers","result":"denied","plugin":"cli","seq":2,"prevHash":"3bb86acd40cbdfa60e51065f560e43090e37636db56940a5087f360da72d0350","sig":"9Uqa9P2jNA9IdLUXwYmVWjCXQ9c6scwEoAhihRqS1kGHxTjlYKNBtaAz7r9uHEHCaqIXsyAhABA4lTOvmy+sDA=="}

tail -n 2 ~/.opena2a/aim-core/audit.jsonl | head -n 1 | tr -d '\n' | shasum -a 256
tail -n 1 ~/.opena2a/aim-core/audit.jsonl | jq -r .prevHash
# the same 64 hex digits twice: the last line links to the line before it

node -e 'const r = require("@opena2a/aim-core").verifyAuditLog(process.argv[1]); console.log(r); process.exit(r.ok ? 0 : 1)' ~/.opena2a/aim-core
# every link and every signature, the rotated files included. An edited
# line gives `ok: false`, exit code 1 and the first line that fails.
# Run it where the `@opena2a/aim-core` package is installed.
```

The audit log lives at `~/.opena2a/aim-core/audit.jsonl`, or at `$OPENA2A_HOME/aim-core/audit.jsonl` when `OPENA2A_HOME` is set. Append-only, and readable by its owner alone (mode 600). Rotation at 50 MB: the first write to a log larger than that renames it to `audit.jsonl.<time>.<pid>.<random>` in the same folder and starts a new `audit.jsonl`; the last 5 rotated files are kept. The local table of `opena2a identity audit` and the `jq` lines above read `audit.jsonl` only, so name a rotated file to read it. To forward to Splunk or Sentinel, follow `audit.jsonl` by name (`tail -F`): after a rotation that name is a new file, and a reader that keeps the old file open (`tail -f`) gets no line written after it.

All of the above is the local log. `opena2a identity audit` leaves it aside while the agent is connected to an AIM server: while the file `identities/server.json` in the folder of the log names a server and an agent, and the command has one of these for that server: an API key or a token in that file, a login that has not expired, a key in the variable `OPENA2A_INTERNAL_API_KEY`, or a key typed as `opena2a identity audit --api-key <key>`. The command then prints that server's audit log instead, under the heading `Server Audit Log`: it shows no line of the local log and copies no tool event into it. `opena2a identity connect`, `opena2a identity create --server <url>` and `opena2a setup` each store such a connection, and `opena2a identity disconnect` removes it. `opena2a identity audit --verbose` prints the local table below the server's, with the tools' new events copied first. When the server does not answer, a warning on stderr says so, and the command copies and prints the local log as it does without a server. The lines of the code block that name the file read the local log in every case.

## What the copy leaves out, and what it repeats

Shield events at or after a break in the chain of Shield's own event log are not copied; those before the break are. That log is `~/.opena2a/shield/events.jsonl`, also when `OPENA2A_HOME` is set, and the events stay in it. `opena2a identity integrate` and `opena2a identity sync` say how many they left out, in a line that ends `not imported (unverified)`. `opena2a identity audit`, `opena2a identity trust` and `opena2a identity check-trust` leave the same events out and print nothing about it, so the table of `opena2a identity audit` can lack Shield events without a sign of it: run `opena2a identity sync` to see the count, and `opena2a shield selfcheck` to see at which event the chain breaks.

An ARP event that `opena2a shield monitor` has taken into Shield's log is not copied from there: it is copied once, from ARP's own records in the project, with `arp` as `plugin`.

A tool event can be in the log more than once. The copy takes an event for new when its `sourceEventId` is not that of one of the 10,000 newest lines of `audit.jsonl` at that moment. An event whose copy has 10,000 or more lines after it, or is in a rotated file, is copied again, whichever of the five commands does the copying. Count a tool event once per `sourceEventId`.

A line of `audit.jsonl` that is not JSON stops `opena2a identity audit`: it prints `Failed to read audit log` with the reason on stderr, shows no table and exits with code 1. The check of every link and every signature above gives `ok: false` and the number of that line.

## The fields of a line

Each line is one JSON object:

| Field | Meaning |
|-------|---------|
| `timestamp` | When the line was written, in UTC. For an event copied from a tool that is the time of the copy, not the time the tool recorded |
| `plugin` | Who wrote the line: `cli` for `opena2a identity log`, or the name it was given with `opena2a identity log --plugin <name>`; `opena2a-cli` for a line the CLI writes about one of its own commands; `aim-core` for the line that records the creation of the agent identity; `arp`, `hma`, `configguard`, `secretless` or `shield` for an event copied from a tool |
| `action` | What was done |
| `target` | What it was done to |
| `result` | `allowed`, `denied` or `error`. On a line from `opena2a identity log` it is the value given with `opena2a identity log --result <result>`, and `allowed` without one. On an event copied from a tool the copy sets it, and `denied` there does not always mean that something was denied. HackMyAgent: `denied` for a finding of severity critical or high, `error` for any other finding. ARP: `denied` for a violation or a threat, `error` for an anomaly, `allowed` for any other event. Shield: `denied` for an event whose `outcome` in Shield's log is `blocked`, as for a tampered config file found by `opena2a guard verify --enforce`; `allowed` for every other event. That includes a command `opena2a shield evaluate` found denied by a policy in mode `enforce`: Shield records it with `monitored` as `outcome`, and the copy keeps the denial in `metadata` alone, as `deny` in `verdict`. A ConfigGuard signature and the Secretless configuration are `allowed` |
| `metadata` | On an event copied from a tool: its details, with `sourceEventId`, the id the copy knows the event by. That is the `id` the event has in the tool's own records for an ARP event, a Shield event and a HackMyAgent finding that has one. The copy makes it up for the others: from the check and the file of a HackMyAgent finding without one, from the file and the time of a ConfigGuard signature, from the path of the Secretless configuration |
| `seq` | Position of the line in the chain, counted from 1 |
| `prevHash` | SHA-256 (hex) of the bytes of the line before; 64 zeros on the first line of a log |
| `sig` | Ed25519 signature (base64) by the agent key over the line without `sig` |

Four commands leave a line of their own, with `opena2a-cli` as `plugin` and `allowed` as `result`. `opena2a identity integrate` writes `identity.attach` and `opena2a identity detach` writes `identity.detach`, each with the project folder as `target`. `opena2a identity connect` writes `identity.connect` and `opena2a identity disconnect` writes `identity.disconnect`, each with the URL of the server as `target`.

The line that records the creation of the agent identity is the first line of a log that starts with that identity: its `action` is `identity_created`, its `plugin` is `aim-core`, and it also carries `type` and `agentId`. The public half of the agent key is `publicKey` in `identity.json`, in the same folder as the log.

Lines at the start of a log that carry no `seq`, `prevHash` or `sig` were written before the lines were chained. The check of every link and every signature above cannot vouch for them: it counts them in `beforeChain` and says so in `notes`. `opena2a identity audit` shows them like any other line.

Encryption at rest is filesystem-level. The JSONL stores unencrypted so `grep` and `jq` work without ceremony. For compliance use cases, encrypt the folder that holds the log with FileVault on macOS, LUKS on Linux, or BitLocker on Windows, or ship to a KMS-backed log aggregator.
