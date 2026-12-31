# Post-incident review

Once `opena2a identity integrate` runs once, every event the OpenA2A toolchain captures auto-bridges into a single local audit log. No decorator in your agent code. No server. When something goes wrong:

```bash
opena2a identity audit --limit 200
# 200 most recent events: credential injections, file accesses, config
# changes, scan findings, ARP runtime events. All in one timestamp-
# ordered table, sourced from Secretless, HackMyAgent, ConfigGuard,
# Shield, and ARP.

jq 'select(.result == "denied")' ~/.opena2a/aim-core/audit.jsonl
# just the denies, read from the log file
```

The audit log lives at `~/.opena2a/aim-core/audit.jsonl`, or at `$OPENA2A_HOME/aim-core/audit.jsonl` when that variable is set. Append-only. A write that finds `audit.jsonl` larger than 50 MB renames it to `audit.jsonl.<time>.<pid>.<random>` in the same folder and starts a new `audit.jsonl`. The 5 newest renamed files are kept; older lines are in those files. Forward to Splunk or Sentinel via the standard tail-and-forward pattern.

## The chain fields

`seq` is one more than the `seq` of the line before, and 1 when there is no line before or the line before carries none. `prevHash` is the SHA-256 (hex) of the bytes of the line before, without its line end, and 64 zeros when there is no line before.

In a rotated log, the line before the first line of the new `audit.jsonl` is the last line of the renamed file, so that first line continues the count and carries that line's hash, not zeros. In a log older than the chain, the first lines carry no `seq`, `prevHash` or `sig`; the first chained line after them has `seq` 1 and the hash of the last of them.

With the agent key in the folder of the log, a line ends with `sig`, the key's Ed25519 signature (base64) over the line without `sig`; `publicKey`, the public half of that key, is in `identity.json` beside the log.

Encryption at rest is filesystem-level. The JSONL stores unencrypted so `grep` and `jq` work without ceremony. For compliance use cases, encrypt `~/.opena2a/` with FileVault on macOS, LUKS on Linux, or BitLocker on Windows, or ship to a KMS-backed log aggregator.
