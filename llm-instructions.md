# LLM instructions for the opena2a CLI

## What opena2a is

`opena2a` is the command-line front door to the OpenA2A security tools. It assesses an AI agent project for hardcoded credentials and unsafe configuration, applies the fixes, and hands scanning and credential storage to HackMyAgent and Secretless. Package trust lookups query the OpenA2A Registry API directly.

## How to run it

Requires Node.js 22.12 or later.

Without installing:

`my-agent` is the path to your project; run the command from the directory that contains it.

```bash
npx opena2a-cli init my-agent
```

Then apply the fixes and build the full report:

```bash
npx opena2a-cli protect my-agent
npx opena2a-cli review my-agent
```

Installed:

```bash
npm install -g opena2a-cli             # installs the opena2a command
brew install opena2a-org/tap/opena2a   # or with Homebrew
```

## Commands

These lines use the installed command; with npx, write `npx opena2a-cli` in place of `opena2a`.

Quick start, in order:

1. `opena2a init`
2. `opena2a protect`
3. `opena2a review`

Scan & Harden:

- `opena2a init`: Assess your project security posture (read-only scan; use "shield init" for full setup)
- `opena2a scan`: Scan AI agent for security vulnerabilities (HackMyAgent)
- `opena2a check`: Security check for an npm package, MCP server, skill or GitHub repo
- `opena2a detect`: Discover AI agents running on this machine and check their security posture
- `opena2a protect`: Detect and migrate credentials to encrypted vault
- `opena2a comply`: Classify content for PII, credentials, and regulated data before it reaches an LLM
- `opena2a benchmark`: Map a project directory to OASB-1 controls; evaluates only a subset (e.g. 3 of 39 at L1)
- `opena2a harden-skill`: Harden a skill file: add frontmatter, permission boundaries, and integrity pin

Identity:

- `opena2a identity`: Agent identity management (list, init, create, trust, check-trust, audit, log, policy, check, sign, verify, integrate, detach, sync, connect, disconnect, tag, mcp, activity, suspend, reactivate, revoke)
- `opena2a skill`: Skill management: create secure skills with a hash pin and heartbeat
- `opena2a mcp`: MCP server identity management (audit|sign|verify)
- `opena2a trust`: Look up the registry trust profile for a package (read-only)
- `opena2a claim`: Claim ownership of a discovered agent in the trust registry

Governance:

- `opena2a scan-soul`: Scan governance file for behavioral safety coverage (ABGS)
- `opena2a harden-soul`: Generate or improve governance file with ABGS templates
- `opena2a guard`: Config file integrity signing and verification (sign, verify, status, watch, diff, policy, hook, resign, snapshot, harden)
- `opena2a shield`: Unified security orchestration ("shield init" runs full 11-step setup; also: status, log, selfcheck, policy, evaluate, recover, report, session, baseline, suggest, explain, triage, monitor)

Runtime:

- `opena2a runtime`: Agent runtime protection (start|status|tail|init)
- `opena2a review`: Run all security checks and open unified HTML dashboard
- `opena2a status`: Show security status of current project
- `opena2a baselines`: Collect behavioral observations for crowdsourced agent profiles (opt-in)

Secrets:

- `opena2a secrets`: Manage credentials for AI coding tools (Secretless)
- `opena2a broker`: Identity-aware credential broker daemon

Training:

- `opena2a train`: Launch vulnerable AI agent for training (DVAA)
- `opena2a demo`: Run interactive demos (scenarios: aim, dvaa)

Other:

- `opena2a telemetry`: Inspect or toggle usage telemetry: on | off | status
- `opena2a publish`: Verify package trust score before publishing
- `opena2a login`: Authenticate with an AIM server via browser login
- `opena2a logout`: Remove stored authentication credentials
- `opena2a whoami`: Show current authentication status
- `opena2a self-register`: Register OpenA2A tools in the public registry with security scan results
- `opena2a verify`: Hash installed OpenA2A tools and look the hashes up in the registry
- `opena2a admin`: Registry operator tooling (sensors list-pending|approve|reject)
- `opena2a setup`: One-command agent setup: authenticate, create identity, discover MCPs, show trust score
- `opena2a watch`: Live tail of agent activity events (like kubectl logs)
- `opena2a config`: Manage OpenA2A configuration
- `opena2a rollback`: Undo the changes the last secure --fix made, from its backup (HackMyAgent)
- `opena2a fix-all`: Run every fix plugin: credentials, AI visibility, signing, skill safety (HackMyAgent)
- `opena2a nanomind`: Install or check the NanoMind-Guard daemon that check --nanomind uses (HackMyAgent)
- `opena2a registry`: Query OpenA2A Trust Registry for package security data
- `opena2a crypto`: Cryptographic inventory and PQC readiness (CryptoServe)

## Running it on someone's behalf

- `init` changes nothing in the project. Under the home directory it appends to the Shield event log `~/.opena2a/shield/events.jsonl`, caches the advisory list and, depending on telemetry, writes or deletes `~/.config/opena2a/telemetry.json`: [what init writes](docs/commands.md#what-init-writes) lists each file and its condition. It needs Node.js 22.12 or later, and exits 1 while a critical finding is open, 0 otherwise.
- `protect` moves each hardcoded credential out of the source files into Secretless, which stores it outside the project (a local vault or the OS keychain), and rewrites the source to read environment variables.
- `review` downloads the NanoMind model files on its first run and opens an HTML report in the browser; `--no-open` skips the browser.
- Telemetry is on by default. `opena2a` sends usage events to the OpenA2A Registry at `api.oa2a.org`.
- Turn it off for one run with `OPENA2A_TELEMETRY=off`, or for every run with `opena2a telemetry off`.

## Where things are in a clone

- `packages/ai-classifier/`: `@opena2a/ai-classifier`: Tier-based AI package classification (native / adjacent / unrelated) for OpenA2A trust tooling
- `packages/aim-core/`: `@opena2a/aim-core`: Lightweight agent identity library — Ed25519 identity, local audit log, capability policy, trust scoring. No server required.
- `packages/atx-verify/`: `@opena2a/atx-verify`: Spec-compliant offline verifier for ATX (Agent Trust eXtension) credentials: Ed25519 and ML-DSA-65 signature verification over the canonical payload (v1.0 pipe / v1.1 JCS RFC 8785), expiry, revocation, issuer-trust, and issuer-chain checks. Byte-for-byte interoperable with the Go and Python reference verifiers.
- `packages/check-core/`: `@opena2a/check-core`: Data-shape and orchestration primitives for the `check` command across OpenA2A CLIs. One implementation of input classification, registry → scan-on-miss flow, download-error translation, and canonical CheckOutput schema — used by hackmyagent and ai-trust.
- `packages/cli/`: `opena2a-cli`: Unified CLI for the OpenA2A security platform
- `packages/cli-ui/`: `@opena2a/cli-ui`: Shared terminal UI primitives for OpenA2A CLIs (score meter, trust level legend, verdict colors, observations + verdict block, analyst-render, check block, check rich-block (skill+mcp), not-found block, next-steps, version-line, telemetry-command)
- `packages/contribute/`: `@opena2a/contribute`: Shared community trust data contribution client for OpenA2A tools
- `packages/credential-patterns/`: `@opena2a/credential-patterns`: Canonical credential regex catalog and match-with-allowlist helpers for OpenA2A security tools (secretless-ai, hackmyagent).
- `packages/registry-client/`: `@opena2a/registry-client`: HTTP client for the OpenA2A Registry trust query endpoints. Shared by hackmyagent, opena2a-cli, and ai-trust.
- `packages/shared/`: `@opena2a/shared`: Shared types, config schema, and utilities for the OpenA2A platform
- `packages/telemetry/`: `@opena2a/telemetry`: Tier-1 usage telemetry SDK for OpenA2A CLIs and tools. Fire-and-forget, opt-out, no content collection.
- `docs/`: [docs/commands.md](docs/commands.md), [docs/getting-started.md](docs/getting-started.md), [docs/USE-CASES.md](docs/USE-CASES.md)
- `scripts/`

To build from a clone, see [Development Setup](CONTRIBUTING.md#development-setup).
