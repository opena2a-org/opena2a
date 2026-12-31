> **[OpenA2A](https://github.com/opena2a-org/opena2a)**: [CLI](https://github.com/opena2a-org/opena2a) · [HackMyAgent](https://github.com/opena2a-org/hackmyagent) · [Secretless](https://github.com/opena2a-org/secretless-ai) · [AIM](https://github.com/opena2a-org/agent-identity-management) · [Browser Guard](https://github.com/opena2a-org/AI-BrowserGuard) · [DVAA](https://github.com/opena2a-org/damn-vulnerable-ai-agent)
# opena2a

Open-source security platform for AI agents. Installed as `opena2a-cli` on npm. In the command below, `my-agent` is the path to your project; run the command from the directory that contains it. The `mkdir -p` line leaves a project that is already there as it is, and makes an empty one to try `review` on if you have none.

```bash
mkdir -p my-agent
npx opena2a-cli review my-agent
```

`review` exits 0 when the composite score is 50 or higher and 1 when the score is below 50. Exit code 1 is the designed result for a low score such as the 30 in the sample below, not a failure of the command. Exit code 2 is a command error: with no `my-agent` directory where you ran the command, it prints `Directory not found` and exits 2.

```
  OpenA2A Security Review  v0.8.21

  Findings
  -----------------------------------------------
  Credential scan        3 hardcoded keys
  Shadow AI              2 agents, 4 MCP servers
  Config integrity       unsigned
  Governance             no SOUL.md
  -----------------------------------------------
  Security Score   30 / 100  -> 85 by running opena2a protect

  Run: opena2a protect    (fix all findings)
```

Install globally if you prefer:

```bash
npm install -g opena2a-cli
brew tap opena2a-org/tap && brew install opena2a
```

## Built-in Help

You do not need this README. The CLI has built-in discovery:

```bash
opena2a ?                           # Contextual recommendations for your project
opena2a ~shadow ai                  # Semantic search across all commands
opena2a find hardcoded credentials  # Natural language command matching
opena2a                             # Interactive guided wizard (no args)
```

The NanoMind classifier check on natural-language commands is off unless `OPENA2A_NANOMIND_BLOCK=1` is set; it has no measured false-positive figure yet.

## Commands

| Command | What it does |
|---------|-------------|
| `opena2a setup` | One-command onboarding — auth, identity, MCP discovery, trust score |
| `opena2a review` | Full security dashboard — HTML report, 6-phase assessment |
| `opena2a detect` | Find shadow AI agents, MCP servers, AI configs. Governance score. |
| `opena2a detect --report` | Executive HTML report |
| `opena2a detect --export-csv` | Asset inventory for CMDB/ServiceNow |
| `opena2a init` | Read-only security assessment with trust score |
| `opena2a protect` | Fix everything — credentials, .gitignore, config signing |
| `opena2a comply` | Classify content for PII, credentials, and regulated data before it reaches an LLM |
| `opena2a watch` | Live tail of agent activity events |
| `opena2a identity create` | Cryptographic identity for your project |
| `opena2a identity mcp attach` | Auto-discover and attach MCP servers |
| `opena2a identity integrate` | Wire security tools to identity (audit + trust) |
| `opena2a harden-soul` | Generate SOUL.md governance rules |
| `opena2a scan` | 318 security checks via HackMyAgent |
| `opena2a mcp audit` | Audit MCP server configurations with trust scores |
| `opena2a guard sign` | Sign config files for tamper detection |
| `opena2a shield init` | Full security setup — all of the above, one command |

## Ecosystem

Each command routes to a specialized tool. HackMyAgent, Secretless AI and ai-trust are npm dependencies of `opena2a-cli`, installed with it. CryptoServe (`opena2a crypto`) is a Python package: it runs as `python3 -m cryptoserve` (install it with `pip install cryptoserve`), or as `pipx run cryptoserve` when no Python 3 is found. DVAA (`opena2a train`) runs as a Docker container, so it needs Docker.

| Command | Tool | Description |
|---------|------|-------------|
| `detect` | Shadow AI | Discover AI agents, MCP servers, AI configs |
| `identity` | [AIM](https://github.com/opena2a-org/agent-identity-management) | Cryptographic identity, audit logs, trust scoring |
| `scan` | [HackMyAgent](https://github.com/opena2a-org/hackmyagent) | 318 security checks, attack simulation, auto-fix |
| `secrets` | [Secretless AI](https://github.com/opena2a-org/secretless-ai) | Credential management for AI coding tools |
| `comply` | [AIComply](https://github.com/opena2a-org/aicomply) | Inline PII/credential/regulated-data classifier for agent I/O. Python? `pip install aicomply` |
| `mcp` | MCP Security | Audit, sign, and verify MCP server configurations |
| `benchmark` | [OASB](https://github.com/opena2a-org/open-agent-security-benchmark) | Maps a project directory to OASB-1 controls; evaluates only a subset (3 of 39 at L1) |
| `train` | [DVAA](https://github.com/opena2a-org/damn-vulnerable-ai-agent) | Vulnerable AI agent for security training |

## Use Cases

- [Developer using AI coding tools](https://github.com/opena2a-org/opena2a/blob/main/docs/use-cases/developer.md) — 5 minutes
- [Security team assessing AI risk](https://github.com/opena2a-org/opena2a/blob/main/docs/use-cases/security-team.md) — 10 minutes
- [MCP server author](https://github.com/opena2a-org/opena2a/blob/main/docs/use-cases/mcp-server-author.md) — 15 minutes
- [CI/CD pipeline integration](https://github.com/opena2a-org/opena2a/blob/main/docs/use-cases/ci-cd.md)

## Docs

Full command reference, Shield subcommands, scope drift detection, behavioral governance, credential patterns, and CI/CD examples: [opena2a.org/docs](https://opena2a.org/docs)

## Requirements

- Node.js >= 22.12
- Optional: Docker (for `opena2a train`)

## Telemetry

opena2a looks things up in the OpenA2A Registry on `init`, `review`, `verify`, `trust`, `claim`, `mcp audit` and `mcp verify`, and on `detect` only when you pass `--registry`: back come the trust level and score the Registry holds for a package, the advisories the Registry publishes, and the number of shared scans counted for it in the last 90 days, which the Registry does not verify.

`opena2a` sends tier-1 usage data to the OpenA2A Registry: tool name, version, command name (`check`, `scan`, `protect`, etc.), success, duration, platform, Node major version, the event class, and a persistent install ID. In the JSON of an event these are the keys `tool`, `version`, `install_id`, `event`, `platform`, `node_major`, `name`, `success` and `duration_ms`. Each event carries an install ID that identifies the machine, so the data is personal data; the ID is derived from the OS machine ID (a SHA-256 of it, written as a UUID), and https://opena2a.org/privacy explains how the ID is made. **No content is collected** — no scanned packages, no findings, no file paths, no env-var values, no IPs.

This is **separate** from the community-contribution data the Registry already collects via `opena2a scan --publish`; that flow is stored by the Registry, and its totals are on the Registry's public statistics. Usage telemetry answers one question: which commands are run, and how often.

- **Policy:** [opena2a.org/telemetry](https://opena2a.org/telemetry).
- **Status:** `opena2a telemetry status`.
- **Disable per-invocation:** `OPENA2A_TELEMETRY=off opena2a <anything>`.
- **Disable persistently:** `opena2a telemetry off`.
- **Skip the advisory request:** `--no-advisories` on `init` and `review`, or `OPENA2A_ADVISORIES=off`. The request names a date and a count and nothing about the project.
- **Audit every payload:** `OPENA2A_TELEMETRY_DEBUG=print opena2a <anything>` echoes each event to stderr in JSON, with the keys named above.

Fire-and-forget with a 2-second timeout — telemetry never blocks the CLI.

## License

Apache-2.0

---

[Website](https://opena2a.org) · [Docs](https://opena2a.org/docs) · [Discord](https://discord.gg/uRZa3KXgEn) · [GitHub](https://github.com/opena2a-org/opena2a)
