# opena2a commands

There are four published CLIs in the toolchain. `opena2a` is the unified front door. Each underlying tool can also be installed and run standalone if that fits better.

If you're not sure where to start, run `opena2a init` in your project root. It tells you what's wrong and which underlying tool to invoke for the fix.

## Assess a project

```bash
opena2a init
```

Run one command and get a security assessment of your project. `opena2a init` is the front door; there is no standalone tool to install for it.

### What init writes

`init` changes nothing in the project it reads. It writes outside it, under the home directory of the account that runs it:

- Every run appends to the Shield event log `~/.opena2a/shield/events.jsonl`, and the first run creates it. When that file is over 10 MB, it is first renamed to `~/.opena2a/shield/events-<time>.jsonl`. A lock file, `~/.opena2a/shield/events.lock`, exists only while an event is written.
- When it reads the advisory list from the Registry, it stores the list in `~/.opena2a/cache/advisories.json`. It does not read the list with `--no-advisories` or `OPENA2A_ADVISORIES=off`, or when that file already holds the list from the last 5 minutes.
- While usage telemetry is on and no install ID is stored yet (or the file has no `enabled` field), it writes `~/.config/opena2a/telemetry.json` with an install ID. When `XDG_CONFIG_HOME` is set, the file is `$XDG_CONFIG_HOME/opena2a/telemetry.json` instead. While telemetry is off, for any reason, it removes a stored install ID: it deletes the file, or rewrites it as `{"enabled": false}` when the file also holds `"enabled": false`.
- When a `secretless-ai` program is on PATH, `init` runs `secretless-ai --version`; `npx` puts the copy that `opena2a-cli` depends on there. That version (0.23.0) writes the same telemetry file with an install ID whenever the file holds none, even while telemetry is off, so with telemetry off the file holds an install ID after the run.

While it runs, `init` also makes an empty folder, `$TMPDIR/opena2a-shield-status-...`, in the system temporary directory, and removes it before it ends.

The init entry of the command index (`packages/cli/src/semantic/command-index.json`) lists these files with their conditions, and `packages/cli/__tests__/commands/init-home-writes.test.ts` runs `init` to hold the list to the code.

## Check a package, MCP server, skill or repo

```bash
opena2a check <target>
```

Check a specific MCP server, skill, npm package, or GitHub repo. Standalone: `hackmyagent check <target>`, after `npm install -g hackmyagent`. [What it sends to the Registry](#which-commands-send-scan-results).

## Run a command with injected credentials

```bash
opena2a secrets run --only KEY -- <cmd>
```

Wrap any subprocess with credentials injected at runtime. Standalone: `secretless-ai run --only KEY -- <cmd>`, after `npm install -g secretless-ai`.

## Look up a package's trust profile

```bash
opena2a trust <pkg>
```

Check the trust posture of an npm or PyPI package before installing. Standalone: `ai-trust <pkg>`, after `npm install -g ai-trust`.

## Give an agent an identity

```bash
opena2a identity create --name X
```

Give your agent a cryptographic identity and local audit log, no server. Bundled in `opena2a-cli`. [Post-incident review](post-incident-review.md) shows how to read the log back.

## Map a project to OASB-1 controls

```bash
opena2a benchmark
```

Maps a project directory, the current one by default, to the OASB-1 controls of a level (`--level L1`, the default, or `L2`, `L3`) and evaluates only the controls its checks cover: today the three credential controls, so 3 of the 39 at L1. Every other control is reported as not evaluated and never counted as passing, so the rating is `Partial` at best until coverage is complete. It runs no attack scenarios.

## Type a request in plain words

Type what you want done in quotes, for example `opena2a "find leaked credentials"`. The CLI matches the words to one of its commands and prints that command. On a terminal it asks before it runs the command; without one, or when `CI` is set, it runs nothing.

The NanoMind classifier can check a typed request for attacks such as prompt injection. This check is off unless you turn it on: by default no classifier reads the request, and none stops it. To turn it on, set the environment variable `OPENA2A_NANOMIND_BLOCK=1`. Any value other than `1` leaves it off.

With the check on, the CLI sends the request to the NanoMind daemon on your own machine (`http://127.0.0.1:47200`) before it offers a command. When the daemon names an attack class with a confidence above 80%, the CLI stops the request: it offers and runs no command, exits 1 and prints these lines, with the class, the confidence and the model version the daemon gave:

- `Input refused at the trust boundary`
- `NanoMind flagged this input as prompt injection (prompt_injection) with 93.0% confidence.`
- `Refusing to translate it into a command.`
- a line that says to rephrase the request, or to run the intended command explicitly
- `Model: <version>`

When the daemon is not running, does not answer within 1.5 seconds or gives an answer the CLI cannot read, the request goes on as if the check were off, and no message says so.

## Command reference

Three job categories: assess, protect, operate. Run any with `--help` for full flags.

### Assess

| Command | What it does |
|---|---|
| `opena2a init` | Read-only security assessment with a trust score for your project. Start here. |
| `opena2a review` | Full security dashboard. 6-phase assessment, HTML report. First run downloads the NanoMind model files; `--no-open` skips the browser. [What it sends to the Registry](#which-commands-send-scan-results). |
| `opena2a detect` | Shadow AI discovery. Finds undeclared agents, MCP servers, AI configs. Returns a governance score. [What it sends to the Registry](#which-commands-send-scan-results). |
| `opena2a scan [directory]` | Static, semantic, and adversarial-payload checks via HackMyAgent (current counts: `hackmyagent --help`). Scans a local directory, the current one by default, or a path to a standalone SOUL.md. For an npm package, GitHub repo, MCP server or skill, use `opena2a check <target>`. [What it sends to the Registry](#which-commands-send-scan-results). |
| `opena2a check <target>` | Pre-install trust check. Queries the OpenA2A Registry and runs HMA locally. [What it sends to the Registry](#which-commands-send-scan-results). |
| `opena2a scan-soul <path>` | Governance controls across every ABGS domain, profile-aware. |
| `opena2a trust <pkg>` | Read-only Registry lookup for an npm or PyPI package. [What the lookup sends](#which-commands-make-a-registry-lookup). |
| `opena2a benchmark` | Map a project directory to OASB-1 controls. Evaluates only a subset (3 of 39 at L1); the rest are reported as not evaluated. |
| `opena2a benchmark run` | Run the OASB attack-scenario suite from `@opena2a/oasb` against ARP and print how many scenarios passed, in total and per group. Not bundled: needs `@opena2a/oasb`, `vitest` and `arp-guard` installed where `opena2a-cli` is, or `--suite <path>` for a checkout of the suite. |
| `opena2a comply ./support-ticket.txt` | Classify content for PII, credentials, and regulated data before it reaches an LLM. |
| `opena2a registry <pkg>` | Query the OpenA2A Trust Registry for package security data. [What it sends to the Registry](#which-commands-send-scan-results). |
| `opena2a publish` | Verify a package's trust score before publishing. [What it sends to the Registry](#which-commands-send-scan-results). |
| `opena2a verify` | Hash installed OpenA2A tools and look the hashes up in the registry. [What the lookup sends](#which-commands-make-a-registry-lookup). |
| `opena2a crypto scan` | Cryptographic inventory and PQC readiness (CryptoServe). |
| `opena2a nanomind status` | Install or check the NanoMind-Guard daemon that `check --nanomind` uses (HackMyAgent). |

### Protect

| Command | What it does |
|---|---|
| `opena2a protect` | Moves hardcoded credentials to the vault and rewrites the source to environment variable references. Adds `.gitignore` patterns. Signs configs. MCP findings are handled by `opena2a shield init`. |
| `opena2a harden-soul` | Generate a `SOUL.md` governance file from your project state. |
| `opena2a harden-skill <path>` | Frontmatter validation, permission scoping, integrity pinning on a skill file (`SKILL.md` or `*.skill.md`). |
| `opena2a guard sign` | Sign and watch config files (`mcp.json`, `claude_desktop_config.json`, etc.). Alerts on unauthorized changes. |
| `opena2a shield init` | One-shot 11-step setup: review, protect, identity, guard, secrets, runtime, policy, hooks. |
| `opena2a fix-all --dry-run` | Run every fix plugin: credentials, AI visibility, signing, skill safety (HackMyAgent). `--dry-run` previews the fixes. |
| `opena2a rollback` | Undo the changes the last `opena2a secure --fix` made, from its backup (HackMyAgent). |

#### When `protect` contacts a key's issuer

Without `--check-liveness`, `protect` makes no request to a key's issuer. The issuer is contacted only with `--check-liveness`, to ask whether a found key is live.

With `--check-liveness`, a found Google API key is sent to Google in the URL of a GET to `generativelanguage.googleapis.com`; a found AWS access key ID that has its secret key within five lines of it is sent to AWS in a request to `sts.amazonaws.com` signed with that secret, which is not sent itself, and when AWS accepts the request a second, signed the same way, goes to `bedrock.us-east-1.amazonaws.com`. No other kind of key has such a check.

`--skip-liveness` is still accepted, so an older script that passes it keeps working. With it there is no request, also when `--check-liveness` is passed beside it. Alone it changes nothing: the check is already off.

#### Optional AAP gate on `protect`

`protect` can be gated by the [Agent Authorization Protocol](https://github.com/opena2a-standards/agent-authorization-protocol). When `--grant` is set, the CLI presents an ATX and a grant reference to the local Secretless broker before any scan runs. The broker is the policy decision point; the CLI proceeds only if the broker authorizes.

```bash
opena2a protect \
  --grant grant://opena2a-protect \
  --atx ~/.opena2a/atx.json
```

Outcomes:

- **Broker authorizes** -> protect proceeds.
- **Broker denies (HTTP 403)** -> protect exits 3 with a one-line pointer to `~/.secretless-ai/policies/`. Per AAP §6.6 the denial is opaque; reasons live only in the broker's signed audit log.
- **`--atx` file missing or invalid** -> protect exits 2 before it contacts the broker.
- **Broker unreachable** -> protect exits 4 with a `secretless-ai broker start` hint. It also exits 4 when the broker rejects the token (401), answers 200 without a JSON body, or its socket belongs to another user.
- **Grant check fails unexpectedly** -> protect exits 5.
- **Broker returns an unexpected status** -> protect exits 6. The response body is never echoed to the user; reasons live only in the broker audit log.
- **No `--grant` flag** -> protect runs exactly as before; the gate is opt-in.

This integration newly defends **T-3002** (cross-tenant grant leakage), **T-3003** (over-broad credential scope), **T-3006** (credential leaking into agent context), and **T-8002** (audit attribution gap) at the CLI surface. The broker is the integrity-protected decision and audit point; the CLI carries no policy state.

### Operate

| Command | What it does |
|---|---|
| `opena2a identity create --name X` | Generate an Ed25519 keypair locally. Writes `~/.opena2a/aim-core/identity.json` and appends an `identity_created` event, with the new agent ID, to `~/.opena2a/aim-core/audit.jsonl`. |
| `opena2a identity create --name X --type custom` | The same, and record an agent type for the identity, as `agentType` in `~/.opena2a/aim-core/identity.json`: `claude`, `gpt`, `gemini`, `langchain`, `crewai`, `autogen`, `semantic-kernel`, `mcp-server`, `a2a-agent` or `custom`. Any other value exits 1 and creates nothing. With `--server` the type is also sent in the registration. The type is informational and is not verified. |
| `opena2a identity integrate` | Wire up cross-tool bridges so Secretless, HMA, ConfigGuard, Shield, and ARP events flow into one unified audit log. |
| `opena2a identity audit [--limit N]` | Read back the unified audit log. The query path for incident response. |
| `opena2a identity trust` | Local 8-factor posture score. |
| `opena2a identity check-trust --min-score 0.7` | Pipeline gate on that local score, on its 0 to 1 scale. Exits 0 when the score is at or above the minimum, 1 when it is below, and 2 when nothing was compared: no `--min-score` or one outside 0 to 1, no local identity, or a `--name` that is not the local identity's name. It creates no identity and does not read an AIM server's score. |
| `opena2a identity sign --data X` | Sign arbitrary bytes with the agent's Ed25519 key. |
| `opena2a runtime tail [-c N]` | Tail the HMA ARP runtime event stream for the current project. |
| `opena2a secrets ...` | Credential management via Secretless. `secret set`, `secret list`, `run`, `vault revoke`. |
| `opena2a broker status` | Identity-aware credential broker daemon: `start`, `stop`, `status`. |
| `opena2a mcp ...` | MCP server lifecycle: `audit`, `sign`, `verify`. `mcp audit` and `mcp verify` ask the Registry about each configured MCP server that is started from an npm package: one `GET /api/v1/trust/query` per server with the package name and the type `mcp_server`, waiting at most 5 seconds. The label the server has in your config file is not sent. `--ci` sends no lookup. |
| `opena2a status` | What's running, what's protected, what's missing. |
| `opena2a login` | OAuth 2.0 device flow against AIM Cloud or your self-hosted server. |
| `opena2a whoami` | Current auth status. |
| `opena2a logout` | Remove stored authentication credentials. |
| `opena2a setup` | One-command agent setup: authenticate, create identity, discover MCPs, show trust score. |
| `opena2a watch` | Live tail of agent activity events. |
| `opena2a claim my-agent` | Claim ownership of a discovered agent in the trust registry. |
| `opena2a skill create <name>` | Scaffold a new skill with a heartbeat and an opena2a-guard hash pin (not a signature: `scan` reports it unsigned). |
| `opena2a train` | Boot DVAA, the deliberately vulnerable AI agent, for security training. |
| `opena2a demo aim` | Run interactive demos (scenarios: `aim`, `dvaa`). |
| `opena2a baselines --package langchain` | Collect behavioral observations for crowdsourced agent profiles (opt-in). [What it sends to the Registry](#which-commands-send-scan-results). |
| `opena2a config show` | Manage OpenA2A configuration. `opena2a config contribute` with `on` or `off` sets whether [scan results are shared](#which-commands-send-scan-results). |
| `opena2a self-register --dry-run` | Register OpenA2A tools in the public registry with security scan results. `--dry-run` shows what would happen without making changes. [What it sends to the Registry](#which-commands-send-scan-results). |
| `opena2a admin sensors list-pending` | Registry operator tooling: `sensors list-pending`, `sensors approve`, `sensors reject`. |

Full command reference: [opena2a.org/docs](https://opena2a.org/docs).

## Sharing scan results

Sharing scan results with the OpenA2A Registry is off until you turn it on, and `opena2a --help` reports the saved choice. While sharing is off, a scan run on a terminal prints the text below to stderr once three scans have run, and at most once in 30 days; it asks nothing and the scan does not wait for an answer. The setting is `contribute.enabled` in `~/.opena2a/config.json`. Some flags send a scan while sharing is off: [Which commands send scan results](#which-commands-send-scan-results) names every command and flag that sends one.

```text
Share scan results with the OpenA2A Registry? Sharing is off until you turn
it on.

Sent in batches while sharing is on. A batch holds these fields:
  the batch: a token made on this device, the events, the time the batch was
    built, one word for where the batch was built (this version does not
    send it)
  the events: the kind of event, the name of the tool, the version of the
    tool, the time of the event, the package scanned, the scan summary, the
    detection summary, the behavior summary, the adoption summary
  the package scanned: its name, its version, its ecosystem
  the scan summary: the number of checks run, the number of checks passed,
    the number of critical failures, the number of high failures, the number
    of medium failures, the number of low failures, the score, the verdict,
    how long the scan took, the exit code of the run, the score before it
    was clamped, whether the clamp changed the score, the suppressed checks,
    the out-of-scope checks
  the suppressed checks: the id of the check, its name, its category, its
    severity, how many times it matched, what set it aside
  the out-of-scope checks: the id of the check, its name, its category, its
    severity, how many times it matched, what set it aside
  the detection summary: the number of agents found, the number of MCP
    servers found, the names of the frameworks found
  the behavior summary: the number of interactions seen, the share that
    succeeded, the number of anomalies seen, the names of the protocols seen
  the adoption summary: the kind of secret backend in use
opena2a scan and opena2a check on a directory add one event to a batch. The
event names the directory as the package scanned: by the name in its
package.json, or by the name of the directory where no package.json names
it. The directory can be your own project.

Sent as well by opena2a detect, for an installed MCP server package:
  the published scan: the name of the package, its version, its package
    type, its ecosystem, the score, the highest possible score, the name of
    the scanner, the version of the scanner, the findings, the time of
    sending, the verdict
  the findings: the id of the check, the same id as its name, its severity,
    whether the check passed, an empty message, its category, its attack
    class
The title, the description, the file path and the line number of a finding
are not part of the published scan.
When the Registry answers that request with 404, the same fields are sent
once more, to the older address of the Registry.

Not sent: a batch key that is not listed above; the results of opena2a
review, identity and scan-soul; any scan result while sharing is off, unless
that scan is run with --contribute.

The token is made the first time a scan is shared: a SHA-256 hash of the
hostname, the user name and a random value kept in
~/.opena2a/contributor-salt. Every batch from this device and user carries
the same token, so the Registry can link them to each other.

This one choice covers opena2a-cli, hackmyagent and ai-trust on this
machine.

What you get: the shared scan counts and trust levels that check, detect
--registry and mcp audit show come from scans like these.

Turn on:  opena2a config contribute on
Turn off: opena2a config contribute off
```

## Which commands send scan results

Nothing of a scan is sent to the OpenA2A Registry without one of the commands and flags in this section. It covers scan results and findings. Usage events are a different subject, described under [Self-host or AIM Cloud](#self-host-or-aim-cloud), and a lookup names a package and carries no result: see [Which commands make a Registry lookup](#which-commands-make-a-registry-lookup).

Sharing is on after you run `opena2a config contribute` with the value `on` or the flag `--enable`, or `opena2a config set` with `contribute on`, and after a yes to a question that offers to share, where the table says that saves the choice. A directory scan also turns it on when `~/.hackmyagent/config.json`, the file of an older `hackmyagent`, holds `"contribute": true`, even if you had saved it as off. In both `config` commands `true`, `enable`, `enabled`, `yes` and `1` are read as `on`, and `--enable` stands for it.

| Sends when | Command or flag | What it sends | Asks first |
|---|---|---|---|
| Sharing is on | `opena2a scan [directory]`, `opena2a secure [directory]`, `opena2a check [directory]` | a batch event and NanoMind records | No |
| Sharing is on | `opena2a review` | the same, from the directory scan it runs | No |
| Sharing is on, for a package or repository | `opena2a check <target>`, `opena2a scan <target>`, `opena2a secure <target>` | NanoMind records; on a terminal also a published scan with the text of each finding | No. Only with `OPENA2A_HOME` set, on a terminal, from the third scan on and while no choice is saved, it asks `Share scans with the community? [Y/n]`; Enter means yes, and the answer is saved as the sharing choice. |
| Sharing is on | `opena2a detect --registry` | a batch event and a published scan for each installed MCP server package the Registry has no scan of | Before it scans: `Scan them now with HackMyAgent to contribute trust data? [y/N]`. With `--auto-scan` it does not ask. |
| Sharing is on; it stops with an error otherwise | `opena2a baselines --package <name>` | an observation of an installed package: its name, its version, the time, the number of files, their total size, the number of dependencies, and whether it has a lock file, test, lint and install scripts, and an `engines` field | No |
| Always | `opena2a scan [directory] --contribute`, `opena2a secure [directory] --contribute` | a batch event | No |
| Always | `opena2a scan [directory] --publish`, `opena2a secure [directory] --publish` | a published scan with the text of each finding, the counts by severity, the coverage, the exit code and a hash of the files; then, for each failed finding, its check id, severity, category and file path; for a skill or an MCP server also a description built from its files, such as its permissions and the external services it names | No |
| Always, except with `--json` | `opena2a scan [directory] --registry-report`, `opena2a secure [directory] --registry-report` | the package name and version, the status, the counts by severity, and the check id, severity, name and description of failed findings | No |
| Always, except with `--json`; needs a Registry API key | `opena2a scan [directory] --version-id <id>`, `opena2a secure [directory] --version-id <id>` | the version id, the status, the counts by severity, the check id, severity, name and description of each failed finding, and the capabilities seen | No |
| Always, except with `--json`; needs `CI_SCAN_HMAC_SECRET` | `opena2a scan [directory] --ci-publish`, `opena2a secure [directory] --ci-publish` | the package name and version, the repository URL, the status, the counts by severity, the score, the coverage and a hash of the files | No |
| It scans a package the Registry does not have, **also while sharing is off** | `opena2a registry <pkg>`, `opena2a publish` | the package name, the score and the verdict, without the token of this device; while sharing is on also a batch event, NanoMind records and a published scan with the text of each finding | On a terminal: `No trust data yet. Scan it now? [Y/n]`, where a yes sends the name, score and verdict; then, while sharing is off, `Share this scan with the community? [Y/n]` for the rest, and the answer is saved as the sharing choice. Without a terminal it neither asks nor scans. |
| Always, once it has scanned | `opena2a registry <pkg> --scan-if-missing`, `opena2a registry <pkg> --rescan` | the same as `opena2a registry <pkg>` | It scans without asking. The question about sharing the rest is asked on a terminal, for a package the Registry does not have. |
| It scans a package | `opena2a registry <pkg> --contribute` | the package name, the score and the verdict, a batch event, and a published scan with the text of each finding | Before the scan only, as above |
| Always, except with `--dry-run` | `opena2a self-register` | for each OpenA2A tool in its own list, not your project: the name, version, type, repository URL, license and tags of the tool, the status, the counts by severity, and the check id, severity, name and description of each failed finding | `Publish these records?`, on a terminal. Without one it stops unless `--yes` is given; `--yes` skips the question. |

`opena2a secure` is a second name of `opena2a scan`: the two run the same scan and take the same flags, and so does `opena2a scan` with the word `secure` before the directory. `opena2a check` with a directory takes the flags of `opena2a scan [directory]` in this table too.

What the terms in the table stand for:

- **A batch event** is one event of the batch listed under [Sharing scan results](#sharing-scan-results), with the token of this device. It names the package scanned: its name, its version, its ecosystem. It holds the scan summary: the number of checks run, the number of checks passed, the number of critical failures, the number of high failures, the number of medium failures, the number of low failures, the score, the verdict, how long the scan took, the exit code of the run, the score before it was clamped, whether the clamp changed the score, the suppressed checks, the out-of-scope checks. It holds no finding.
- **A published scan** holds the name of the package, its version, its package type, its ecosystem, the score, the highest possible score, the name of the scanner, the version of the scanner, the findings, the time of sending, the verdict. Each finding holds the id of the check, the same id as its name, its severity, whether the check passed, an empty message, its category, its attack class. A scanner that lacks one of these leaves it out.
- **With the text of each finding** means that the name of the check and a message stand where the published scan above has the id again and an empty message. The message can quote a line of the scanned files.
- **NanoMind records** are one record for each file the classifier reads: the kind of file, a SHA-256 hash of its content, the class, the confidence, the verdict and the version of the model.

To send nothing, keep sharing off, use none of the flags above, do not run `self-register`, and answer no when `registry` or `publish` offers to scan. For one run while sharing is on, `--no-contribute` keeps back only the batch event of a directory scan; the NanoMind records still go out, unless `scan` is run with `--static-only`. `detect` and a `check` of a package do not read `--contribute` or `--no-contribute`, and `registry` stops with an error on `--no-contribute`.

The text the CLI prints about sharing, shown above, does not mention the NanoMind records, the scan `review` runs, or what `registry` sends while sharing is off. This section says what the code does.

## Which commands make a Registry lookup

A lookup asks the OpenA2A Registry about a package, an MCP server, a skill or a repository by its name, or reads a list from it. It carries no scan result: [Which commands send scan results](#which-commands-send-scan-results) covers those. No command makes a lookup but the ones in this table, and each of them makes it whether sharing is on or off.

| Command or flag | What the lookup sends | How to stop it |
|---|---|---|
| `opena2a init`, `opena2a review` | `GET /api/v1/trust/advisories` with a date 30 days back and the number 100, to read the list of published advisories. Nothing about the project. A list it has read is kept for five minutes in `~/.opena2a/cache/advisories.json`, and a run within that time sends no request. | `--no-advisories` or `OPENA2A_ADVISORIES=off` |
| `opena2a detect --registry` | `POST /api/v1/trust/batch` with, for each MCP server found that is started from a package, the package name and the type `mcp_server`, and for a PyPI package its ecosystem. The label a server has in your config file is not sent. | Leave `--registry` out: without it `detect` makes no lookup. |
| `opena2a verify` | For each of `hackmyagent`, `secretless-ai` and `ai-trust` that is installed, or for the one package named with `--package <name>`: `GET /api/v1/trust/query` with the package name and a SHA-256 hash of its main file, `GET /api/v1/trust/query` with the package name and, unless the name has a scope, the type `ai_tool`, and `GET /api/v1/oracle/<name>`. Nothing about the project. | No switch stops it. |
| `opena2a mcp audit`, `opena2a mcp verify <server>` | `GET /api/v1/trust/query` with the package name and the type `mcp_server`, once for each configured MCP server that is started from an npm package; `mcp verify` asks about the one server it names, and only when that server is signed. The label a server has in your config file is not sent. | `--ci` |
| `opena2a trust [package]` | `GET /v1/trust/lookup` with the package name and a source: `npm`, then `pypi` and `github` while the Registry has no record, or only the one given with `--source`. While it still has none, `GET /api/v1/registry/search` with the package name. When the search returns a package of exactly that name, `GET /v1/trust/lookup` is sent again with the name and each of `npm`, `pypi` and `github` in turn until one has a record, whatever `--source` was given. A `https://github.com/` URL is sent as `owner/repo`, with the source `github` alone unless `--source` names another. Without a package, the name is read from the `package.json` of the current directory, which can be your own project's. | No switch stops it. |
| `opena2a claim [package]` | `GET /v1/trust/lookup` with the package name and the source `npm`, or the one given with `--source`. A `https://github.com/` URL is sent as `owner/repo`, with the source `github` unless `--source` names another. Without a package, the name is read from the `package.json` of the current directory. | No switch stops it. |
| `opena2a secure <target>`, `opena2a scan <target>`, `opena2a check <target>` | For a package or a GitHub repository: `GET /api/v1/trust/query` with the name of the package, without a `pip:` or `pypi:` before it, or with `owner/repo` for the repository, also when you gave its URL. A directory makes no lookup, and neither does a URL that is not of a GitHub repository. | `--no-registry` |
| `opena2a check skill:<name>`, `opena2a check mcp:<name>` | For a skill or an MCP server named this way: `GET /api/v1/trust/query` with the name, twice, and `GET /api/v1/trust/narrative` with the name, the type (`skill` or `mcp`) and the version `latest`. `scan` and `secure` send the same for such a target. | No switch stops it. |
| `opena2a registry <pkg>`, `opena2a publish` | `GET /api/v1/trust/query` with the package name, and with the type when `registry` is given `--type`. `publish` without a name reads it from the `package.json` of the current directory, which can be your own project's. | No switch stops it. |
| `opena2a self-register` | For each OpenA2A tool in its own list, not your project: `GET /api/v1/registry/packages/by-name/<type>/<name>` and then, before it sends the scan of that tool, `POST /api/v1/registry/community/request-scan-token` with the name, the type and the version of the tool. | `--dry-run` |

Where the table says that no switch stops a lookup, the code has none: the only way to keep the name from the Registry is not to run the command. `--ci` does not stop the lookup of `verify`, `check` or `registry`: it changes what is printed or asked, and the request is sent all the same. On `registry`, `--no-scan` does not stop it either: it keeps the package from being scanned. The help of `scan` lists `--no-registry`; the help of `check` does not, and `check` honours it all the same. For a `skill:<name>` or `mcp:<name>` target that flag stops one request of the three, and the other two are sent. `trust`, `claim` and `publish` send the name of your own project when you give no name, so give one to keep it back. `claim` can go on to send a proof that the package is yours; that request is not a lookup, and this section does not describe it.

`opena2a admin` is tooling for the operators of the Registry: with an admin key it reads and changes sensor enrolments there, and without a key it stops before any request.

## Self-host or AIM Cloud

`opena2a-cli` needs no server. Without one, `opena2a review` and `opena2a init` still read the list of published advisories from the OpenA2A Registry (`GET /api/v1/trust/advisories?since=<date 30 days ago>&limit=100`, waiting at most 5 seconds) and compare it with the project's dependencies on your machine. That request names the date and the count and nothing about the project; set `OPENA2A_ADVISORIES=off` to skip it, and the advisories are then reported as not checked. `mcp audit` and `mcp verify` ask the Registry about each configured MCP server that is started from an npm package: one `GET /api/v1/trust/query` per server with the package name and the type `mcp_server`, waiting at most 5 seconds. The label the server has in your config file is not sent. `--ci` sends no lookup. Usage telemetry is also on by default; CI and `DO_NOT_TRACK=1` turn it off. Each command you run, other than `opena2a telemetry` and `opena2a help`, sends OpenA2A an event that names the command, says whether it succeeded and how long it took (or, when an error stopped it, the error's code), and carries the CLI version, the operating system platform and the Node.js major version; it carries nothing about the project. Each event carries an install ID that identifies the machine, so the data is personal data. `opena2a --help` says whether telemetry is on; `OPENA2A_TELEMETRY=off` turns it off for one run and `opena2a telemetry off` for every run. The optional server path:

- **AIM Cloud.** Managed at [aim.opena2a.org](https://aim.opena2a.org). `opena2a login` and you're done.
- **Self-hosted AIM.** Docker stack from [`agent-identity-management`](https://github.com/opena2a-org/agent-identity-management). REST API, dashboard, Postgres-backed audit log, OAuth, 9-factor real-time trust scoring with NanoMind, 5-step Fine-Grained Authorization pipeline. Run `bash quickstart.sh` to bring it up.

Local-only mode covers identity, audit, capability policies, and trust scoring. Server adds real-time enforcement, multi-machine fleet management, the dashboard, and MCP attestation. The CLI is the same in both modes. `--server` switches it.
