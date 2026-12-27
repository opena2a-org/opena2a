# Enrolment: taking scan policy from your organization's AIM server

A team keeps its scan policy in the repository, in `.opena2a.yaml`. An organization that runs an AIM server can set the policy there instead. One command moves a machine from the first to the second, with no reinstall:

```bash
opena2a enroll --server https://aim.example.com
```

The enrolment commands are in this repository's CLI and are not in a published release yet. They are tested against a local stand-in server that follows the contract in [What the server is asked](#what-the-server-is-asked); an AIM server has to serve those three routes for enrolment to work against it.

## The three commands

| Command | What it does |
|---|---|
| `opena2a enroll --server URL` | Makes an Ed25519 key pair for this machine, registers the public key with the server, and stores the enrolment. Then reads the policy once and prints which source governs this machine. Run again with the same server, it reports the existing enrolment and exits 0. With another server it exits 1: run `opena2a unenroll` first. |
| `opena2a enroll status` | Prints the server, the organization, the machine id, where the machine key is kept, the version and SHA-256 of the last policy read, and when it was last read. It makes no request. |
| `opena2a unenroll` | Tells the server the machine is leaving, then removes the enrolment, the cached policy and the machine key from this machine. If the server cannot be told, the local enrolment is still removed and the output says the server still lists the machine. |

All three take `--json`. None of them sends a usage telemetry event.

### The enrolment token

`enroll` needs your organization's enrolment token. It is read from the environment variable `OPENA2A_ENROLL_TOKEN`; when that is not set and the command runs in a terminal without `--ci`, it is asked for at a hidden prompt. No option takes the token: a command-line argument is visible to other processes and is kept in shell history. The token is sent once, in the `Authorization` header of the enrolment request, and is not stored.

The server must be reached over `https://`. Plain `http://` is accepted for `localhost` only.

### What is stored, and where

Under `~/.opena2a/enrollment/` (or `$OPENA2A_HOME/enrollment/`), never in the repository:

- `enrollment.json` (mode 0600): server URL, organization id and name, machine id, a reference to where the private key is kept, the SHA-256 of the public key, and the time of enrolment.
- `policy.json` (mode 0600): the last policy read from the server, with its version, SHA-256 and read time.
- The private key: in the OS keychain the CLI's login uses (macOS Keychain, or Secret Service through `secret-tool` on Linux), under the service `opena2a-cli`. Where no keychain is available, in `~/.opena2a/enrollment/machine-key` (mode 0600). On macOS the `security` tool takes the value as an argument, so the key is visible in the process list while that call runs, as the login tokens are. The key is never printed.

The enrolment is kept apart from the telemetry settings. Turning telemetry off (`opena2a telemetry off`, `OPENA2A_TELEMETRY=off`, `DO_NOT_TRACK=1`) does not unenrol the machine and changes nothing about which policy governs it. `opena2a logout` does not remove the machine key.

## Which policy governs a run

One rule, in this order. The first that applies governs the run:

1. **Enrolled, and the server answers with a policy whose SHA-256 matches its body:** that policy. It is saved as the last policy fetched.
2. **Enrolled, and the server cannot be reached, answers with an error, or sends a policy that fails its hash or is not a valid policy document:** the last policy fetched, with its age stated. An answer that is refused never replaces it.
3. **Enrolled, and the server says the organization has set no policy:** the repository policy file.
4. **Not enrolled:** the repository policy file (`.opena2a.yaml`, `.opena2a.yml`, `.opena2a.json` or `opena2a.config.json` in the scanned directory, the first that parses).
5. **No repository policy file:** the tool's built-in defaults.

A server policy replaces the repository file whole. The two are not merged.

On an enrolled machine, `opena2a init`, `opena2a review` and `opena2a protect` resolve the policy by this rule as their first step, before they read a file, and the first line they print names the source and its hash:

```
Policy: server https://aim.example.com, version 7, sha256:<64 hex characters>
  Credential checks read: ./; leaving out: vendor.
```

The second line is printed when the governing policy has a `scan` block, and says what that block limits the run to (see [What the policy governs](#what-the-policy-governs)).

When the server's answer of this run is not the source, the first line says what is used instead and the next says why:

```
Policy: last policy fetched from https://aim.example.com, read 2 hours ago (2026-12-27T06:14:03.000Z), version 7, sha256:<64 hex characters>
  Server answer: cannot reach https://aim.example.com (ECONNREFUSED).
```

With `--json` these lines go to standard error, so standard output stays one JSON document. On a machine that is not enrolled the commands print no policy line and make no request to an AIM server.

This does not depend on how the command is started. `init` and `protect` can also be started from guided mode (`opena2a` with no argument) or from a phrase the CLI matches to one of them (`opena2a "migrate my credentials"`). There the policy lines come after what guided mode or the match printed and before the command reads a file, the run is held to the same policy, and a suspended or removed machine is told so in the same words. `review` is started as a subcommand only.

An enrolled machine does not fall back to the repository file or the defaults without saying so. When the server gives no usable answer and no policy was fetched earlier, the output names the repository file (or none) as the source, adds `This run is not governed by the organization's policy.`, and with `--ci` the command stops with exit status 7 before it runs.

### An enrolment file that cannot be read

A machine whose `enrollment.json` is there and cannot be used (no permission to read it, cut short, not JSON, or without its server, machine id or key reference) is not treated as a machine that was never enrolled. The server cannot be asked, so `init`, `review` and `protect` name the repository file (or none) as the source, say which file cannot be read and why, add `This run is not governed by the organization's policy.`, and with `--ci` stop with exit status 7 before they run. The second line of output reads, for a file that was cut short, `Enrolment: /home/ci/.opena2a/enrollment/enrollment.json cannot be read (it is not a JSON object).`

`opena2a enroll status` and `opena2a enroll --server URL` print the same reason and exit 1; `enroll` does not enrol over the file. `opena2a unenroll` removes the file and the cached policy and exits 0. It cannot tell the server, which still lists the machine, and it does not remove a machine key kept in the OS keychain. Only a machine with no `enrollment.json` at all is "not enrolled".

### What the policy governs

On an enrolled machine, `init`, `review` and `protect` run under the policy the first line names, whichever source it came from and however the command was started, and apply its `scan` block to their credential checks:

- `scan.include` lists paths relative to the scanned directory. A file is read when it lies under one of them; `./`, the default, is the whole directory.
- `scan.exclude` lists what is left out. An entry with one segment, such as `vendor`, leaves out every file or folder of that name at any depth. An entry with more, such as `packages/legacy`, leaves out that path under the scanned directory.

Entries are names and paths compared segment by segment, not glob patterns: `*` has no special meaning. A file the policy leaves out is not opened by the source-file credential scan, is not reported, is not counted as scanned, and `protect` does not change it. The same holds for the MCP configuration files and the template env files `init` reads, and key and certificate files outside the scope are not reported. The policy narrows these checks; it does not make them enter a folder they skip by their own rules, such as `node_modules` or a test folder.

Not governed by the policy today: the other fields of the policy document (`scan.checks`, `protect.backend`, `protect.autoFix`, `registry`), which no command applies; the checks of `init` and `review` that are not credential checks (git hygiene, configuration signatures, the Shield log, advisories); and the HackMyAgent scan `review` starts. On a machine that is not enrolled these commands do not apply the repository file, as before.

### A suspended or removed machine

When the server answers that the machine is suspended or removed, the command prints that with the server's reason. With `--ci` it then exits with status 7 before it runs. Without `--ci` it continues under the last policy fetched, or the repository file when none was fetched.

```
Policy: last policy fetched from https://aim.example.com, read 3 days ago (2026-12-24T09:00:00.000Z), version 7, sha256:<64 hex characters>
  Server answer: the server says this machine is suspended: laptop reported lost.
This machine is suspended at https://aim.example.com: laptop reported lost. Stopping, because --ci was given.
```

## What the server learns about the machine

At enrolment, one `POST /api/v1/machines/enroll` with the token in the `Authorization: Bearer` header and exactly these fields in the body:

| Field | Value |
|---|---|
| `publicKey` | The machine's new Ed25519 public key (SPKI, base64). |
| `keyAlgorithm` | `ed25519` |
| `name` | The machine's host name, or the value of `--name`. |
| `platform` | The operating system as Node.js names it, for example `darwin`, `linux`, `win32`. |
| `arch` | The processor architecture, for example `arm64`, `x64`. |
| `cliVersion` | The version of `opena2a-cli`. |

On each policy read and on `unenroll`, the request path carries the machine id, and three headers carry the machine id, the time of the request, and a signature of the method, the path and the time made with the machine key (`X-OpenA2A-Machine-Id`, `X-OpenA2A-Timestamp`, `X-OpenA2A-Signature`). Like any server, it also sees the address the request comes from and when it was made, which here means each time `init`, `review` or `protect` runs.

Nothing else is sent: no path, no file name, no file content, no finding, no scan result, and nothing from the repository.

## What the server is asked

| Request | Answer the CLI expects |
|---|---|
| `POST /api/v1/machines/enroll` | 2xx with `{ "machineId", "organizationId", "organizationName" }` (the name is optional). Any other status refuses the enrolment; `reason`, `message` or `error` is shown. |
| `GET /api/v1/machines/{machineId}/policy` | 200 with `{ "version", "sha256", "body" }`: `body` is the policy document as a JSON string, in the format of the repository policy file, and `sha256` is the hex SHA-256 of that string's UTF-8 bytes. 204 when the organization has set no policy. 403 with `{ "error": "machine_suspended", "reason" }`, or 410 (or `"error": "machine_removed"`) with a `reason`, for a machine that is suspended or removed. |
| `DELETE /api/v1/machines/{machineId}` | 2xx. 404 and 410 also count as told. |

Each request waits at most 10 seconds and follows no redirect.

## Rolling out with one environment variable

In CI, or from a device-management script, set the enrolment token as `OPENA2A_ENROLL_TOKEN` in the job's or the tool's secret store and run:

```bash
opena2a enroll --server https://aim.example.com --ci
```

With `--ci` the command never prompts: without the variable it exits 1. Running it again on an enrolled machine exits 0 and changes nothing, so the step can run on every job or every device check-in. The variable is needed for that one command only; the policy reads that follow are signed with the machine key.

In a CI job, pass `--ci` to the scan commands as well, so that a suspended or removed runner, one with no policy from the server, or one whose stored enrolment cannot be read, fails the job with exit status 7:

```bash
opena2a review --ci
```
