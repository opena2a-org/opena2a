# What the README claims, and the test that proves each claim

The root [README.md](../../README.md) says what the CLI does in four sections: Quick start, What you can do, Built-in help and Telemetry. This ledger has one row for each of those statements. A row gives the claim in the README's own words, the command it concerns, and either the test that proves it or the word `unproven`.

A claim is **proven** only when the named test runs the command, or calls the code that does the work, and asserts the result the README claims. A test that only reads help text, or that mocks away the behaviour the claim is about, does not prove it. Those claims are marked `unproven`, and the last column says in one phrase what is missing. Each unproven row is work for later. This ledger does not add the missing tests.

Commands use the installed `opena2a` command. The README's quick start runs the same commands through `npx`. Test files are given from the repository root. A test title is written exactly as it appears in the source. When a test builds its title from a template, the ledger gives the template as it is written in the file.

[packages/cli/\_\_tests\_\_/repo/readme-claims-ledger.test.ts](../../packages/cli/__tests__/repo/readme-claims-ledger.test.ts) fails when:

- a command in one of those four README sections has no row;
- a named test file does not exist, or the title is not a test in that file;
- a row is neither `proven` nor `unproven`;
- the counts at the end do not match the rows.

It does not check that a named test still proves its claim. Whoever changes a test or a row checks that by reading it.

| Claim (README's words) | Command | Proof | Test file | Test title | Gap or note |
| --- | --- | --- | --- | --- | --- |
| `init` changes nothing in the project. | `opena2a init my-agent` | proven | `packages/cli/__tests__/commands/init-home-writes.test.ts` | `telemetry on, first run` | Runs the built CLI and compares a snapshot of the project before and after. |
| Under the home directory it appends to the Shield event log `~/.opena2a/shield/events.jsonl`, caches the advisory list and, depending on telemetry, writes or deletes `~/.config/opena2a/telemetry.json` | `opena2a init my-agent` | proven | `packages/cli/__tests__/commands/init-home-writes.test.ts` | `telemetry off, with an install ID stored by an earlier run` | Each other condition has its own test in the same file. |
| exits 1 while a critical finding is open | `opena2a init my-agent` | proven | `packages/cli/__tests__/commands/init.test.ts` | `detects hardcoded credentials` | |
| 0 otherwise | `opena2a init my-agent` | proven | `packages/cli/__tests__/commands/init.test.ts` | `warns about missing .gitignore` | A project with a warning and no critical finding. |
| `protect` moves each hardcoded credential out of the source files … and rewrites the source to read environment variables. | `opena2a protect my-agent` | proven | `packages/cli/__tests__/commands/protect.test.ts` | `replaces credential with env var reference in .ts file` | |
| into Secretless, which stores it outside the project (a local vault or the OS keychain) | `opena2a protect my-agent` | unproven | | | Every test makes the keychain tools fail, and none asserts where the moved value is stored. |
| `review` downloads the NanoMind model files on its first run | `opena2a review my-agent` | unproven | | | No test runs `review` without the model files and checks that they are downloaded. |
| `review` … opens an HTML report | `opena2a review my-agent` | proven | `packages/cli/__tests__/commands/review.test.ts` | `report writes to custom path` | Asserts that the HTML report is written. Opening it is the next row. |
| in the browser | `opena2a review my-agent` | unproven | | | Every test turns the browser off, and none asserts that `review` opens one. |
| `--no-open` skips the browser. | `opena2a review my-agent --no-open` | unproven | | | Tests pass `--no-open`, but none asserts that no browser opener is started. |
| Assess a project | `opena2a init` | proven | `packages/cli/__tests__/commands/init.test.ts` | `detects hardcoded credentials` | |
| Check a package, MCP server, skill or repo | `opena2a check <target>` | unproven | | | HackMyAgent does the check, every test that runs `check` replaces it with a stub, and none asserts a check result. |
| Run a command with injected credentials | `opena2a secrets run --only KEY -- <cmd>` | unproven | | | Only Secretless's help text is read, and no test checks that a stored key reaches the command. |
| Look up a package's trust profile | `opena2a trust <pkg>` | unproven | | | The tests that print a profile stub the Registry lookup. The run against a local Registry asserts only the exit code. |
| Give an agent an identity | `opena2a identity create --name X` | proven | `packages/aim-core/src/aim-core.test.ts` | `creates identity on first call` | Calls `AIMCore.getIdentity`, which `identity create` calls with the name. The CLI run itself is checked only for its exit code. |
| Map a project to OASB-1 controls | `opena2a benchmark` | proven | `packages/cli/__tests__/commands/benchmark-credential-mapping.test.ts` | `a failing control yields a negative rating, not a coverage-masked one` | Runs `benchmark` on a real directory with a real credential scan. |
| search commands by keyword | `opena2a "~credentials"` | proven | `packages/cli/__tests__/semantic/search.test.ts` | `finds secrets command for "api key" query` | The `~` route to this search is `classifies ~ prefix as search` in `packages/cli/__tests__/adapters/routing.test.ts`. |
| natural language to matched command | `opena2a find hardcoded credentials` | proven | `packages/cli/__tests__/natural/docs-nl-examples.test.ts` | `${file}: "${phrase}" resolves to the read-only credential scan` | Reads this line of README.md and resolves it through the matcher. |
| interactive guided mode (no arguments) | `opena2a` | unproven | | | A test classifies no arguments as guided, but none runs guided mode. |
| Telemetry is on by default. | `opena2a <command>` | proven | `packages/telemetry/src/config.test.ts` | `defaults to enabled on first run and persists install_id` | |
| The ID is derived from the operating system's machine ID | `opena2a <command>` | unproven | | | `on %s, a first run probes the machine, persists the ID and sends it` in `packages/telemetry/src/opt-out-no-identifier.test.ts` checks that the machine ID is read and that an ID is sent, not that the ID sent is made from the machine ID. |
| `opena2a` sends usage events to the OpenA2A Registry at `api.oa2a.org`. | `opena2a <command>` | unproven | | | The test checks the path of the default endpoint, not its host. |
| An event holds the tool name and version, … the operating system platform, the Node.js major version and the install ID. | `opena2a <command>` | proven | `packages/telemetry/src/index.test.ts` | `start() POSTs a start event with platform + node_major` | Every event is built from the same base fields this test checks. |
| the command name …, whether it succeeded, … how long it took | `opena2a <command>` | proven | `packages/telemetry/src/index.test.ts` | `posts a command event with name + success + duration_ms` | |
| (with an error code appended when the command fails) | `opena2a <command>` | proven | `packages/telemetry/src/index.test.ts` | `encodes failure code as name suffix and sets success=false` | |
| an optional reason for that outcome from a fixed list of labels | `opena2a <command>` | proven | `packages/telemetry/src/index.test.ts` | `drops a reason outside the closed set instead of sending it` | The test calls the telemetry SDK. The `opena2a` CLI itself never passes a reason. |
| Turn it off for one run with `OPENA2A_TELEMETRY=off` | `OPENA2A_TELEMETRY=off opena2a <command>` | proven | `packages/telemetry/src/index.test.ts` | `OPENA2A_TELEMETRY=off blocks all sends` | |
| or for every run with `opena2a telemetry off`. | `opena2a telemetry off` | proven | `packages/telemetry/src/opt-out-no-identifier.test.ts` | `drops the ID that a telemetry-on run persisted` | Calls `setOptOut(false)`, which the `telemetry off` action calls, then checks the saved file and that nothing is sent afterwards. A later run that reads the saved file is `file enabled=false is honored when env is unset` in `packages/telemetry/src/config.test.ts`. A run of the built CLI that checks the saved setting is in `packages/cli/__tests__/util/help-contract-exec.test.ts`. |
| `opena2a telemetry status` shows the current state | `opena2a telemetry status` | proven | `packages/cli/__tests__/util/help-contract-exec.test.ts` | `opena2a ${args.join(' ')} prints the status as JSON and creates no file` | Runs `telemetry status --json` and three other spellings. Only the exit code of the text form is checked. |
| `OPENA2A_TELEMETRY_DEBUG=print` prints each event to stderr as JSON | `OPENA2A_TELEMETRY_DEBUG=print opena2a <command>` | proven | `packages/telemetry/src/index.test.ts` | `OPENA2A_TELEMETRY_DEBUG=print echoes payload to stderr` | |
| with the keys `tool`, `version`, `install_id`, `event`, `platform`, `node_major`, `name`, `success` and `duration_ms`, and `reason` when one is given. | `OPENA2A_TELEMETRY_DEBUG=print opena2a <command>` | proven | `packages/telemetry/src/index.test.ts` | `posts a command event with name + success + duration_ms` | The test reads the body that is posted, which is the object the print writes. The keys every event has are `start() POSTs a start event with platform + node_major`, and `reason` is `forwards each of the six reason values on the command event`, both in the same file. |
| Setting `DO_NOT_TRACK` also turns usage events off, whatever `OPENA2A_TELEMETRY` says, unless its value is empty, `0`, `false` or `no` (in any letter case) | `DO_NOT_TRACK=1 opena2a <command>` | proven | `packages/telemetry/src/index.test.ts` | `emits nothing under DO_NOT_TRACK even with an explicit opt-in` | The test calls the telemetry SDK. The CLI's own switch, which starts any SDK version off, and the values it reads are tested in `packages/cli/__tests__/util/usage-gate.test.ts`. |
| `opena2a telemetry status` then shows `off (DO_NOT_TRACK is set)`. | `DO_NOT_TRACK=1 opena2a telemetry status` | proven | `packages/cli-ui/src/telemetry-command.test.ts` | `explains DO_NOT_TRACK suppression and offers a remedy that works` | Calls the function that prints the status, with the status the CLI gives it under `DO_NOT_TRACK`. |
| It covers usage events only: the advisory request below is still made. | `DO_NOT_TRACK=1 opena2a review my-agent` | unproven | | | No test makes the advisory request with `DO_NOT_TRACK` set. |
| `init` … also read[s] the Registry's list of published advisories with one request | `opena2a init my-agent` | proven | `packages/cli/__tests__/commands/review-advisories.test.ts` | `init requests the advisory list from the resolved Registry URL` | |
| `review` also read[s] the Registry's list of published advisories with one request | `opena2a review my-agent` | proven | `packages/cli/__tests__/commands/review-advisories.test.ts` | `review requests the advisory list from the resolved Registry URL and reports the match` | |
| `GET /api/v1/trust/advisories?since=<date 30 days ago>&limit=100` | `opena2a review my-agent` | proven | `packages/cli/__tests__/util/advisories.test.ts` | `reads the window and limit it states, and reports a total above the list it read` | |
| that waits at most 5 seconds | `opena2a review my-agent` | unproven | | | No test checks the 5-second limit. |
| It names the date and the count and nothing about the project | `opena2a review my-agent` | unproven | | | No test checks that the request carries nothing beyond the date and the count. |
| `--no-advisories` … skips it, and the advisories show as not checked. | `opena2a review my-agent --no-advisories` | proven | `packages/cli/__tests__/commands/review-advisories.test.ts` | `review --no-advisories makes no request and names the flag as the reason` | |
| `OPENA2A_ADVISORIES=off` skips it, and the advisories show as not checked. | `OPENA2A_ADVISORIES=off opena2a review my-agent` | proven | `packages/cli/__tests__/commands/review-advisories.test.ts` | `OPENA2A_ADVISORIES=off makes no request and says how to turn the check back on` | |

Proven: 28. Unproven: 13.
