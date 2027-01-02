/**
 * Audit of every packages/cli test file that spawns child processes:
 * each file under __tests__ with a static
 * `import ... from 'node:child_process'` (or from the bare 'child_process'
 * specifier, which loads the same module), its spawn shape and the maximum
 * number of children it holds live at once. The test beside this file
 * enumerates those imports from the tree and fails when a file that imports
 * the module is missing here (or listed here without the import), so this
 * table cannot silently go stale.
 *
 * The audited population is the table below and is written down nowhere
 * else. A test file that gains the static import becomes a new entry here,
 * a file that loses it drops out, and either way the edit is local: a
 * delivery adds its own row and rewrites no line another delivery needs.
 * Files that merely `vi.mock('node:child_process', ...)` spawn nothing real
 * and carry no static import, so the enumeration excludes them.
 *
 * A prose tally of the same set used to sit here, and it was wrong on main
 * without a single assertion turning red — nothing reads a docstring. Worse,
 * keeping it right meant every delivery that changed the set had to rewrite
 * the same sentence, so deliveries that landed together collided on it
 * (opena2a #339 and #340) while their table rows merged cleanly.
 * child-process-audit.test.ts now fails if a count comes back into this
 * comment, and child-process-audit-merge.test.ts pins the difference in
 * merge behaviour that is the reason for keeping it out.
 *
 * Root `package.json` keeps `turbo run test --concurrency=1` on purpose:
 * every vitest instance carries the fixed
 * BASE_TASKS = 172 cost (main process plus a 16-process esbuild service
 * pool — see ../vitest.workers.ts) and derives its worker cap assuming it
 * owns the whole cgroup budget. Two package suites at once would hold
 * 2 x 172 = 344 fixed tasks of the 512 cap before any worker, while each
 * instance still derived maxWorkers = 2 (claiming 2 x 95 more apiece,
 * 2 x (172 + 190) = 724 total) — over the cap even though each instance is
 * individually within it. Raise the turbo concurrency only alongside a
 * derivation that accounts for concurrent instances.
 */

export interface ChildProcessAuditEntry {
  /** 'sync' blocks on one child; 'async-bounded' fans out under a ceiling. */
  shape: 'sync' | 'async-bounded';
  /** Peak child processes the file holds live at once (direct children). */
  maxSimultaneousChildren: number;
  /** What the file spawns. */
  spawns: string;
}

/** Keyed by path relative to packages/cli/__tests__/. */
export const CHILD_PROCESS_AUDIT: Record<string, ChildProcessAuditEntry> = {
  'shield/concurrent-write.test.ts': {
    shape: 'async-bounded',
    maxSimultaneousChildren: 4,
    spawns:
      'spawn(tsx concurrent-write-child.ts) — MAX_LIVE_CHILDREN = 4 tsx children ' +
      'live at once (each running the CLI in its own node child, so 8 processes ' +
      'worst case); was an unbounded N=8 Promise.all fan-out before the bound',
  },
  'version-stream-split.test.ts': {
    shape: 'sync',
    maxSimultaneousChildren: 1,
    spawns: 'spawnSync(node dist/index.js --version/--help)',
  },
  'root-help-telemetry.test.ts': {
    shape: 'sync',
    maxSimultaneousChildren: 1,
    spawns:
      'spawnSync(node dist/index.js --help | detect <dir>) with a scratch HOME and ' +
      'XDG_CONFIG_HOME, one at a time (#450)',
  },
  'shield/init-positional-dir.test.ts': {
    shape: 'sync',
    maxSimultaneousChildren: 1,
    spawns: 'spawnSync(node dist/index.js shield init <dir> --ci) from a scratch cwd and HOME',
  },
  'natural/known-commands.test.ts': {
    shape: 'sync',
    maxSimultaneousChildren: 1,
    spawns: 'spawnSync(node dist/index.js <unregistered verb> ...) (#291)',
  },
  'help-layout.test.ts': {
    shape: 'sync',
    maxSimultaneousChildren: 1,
    spawns:
      'spawnSync(node dist/index.js <command> --help), one command at a time; ' +
      'adapter commands run the --help of the tool they delegate to as the CLI child',
  },
  'help-examples.test.ts': {
    shape: 'async-bounded',
    maxSimultaneousChildren: 1,
    spawns:
      'spawnSync(git init) per sandbox; spawnSync(node dist/index.js <example>) one ' +
      'example at a time; spawn(node dist/index.js guard watch), awaited and stopped ' +
      'once it prints its start line, never alongside another child',
  },
  'commands/benchmark-help.test.ts': {
    shape: 'sync',
    maxSimultaneousChildren: 1,
    spawns:
      'spawnSync(node dist/index.js benchmark --help | --format json benchmark <dir>) ' +
      'with a scratch HOME and cwd, one at a time',
  },
  'commands/guard.test.ts': {
    shape: 'sync',
    maxSimultaneousChildren: 1,
    spawns: 'execFileSync(git ...) fixture setup',
  },
  'commands/init-verify-command.test.ts': {
    shape: 'sync',
    maxSimultaneousChildren: 1,
    spawns: 'execSync(cmd, { shell: /bin/sh })',
  },
  'commands/init-fix-command.test.ts': {
    shape: 'sync',
    maxSimultaneousChildren: 1,
    spawns:
      'spawnSync(node dist/index.js init [<dir>]) in a scratch HOME, TMPDIR and cwd with ' +
      'OPENA2A_TELEMETRY=off and OPENA2A_ADVISORIES=off, then spawnSync(sh -c <each printed ' +
      'Fix line for opena2a protect>) with a stand-in opena2a first on PATH that records its ' +
      'words and starts nothing, one at a time',
  },
  'commands/protect-noninteractive-and-rollback.test.ts': {
    shape: 'sync',
    maxSimultaneousChildren: 1,
    spawns: 'execFileSync(git ...) fixture setup',
  },
  'consumer-audit-candidate-attribution.test.ts': {
    shape: 'sync',
    maxSimultaneousChildren: 1,
    spawns:
      'spawnSync(node --input-type=module --eval <import the audit script>) with an empty ' +
      'PATH, to measure that importing scripts/audit-consumer-resolution.mjs installs, ' +
      'audits and spawns nothing; then spawnSync(node ' +
      'scripts/audit-consumer-resolution.mjs --target) to measure that it still runs when ' +
      'it IS the program',
  },
  'docs/ci-cd-recipe-jq-paths.test.ts': {
    shape: 'sync',
    maxSimultaneousChildren: 1,
    spawns: 'spawnSync(jq | bash | node) recipe probes',
  },
  'docs/ci-cd-exit-codes.test.ts': {
    shape: 'sync',
    maxSimultaneousChildren: 1,
    spawns:
      'spawnSync(jq --version) once, then spawnSync(jq -r <expr>) for each gate expression ' +
      'the CI guide reads from detect --format json, one at a time (#448)',
  },
  'shield/claude-env-contract.test.ts': {
    shape: 'sync',
    maxSimultaneousChildren: 1,
    spawns:
      'spawnSync(probe) once to find an executable scratch dir; then the module ' +
      'under test runs execFileSync(which | claude) against stubs on PATH (#246)',
  },
  'shield/event-log-any-size.test.ts': {
    shape: 'async-bounded',
    maxSimultaneousChildren: 1,
    spawns:
      'execFileSync(mkfifo) once to put a named pipe at the log path, then spawn(node -e) ' +
      'once: a child that opens the pipe read-write after a delay, so a reader that blocks on ' +
      'it is released, and is killed when the case ends (#383)',
  },
  'child-process-audit-merge.test.ts': {
    shape: 'sync',
    maxSimultaneousChildren: 1,
    spawns:
      'execFileSync(git init | add | commit | checkout | merge-tree) over throwaway ' +
      'repositories built from this file',
  },
  'release/release-artifact-review.test.ts': {
    shape: 'sync',
    maxSimultaneousChildren: 1,
    spawns:
      'execFileSync(npm pack | tar -czf | tar -tzf) to build and list the own, sibling and ' +
      'poisoned tarballs, execFileSync(node scripts/generate-release-manifest.mjs) before the ' +
      'own pack and for each release-manifest fixture, ' +
      'spawnSync(node scripts/release-artifact-review.mjs --tarball) per case (the script ' +
      'runs npm view, npm install into a probe prefix and the installed bin as its own ' +
      'children, one at a time), spawnSync(node -e) once to probe registry.npmjs.org and ' +
      'api.github.com before the clean fixture runs, and execFileSync(npm view hackmyagent) ' +
      'for the deprecation fixture',
  },
  'mcp-server-flag.test.ts': {
    shape: 'sync',
    maxSimultaneousChildren: 1,
    spawns: 'spawnSync(node dist/index.js mcp sign|verify ...), one at a time (#344)',
  },
  'docs/mcp-server-author-ai-trust.test.ts': {
    shape: 'sync',
    maxSimultaneousChildren: 1,
    spawns:
      'spawnSync(node <installed ai-trust bin> [<command>] --help, and check . against a closed ' +
      'local port), spawnSync(jq --version), and spawnSync(bash -e -c <the gate step in the guide>) ' +
      'with npx replaced by a stand-in, one at a time (#449)',
  },
  'cited-recovery-verbs.test.ts': {
    shape: 'sync',
    maxSimultaneousChildren: 1,
    spawns:
      'spawnSync(node dist/index.js secure . --fix) then spawnSync(node dist/index.js rollback .), ' +
      'one at a time; each runs the bundled scanner as its own child (#269)',
  },
  'rollback-keeps-later-edits.test.ts': {
    shape: 'sync',
    maxSimultaneousChildren: 1,
    spawns:
      'spawnSync(node dist/index.js scan --fix ...) then spawnSync(node dist/index.js rollback ...), ' +
      'one at a time; each runs the bundled scanner as its own child',
  },
  'release/release-smoke-corpus-parity.test.ts': {
    shape: 'sync',
    maxSimultaneousChildren: 1,
    spawns:
      'spawnSync(node --import tsx scripts/release-smoke-corpus.ts) from a temporary copy, one at ' +
      'a time; the harness runs two stub CLIs as its own children, one after the other',
  },
  'release/turbo-env-passthrough.test.ts': {
    shape: 'sync',
    maxSimultaneousChildren: 1,
    spawns:
      'spawnSync(turbo <the root test script\'s turbo arguments> --dry=json) once, with ' +
      'placeholder token values; a dry run executes no task (unit 10455)',
  },
  'report/review-assets.test.ts': {
    shape: 'sync',
    maxSimultaneousChildren: 1,
    spawns: 'execFileSync(npm pack --dry-run --json) once, to list the files the package ships',
  },
  'commands/review-facts.test.ts': {
    shape: 'sync',
    maxSimultaneousChildren: 1,
    spawns:
      'execFileSync(git init | add | config) fixture setup in a scratch dir; then the modules ' +
      'under test run execFileSync(git rev-parse | ls-files | check-ignore) on that dir, one ' +
      'at a time',
  },
  'commands/review-hma-run.test.ts': {
    shape: 'async-bounded',
    maxSimultaneousChildren: 1,
    spawns:
      'the HMA phase under test runs spawn(npx hackmyagent --version) then spawn(npx ' +
      'hackmyagent secure --format json) against a shell stub named npx on PATH, each awaited ' +
      'before the next (the deadline case stops a stub that execs sleep); then ' +
      'execFileSync(git init) once for a fixture, on which review with the scanner skipped ' +
      'runs execFileSync(git | which | <found tool> --version) probes, one at a time',
  },
  'commands/review-findings.test.ts': {
    shape: 'sync',
    maxSimultaneousChildren: 1,
    spawns: 'spawnSync(node dist/index.js <cited command> --help) per cited opena2a command, one at a time',
  },
  'report/review-html-copy-control.test.ts': {
    shape: 'sync',
    maxSimultaneousChildren: 1,
    spawns:
      "spawnSync(/bin/sh -c printf '%s' <argument>) per shell-quoted skill path, one at a " +
      'time, with PATH limited to /usr/bin:/bin, to read the argument the shell passes',
  },
  'shield/selfcheck-next-step.test.ts': {
    shape: 'sync',
    maxSimultaneousChildren: 1,
    spawns:
      'spawnSync(/bin/sh -c <the next step a failing selfcheck check prints>), one ' +
      'at a time, to run each step as printed against a scratch HOME',
  },
  'shield/hook-records-policy-verdict-shells.test.ts': {
    shape: 'sync',
    maxSimultaneousChildren: 1,
    spawns:
      'spawnSync(env -i zsh -i | bash -i) with the installed hook text in a scratch HOME and a PATH ' +
      'that holds only a stub aws and an opena2a wrapper to dist/index.js, one shell run at a time; ' +
      'bash runs once more with shopt -s extdebug, and zsh and bash once more each with errexit ' +
      '(setopt ERR_EXIT, set -e), ahead of the hook text in the rc file',
  },
  'commands/printed-path-commands.test.ts': {
    shape: 'sync',
    maxSimultaneousChildren: 1,
    spawns:
      'execFileSync(git ...) scratch-repository setup and ls-files, then execFileSync(sh -c ' +
      '<printed command>) for each key-file command init and protect print, one at a time',
  },
  'shield/event-log-wording.test.ts': {
    shape: 'sync',
    maxSimultaneousChildren: 1,
    spawns:
      'execFileSync(git ls-files) over the package sources, and execFileSync(git init / git add) ' +
      'to build each planted scratch tree, one at a time',
  },
  'install-integrity-claims.test.ts': {
    shape: 'sync',
    maxSimultaneousChildren: 1,
    spawns: 'spawnSync(node dist/index.js verify --help) once, to read the verify help text (#434)',
  },
  'repo/bin-executable.test.ts': {
    shape: 'sync',
    maxSimultaneousChildren: 1,
    spawns:
      'spawnSync(<each package.json bin target> --version), run directly with no node in ' +
      'front, one at a time (#436)',
  },
  'docs/post-incident-review-jq-examples.test.ts': {
    shape: 'sync',
    maxSimultaneousChildren: 1,
    spawns:
      'spawnSync(node dist/index.js identity log ...) once per logged event into a scratch ' +
      'HOME, then spawnSync(bash -o pipefail -c <documented jq example>) per example (bash runs ' +
      'the opena2a stub and jq as its own children) and spawnSync(jq --version | jq -s -c .), ' +
      'one at a time (#432)',
  },
  'repo/no-internal-references.test.ts': {
    shape: 'sync',
    maxSimultaneousChildren: 1,
    spawns: 'execFileSync(git ls-files -z) once, to list the tracked files it reads (#467)',
  },
  'repo/registry-texts-and-telemetry-claims.test.ts': {
    shape: 'sync',
    maxSimultaneousChildren: 1,
    spawns: 'execFileSync(git ls-files -z -- <public text paths>) once, to list the files it reads (#467)',
  },
  'repo/merge-group-workflows.test.ts': {
    shape: 'sync',
    maxSimultaneousChildren: 1,
    spawns:
      'spawnSync(bash -c true | jq --version) probes, then spawnSync(bash -e <a workflow run: ' +
      'script>) per case, one at a time; the script runs jq and a node stub named gh on PATH ' +
      'as its own children (#462)',
  },
  'util/env-proxy.test.ts': {
    shape: 'async-bounded',
    maxSimultaneousChildren: 1,
    spawns:
      'spawnSync(openssl version) when the file loads, then execFileSync(openssl req / openssl ' +
      'x509) to write a throwaway CA and the server certificates of the tunnel tests, one at a time; ' +
      'execFile(tsx env-proxy-global-fetch-child.ts) once, awaited, never alongside another child, ' +
      'started without the runner\'s proxy variables',
  },
  'commands/guard-resign-pty.test.ts': {
    shape: 'sync',
    maxSimultaneousChildren: 1,
    spawns:
      'spawnSync(python3 -I -c "import pty, select") once to detect a pseudo-terminal; then ' +
      'spawnSync(python3 -I -c <pty driver> ...) that forks node dist/index.js guard resign ' +
      'on a pseudo-terminal (so 2 processes worst case), and spawnSync(node dist/index.js ' +
      'guard sign|verify), one at a time',
  },
  'commands/review-global-quiet.test.ts': {
    shape: 'sync',
    maxSimultaneousChildren: 1,
    spawns:
      'spawnSync(node dist/index.js --quiet review <dir> --skip-hma --no-open --report <path>) ' +
      'once, under a scratch HOME; --skip-hma and --no-open keep review from starting ' +
      'the scanner or a browser (#388)',
  },
  'help-telemetry-state.test.ts': {
    shape: 'sync',
    maxSimultaneousChildren: 1,
    spawns: 'spawnSync(node dist/index.js --help) per telemetry setting, one at a time (#388)',
  },
  'util/help-contract-exec.test.ts': {
    shape: 'async-bounded',
    maxSimultaneousChildren: 1,
    spawns:
      'spawn(node dist/index.js <command> ...) once per exit-code case in a scratch HOME and ' +
      'project, each awaited before the next starts; the CLI runs the commands it starts as ' +
      'its own children',
  },
  'commands/init.test.ts': {
    shape: 'sync',
    maxSimultaneousChildren: 1,
    spawns:
      'execFileSync(git init | add | commit) to build a scratch repository for the key-file ' +
      'case; init then runs execFileSync(git ls-files --error-unmatch) per key file on it and ' +
      'execFileSync(git rev-parse --show-toplevel) for the Fix of a tracked one, one at a time',
  },
  'util/crypto-key-files.test.ts': {
    shape: 'sync',
    maxSimultaneousChildren: 1,
    spawns:
      'execFileSync(git init | add | commit | check-ignore) in a scratch repository and ' +
      'execFileSync(sh -c <the printed .gitignore command>) once; the module under test runs ' +
      'execFileSync(git ls-files --error-unmatch) per path and execFileSync(git rev-parse ' +
      '--show-toplevel) once per untrack command, one at a time',
  },
  'fix-verify-spans-fail-closed.test.ts': {
    shape: 'sync',
    maxSimultaneousChildren: 1,
    spawns:
      'execFileSync(git init) once for a scratch repository, then protect runs ' +
      'execFileSync(git rev-parse --is-inside-work-tree) per rendered rollback block; ' +
      'spawnSync(env -u <NAME> bash|zsh|dash -c <printed command>) per printed command and ' +
      'shell, with a PATH that holds only stub scripts, one at a time',
  },
  'adapters/broker-help.test.ts': {
    shape: 'sync',
    maxSimultaneousChildren: 1,
    spawns: 'spawnSync(node dist/index.js broker [start] --help/-h), one at a time',
  },
  'commands/format-help.test.ts': {
    shape: 'sync',
    maxSimultaneousChildren: 1,
    spawns: 'spawnSync(node dist/index.js <command> --help) per command whose --format help it reads, one at a time (#412)',
  },
  'shield/arp-bridge.test.ts': {
    shape: 'async-bounded',
    maxSimultaneousChildren: 1,
    spawns:
      'execFileSync(mkfifo) once to put a named pipe at the ARP events path, then spawn(node -e) ' +
      'once: a child that opens the pipe for writing after a delay and closes it, so a read that ' +
      'blocks on it reaches end of file, and is killed when the case ends (#412)',
  },
  'shield/report-shield-command-blocked-record.test.ts': {
    shape: 'sync',
    maxSimultaneousChildren: 1,
    spawns:
      'spawnSync(env -i node -e <writeEvent from dist/shield/events.js>) to write the records into a ' +
      'scratch HOME, then spawnSync(env -i node dist/index.js shield report [--format json | --report ' +
      '<file>]) from an empty working directory, inside sandbox-exec on macOS, one at a time',
  },
  'unknown-subcommand.test.ts': {
    shape: 'sync',
    maxSimultaneousChildren: 1,
    spawns:
      'spawnSync(node dist/index.js <guard|shield|runtime> <unknown word> [--help]) in a scratch ' +
      'HOME and cwd, one at a time (#422)',
  },
  'commands/runtime-tail-count-alias.test.ts': {
    shape: 'sync',
    maxSimultaneousChildren: 1,
    spawns:
      'spawnSync(node dist/index.js runtime tail [-c 5 | --count 5] [--format json]) in a scratch ' +
      'HOME and cwd holding an ARP event log, one at a time',
  },
  'commands/harden-soul-analyzers.test.ts': {
    shape: 'sync',
    maxSimultaneousChildren: 1,
    spawns:
      'spawnSync(node dist/index.js harden-soul | scan-soul | scan <dir>) in a scratch HOME ' +
      'with requests sent to a closed local proxy port, one at a time (#251)',
  },
  'util/contributor-token.test.ts': {
    shape: 'sync',
    maxSimultaneousChildren: 1,
    spawns:
      'spawnSync(node dist/index.js telemetry status) and spawnSync(node -e <getContributorToken ' +
      'from @opena2a/contribute>) in a scratch HOME, one at a time (#469)',
  },
  'commands/init-home-writes.test.ts': {
    shape: 'async-bounded',
    maxSimultaneousChildren: 1,
    spawns:
      'spawn(node dist/index.js init <dir> [args]) in a scratch HOME, TMPDIR and cwd, ' +
      'awaited to exit before the next, asynchronous so the in-process registry stub ' +
      'keeps answering while it runs',
  },
  'repo/readme-walk.test.ts': {
    shape: 'sync',
    maxSimultaneousChildren: 1,
    spawns:
      'spawnSync(/bin/sh -c <a README command>) in a scratch HOME, OPENA2A_HOME, TMPDIR and cwd, ' +
      'where opena2a and npx opena2a-cli on the PATH start node dist/index.js, one at a time',
  },
  'repo/readme-walk-commands.test.ts': {
    shape: 'sync',
    maxSimultaneousChildren: 1,
    spawns:
      'spawnSync(node dist/index.js review <dir> | find hardcoded credentials | secrets scan) in a ' +
      'scratch HOME, TMPDIR and cwd, with stand-ins for npx, open and xdg-open first on the PATH ' +
      'and a preload that refuses connections to other hosts; plus spawnSync(node -e <one refused ' +
      'connection>) and spawnSync(<the npx stand-in>), one at a time',
  },
  'commands/identity-check-trust.test.ts': {
    shape: 'sync',
    maxSimultaneousChildren: 1,
    spawns:
      'spawnSync(node dist/index.js identity create --type | check-trust --min-score | ' +
      'check-trust --help) in a scratch HOME, OPENA2A_HOME and cwd, one at a time',
  },
  'commands/benchmark-run.test.ts': {
    shape: 'sync',
    maxSimultaneousChildren: 1,
    spawns:
      'spawnSync(node dist/index.js benchmark run [--suite <dir>] | benchmark run --help | ' +
      '--format json benchmark <dir>) with a scratch HOME and cwd, one at a time; the run ' +
      'with --suite starts one vitest on a stand-in suite of three scenario files, as do the ' +
      'in-process calls of benchmarkRun (some start a stand-in runner script instead), one ' +
      'at a time; one spawnSync(node dist/index.js benchmark run) in a clean environment ' +
      'with usage events printed and sent to a port fetch refuses',
  },
  'offline-fetch.test.ts': {
    shape: 'async-bounded',
    maxSimultaneousChildren: 1,
    spawns:
      'execFile(node --input-type=module -e <a fetch of a host that never resolves>) once, ' +
      'awaited, with a server of the test on 127.0.0.1 as its only proxy; on a runtime that ' +
      'ignores NODE_USE_ENV_PROXY, execFile(tsx offline-scope-proxy-child.ts) after it, ' +
      'awaited, never alongside the first (#556)',
  },
  'runtime/init-config-shape.test.ts': {
    shape: 'sync',
    maxSimultaneousChildren: 1,
    spawns:
      'spawnSync(node --import tsx model-call-probe-child.ts <mode> <arp.yaml>) in a scratch HOME ' +
      'and cwd, one at a time; the child replaces its network functions with stand-ins that refuse ' +
      'every call',
  },
  'repo/readme-commands.test.ts': {
    shape: 'sync',
    maxSimultaneousChildren: 1,
    spawns:
      'spawnSync(node dist/index.js [<command> [<subcommand>]] --help | <the search and the phrase ' +
      'the root README writes> | <a misspelled command>) in a scratch HOME, OPENA2A_HOME, TMPDIR ' +
      'and cwd, with stand-ins for npx, open and xdg-open first on the PATH and a preload that ' +
      'refuses connections to other hosts; plus spawnSync(node -e <one refused connection>), one ' +
      'at a time',
  },
  'repo/cli-package-readme.test.ts': {
    shape: 'sync',
    maxSimultaneousChildren: 1,
    spawns:
      'spawnSync(node dist/index.js [<command> [<subcommand>]] --help | <the searches and the phrase ' +
      'packages/cli/README.md writes> | <a misspelled command>) through readme-commands.ts, in its ' +
      'scratch folder with its stand-ins and preload; plus spawnSync(node -e <one refused ' +
      'connection>), one at a time',
  },
  'repo/commands-doc-protect-liveness.test.ts': {
    shape: 'sync',
    maxSimultaneousChildren: 1,
    spawns:
      'spawnSync(node dist/index.js protect <dir> --dry-run --ci [--check-liveness] ' +
      '[--skip-liveness] --json) on a scratch project, in the scratch folder of readme-commands.ts ' +
      'with its stand-ins and its preload that refuses connections to other hosts; plus ' +
      'spawnSync(node dist/index.js protect --help) through that module, one at a time',
  },
  'repo/commands-doc-registry-sends.test.ts': {
    shape: 'async-bounded',
    maxSimultaneousChildren: 4,
    spawns:
      'spawnSync(tar) once for a scratch package, then spawn(node dist/index.js <command that sends a ' +
      'scan>) once per case, four at a time where the CLI starts one scanner and two at a time where ' +
      'ai-trust starts it (8 processes worst case), in the scratch folder of readme-commands.ts with ' +
      'stand-ins for npm, npx and fetch; plus spawnSync(node dist/index.js <command> --help) through ' +
      'that module, one at a time',
  },
  'repo/post-incident-review-doc.test.ts': {
    shape: 'sync',
    maxSimultaneousChildren: 1,
    spawns:
      'spawnSync(node dist/index.js identity log --action <action>) once per write to the audit ' +
      'log, each in a scratch HOME (one of them with OPENA2A_HOME set) with OPENA2A_TELEMETRY=off, ' +
      'one at a time',
  },
  'commands/init-exit-code-policy.test.ts': {
    shape: 'sync',
    maxSimultaneousChildren: 1,
    spawns:
      'spawnSync(node dist/index.js init <dir> --no-advisories [--json]) in a scratch HOME, ' +
      'TMPDIR and cwd with OPENA2A_TELEMETRY=off, one at a time',
  },
  'repo/readme-builtin-help-examples.test.ts': {
    shape: 'sync',
    maxSimultaneousChildren: 1,
    spawns:
      'spawnSync(node dist/index.js <the search and the phrase the root README writes under ' +
      '"Built-in help"> | <a search and a phrase that match nothing>) in the scratch folder of ' +
      'readme-commands.ts with its stand-ins and its preload that refuses connections to other ' +
      'hosts; plus spawnSync(node dist/index.js --help) through that module, one at a time',
  },
  'commands/mcp-config-credential-catalog.test.ts': {
    shape: 'sync',
    maxSimultaneousChildren: 1,
    spawns:
      'spawnSync(node dist/index.js init <dir> --no-advisories --format json | ' +
      'protect <dir> --dry-run --ci --format json) in a scratch HOME, TMPDIR and cwd with ' +
      'OPENA2A_TELEMETRY=off, one at a time',
  },
  'commands/init-target-path.test.ts': {
    shape: 'sync',
    maxSimultaneousChildren: 1,
    spawns:
      'spawnSync(node dist/index.js init <a path that is missing | a file | an empty folder> ' +
      '[--json]) in a scratch HOME, TMPDIR and cwd with OPENA2A_TELEMETRY=off and ' +
      'OPENA2A_ADVISORIES=off, one at a time',
  },
  'commands/guard-hook-location.test.ts': {
    shape: 'sync',
    maxSimultaneousChildren: 1,
    spawns:
      'execFileSync(git init | commit | config | worktree add | rev-parse) over scratch ' +
      'repositories with an empty global git config, and spawnSync(git commit), which runs ' +
      'the installed hook with SKIP_GUARD_VERIFY=1 so that it starts no CLI; the module under ' +
      'test runs execFileSync(git rev-parse) on them, one at a time',
  },
  'closed-output-pipe.test.ts': {
    shape: 'async-bounded',
    maxSimultaneousChildren: 1,
    spawns:
      'spawn(node dist/index.js identity create | identity check | identity | protect ' +
      '--dry-run) with its stdout or stderr pipe destroyed right after the spawn, awaited ' +
      'before the next; spawnSync(bash -c exit 0) when the file loads, then spawnSync(bash -c ' +
      '"<cli> | head -1") where bash exists; each in a scratch HOME, TMPDIR and cwd with ' +
      'OPENA2A_TELEMETRY=off, one at a time',
  },
};
