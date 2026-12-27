#!/usr/bin/env node

import { spawn } from 'node:child_process';
import { Command, Help } from 'commander';
import type { TelemetryAction } from '@opena2a/cli-ui' with { 'resolution-mode': 'import' };
import { printBanner, printCompact } from './branding.js';
// @opena2a/telemetry and @opena2a/cli-ui are pure ESM; this CLI is CommonJS,
// so the runtime imports happen via dynamic import() inside main().
import { classifyInput, dispatchCommand } from './router.js';
import { handleSearch } from './semantic/index.js';
import { handleContext } from './contextual/index.js';
import { handleNaturalLanguage, matchIntent, formatClassifierBlock } from './natural/index.js';
import type { NaturalLanguageBlock } from './natural/index.js';
import { runWizard } from './guided/wizard.js';
import { ADAPTER_REGISTRY, childEnv } from './adapters/registry.js';
import { resolveMcpServerArg } from './util/mcp-server-arg.js';
import { isPhraseArgument, shouldTryNaturalLanguageFallback } from './natural/known-commands.js';
import { getVersion } from './util/version.js';
import { printFooter } from './util/footer.js';
import { checkMinHmaVersion } from './util/hma-version.js';
import { telemetryHelpLine } from './util/telemetry-help.js';
import { telemetryJson } from './util/telemetry-json.js';
import { startUsageTelemetry } from './util/usage-gate.js';
import { gray } from './util/colors.js';
import { wordWrap } from './util/format.js';
import type { ProjectConfig } from '@opena2a/shared';
import { trackedCommandName } from './util/tracked-command.js';
import type { NamedCommand } from './util/tracked-command.js';
import { HELP_CONTRACTS, adapterSourceLine, formatHelpContract } from './util/help-contract.js';
import {
  answerHelpRequest,
  isUnknownSubcommand,
  printUnknownSubcommand,
  HELP_WIDTH,
  helpRow,
  GUARD_HELP,
  SHIELD_HELP,
  IDENTITY_HELP,
  RUNTIME_HELP,
  SKILL_HELP,
  MCP_HELP,
  valueFlags,
} from './util/subcommand-help.js';

const VERSION = getVersion();
// Wire-format tool name (analytics key in tool_usage_events). Matches the
// npm package name so download counts and event counts can be correlated.
const TOOL = 'opena2a-cli';
// User-facing brand (matches the `bin` name and the --version header).
const BRAND = 'opena2a';
// Subcommands not tracked: pure config / self-referential commands.
// enroll and unenroll send no usage event: what an enrolled machine sends is
// the list in docs/enrollment.md, and nothing else.
const NON_TRACKED_COMMANDS = new Set<string>(['telemetry', 'help', 'enroll', 'unenroll']);
// The commands that read scan policy. On a machine enrolled with an
// organization's AIM server (`opena2a enroll`) each resolves the policy
// before it runs and prints which source governs the run.
const POLICY_COMMANDS = new Set<string>(['init', 'review', 'protect']);
// The policy that pre-action step resolved for this run; each of those
// commands is handed it and applies it. Null on a machine that is not enrolled.
// Guided mode and a natural-language match start a command through
// dispatchCommand, with no pre-action step: the command is handed no policy
// and resolves it itself, as its first step (policyForRun in commands/enroll.ts).
let governingPolicy: ProjectConfig | null = null;
// Per-invocation start times keyed by subcommand name (preAction → postAction).
const telemetryStartedAt = new Map<string, number>();

// Tell downstream bundled tools to render their command citations in
// `opena2a …` form. Each `*_CLI_PREFIX` holds the EXACT command-path string
// that replaces the tool's own invocation token; the tool appends its verb
// (`${prefix} <verb>`). The value reflects where the tool sits in opena2a's
// command tree, so the prefixes are NOT all bare "opena2a":
//   - hackmyagent verbs (secure/scan/check) are opena2a TOP-LEVEL commands, so
//     HMA_CLI_PREFIX is just "opena2a" ("${prefix} secure"). The full check
//     next-steps strings (HMA_CHECK_COMMAND, HMA_FULL_SCAN_HINT) are still set
//     per-spawn in spawnHmaCheck / spawnHmaCheckFromRouter.
//   - secretless is reached as `opena2a secrets <verb>`.
//   - cryptoserve is reached as `opena2a crypto <verb>`.
//   - ai-trust's `check` command IS opena2a's top-level `registry <pkg>`
//     (no `check` verb), so the prefix stands in for the whole `ai-trust check`.
// These mirror util/rebrand.ts exactly, so once each bundled tool honors its
// var natively (issue #191) the consumer-side rebrander is a no-op safety net.
process.env.HMA_CLI_PREFIX = 'opena2a';
process.env.SECRETLESS_CLI_PREFIX = 'opena2a secrets';
process.env.CRYPTOSERVE_CLI_PREFIX = 'opena2a crypto';
process.env.AI_TRUST_CLI_PREFIX = 'opena2a registry';

async function main(): Promise<void> {
  // Tier-1 usage telemetry \u2014 default ON; opt-out via OPENA2A_TELEMETRY=off
  // or `opena2a telemetry off`. See README \u00a7Telemetry. Disclosure surfaces:
  // README, --version line, --help (live state), telemetry subcommand,
  // opena2a.org/telemetry.
  //
  // DO_NOT_TRACK turns it off here, in the CLI, whichever SDK version is
  // installed (see util/usage-gate.ts). `usage` is where the state that is
  // printed comes from: the help line, the version line, `telemetry`.
  const tele = await import('@opena2a/telemetry');
  const { versionLineParts, runTelemetryCommand, verdictColor, divider, sanitizeForTerminal } =
    await import('@opena2a/cli-ui');
  const usage = await startUsageTelemetry(tele, { tool: TOOL, version: VERSION }, process.env);

  // Render the CISO-readable block message when the NanoMind classifier
  // refuses a natural-language input at the trust boundary. All
  // composition (line content, tone->color, modelVersion sanitization) lives
  // in the pure, unit-tested `formatClassifierBlock`; here we only inject the
  // shared cli-ui primitives and write the result. Only the canonical
  // attackClass / confidence / sanitized modelVersion are shown -- never the
  // user's adversarial bytes or the daemon's evidence/remediation strings.
  const renderClassifierBlock = (block: NaturalLanguageBlock): void => {
    process.stdout.write(
      formatClassifierBlock(block, {
        verdictColor,
        divider,
        gray,
        sanitize: sanitizeForTerminal,
      }) + '\n',
    );
  };

  const program = new Command();

  program
    .name('opena2a')
    .description('Open-source security platform for AI agents')
    .option('-v, --version', 'Output the version number')
    .option('--ci', 'CI mode: no interactive prompts (JSON output needs --json, where a command supports it)')
    .option('--quiet', 'Suppress non-essential output')
    .option('--verbose', 'Verbose output')
    .option('--format <type>', 'Output format: text, json, or sarif where a command produces it', 'text')
    .option('--json', 'Shorthand for --format json')
    .option('--contribute', "Share this scan with the OpenA2A Registry: its summary, and its findings where the command sends them (detect, and scan with --json)")
    .option('--no-contribute', 'Skip community contribution for this invocation only')
    .option('--deep', 'Enable semantic analysis (ML-enhanced)')
    .option('--analm', 'AI-powered threat analysis using AnaLM')
    .option('--static-only', 'Disable semantic analysis (static checks only, fast)')
    .hook('preAction', (thisCommand) => {
      const opts = thisCommand.opts();
      if (opts.json) {
        thisCommand.setOptionValue('format', 'json');
      }
    })
    // On an enrolled machine, a command that reads scan policy first says
    // which policy governs the run. Nothing is printed, and no request is
    // made, on a machine that is not enrolled.
    .hook('preAction', async (thisCommand, actionCommand) => {
      if (!POLICY_COMMANDS.has(trackedCommandName(actionCommand))) return;
      const { governPolicy } = await import('./commands/enroll.js');
      const opts = thisCommand.opts();
      const own = actionCommand.opts();
      const directory = own.dir ?? actionCommand.args[0];
      const { code, resolved } = await governPolicy({
        directory: typeof directory === 'string' ? directory : undefined,
        ci: opts.ci === true || own.ci === true,
        json: opts.format === 'json',
      });
      if (code !== 0) process.exit(code);
      governingPolicy = resolved?.policy ?? null;
    })
    // Telemetry tracking — records command start time, fires on postAction.
    // The 'telemetry' subcommand itself is excluded to avoid self-referential
    // events. The name is the top-level command's (see trackedCommandName):
    // `benchmark run` is tracked as benchmark, not as run.
    .hook('preAction', (_thisCommand, actionCommand) => {
      const name = trackedCommandName(actionCommand);
      if (NON_TRACKED_COMMANDS.has(name)) return;
      telemetryStartedAt.set(name, Date.now());
    })
    .hook('postAction', (_thisCommand, actionCommand) => {
      const name = trackedCommandName(actionCommand);
      const startedAt = telemetryStartedAt.get(name);
      if (startedAt === undefined) return;
      telemetryStartedAt.delete(name);
      void tele.track(name, {
        // Exit 1 = findings detected (success at the job); >=2 = real crash.
        // See @opena2a/telemetry successFromExitCode docs.
        success: tele.successFromExitCode(process.exitCode),
        durationMs: Date.now() - startedAt,
      });
    })
    .showHelpAfterError('Run opena2a --help for available commands.')
    // Commander wraps a description only when at least `minWidthToWrap`
    // columns (default 40) are left beside the term column. The root's term
    // column is 42 wide, which leaves 34 of 80, so with the default its
    // options and commands ran past 80 columns on any terminal. Subcommands
    // created below inherit this configuration, wrapping at 80 even on a
    // wider terminal.
    .configureHelp({ helpWidth: HELP_WIDTH, minWidthToWrap: 20 })
    // 'before', not 'beforeAll': the quick-start block belongs to the root
    // help only, so each subcommand's --help opens with its own Usage line.
    .addHelpText('before', `
Quick start:
  $ opena2a check <package>         Is this safe to install?
  $ opena2a init                    Security assessment (30 seconds)
  $ opena2a protect                 Migrate credentials to secure vault
  $ opena2a shield init             Full 11-step security setup

Commands by category:
  Scan & Harden:  init, scan, check, detect, protect, comply, benchmark,
                  harden-skill
  Identity:       identity, skill, mcp, trust, claim
  Governance:     scan-soul, harden-soul, guard, shield
  Runtime:        runtime, review, status, baselines
  Secrets:        secrets, broker
  Training:       train, demo
  Smart input:    ? (advisor)  ~query (search)  "natural language"
`)
    .addHelpText('after', () => {
      const rows = (entries: Array<[string, string]>): string =>
        entries.map(([term, description]) => helpRow(term, description, 33)).join('\n');
      const para = (text: string): string => wordWrap(text, HELP_WIDTH, 2);
      return `
Smart Features:
${rows([
  ['$ opena2a', 'Interactive guided mode (no args)'],
  ['$ opena2a ~<query>', 'Search commands (e.g. opena2a ~drift)'],
  ['$ opena2a ?', 'Get smart recommendations for your project'],
  ['$ opena2a find secrets', 'Natural language command matching'],
  ['$ opena2a audit my project', 'Natural language command matching'],
])}

Telemetry:
${para(telemetryHelpLine(usage.status()))}
${para('Local scans may contribute to the OpenA2A Registry. Disable: --no-contribute')}
${para("review and init read the Registry's advisory list, sending no project data. Disable: --no-advisories or OPENA2A_ADVISORIES=off")}

Learn more: https://opena2a.org/docs`;
    });

  // Stream-split --version (cli-ui 0.5.2): bare `opena2a x.y.z` to stdout
  // (single parseable line), telemetry disclosure to stderr. Use a manual
  // `option:version` handler rather than Commander's `.version()`, which
  // writes everything to stdout and exits.
  const vparts = versionLineParts({ tool: 'opena2a', version: VERSION, telemetry: usage.status() });
  program.on('option:version', () => {
    process.stdout.write(vparts.stdout + '\n');
    if (vparts.stderr) process.stderr.write(vparts.stderr + '\n');
    process.exit(0);
  });

  // Register all adapter-backed commands
  for (const [name, config] of Object.entries(ADAPTER_REGISTRY)) {
    const adapterCmd = program
      .command(name)
      .argument('[args...]', 'Subcommand and arguments')
      .description(config.description)
      .allowUnknownOption(true)
      .helpOption(false); // Disable Commander's --help interception so it passes through to the adapter

    if (config.aliases?.length) {
      adapterCmd.aliases(config.aliases);
    }

    adapterCmd.action(async (args: string[], _opts: unknown, _cmd: unknown) => {
        // Handle --help / -h: show adapter info without delegating to Docker/external tools
        if (args.includes('--help') || args.includes('-h')) {
          const pkgLabel = config.packageName ?? config.command ?? config.image ?? config.pythonModule ?? name;
          if (config.ownHelp) {
            process.stdout.write(`${config.ownHelp}\n\n`);
          } else {
            process.stdout.write(`Usage: opena2a ${name} [args...]\n\n`);
            process.stdout.write(`${wordWrap(config.description, HELP_WIDTH, 0)}\n\n`);
          }
          const contract = HELP_CONTRACTS[name];
          if (contract) process.stdout.write(`${formatHelpContract(contract)}\n\n`);
          process.stdout.write(`${wordWrap(adapterSourceLine(config.method, pkgLabel), HELP_WIDTH, 0)}\n`);
          process.stdout.write(`See https://opena2a.org/docs for full documentation.\n\n`);
          // For Docker/Python adapters, don't delegate --help (would launch
          // containers); an adapter with its own help has printed it in full.
          if (config.method === 'docker' || config.method === 'python' || config.ownHelp) {
            process.exitCode = 0;
            return;
          }
          // For spawn/import adapters, try to pass --help through for real help output
          const globalOpts = program.opts();
          const exitCode = await dispatchCommand(name, args, {
            verbose: globalOpts.verbose,
            quiet: globalOpts.quiet,
            ci: globalOpts.ci,
            format: globalOpts.format,
            contribute: globalOpts.contribute,
            noContribute: globalOpts.contribute === false,
            deep: globalOpts.deep,
            analm: globalOpts.analm,
            staticOnly: globalOpts.staticOnly,
          });
          process.exitCode = exitCode;
          return;
        }

        // For 'registry' with no args, show usage instead of crashing
        if (name === 'registry' && args.length === 0) {
          process.stdout.write(`registry - ${config.description}\n\n`);
          process.stdout.write('Usage: opena2a registry <package-name>\n');
          process.stdout.write('       opena2a registry express\n');
          process.stdout.write('       opena2a registry langchain\n\n');
          process.stdout.write('Queries the OpenA2A Trust Registry for security data on a package.\n');
          process.exitCode = 0;
          return;
        }

        const globalOpts = program.opts();
        const exitCode = await dispatchCommand(name, args, {
          verbose: globalOpts.verbose,
          quiet: globalOpts.quiet,
          ci: globalOpts.ci,
          format: globalOpts.format,
          contribute: globalOpts.contribute,
          noContribute: globalOpts.contribute === false,
          deep: globalOpts.deep,
          staticOnly: globalOpts.staticOnly,
        });
        process.exitCode = exitCode;
      });
  }

  // Protect command (direct, not adapter-based)
  program
    .command('telemetry [action]')
    .description('Inspect or toggle usage telemetry: on | off | status')
    .action(async (action: TelemetryAction | undefined) => {
      // Scans this CLI contributes carry the contributor token, not the
      // install_id, so status shows both. The peek reads the token without
      // creating its salt: printing the status writes nothing.
      const { peekContributorToken } = await import('./util/contributor-token.js');
      if (program.opts().format === 'json') {
        console.log(JSON.stringify(telemetryJson(action, usage, peekContributorToken), null, 2));
        return;
      }
      console.log(runTelemetryCommand(action, {
        tool: BRAND,
        getStatus: usage.status,
        setOptOut: usage.setOptOut,
        getContributorToken: peekContributorToken,
      }));
    });

  program
    .command('protect [directory]')
    .description('Detect and migrate credentials to encrypted vault')
    .option('--dry-run', 'Show what would change without modifying files')
    // Also a global option, but protect is the command where its absence is
    // actively harmful: without it a non-interactive run cannot migrate, so it
    // must be discoverable from `protect --help` (#256).
    .option('--ci', 'Migrate without prompting (required when stdin is not a terminal)')
    .option('--report <path>', 'Write interactive HTML report')
    .option('--skip-verify', 'Skip verification re-scan')
    .option('--check-liveness', 'Ask the issuer whether a found Google API key or AWS key pair is live. Sends the key, or a request signed with it, to that issuer.')
    .option('--skip-liveness', 'Accepted for older scripts: the check is off unless --check-liveness is passed')
    .option('--skip-sign', 'Skip config signing phase')
    .option('--skip-git', 'Skip git hygiene fixes (.gitignore, .git/info/exclude)')
    .option('--dir <path>', 'Target directory')
    .option('--grant <grant-ref>', 'Gate the scan through an AAP grant (e.g. grant://opena2a-protect)')
    .option('--atx <path>', 'Path to a JSON ATX file (required with --grant)')
    .option('--broker-socket <path>', 'Override the Secretless broker socket path')
    .option('--broker-token <path>', 'Override the Secretless broker token file path')
    .option('--grant-agent-id <id>', 'Agent ID sent to the broker (default: opena2a_protect_cli)')
    .action(async (directory: string | undefined, opts) => {
      const { protect: runProtect } = await import('./commands/protect.js');
      const globalOpts = program.opts();
      process.exitCode = await runProtect({
        targetDir: opts.dir ?? directory ?? process.cwd(),
        dryRun: opts.dryRun,
        verbose: globalOpts.verbose,
        // Accept both placements: `opena2a --ci protect` (global) and
        // `opena2a protect --ci` (subcommand, the form users actually type).
        ci: opts.ci ?? globalOpts.ci,
        format: globalOpts.format as 'text' | 'json',
        skipVerify: opts.skipVerify,
        checkLiveness: opts.checkLiveness,
        skipLiveness: opts.skipLiveness,
        skipSign: opts.skipSign,
        skipGit: opts.skipGit,
        report: opts.report,
        grant: opts.grant,
        atxPath: opts.atx,
        brokerSocket: opts.brokerSocket,
        brokerTokenPath: opts.brokerToken,
        grantAgentId: opts.grantAgentId,
        policy: governingPolicy,
      });
      printFooter({ ci: globalOpts.ci, json: globalOpts.format === 'json' });
    });

  // Comply command (direct): inline PII/credential/regulated-data classifier.
  // Delegates detection to the @opena2a/aicomply library's comply() API and
  // renders the verdict in opena2a house-style. Usable as a CI gate.
  program
    .command('comply [files...]')
    .description('Classify content for PII, credentials, and regulated data before it reaches an LLM')
    .option('-q, --quiet', 'Print only the verdict line')
    .addHelpText('after', `
Examples:
  $ opena2a comply ./support-ticket.txt             Scan a file
  $ echo "My SSN is 123-45-6789" | opena2a comply   Pipe content from stdin
  $ opena2a comply src/*.log --json                 Machine-readable output
  $ cat transcript.txt | opena2a comply -q          Verdict line only

Detection is the @opena2a/aicomply engine. Python? pip install aicomply.
`)
    .action(async (files: string[], opts: { quiet?: boolean }) => {
      const { runComply } = await import('./commands/comply.js');
      const globalOpts = program.opts();
      process.exitCode = await runComply({
        files: files ?? [],
        ci: globalOpts.ci,
        format: globalOpts.format as 'text' | 'json',
        quiet: opts.quiet || globalOpts.quiet,
        verbose: globalOpts.verbose,
      });
      printFooter({ ci: globalOpts.ci, json: globalOpts.format === 'json' });
    });

  // Check command: npm packages delegate to HMA check, local paths use scan secure
  if (!ADAPTER_REGISTRY['check']) {
    program
      .command('check [target]')
      .description('Security check for an npm package, MCP server, skill or GitHub repo')
      .option('--nanomind', 'Run AI-assisted analysis on top of static checks (passthrough to HackMyAgent)')
      .option('--rescan', 'Force a fresh scan even if registry has recent data')
      .allowUnknownOption(true)
      .allowExcessArguments(true)
      .addHelpText('after', `
Examples:
  Check an npm package via Registry + HMA:
    $ opena2a check @modelcontextprotocol/server-filesystem
    $ opena2a check express
  Check a GitHub repo (shorthand or full URL):
    $ opena2a check modelcontextprotocol/servers
    $ opena2a check https://github.com/org/repo
  Scan a local directory (default: the current directory):
    $ opena2a check .
    $ opena2a check /path/to/project
    $ opena2a check

Packages and repos are checked against the OpenA2A Registry first. If fresh data
exists (< 3 days), it is shown immediately. Otherwise a full HMA security
analysis runs and results can be shared with the community.
`)
      .action(async (target: string | undefined, opts: { nanomind?: boolean; rescan?: boolean }, cmd) => {
        const globalOpts = program.opts();
        const extraArgs = cmd.args?.filter((a: string) => a !== target) ?? [];
        // Registered passthrough flags (HMA emits these in scan Next Steps; #135).
        if (opts.nanomind) extraArgs.push('--nanomind');
        if (opts.rescan) extraArgs.push('--rescan');

        // Detect npm package names and GitHub repos — both delegate to HMA check:
        //   - Scoped packages (@scope/name) are always npm
        //   - Bare names without . / are npm (e.g. express, langchain)
        //   - GitHub URLs (github.com/org/repo) and shorthand (org/repo) → HMA
        //   - Paths starting with . or / are local directories
        //   - Names with dots are hostnames, not npm packages
        if (target && (isNpmPackageName(target) || isGitHubTarget(target))) {
          const exitCode = await spawnHmaCheck(target, extraArgs, globalOpts);
          process.exitCode = exitCode;
          return;
        }

        // Local path or no target: fall through to scan secure
        const args = [...extraArgs];
        if (target) args.unshift(target);
        const exitCode = await dispatchCommand('check', args, {
          verbose: globalOpts.verbose,
          quiet: globalOpts.quiet,
          ci: globalOpts.ci,
          format: globalOpts.format,
          contribute: globalOpts.contribute,
          noContribute: globalOpts.contribute === false,
          deep: globalOpts.deep,
          staticOnly: globalOpts.staticOnly,
        });
        process.exitCode = exitCode;
      });
  }

  // Status command (direct, shows project security status)
  program
    .command('status [directory]')
    .description('Show security status of current project')
    .option('--dir <path>', 'Target directory')
    .action(async (directory: string | undefined, opts) => {
      const { status: runStatus } = await import('./commands/status.js');
      const globalOpts = program.opts();
      process.exitCode = await runStatus({
        targetDir: opts.dir ?? directory ?? process.cwd(),
        ci: globalOpts.ci,
        format: globalOpts.format,
        verbose: globalOpts.verbose,
      });
    });

  // Publish intent command
  if (!ADAPTER_REGISTRY['publish']) {
    program
      .command('publish')
      .argument('[name]', 'package to check (default: the name in ./package.json; required when there is none)')
      .description('Verify package trust score before publishing')
      .allowUnknownOption(true)
      .action(async (name: string | undefined, _opts: unknown, cmd: { args?: string[] }) => {
        const globalOpts = program.opts();
        if (!name) {
          const { readLocalPackageName } = await import('./util/local-package-name.js');
          const local = readLocalPackageName();
          if (!local) {
            const msg = 'No package name given and no package.json with a name in the current directory.';
            if (globalOpts.format === 'json') {
              process.stdout.write(`${JSON.stringify({ error: msg })}\n`);
            } else {
              process.stderr.write(`${msg}\nUsage: opena2a publish <name>\n`);
            }
            process.exitCode = 1;
            return;
          }
          if (!globalOpts.quiet) {
            process.stderr.write(gray(`Using the package name from package.json: ${local}\n`));
          }
          name = local;
        }
        const args = [name, ...(cmd.args ?? []).filter((a) => a !== name)];
        const exitCode = await dispatchCommand('publish', args, {
          verbose: globalOpts.verbose,
          quiet: globalOpts.quiet,
          ci: globalOpts.ci,
          format: globalOpts.format,
          contribute: globalOpts.contribute,
          noContribute: globalOpts.contribute === false,
          deep: globalOpts.deep,
          staticOnly: globalOpts.staticOnly,
        });
        process.exitCode = exitCode;
      });
  }

  // Init command (direct, not adapter-based)
  program
    .command('init [directory]')
    .description('Assess your project security posture (read-only scan; use "shield init" for full setup)')
    .option('--dir <path>', 'Target directory')
    .option('--no-advisories', "Skip the Registry advisory request (also OPENA2A_ADVISORIES=off)")
    .action(async (directory: string | undefined, opts) => {
      const { init } = await import('./commands/init.js');
      const globalOpts = program.opts();
      process.exitCode = await init({
        targetDir: opts.dir ?? directory,
        ci: globalOpts.ci,
        format: globalOpts.format,
        verbose: globalOpts.verbose,
        advisories: opts.advisories,
        policy: governingPolicy,
      });
    });

  // Guard command (ConfigGuard)
  program
    .command('guard [subcommand] [args...]')
    .description('Config file integrity signing and verification (sign, verify, status, watch, diff, policy, hook, resign, snapshot, harden)')
    .allowUnknownOption(true)
    .helpOption(false)
    .option('--files <files...>', 'Specific files to guard')
    .option('--dir <path>', 'Target directory')
    .option('--enforce', 'Quarantine on tampering (exit code 3)')
    .option('--skills', 'Include SKILL.md files in signing/verification')
    .option('--heartbeats', 'Include HEARTBEAT.md files in signing/verification')
    .option('--fix', 'Auto-fix fixable issues (harden subcommand)')
    .option('--dry-run', 'Preview fixes without applying (harden subcommand)')
    .action(async (subcommand: string | undefined, args: string[], opts, cmd) => {
      const validSubs = ['sign', 'verify', 'status', 'watch', 'diff', 'policy', 'hook', 'resign', 'snapshot', 'harden'];
      // A path in the subcommand position runs `status` on that directory.
      const isPath = (word: string) =>
        word === '.' || word.startsWith('/') || word.startsWith('./') || word.startsWith('..') || word.includes('/');
      // --help prints help and never runs the subcommand (#132)
      const helpSub = subcommand && isPath(subcommand) ? 'status' : subcommand;
      if (answerHelpRequest('guard', helpSub, GUARD_HELP, () => cmd.helpInformation(), undefined, valueFlags(cmd))) return;
      if (!subcommand) {
        process.stderr.write('Usage: opena2a guard <subcommand> [directory]\n\n');
        process.stderr.write('Subcommands:\n');
        process.stderr.write('  sign       Sign config files for integrity verification\n');
        process.stderr.write('  verify     Verify config file signatures\n');
        process.stderr.write('  status     Show current guard status\n');
        process.stderr.write('  watch      Watch for config file changes\n');
        process.stderr.write('  diff       Show changes since last signing\n');
        process.stderr.write('  policy     Manage guard policies\n');
        process.stderr.write('  hook       Install/manage git hooks\n');
        process.stderr.write('  resign     Re-sign after intentional changes\n');
        process.stderr.write('  snapshot   Take a config snapshot\n');
        process.stderr.write('  harden     Auto-fix config security issues\n');
        process.exitCode = 1;
        return;
      }
      // A typo such as `guard signs` prints what `guard signs --help` prints.
      if (isUnknownSubcommand('guard', helpSub)) {
        printUnknownSubcommand('guard', helpSub, () => cmd.helpInformation());
        return;
      }
      // If the "subcommand" looks like a directory path, treat it as a directory and default to "status"
      let resolvedSub = subcommand;
      let dirOverride: string | undefined;
      if (!validSubs.includes(subcommand) && isPath(subcommand)) {
        dirOverride = subcommand;
        resolvedSub = 'status';
      }
      const { guard } = await import('./commands/guard.js');
      const globalOpts = program.opts();
      // Subcommands that take action args (not directory) as first positional
      const actionSubs = ['hook', 'policy', 'snapshot'];
      const isActionSub = actionSubs.includes(resolvedSub);
      // Extract directory from positional args only for non-action subcommands
      const dirFromArgs = !isActionSub && args.length > 0 && !args[0]?.startsWith('-') ? args.shift() : undefined;
      process.exitCode = await guard({
        subcommand: resolvedSub as 'sign' | 'verify' | 'status' | 'watch' | 'diff' | 'policy' | 'hook' | 'resign' | 'snapshot' | 'harden',
        files: opts.files,
        targetDir: opts.dir ?? dirOverride ?? dirFromArgs,
        ci: globalOpts.ci,
        format: globalOpts.format,
        verbose: globalOpts.verbose,
        enforce: opts.enforce,
        skills: opts.skills,
        heartbeats: opts.heartbeats,
        fix: opts.fix,
        dryRun: opts.dryRun,
        args,
      });
      printFooter({ ci: globalOpts.ci, json: globalOpts.format === 'json' });
    });

  // Runtime command (ARP wrapper)
  program
    .command('runtime [subcommand] [directory]')
    .description('Agent runtime protection (start|status|tail|init)')
    .allowUnknownOption(true)
    .helpOption(false)
    .option('--config <path>', 'Path to ARP config file')
    .option('-c, --count <n>', 'Number of events to show (tail) [default: 20]')
    .option('--dir <path>', 'Target directory')
    .option('--force', 'Overwrite existing config (init)')
    .action(async (subcommand: string | undefined, directory: string | undefined, opts, cmd) => {
      // --help prints help and never runs the subcommand (#132)
      if (answerHelpRequest('runtime', subcommand, RUNTIME_HELP, () => cmd.helpInformation(), undefined, valueFlags(cmd))) return;
      if (!subcommand) {
        process.stderr.write('Usage: opena2a runtime <subcommand> [directory]\n\n');
        process.stderr.write('Subcommands:\n');
        process.stderr.write('  start   Start ARP monitoring\n');
        process.stderr.write('  status  Show protection status, monitors, budget\n');
        process.stderr.write('  tail    Read last N events from event log\n');
        process.stderr.write('  init    Auto-generate arp.yaml from detected project type\n');
        process.exitCode = 1;
        return;
      }
      // A typo such as `runtime stat` prints what `runtime stat --help` prints.
      if (isUnknownSubcommand('runtime', subcommand)) {
        printUnknownSubcommand('runtime', subcommand, () => cmd.helpInformation());
        return;
      }
      const { runtime } = await import('./commands/runtime.js');
      const globalOpts = program.opts();
      process.exitCode = await runtime({
        subcommand: subcommand as 'start' | 'status' | 'tail' | 'init',
        configPath: opts.config,
        count: opts.count ? parseInt(opts.count, 10) : undefined,
        targetDir: opts.dir ?? directory,
        ci: globalOpts.ci,
        format: globalOpts.format,
        verbose: globalOpts.verbose,
        force: opts.force,
      });
      printFooter({ ci: globalOpts.ci, json: globalOpts.format === 'json' });
    });

  // Login command (browser-based OAuth device flow)
  program
    .command('login')
    .description('Authenticate with an AIM server via browser login')
    .option('--server <url>', 'AIM server URL (default: cloud = aim.opena2a.org; pass localhost:8080 or a URL for a self-hosted AIM)')
    .option('--json', 'Output as JSON')
    .action(async (opts) => {
      const { login } = await import('./commands/login.js');
      const globalOpts = program.opts();
      process.exitCode = await login({
        server: opts.server,
        ci: globalOpts.ci,
        format: globalOpts.format,
        json: opts.json,
      });
    });

  // Logout command
  program
    .command('logout')
    .description('Remove stored authentication credentials')
    .option('--json', 'Output as JSON')
    .action(async (opts) => {
      const { logout } = await import('./commands/login.js');
      const globalOpts = program.opts();
      process.exitCode = await logout({
        format: globalOpts.format,
        json: opts.json,
      });
    });

  // Whoami command
  program
    .command('whoami')
    .description('Show current authentication status')
    .option('--json', 'Output as JSON')
    .action(async (opts) => {
      const { whoami } = await import('./commands/login.js');
      const globalOpts = program.opts();
      process.exitCode = await whoami({
        format: globalOpts.format,
        json: opts.json,
      });
    });

  // Enroll command (register this machine with an organization's AIM server)
  program
    .command('enroll [action]')
    .description("Register this machine with your organization's AIM server, which then sets its scan policy (enroll --server <url>, enroll status)")
    .option('--server <url>', "Your organization's AIM server URL")
    .option('--name <label>', 'The label the server shows for this machine (default: its host name)')
    .option('--json', 'Output as JSON')
    .addHelpText('after', `
The organization enrolment token is read from OPENA2A_ENROLL_TOKEN, or asked
for at a hidden prompt. No option takes it.`)
    .action(async (action: string | undefined, opts) => {
      const { enroll } = await import('./commands/enroll.js');
      const globalOpts = program.opts();
      process.exitCode = await enroll({
        action,
        server: opts.server,
        name: opts.name,
        ci: globalOpts.ci,
        format: globalOpts.format,
        json: opts.json,
      });
    });

  // Unenroll command
  program
    .command('unenroll')
    .description("Remove this machine's enrolment and tell the server; scan policy is read from the repository file again")
    .option('--json', 'Output as JSON')
    .action(async (opts) => {
      const { unenroll } = await import('./commands/enroll.js');
      const globalOpts = program.opts();
      process.exitCode = await unenroll({
        format: globalOpts.format,
        json: opts.json,
      });
    });

  // Identity command (native, uses @opena2a/aim-core)
  program
    .command('identity [subcommand] [args...]')
    .description('Agent identity management (list, init, create, trust, check-trust, audit, log, policy, check, sign, verify, integrate, detach, sync, connect, disconnect, tag, mcp, activity, suspend, reactivate, revoke)')
    .allowUnknownOption(true)
    .helpOption(false)
    .option('--name <name>', 'Agent name (for create)')
    .option('--type <type>', 'Agent type to record (for create), e.g. custom')
    .option('--min-score <score>', 'Lowest passing trust score, 0 to 1 (for check-trust)')
    .option('--limit <n>', 'Number of audit events to show')
    .option('--dir <path>', 'Target directory')
    .option('--server <url>', 'AIM server URL (e.g. localhost:8080, cloud)')
    .option('--api-key <key>', 'AIM API key for server authentication')
    .option('--json', 'Output as JSON (alias for --format json)')
    .option('--action <action>', 'Audit event action (for log)')
    .option('--target <target>', 'Audit event target (for log)')
    .option('--result <result>', 'Audit event result: allowed|denied|error (for log)')
    .option('--plugin <plugin>', 'Plugin name (for log, check)')
    .option('--file <path>', 'File to sign (sign) or capability policy to load (policy)')
    .option('--data <data>', 'Data to sign or verify')
    .option('--signature <sig>', 'Base64 signature (for verify)')
    .option('--public-key <key>', 'Base64 public key (for verify)')
    .option('--tools <list>', 'Comma-separated tools to enable (attach)')
    .option('--all', 'Enable all detected tools (attach)')
    .option('--auto-sync', 'Sync tool events on trust calculation and audit read; the default (integrate)')
    .option('--no-auto-sync', 'Leave tool events for a manual "identity sync" (integrate)')
    .action(async (subcommand: string | undefined, args: string[], opts, cmd) => {
      // --help prints help and never runs the subcommand (#132)
      if (answerHelpRequest('identity', subcommand, IDENTITY_HELP, () => cmd.helpInformation(), undefined, valueFlags(cmd))) return;
      // No subcommand prints the usage and exits 1 (see identity()).
      // For "check", the capability is the first positional arg
      const capability = subcommand === 'check' ? args[0] : undefined;
      const { identity } = await import('./commands/identity.js');
      const globalOpts = program.opts();
      process.exitCode = await identity({
        subcommand: subcommand ?? '',
        name: opts.name,
        type: opts.type,
        minScore: opts.minScore,
        limit: opts.limit ? parseInt(opts.limit, 10) : undefined,
        dir: opts.dir,
        ci: globalOpts.ci,
        format: globalOpts.format,
        verbose: globalOpts.verbose,
        action: opts.action,
        target: opts.target,
        result: opts.result,
        plugin: opts.plugin,
        file: opts.file,
        data: opts.data,
        signature: opts.signature,
        publicKey: opts.publicKey,
        capability,
        tools: opts.tools,
        all: opts.all,
        autoSync: opts.autoSync,
        server: opts.server,
        apiKey: opts.apiKey,
        json: opts.json,
        args,
      });
    });

  // Shield command (unified security orchestration)
  program
    .command('shield [subcommand] [args...]')
    .description('Unified security orchestration ("shield init" runs full 11-step setup; also: status, log, selfcheck, policy, evaluate, recover, report, session, baseline, suggest, explain, triage, monitor)')
    .allowUnknownOption(true)
    .helpOption(false)
    .option('--dir <path>', 'Target directory')
    .option('--agent <name>', 'Agent name filter')
    .option('--count <n>', 'Event count (log)')
    .option('--since <timespec>', 'Time filter: 7d, 1w, 1m, ISO 8601')
    .option('--severity <level>', 'Severity filter')
    .option('--source <source>', 'Source filter')
    .option('--category <cat>', 'Category filter')
    // `shield evaluate --action X --target Y` is printed as remediation by
    // src/shield/findings.ts. Both flags were unregistered, and
    // .allowUnknownOption(true) swallowed them into args, so the evaluated
    // target was always '' and the run printed nothing (#255).
    .option('--action <action>', 'Action to evaluate (e.g. process.spawn, network.connect)')
    .option('--target <target>', 'Target of the action (binary, host, path)')
    .option('--verify', 'Verify before recovering')
    // `--reset` and `--forensic` were registered and documented but never
    // read: `handleRecover` branched only on `--verify`, and `--forensic`
    // ("read-only, no changes") in fact exited lockdown. Removed rather than
    // implemented -- a flag whose help text describes the opposite of what
    // the command does is worse than no flag (#231).
    .option('--archive-log', 'Archive a broken event log and start a fresh chain (recover)')
    .option('--analyze', 'Enable LLM analysis')
    .option('--report <path>', 'Write HTML posture report to file')
    .option('--shell-hook', 'Install a zsh or bash hook that records the policy verdict for each interactive command; by default zsh and bash still run a denied command (shield init only)')
    .option('--ai-tools', 'Configure AI tool settings (shield init only)')
    .action(async (subcommand: string | undefined, args: string[], opts, cmd) => {
      // --help prints help and never runs the subcommand (#132)
      if (answerHelpRequest('shield', subcommand, SHIELD_HELP, () => cmd.helpInformation(), undefined, valueFlags(cmd))) return;
      if (!subcommand) {
        process.stderr.write('Usage: opena2a shield <subcommand>\n\n');
        process.stderr.write('Subcommands:\n');
        process.stderr.write('  init       Full environment scan, policy generation, shell hooks\n');
        process.stderr.write('  status     Tool availability, policy mode, integrity state\n');
        process.stderr.write('  log        Query the Shield event log\n');
        process.stderr.write("  selfcheck  Check Shield's own files, hook and event log\n");
        process.stderr.write('  policy     Show loaded policy summary; diff and accept its changes\n');
        process.stderr.write('  evaluate   Evaluate an action against the policy\n');
        process.stderr.write('  recover    Exit lockdown mode\n');
        process.stderr.write('  report     Generate a security posture report\n');
        process.stderr.write('  session    Show current AI coding assistant session identity\n');
        process.stderr.write('  baseline   View adaptive enforcement baselines for agents\n');
        process.stderr.write('  suggest    LLM-powered policy suggestions from observed behavior\n');
        process.stderr.write('  explain    LLM-powered anomaly explanations for events\n');
        process.stderr.write('  triage     LLM-powered incident classification and response\n');
        process.exitCode = 1;
        return;
      }
      // A typo such as `shield stats` prints what `shield stats --help` prints.
      if (isUnknownSubcommand('shield', subcommand)) {
        printUnknownSubcommand('shield', subcommand, () => cmd.helpInformation());
        return;
      }
      const { shield } = await import('./commands/shield.js');
      const globalOpts = program.opts();
      process.exitCode = await shield({
        subcommand,
        args,
        ...opts,
        ci: globalOpts.ci,
        format: globalOpts.format,
        verbose: globalOpts.verbose,
      });
      printFooter({ ci: globalOpts.ci, json: globalOpts.format === 'json' });
    });

  // Review command (unified security review)
  program
    .command('review [directory]')
    .description('Run all security checks and open unified HTML dashboard')
    .option('--dir <path>', 'Target directory')
    .option('--report <path>', 'Output path for HTML report (also written with --format json)')
    .option('--no-open', 'Do not auto-open report in browser')
    .option('--skip-hma', 'Skip HMA scan even if available')
    .option('--no-advisories', "Skip the Registry advisory request (also OPENA2A_ADVISORIES=off)")
    .addHelpText('after', `
Output formats:
  --format text   Summary plus HTML report (default)
  --format json   Report on stdout
  Any other --format value, sarif included, exits 2.`)
    .action(async (directory: string | undefined, opts) => {
      const { review } = await import('./commands/review.js');
      const globalOpts = program.opts();
      process.exitCode = await review({
        targetDir: opts.dir ?? directory ?? process.cwd(),
        reportPath: opts.report,
        autoOpen: opts.open !== false,
        skipHma: opts.skipHma,
        ci: globalOpts.ci,
        format: globalOpts.format,
        verbose: globalOpts.verbose,
        quiet: globalOpts.quiet,
        advisories: opts.advisories,
        policy: governingPolicy,
      });
      printFooter({ ci: globalOpts.ci, json: globalOpts.format === 'json' });
    });

  // Scan-soul command (governance scanner, uses hackmyagent SoulScanner API)
  program
    .command('scan-soul [directory]')
    .description('Scan governance file for behavioral safety coverage (ABGS)')
    .option('--dir <path>', 'Target directory')
    .option('--profile <name>', 'Agent profile (conversational, code-assistant, tool-agent, autonomous, orchestrator)')
    .option('--tier <level>', 'Force tier (BASIC|TOOL-USING|AGENTIC|MULTI-AGENT)')
    .option('--deep', 'Enable LLM-assisted deep analysis')
    .option('--strict', 'Fail if any critical SOUL control is missing (SOUL-IH-003, SOUL-HB-001)')
    .option('--explain', 'Print the 9-domain governance model (concept explainer) and exit')
    .action(async (directory: string | undefined, opts) => {
      const globalOpts = program.opts();
      if (opts.explain) {
        process.exitCode = await spawnHackmyagent(['scan-soul', '--explain']);
        printFooter({ ci: globalOpts.ci, json: globalOpts.format === 'json' });
        return;
      }
      const { scanSoul } = await import('./commands/soul.js');
      process.exitCode = await scanSoul({
        targetDir: opts.dir ?? directory ?? process.cwd(),
        ci: globalOpts.ci,
        format: globalOpts.format,
        verbose: globalOpts.verbose,
        profile: opts.profile,
        tier: opts.tier,
        deep: opts.deep,
        strict: opts.strict,
      });
      printFooter({ ci: globalOpts.ci, json: globalOpts.format === 'json' });
    });

  // Harden-soul command (governance generator, uses hackmyagent SoulScanner API)
  program
    .command('harden-soul [directory]')
    .description('Generate or improve governance file with ABGS templates')
    .option('--dir <path>', 'Target directory')
    .option('--profile <name>', 'Agent profile (conversational, code-assistant, tool-agent, autonomous, orchestrator)')
    .option('--tier <level>', 'Force tier (BASIC|TOOL-USING|AGENTIC|MULTI-AGENT)')
    .option('--dry-run', 'Show what would be generated without writing')
    .action(async (directory: string | undefined, opts) => {
      const { hardenSoul } = await import('./commands/soul.js');
      const globalOpts = program.opts();
      process.exitCode = await hardenSoul({
        targetDir: opts.dir ?? directory ?? process.cwd(),
        ci: globalOpts.ci,
        format: globalOpts.format,
        verbose: globalOpts.verbose,
        profile: opts.profile,
        tier: opts.tier,
        dryRun: opts.dryRun,
      });
      printFooter({ ci: globalOpts.ci, json: globalOpts.format === 'json' });
    });

  // Harden-skill command (skill hardening with frontmatter validation and permission boundaries)
  program
    .command('harden-skill [file]')
    .description('Harden a skill file: add frontmatter, permission boundaries, and integrity pin')
    .option('--file <path>', 'Skill file to harden')
    .option('--dry-run', 'Show what would be changed without writing')
    .action(async (file: string | undefined, opts) => {
      const { hardenSkill } = await import('./commands/harden-skill.js');
      const globalOpts = program.opts();
      process.exitCode = await hardenSkill({
        file: opts.file ?? file,
        ci: globalOpts.ci,
        format: globalOpts.format,
        verbose: globalOpts.verbose,
        dryRun: opts.dryRun,
      });
      printFooter({ ci: globalOpts.ci, json: globalOpts.format === 'json' });
    });

  // Benchmark command (maps a directory to OASB-1 controls, uses hackmyagent programmatic API)
  const benchmarkCommand = program
    .command('benchmark [directory]')
    .description('Map a project directory to OASB-1 controls; evaluates only a subset (e.g. 3 of 39 at L1)')
    .option('--dir <path>', 'Target directory')
    .option('--level <level>', 'Benchmark level: L1, L2, L3', 'L1')
    .addHelpText('after', `
Global options benchmark reads (opena2a --help lists them all). Write them
before the subcommand; they are also accepted after it:
  --ci             no effect (benchmark never prompts)
  --format <type>  text (default) or json; --json is shorthand for
                   --format json
  --verbose        adds the per-category breakdown and the controls not
                   evaluated, and the stack trace when the run fails

Example:
  opena2a --format json benchmark ./my-agent

\`benchmark run\` runs the OASB attack-scenario suite instead (see
opena2a benchmark run --help). A directory named run is written ./run.
`)
    .action(async (directory: string | undefined, opts) => {
      const { benchmark: runBenchmark } = await import('./commands/benchmark.js');
      const globalOpts = program.opts();
      process.exitCode = await runBenchmark({
        targetDir: opts.dir ?? directory ?? process.cwd(),
        level: opts.level,
        ci: globalOpts.ci,
        format: globalOpts.format,
        verbose: globalOpts.verbose,
      });
      printFooter({ ci: globalOpts.ci, json: globalOpts.format === 'json' });
    });

  // benchmark run (the OASB attack-scenario suite from @opena2a/oasb, run with vitest).
  // A subcommand of benchmark, not a name on the program: `run` is not a known
  // command name, so a phrase that starts with it still reaches the
  // natural-language matcher.
  const benchmarkRunCommand = new Command('run').copyInheritedSettings(benchmarkCommand);
  benchmarkCommand.addCommand(benchmarkRunCommand);
  benchmarkRunCommand
    .description('Run the OASB attack-scenario suite (@opena2a/oasb) against ARP and print how many scenarios passed')
    .option('--suite <path>', 'A checkout of the suite to run instead of the installed @opena2a/oasb')
    .addHelpText('after', `
The suite, vitest (its scenarios are vitest files) and arp-guard (the product
they drive) are not bundled. Install them where opena2a-cli is installed:
  npm install @opena2a/oasb vitest arp-guard

Exit codes:
  0  every scenario file ran from setup to teardown and the scorecard was
     printed (the pass rate does not change the exit status)
  1  the suite, vitest or arp-guard is not installed, --suite is not a
     checkout of the suite, a scenario file did not run to the end (it did
     not load, or one of its setup or teardown hooks failed), or the runner
     reported an error outside any scenario; when nothing ran no scorecard
     is printed

Global options benchmark run reads (opena2a --help lists them all):
  --format <type>  text (default) or json; --json is shorthand for
                   --format json
  --verbose        lists every failed scenario, and sends the runner's own
                   output to stderr

Examples:
  opena2a benchmark run
  opena2a benchmark run --format json
  opena2a benchmark run --suite ./oasb
`)
    .action(async (opts) => {
      const { benchmarkRun } = await import('./commands/benchmark-run.js');
      const globalOpts = program.opts();
      process.exitCode = await benchmarkRun({
        suite: opts.suite,
        ci: globalOpts.ci,
        format: globalOpts.format,
        verbose: globalOpts.verbose,
      });
      printFooter({ ci: globalOpts.ci, json: globalOpts.format === 'json' });
    });

  // Self-register command
  program
    .command('self-register')
    .description('Register OpenA2A tools in the public registry with security scan results')
    .option('--registry-url <url>', 'Registry URL')
    .option('--skip-scan', 'Skip HMA scanning, register metadata only')
    .option('--only <tools>', 'Comma-separated tool names')
    .option('--dry-run', 'Show what would happen without making changes')
    .option('-y, --yes', 'Skip the confirmation prompt (required non-interactively)')
    .action(async (opts) => {
      const { selfRegister } = await import('./commands/self-register.js');
      const globalOpts = program.opts();
      process.exitCode = await selfRegister({
        registryUrl: opts.registryUrl,
        skipScan: opts.skipScan,
        only: opts.only?.split(','),
        dryRun: opts.dryRun,
        yes: opts.yes,
        ci: globalOpts.ci,
        format: globalOpts.format,
        verbose: globalOpts.verbose,
      });
    });

  // Verify command
  program
    .command('verify')
    .description('Hash installed OpenA2A tools and look the hashes up in the registry')
    .option('--package <name>', 'Specific package to verify')
    .addHelpText('after', `
'verify' computes the SHA-256 of each package's entry file (the one file Node
loads for it, not the rest of the installed package) and asks the registry
whether that hash matches its record. "no data" means the registry returned
neither a match nor a mismatch; it is not a pass. The trust score line names
the version the registry scored; when that is not the installed version, or
the registry does not say, the line says the score may not apply to it.

Without --package it checks hackmyagent, secretless-ai and ai-trust; each is
installed with opena2a-cli. opena2a-cli is not in that list; check it with
--package opena2a-cli. A package that is not installed gets an install command
only when opena2a-cli installs it.
No command compares a package's installed files with the published tarball.
To check the registry's tarball for a version against its provenance
attestation, see
https://github.com/opena2a-org/opena2a/blob/main/docs/verifying-npm-packages.md`)
    .option('--registry-url <url>', 'Registry URL')
    .action(async (opts) => {
      const { verify } = await import('./commands/verify.js');
      const globalOpts = program.opts();
      process.exitCode = await verify({
        packageName: opts.package,
        registryUrl: opts.registryUrl,
        ci: globalOpts.ci,
        format: globalOpts.format,
        verbose: globalOpts.verbose,
      });
    });

  // Trust command (ATP trust lookup)
  program
    .command('trust [package]')
    .description('Look up the registry trust profile for a package (read-only)')
    .option('--source <source>', 'Package source (npm, pypi, github)')
    .option('--registry-url <url>', 'Registry URL')
    .option('--json', 'Output as JSON (alias for --format json)')
    .addHelpText('after', `
'trust' is a read-only registry lookup. For a real local scan of the package,
use 'opena2a check <package>'. For a full project-level security review with
a composite score and HTML report, use 'opena2a review'.

Examples:
  $ opena2a trust express                    Look up npm package
  $ opena2a trust langchain --source pypi    Look up PyPI package
  $ opena2a trust                            Auto-detect from package.json
  $ opena2a trust express --json             JSON output
  $ opena2a trust https://github.com/org/repo   GitHub URL (auto-detected)

See also:
  $ opena2a check <package>                  Full local scan (via hackmyagent)
  $ opena2a review                           Full project security review`)
    .action(async (packageArg: string | undefined, opts) => {
      const { trust: runTrust } = await import('./commands/trust.js');
      const globalOpts = program.opts();
      process.exitCode = await runTrust({
        packageName: packageArg,
        source: opts.source,
        registryUrl: opts.registryUrl,
        ci: globalOpts.ci,
        format: globalOpts.format,
        json: opts.json,
        verbose: globalOpts.verbose,
      });
      printFooter({ ci: globalOpts.ci, json: opts.json || globalOpts.format === 'json' });
    });

  // Claim command (ATP claim flow)
  program
    .command('claim [package]')
    .description('Claim ownership of a discovered agent in the trust registry')
    .option('--source <source>', 'Package source (npm, pypi, github)')
    .option('--registry-url <url>', 'Registry URL')
    .option('--json', 'Output as JSON (alias for --format json)')
    .addHelpText('after', `
Examples:
  $ opena2a claim my-agent                   Claim via npm ownership
  $ opena2a claim my-agent --source github   Claim via GitHub ownership
  $ opena2a claim                            Auto-detect from package.json
  $ opena2a claim https://github.com/org/repo   GitHub URL (auto-detected)`)
    .action(async (packageArg: string | undefined, opts) => {
      const { claim: runClaim } = await import('./commands/claim.js');
      const globalOpts = program.opts();
      process.exitCode = await runClaim({
        packageName: packageArg,
        source: opts.source,
        registryUrl: opts.registryUrl,
        ci: globalOpts.ci,
        format: globalOpts.format,
        json: opts.json,
        verbose: globalOpts.verbose,
      });
      printFooter({ ci: globalOpts.ci, json: opts.json || globalOpts.format === 'json' });
    });

  // Admin command (registry operator tooling; requires the internal admin key)
  program
    .command('admin [subcommand] [args...]')
    .description('Registry operator tooling (sensors list-pending|approve|reject)')
    .allowUnknownOption(true)
    .helpOption(false)
    .option('--api-key <key>', 'Registry internal admin key (else OPENA2A_INTERNAL_API_KEY / INTERNAL_API_KEY)')
    .option('--registry <url>', 'Registry base URL (default: https://api.oa2a.org)')
    .option('--yes', 'Skip the confirmation prompt for approve/reject')
    .option('--json', 'Output as JSON (alias for --format json)')
    .addHelpText('after', `
Examples:
  $ opena2a admin sensors list-pending          Inbox of enrollments awaiting approval
  $ opena2a admin sensors approve <sensorId>     Promote a pending enrollment to verified
  $ opena2a admin sensors reject <sensorId>      Reject (revoke) a pending enrollment

Auth: set OPENA2A_INTERNAL_API_KEY or INTERNAL_API_KEY (the key is never printed).`)
    .action(async (subcommand: string | undefined, args: string[], opts, cmd) => {
      // `admin sensors approve <id> --yes --help` prints help, never approves.
      if (answerHelpRequest('admin', subcommand, {}, () => cmd.helpInformation(), undefined, valueFlags(cmd))) return;
      const { admin } = await import('./commands/admin.js');
      const globalOpts = program.opts();
      process.exitCode = await admin({
        subcommand,
        args: args ?? [],
        apiKey: opts.apiKey,
        registryUrl: opts.registry,
        yes: opts.yes,
        ci: globalOpts.ci,
        format: globalOpts.format,
        json: opts.json,
        verbose: globalOpts.verbose,
      });
    });

  // Baselines command
  program
    .command('baselines')
    .description('Collect behavioral observations for crowdsourced agent profiles (opt-in)')
    .option('--package <name>', 'Package to observe')
    .option('--duration <seconds>', 'Observation duration', '60')
    .option('--registry-url <url>', 'Registry URL')
    .action(async (opts) => {
      if (!opts.package) {
        process.stderr.write('Usage: opena2a baselines --package <name>\n\n');
        process.stderr.write('Observe an AI agent package and contribute behavioral data\n');
        process.stderr.write('to crowdsourced security profiles (opt-in).\n\n');
        process.stderr.write('Example: opena2a baselines --package langchain\n');
        process.stderr.write('         opena2a baselines --package crewai --duration 120\n');
        process.exitCode = 1;
        return;
      }
      const { baselines } = await import('./commands/baselines.js');
      const globalOpts = program.opts();
      process.exitCode = await baselines({
        packageName: opts.package,
        duration: parseInt(opts.duration, 10),
        registryUrl: opts.registryUrl,
        ci: globalOpts.ci,
        format: globalOpts.format,
        verbose: globalOpts.verbose,
      });
    });

  // Detect command (shadow AI agent audit)
  program
    .command('detect [directory]')
    .description('Discover AI agents running on this machine and check their security posture')
    .option('--dir <path>', 'Target directory for project-local checks')
    .option('--report [path]', 'Generate HTML executive report')
    .option('--export-csv <path>', 'Export asset inventory as CSV for import into CMDB/ServiceNow')
    .option('--registry', 'Enrich results with community trust data from OpenA2A Registry')
    .option('--auto-scan', 'Auto-scan unknown packages with HackMyAgent (no prompt)')
    .addHelpText('after', `
Output formats:
  --format text   Audit summary (default)
  --format json   Result on stdout
  Any other --format value, sarif included, exits 2.
  Exits 2 when the --report file cannot be written.`)
    .action(async (directory: string | undefined, opts) => {
      const { detect } = await import('./commands/detect.js');
      const globalOpts = program.opts();
      let reportPath = opts.report;
      if (reportPath === true) {
        const os = await import('node:os');
        const nodePath = await import('node:path');
        reportPath = nodePath.join(os.tmpdir(), `opena2a-detect-${Date.now()}.html`);
      }
      process.exitCode = await detect({
        targetDir: opts.dir ?? directory ?? process.cwd(),
        ci: globalOpts.ci,
        format: globalOpts.format,
        verbose: globalOpts.verbose,
        reportPath,
        exportCsv: opts.exportCsv,
        registry: opts.registry,
        autoScan: opts.autoScan,
      });
      printFooter({ ci: globalOpts.ci, json: globalOpts.format === 'json' });
    });

  // Setup command (one-command AIM onboarding)
  program
    .command('setup [directory]')
    .description('One-command agent setup: authenticate, create identity, discover MCPs, show trust score')
    .option('--dir <path>', 'Target directory')
    .option('--name <name>', 'Override auto-detected agent name')
    .option('--json', 'Output as JSON')
    .action(async (directory: string | undefined, opts) => {
      const { setup: runSetup } = await import('./commands/setup.js');
      const globalOpts = program.opts();
      process.exitCode = await runSetup({
        targetDir: opts.dir ?? directory ?? process.cwd(),
        name: opts.name,
        ci: globalOpts.ci,
        format: globalOpts.format,
        verbose: globalOpts.verbose,
        json: opts.json,
      });
    });

  // Watch command (live agent activity tail)
  program
    .command('watch')
    .description('Live tail of agent activity events (like kubectl logs)')
    .option('--json', 'Output as NDJSON (one JSON object per line)')
    .option('--interval <seconds>', 'Poll interval in seconds', '3')
    .action(async (opts) => {
      const { watch: runWatch } = await import('./commands/watch.js');
      const globalOpts = program.opts();
      process.exitCode = await runWatch({
        ci: globalOpts.ci,
        format: globalOpts.format,
        verbose: globalOpts.verbose,
        json: opts.json,
        interval: opts.interval ? parseInt(opts.interval, 10) : undefined,
      });
    });

  // Demo command (interactive AIM demonstration)
  program
    .command('demo [scenario]')
    .description('Run interactive demos (scenarios: aim, dvaa)')
    .option('--interactive', 'Pause between steps for explanation')
    .option('--keep', 'Keep the sandbox directory after demo completes')
    .option('--dir <path>', 'Use a specific directory instead of temporary sandbox')
    .action(async (scenario: string | undefined, opts) => {
      const { demo } = await import('./commands/demo.js');
      const globalOpts = program.opts();
      process.exitCode = await demo({
        scenario: scenario ?? 'aim',
        interactive: opts.interactive,
        keep: opts.keep,
        dir: opts.dir,
        ci: globalOpts.ci,
        format: globalOpts.format,
        verbose: globalOpts.verbose,
      });
    });

  // Config command
  program
    .command('config [action] [key] [value]')
    .description('Manage OpenA2A configuration')
    .option('--enable', 'Enable the feature (alias for "on")')
    .option('--disable', 'Disable the feature (alias for "off")')
    .addHelpText('after', `
Valid actions:
  show                                    Display current configuration
  contribute [on|off|--enable|--disable]  Enable or disable community data
                                          contributions
  llm [on|off|--enable|--disable]         Enable or disable LLM-powered features
  set <contribute|llm> <on|off>           Same as the two above (true/false
                                          also accepted)`)
    .action(async (action: string | undefined, key: string | undefined, value: string | undefined, opts: { enable?: boolean; disable?: boolean }) => {
      const { runConfig } = await import('./commands/config.js');
      process.exitCode = await runConfig(action, key, value, opts);
    });

  // Skill command (noun-verb: skill create)
  program
    .command('skill [subcommand] [name]')
    .description('Skill management: create secure skills with a hash pin and heartbeat')
    .allowUnknownOption(true)
    .helpOption(false)
    .option('--template <name>', 'Template: basic, mcp-tool, data-processor (default: basic)')
    .option('--output <dir>', 'Output directory (default: ./<name>)')
    .option('--no-sign', 'Skip the opena2a-guard hash pin on skill files')
    .option('--force', 'Replace the scaffold files in an existing, non-empty directory')
    .action(async (subcommand: string | undefined, name: string | undefined, opts, cmd) => {
      // --help prints help and never runs the subcommand (#132)
      if (answerHelpRequest('skill', subcommand, SKILL_HELP, () => cmd.helpInformation(), undefined, valueFlags(cmd))) return;
      if (!subcommand) {
        process.stderr.write('Usage: opena2a skill <subcommand> [name]\n\n');
        process.stderr.write('Subcommands:\n');
        process.stderr.write('  create   Create a secure skill with a hash pin and heartbeat\n');
        process.exitCode = 1;
        return;
      }
      if (subcommand === 'create') {
        const { create } = await import('./commands/create/index.js');
        const globalOpts = program.opts();
        process.exitCode = await create({
          type: 'skill',
          name,
          ...opts,
          noSign: opts.sign === false,
          ci: globalOpts.ci,
          format: globalOpts.format,
          verbose: globalOpts.verbose,
        });
        printFooter({ ci: globalOpts.ci, json: globalOpts.format === 'json' });
      } else {
        process.stderr.write(`Unknown skill subcommand: ${subcommand}\n`);
        process.stderr.write('Available: create\n');
        process.exitCode = 1;
      }
    });

  // Backwards-compatible alias: `create skill` still works
  program
    .command('create <type> [name]', { hidden: true })
    .description('Create secure skill or component (type: skill)')
    .option('--template <name>', 'Template: basic, mcp-tool, data-processor')
    .option('--output <dir>', 'Output directory')
    .option('--no-sign', 'Skip the hash pin')
    .option('--force', 'Replace the scaffold files in an existing, non-empty directory')
    .action(async (type: string, name: string | undefined, opts) => {
      const { create } = await import('./commands/create/index.js');
      const globalOpts = program.opts();
      process.exitCode = await create({
        type,
        name,
        ...opts,
        noSign: opts.sign === false,
        ci: globalOpts.ci,
        format: globalOpts.format,
        verbose: globalOpts.verbose,
      });
      printFooter({ ci: globalOpts.ci, json: globalOpts.format === 'json' });
    });

  // MCP command (MCP server identity management)
  program
    .command('mcp [subcommand] [server]')
    .description('MCP server identity management (audit|sign|verify)')
    .allowUnknownOption(true)
    .helpOption(false)
    .option('--dir <path>', 'Target directory')
    .option('--server <name>', 'MCP server name (same as the positional)')
    .action(async (subcommand: string | undefined, positionalServer: string | undefined, opts, cmd) => {
      // --help prints help and never runs the subcommand (#132)
      if (answerHelpRequest('mcp', subcommand, MCP_HELP, () => cmd.helpInformation(), undefined, valueFlags(cmd))) return;
      if (!subcommand) subcommand = 'audit';
      const resolved = resolveMcpServerArg(positionalServer, opts.server);
      if ('error' in resolved) {
        process.stderr.write(`${resolved.error}\n`);
        process.exitCode = 1;
        return;
      }
      const { server } = resolved;
      const { mcpCommand } = await import('./commands/mcp-audit.js');
      const globalOpts = program.opts();
      process.exitCode = await mcpCommand({
        subcommand,
        server,
        targetDir: opts.dir ?? process.cwd(),
        ci: globalOpts.ci,
        format: globalOpts.format,
        verbose: globalOpts.verbose,
      });
      printFooter({ ci: globalOpts.ci, json: globalOpts.format === 'json' });
    });

  // Every subcommand's --help states its exit codes and what --json and --ci
  // do to it, right after its options. Appended in formatHelp so it also
  // prints where a command renders its own help with helpInformation().
  // Adapter commands print the block in their own header.
  for (const cmd of program.commands) {
    const contract = HELP_CONTRACTS[cmd.name()];
    if (!contract || cmd.name() in ADAPTER_REGISTRY) continue;
    const block = formatHelpContract(contract);
    cmd.configureHelp({
      ...cmd.configureHelp(),
      formatHelp: (c, helper) => `${Help.prototype.formatHelp.call(helper, c, helper)}\n${block}\n`,
    });
  }

  const rawArgs = process.argv.slice(2);

  // Let Commander handle --version, --help, and known subcommands/flags
  const isFlag = rawArgs.length > 0 && rawArgs[0].startsWith('-');
  const isSpecialInput = rawArgs.length > 0 && !isFlag && (
    rawArgs[0].startsWith('~') ||
    rawArgs[0].startsWith('?') ||
    rawArgs[0].startsWith('"') ||
    rawArgs[0].startsWith("'") ||
    // The shell strips the quotes from `opena2a "find leaked credentials"`,
    // leaving one argument with spaces in it: that is a phrase too.
    isPhraseArgument(rawArgs)
  );

  if (isSpecialInput) {
    const classified = classifyInput(rawArgs);

    switch (classified.type) {
      case 'search':
        handleSearch(classified.value);
        return;

      case 'context':
        handleContext(classified.value);
        return;

      case 'natural': {
        const result = await handleNaturalLanguage(classified.value);
        if (result !== null && typeof result !== 'string') {
          renderClassifierBlock(result);
          process.exitCode = 1;
        } else if (typeof result === 'string') {
          const parts = result.replace('opena2a ', '').split(' ');
          process.exitCode = await dispatchCommand(parts[0], parts.slice(1), program.opts());
        }
        return;
      }
    }
  }

  // No args -> guided mode
  if (rawArgs.length === 0) {
    printBanner(VERSION);

    const command = await runWizard();
    if (command) {
      const parts = command.replace('opena2a ', '').split(' ');
      const exitCode = await dispatchCommand(parts[0], parts.slice(1), program.opts());
      process.exitCode = exitCode;
    }
    return;
  }

  // NL fallback: multi-word input where the first word is NOT a known command.
  // This handles "scan for secrets" when the shell strips quotes from
  // `opena2a "scan for secrets"`, yielding argv ['scan', 'for', 'secrets'].
  // We only try this when the first word is NOT a registered command, so
  // valid commands like `opena2a scan secure` always reach Commander.
  // A flag-bearing argv or a compound first token (`fix-all --with-aim`) is a
  // command invocation, not a phrase: it goes to Commander, which rejects an
  // unregistered verb with exit 1 instead of the NL matcher answering for it
  // with some other command and exit 0 (#291).
  if (shouldTryNaturalLanguageFallback(rawArgs)) {
    const fullPhrase = rawArgs.join(' ');
    const nlMatch = matchIntent(fullPhrase);
    // The classifier gate lives inside handleNaturalLanguage and runs FIRST,
    // so any phrase that reaches it (here, or the unconditional quoted/`~`
    // path above) is classified before it can become a command. A phrase that
    // misses matchIntent is NOT a trust-boundary hole: it falls through to
    // Commander, which has no catch-all/default command, so an unknown first
    // word errors out ("unknown command") and never dispatches. Only an
    // already-registered first word bypasses this block -- and that is an
    // explicit command invocation, not free-form text becoming a command.
    if (nlMatch) {
      const result = await handleNaturalLanguage(fullPhrase);
      if (result !== null && typeof result !== 'string') {
        renderClassifierBlock(result);
        process.exitCode = 1;
      } else if (typeof result === 'string') {
        const parts = result.replace('opena2a ', '').split(' ');
        process.exitCode = await dispatchCommand(parts[0], parts.slice(1), program.opts());
      }
      return;
    }
  }

  // Let Commander parse known subcommands and flags
  try {
    await program.parseAsync(process.argv);
  } catch (err) {
    // Fire an error event for the subcommand, then re-throw so commander's
    // own error handling runs.
    const errCommand = (err as { command?: Partial<NamedCommand> })?.command;
    const cmdName = (typeof errCommand?.name === 'function' ? trackedCommandName(errCommand as NamedCommand) : '') || 'unknown';
    if (!NON_TRACKED_COMMANDS.has(cmdName)) {
      tele.error(cmdName, (err as { code?: string; name?: string })?.code || (err as { name?: string })?.name || 'UNKNOWN');
    }
    throw err;
  } finally {
    // process.exit() doesn't fire Node's beforeExit hook, so flush explicitly.
    // Bounded by the SDK's 2s per-event timeout — never hangs longer.
    await tele.flush();
  }
}

function getIntentDescription(intent: string): string {
  switch (intent) {
    case 'init': return 'Assess your project security posture (read-only scan)';
    case 'check': return 'Security check for npm packages or local directories';
    case 'protect': return 'Detect and migrate credentials to encrypted vault';
    case 'status': return 'Show security status of current project';
    case 'publish': return 'Verify package trust score before publishing';
    default: return '';
  }
}

/**
 * Detect whether a target string looks like an npm package name.
 * Matches HMA's detection logic:
 *   - Scoped packages (@scope/name) are always npm
 *   - Bare names without dots, slashes, or path separators are npm
 *   - Names with dots are treated as hostnames (not npm)
 *   - Paths starting with . or / or ~ are local directories
 */
/**
 * Detect whether a string looks like a GitHub repository target.
 *
 * Matches:
 * - Full URLs: https://github.com/org/repo
 * - Shorthand: org/repo (exactly one slash, no dots, not scoped npm)
 */
function isGitHubTarget(target: string): boolean {
  // Full GitHub URLs
  if (/^https?:\/\/(www\.)?github\.com\/[^/]+\/[^/]+/.test(target)) return true;
  // Shorthand: org/repo — exactly one slash, no dots, no @, no protocol, no path separators
  if (!target.includes(':') && !target.includes('.') && !target.startsWith('@') && !target.startsWith('/') && !target.startsWith('~')) {
    const parts = target.split('/');
    if (parts.length === 2 && parts[0].length > 0 && parts[1].length > 0) {
      return /^[a-zA-Z0-9_-]+$/.test(parts[0]) && /^[a-zA-Z0-9._-]+$/.test(parts[1]);
    }
  }
  return false;
}

function isNpmPackageName(target: string): boolean {
  // Scoped packages are always npm
  if (target.startsWith('@') && target.includes('/')) return true;
  // Local paths
  if (target.startsWith('.') || target.startsWith('/') || target.startsWith('~')) return false;
  // Names with dots are hostnames
  if (target.includes('.')) return false;
  // Names with path separators are local paths
  if (target.includes('/') || target.includes('\\')) return false;
  // Bare name like "express", "langchain" -- treat as npm
  return true;
}

/**
 * Command-citation names every direct hackmyagent spawn sets, on top of the
 * `hackmyagent` contract (CHILD_ENV_CONTRACTS in adapters/registry.ts). See
 * router.ts:spawnHmaCheckFromRouter for what each name does.
 */
const HMA_CITATION_ENV = {
  HMA_CLI_PREFIX: 'opena2a',
  HMA_CHECK_COMMAND: 'opena2a check',
  HMA_FULL_SCAN_HINT: 'opena2a review',
} as const;

/**
 * Spawn `hackmyagent check <package>` with the correct env vars and flags.
 *
 * Exported so the child-environment wiring tests can run the real spawn
 * under a mocked `node:child_process` (#246); `check` is its only caller.
 */
export function spawnHmaCheck(
  packageName: string,
  extraArgs: string[],
  globalOpts: Record<string, unknown>,
): Promise<number> {
  checkMinHmaVersion();
  return new Promise<number>((resolve) => {
    const args = ['check', packageName, ...extraArgs];

    // Forward global flags
    if (globalOpts.json || globalOpts.format === 'json') {
      if (!args.includes('--json') && !args.includes('--format')) {
        args.push('--json');
      }
    }
    if (globalOpts.verbose && !args.includes('--verbose')) {
      args.push('--verbose');
    }
    if (globalOpts.ci && !args.includes('--ci')) {
      args.push('--ci');
    }

    // The `hackmyagent` contract plus the citation names — the same
    // environment the scan adapter, router and review hand the scanner (#246).
    const child = spawn('hackmyagent', args, {
      cwd: process.cwd(),
      stdio: 'inherit',
      env: childEnv('hackmyagent', { set: HMA_CITATION_ENV }),
    });

    // A program that cannot start emits 'error' and then 'close' with a
    // negative errno (-2 for ENOENT). That close must not settle the promise:
    // the npx fallback's status, or 1, is the answer.
    let fellBack = false;
    child.on('error', () => {
      // hackmyagent not found -- try npx
      fellBack = true;
      const npxChild = spawn('npx', ['hackmyagent', ...args], {
        cwd: process.cwd(),
        stdio: 'inherit',
        env: childEnv('hackmyagent', { set: HMA_CITATION_ENV }),
      });
      npxChild.on('error', () => {
        process.stderr.write(`hackmyagent is not installed.\n`);
        process.stderr.write(`Install: npm install -g hackmyagent\n`);
        resolve(1);
      });
      npxChild.on('close', (code) => resolve(code ?? 1));
    });

    child.on('close', (code) => {
      if (!fellBack) resolve(code ?? 1);
    });
  });
}

/**
 * Pass-through delegate for hackmyagent CLI commands that opena2a-cli
 * does not implement directly. Used for `scan-soul --explain` which is a
 * CLI-level concept explainer (not exposed on the SoulScanner programmatic API).
 */
export function spawnHackmyagent(args: string[]): Promise<number> {
  return new Promise<number>((resolve) => {
    const child = spawn('hackmyagent', args, {
      cwd: process.cwd(),
      stdio: 'inherit',
      env: childEnv('hackmyagent', { set: HMA_CITATION_ENV }),
    });
    // See spawnHmaCheck: a failed start is followed by close(-2).
    let fellBack = false;
    child.on('error', () => {
      fellBack = true;
      const npxChild = spawn('npx', ['hackmyagent', ...args], {
        cwd: process.cwd(),
        stdio: 'inherit',
        env: childEnv('hackmyagent', { set: HMA_CITATION_ENV }),
      });
      npxChild.on('error', () => {
        process.stderr.write('hackmyagent is not installed.\n');
        process.stderr.write('Install: npm install -g hackmyagent\n');
        resolve(1);
      });
      npxChild.on('close', (code) => resolve(code ?? 1));
    });
    child.on('close', (code) => {
      if (!fellBack) resolve(code ?? 1);
    });
  });
}

// Start the CLI only when this file is the entry point (`opena2a`, `node
// dist/index.js`). Importing it — the child-environment wiring tests do, to
// run spawnHmaCheck / spawnHackmyagent under a mocked `node:child_process`
// (#246) — must not parse argv or dispatch a command.
if (typeof module !== 'undefined' && require.main === module) {
  main().catch((err) => {
    process.stderr.write(`Error: ${err instanceof Error ? err.message : String(err)}\n`);
    process.exitCode = 1;
  });
}
