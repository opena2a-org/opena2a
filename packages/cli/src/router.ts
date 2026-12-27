import { spawn } from 'node:child_process';
import { existsSync, statSync } from 'node:fs';
import { resolve as resolvePath } from 'node:path';
import { createAdapter } from './adapters/index.js';
import { childEnv } from './adapters/registry.js';
import type { AdapterConfig, RunOptions } from './adapters/types.js';
import { protect } from './commands/protect.js';
import { isContributeEnabled, getRegistryUrl, submitScanReport, isGovernanceReport, recordScanAndMaybePrompt } from './util/report-submission.js';
import { checkMinHmaVersion } from './util/hma-version.js';
import { isPhraseArgument } from './natural/known-commands.js';
import { backupDirs, laterEdits, renderRollbackConflict, scopeBackupToFix } from './util/rollback-scope.js';

export type InputType = 'subcommand' | 'search' | 'context' | 'natural' | 'guided';

export interface ClassifiedInput {
  type: InputType;
  /** The raw input after the operator (e.g., query after ~) */
  value: string;
  /** Remaining args */
  args: string[];
}

/**
 * Three-tier input classifier:
 * 1. ~ prefix  -> semantic search
 * 2. ? prefix  -> contextual advisor
 * 3. "quoted"  -> natural language
 * 4. known cmd -> subcommand dispatch
 * 5. no args   -> guided interactive mode
 */
export function classifyInput(argv: string[]): ClassifiedInput {
  if (argv.length === 0) {
    return { type: 'guided', value: '', args: [] };
  }

  const first = argv[0];

  // ~ semantic search operator
  if (first.startsWith('~')) {
    const query = first.slice(1) + (argv.length > 1 ? ' ' + argv.slice(1).join(' ') : '');
    return { type: 'search', value: query.trim(), args: [] };
  }

  // ? contextual operator
  if (first.startsWith('?') || first === '?') {
    const query = first.slice(1) + (argv.length > 1 ? ' ' + argv.slice(1).join(' ') : '');
    return { type: 'context', value: query.trim(), args: [] };
  }

  // Quoted natural language (Commander strips quotes, so check for multi-word non-command)
  if (first.startsWith('"') || first.startsWith("'")) {
    const joined = argv.join(' ');
    const unquoted = joined.replace(/^["']|["']$/g, '');
    return { type: 'natural', value: unquoted, args: [] };
  }

  // A quoted phrase after the shell has stripped its quotes: one argument
  // that contains whitespace (`opena2a "find leaked credentials"`).
  if (isPhraseArgument(argv)) {
    return { type: 'natural', value: first.trim(), args: [] };
  }

  // Known subcommand
  const KNOWN_COMMANDS = [
    'init', 'check', 'protect', 'status', 'publish',
    'scan', 'runtime', 'benchmark', 'crypto', 'secrets',
    'identity', 'registry', 'train',
    'guard', 'broker', 'config', 'self-register',
    'verify', 'baselines', 'review',
    'scan-soul', 'harden-soul', 'harden-skill', 'detect', 'mcp', 'demo',
    'trust', 'claim', 'admin',
  ];

  if (KNOWN_COMMANDS.includes(first)) {
    return { type: 'subcommand', value: first, args: argv.slice(1) };
  }

  // Unknown single word -- try natural language
  if (argv.length > 1) {
    return { type: 'natural', value: argv.join(' '), args: [] };
  }

  // Single unknown word -- suggest search
  return { type: 'search', value: first, args: [] };
}

/**
 * Dispatch a classified subcommand to the appropriate adapter.
 */
export async function dispatchCommand(
  command: string,
  args: string[],
  globalOptions: Partial<RunOptions> = {}
): Promise<number> {
  // Handle 'protect' directly (not adapter-based — it orchestrates HMA + Secretless).
  // No policy is handed to protect or to init here: each resolves the policy
  // that governs the run as its first step (policyForRun in commands/enroll.ts),
  // so a run started from guided mode or a natural-language match is held to
  // the organization's policy like one typed in full.
  if (command === 'protect') {
    const targetDir = args[0] ?? process.cwd();
    const grantIdx = args.indexOf('--grant');
    const atxIdx = args.indexOf('--atx');
    const brokerSocketIdx = args.indexOf('--broker-socket');
    const brokerTokenIdx = args.indexOf('--broker-token');
    const agentIdIdx = args.indexOf('--grant-agent-id');
    return protect({
      targetDir,
      dryRun: args.includes('--dry-run'),
      verbose: globalOptions.verbose ?? false,
      // Read --ci off args as well as globals. protect's non-TTY refusal tells
      // the user to run `opena2a protect --ci`; on this dispatch path that flag
      // arrives in args, so taking it only from globalOptions made the printed
      // remedy fail (#256).
      ci: args.includes('--ci') || (globalOptions.ci ?? false),
      format: (globalOptions.format as 'text' | 'json') ?? 'text',
      skipVerify: args.includes('--skip-verify'),
      // The check sends a found key to its issuer, so it runs only when asked
      // for. --skip-liveness is accepted, as in `opena2a protect --help`.
      checkLiveness: args.includes('--check-liveness'),
      skipLiveness: args.includes('--skip-liveness'),
      grant: grantIdx >= 0 ? args[grantIdx + 1] : undefined,
      atxPath: atxIdx >= 0 ? args[atxIdx + 1] : undefined,
      brokerSocket: brokerSocketIdx >= 0 ? args[brokerSocketIdx + 1] : undefined,
      brokerTokenPath: brokerTokenIdx >= 0 ? args[brokerTokenIdx + 1] : undefined,
      grantAgentId: agentIdIdx >= 0 ? args[agentIdIdx + 1] : undefined,
    });
  }

  // 'init' is registered directly in Commander (index.ts).
  // Only dispatch here when called from guided wizard / natural language,
  // which bypass Commander parsing.
  if (command === 'init') {
    const { init } = await import('./commands/init.js');
    return init({
      targetDir: args[0] ?? process.cwd(),
      ci: globalOptions.ci ?? false,
      format: (globalOptions.format as 'text' | 'json') ?? 'text',
      verbose: globalOptions.verbose ?? false,
    });
  }

  // Handle 'guard' directly (ConfigGuard)
  if (command === 'guard') {
    const { guard } = await import('./commands/guard.js');
    const subcommand = args[0] ?? 'status';
    const remainingArgs = args.slice(1);
    // Subcommands that take an action argument (not a directory) as their first positional arg
    const actionSubcommands = ['hook', 'policy', 'snapshot'];
    const isActionSub = actionSubcommands.includes(subcommand);
    // Extract directory from first remaining arg only if it's not an action subcommand
    const dirFromArgs = !isActionSub && remainingArgs.length > 0 && !remainingArgs[0]?.startsWith('-')
      ? remainingArgs.shift()
      : undefined;
    return guard({
      subcommand: subcommand as 'sign' | 'verify' | 'status' | 'policy',
      targetDir: dirFromArgs ?? process.cwd(),
      ci: globalOptions.ci ?? false,
      format: (globalOptions.format as 'text' | 'json') ?? 'text',
      verbose: globalOptions.verbose ?? false,
      args: remainingArgs,
    });
  }

  // Handle 'shield' directly: a confirmed natural-language match such as
  // `opena2a shield init` arrives here without passing through Commander.
  if (command === 'shield') {
    const { shield } = await import('./commands/shield.js');
    return shield({
      subcommand: args[0] ?? 'status',
      args: args.slice(1),
      ci: globalOptions.ci,
      format: globalOptions.format,
      verbose: globalOptions.verbose,
    });
  }

  // Handle 'identity' directly (aim-core native)
  if (command === 'identity') {
    const { identity } = await import('./commands/identity.js');
    const subcommand = args[0] ?? '';
    const nameIdx = args.indexOf('--name');
    const limitIdx = args.indexOf('--limit');
    return identity({
      subcommand,
      name: nameIdx >= 0 ? args[nameIdx + 1] : undefined,
      limit: limitIdx >= 0 ? parseInt(args[limitIdx + 1], 10) : undefined,
      ci: globalOptions.ci ?? false,
      format: (globalOptions.format as string) ?? 'text',
      verbose: globalOptions.verbose ?? false,
    });
  }

  // Handle 'runtime' directly (ARP wrapper)
  if (command === 'runtime') {
    const { runtime } = await import('./commands/runtime.js');
    const subcommand = args[0] ?? 'status';
    // Extract directory from second arg if it looks like a path
    const dirFromArgs = args[1] && !args[1].startsWith('-') ? args[1] : undefined;
    return runtime({
      subcommand: subcommand as 'start' | 'status' | 'tail' | 'init',
      targetDir: dirFromArgs ?? process.cwd(),
      ci: globalOptions.ci ?? false,
      format: (globalOptions.format as 'text' | 'json') ?? 'text',
      verbose: globalOptions.verbose ?? false,
    });
  }

  // Handle 'scan-soul' directly (SoulScanner programmatic API)
  if (command === 'scan-soul') {
    const { scanSoul } = await import('./commands/soul.js');
    return scanSoul({
      targetDir: args[0] && !args[0].startsWith('-') ? args[0] : process.cwd(),
      ci: globalOptions.ci ?? false,
      format: (globalOptions.format as string) ?? 'text',
      verbose: globalOptions.verbose ?? false,
      strict: args.includes('--strict'),
      deep: globalOptions.deep ?? false,
    });
  }

  // Handle 'harden-soul' directly (SoulScanner programmatic API)
  if (command === 'harden-soul') {
    const { hardenSoul } = await import('./commands/soul.js');
    return hardenSoul({
      targetDir: args[0] && !args[0].startsWith('-') ? args[0] : process.cwd(),
      ci: globalOptions.ci ?? false,
      format: (globalOptions.format as string) ?? 'text',
      verbose: globalOptions.verbose ?? false,
      dryRun: args.includes('--dry-run'),
    });
  }

  // Handle 'harden-skill' directly (skill hardening)
  if (command === 'harden-skill') {
    const { hardenSkill } = await import('./commands/harden-skill.js');
    return hardenSkill({
      file: args[0] && !args[0].startsWith('-') ? args[0] : undefined,
      ci: globalOptions.ci ?? false,
      format: (globalOptions.format as string) ?? 'text',
      verbose: globalOptions.verbose ?? false,
      dryRun: args.includes('--dry-run'),
    });
  }

  // Handle 'benchmark' directly (OASB benchmark programmatic API)
  if (command === 'benchmark') {
    const { benchmark: runBenchmark } = await import('./commands/benchmark.js');
    const levelIdx = args.indexOf('--level');
    return runBenchmark({
      targetDir: args[0] && !args[0].startsWith('-') ? args[0] : process.cwd(),
      level: levelIdx >= 0 ? args[levelIdx + 1] : 'L1',
      ci: globalOptions.ci ?? false,
      format: (globalOptions.format as string) ?? 'text',
      verbose: globalOptions.verbose ?? false,
    });
  }

  // Handle 'detect' directly (shadow AI agent audit)
  if (command === 'detect') {
    const { detect } = await import('./commands/detect.js');
    return detect({
      targetDir: args[0] && !args[0].startsWith('-') ? args[0] : process.cwd(),
      ci: globalOptions.ci ?? false,
      format: (globalOptions.format as string) ?? 'text',
      verbose: globalOptions.verbose ?? false,
      registry: args.includes('--registry'),
      autoScan: args.includes('--auto-scan'),
    });
  }

  // Handle 'demo' directly
  if (command === 'demo') {
    const { demo } = await import('./commands/demo.js');
    return demo({
      scenario: args[0] && !args[0].startsWith('-') ? args[0] : 'aim',
      interactive: args.includes('--interactive'),
      keep: args.includes('--keep'),
      ci: globalOptions.ci ?? false,
      format: (globalOptions.format as string) ?? 'text',
      verbose: globalOptions.verbose ?? false,
    });
  }

  // Handle 'status' directly (not adapter-based)
  if (command === 'status') {
    const { status: runStatus } = await import('./commands/status.js');
    return runStatus({
      targetDir: args[0] && !args[0].startsWith('-') ? args[0] : process.cwd(),
      ci: globalOptions.ci ?? false,
      format: (globalOptions.format as string) ?? 'text',
      verbose: globalOptions.verbose ?? false,
    });
  }

  // Handle 'mcp' directly (MCP server identity management)
  if (command === 'mcp') {
    const { mcpCommand } = await import('./commands/mcp-audit.js');
    const subcommand = args[0] ?? 'audit';
    const server = args[1] && !args[1].startsWith('-') ? args[1] : undefined;
    return mcpCommand({
      subcommand,
      server,
      targetDir: process.cwd(),
      ci: globalOptions.ci ?? false,
      format: (globalOptions.format as string) ?? 'text',
      verbose: globalOptions.verbose ?? false,
    });
  }

  // Handle 'trust' directly (ATP trust lookup)
  if (command === 'trust') {
    const { trust: runTrust } = await import('./commands/trust.js');
    const packageName = args[0] && !args[0].startsWith('-') ? args[0] : undefined;
    const sourceIdx = args.indexOf('--source');
    return runTrust({
      packageName,
      source: sourceIdx >= 0 ? args[sourceIdx + 1] : undefined,
      ci: globalOptions.ci ?? false,
      format: (globalOptions.format as 'text' | 'json') ?? 'text',
      verbose: globalOptions.verbose ?? false,
    });
  }

  // Handle 'claim' directly (ATP claim flow)
  if (command === 'claim') {
    const { claim: runClaim } = await import('./commands/claim.js');
    const packageName = args[0] && !args[0].startsWith('-') ? args[0] : undefined;
    const sourceIdx = args.indexOf('--source');
    return runClaim({
      packageName,
      source: sourceIdx >= 0 ? args[sourceIdx + 1] : undefined,
      ci: globalOptions.ci ?? false,
      format: (globalOptions.format as 'text' | 'json') ?? 'text',
      verbose: globalOptions.verbose ?? false,
    });
  }

  // scan + a target that is not a local path → delegate to hackmyagent check.
  // The scan adapter runs `hackmyagent secure <directory>`, which reads every
  // argument as a path, so `opena2a scan express` used to exit 1 with
  // "Directory '.../express' does not exist". A target that exists on disk
  // still scans as a directory.
  if (command === 'scan') {
    const target = scanCheckTarget(args, globalOptions.cwd ?? process.cwd());
    if (target) {
      const rest = args[0] === 'secure' ? args.slice(2) : args.slice(1);
      return spawnHmaCheckFromRouter(target, rest, globalOptions);
    }
  }

  // check + npm package name → delegate to hackmyagent check
  if (command === 'check' && args.length > 0) {
    const target = args[0];
    if (target && !target.startsWith('-')) {
      // Rich-block prefix (skill: / mcp:) — names commonly contain
      // slashes (opena2a/code-review-skill, @modelcontextprotocol/...).
      // The isNpmTarget gate's slash-rejection would block these, so
      // recognize the prefix explicitly and pass through to HMA which
      // owns the rich-block dispatch in src/check/.
      if (isRichTarget(target)) {
        return spawnHmaCheckFromRouter(target, args.slice(1), globalOptions);
      }
      if (isNpmTarget(target)) {
        return spawnHmaCheckFromRouter(target, args.slice(1), globalOptions);
      }
      // Local path (./path, ../path, /abs, ~/path, or .) — fall through
      // to the scan adapter (hackmyagent secure <dir>). --help and the
      // unknown-target error advertise this form; closes #120.
      if (!isLocalPath(target)) {
        // Unrecognized target format -- show helpful error
        process.stderr.write(`Unknown target: ${target}\n`);
        process.stderr.write(`Accepted formats:\n`);
        process.stderr.write(`  opena2a check express                  npm package\n`);
        process.stderr.write(`  opena2a check @scope/pkg               scoped npm package\n`);
        process.stderr.write(`  opena2a check skill:<name>             registered skill (rich block)\n`);
        process.stderr.write(`  opena2a check mcp:<name>               registered MCP server (rich block)\n`);
        process.stderr.write(`  opena2a check pip:requests             PyPI package\n`);
        process.stderr.write(`  opena2a check owner/repo               GitHub repository\n`);
        process.stderr.write(`  opena2a check ./path                   local directory\n`);
        return 1;
      }
      // Local path: fall through to INTENT_MAP['check'] -> scan adapter.
    }
  }

  // Intent commands map to adapters
  const INTENT_MAP: Record<string, { adapter: string; defaultArgs: string[] }> = {
    check: { adapter: 'scan', defaultArgs: [] },
    publish: { adapter: 'registry', defaultArgs: [] },
  };

  const intent = INTENT_MAP[command];
  const adapterName = intent?.adapter ?? command;
  let adapterArgs = intent ? [...intent.defaultArgs, ...args] : args;

  const adapter = createAdapter(adapterName);
  if (!adapter) {
    process.stderr.write(`Unknown command: ${command}\n`);
    process.stderr.write(`Run 'opena2a --help' for available commands.\n`);
    return 1;
  }

  // Prepend subcommand if the adapter config specifies one (e.g. broker, dlp).
  // Strip it from user args if they typed it explicitly (e.g. "scan secure ."
  // should not produce "secure secure .").
  if (adapter.config.subcommand) {
    if (adapterArgs[0] === adapter.config.subcommand) {
      adapterArgs = [adapter.config.subcommand, ...adapterArgs.slice(1)];
    } else {
      adapterArgs = [adapter.config.subcommand, ...adapterArgs];
    }
  }

  const available = await adapter.isAvailable();
  if (!available) {
    process.stderr.write(`${adapter.config.name} is not installed.\n`);
    const installHint = getInstallHint(adapter.config);
    process.stderr.write(`Install: ${installHint}\n`);
    return 1;
  }

  // Inject global flags into adapter args so downstream tools receive them.
  // Adapters fall into three cases for structured output:
  //   - jsonOutputFlag set (e.g. ai-trust check `--json`): inject that flag for
  //     json; any other format (sarif) is unsupported -> one-line note.
  //   - acceptsFormatFlag === false: tool rejects `--format` entirely -> note.
  //   - default: inject `--format <fmt>` (hackmyagent, cryptoserve, ...).
  if (globalOptions.format && globalOptions.format !== 'text' && !adapterArgs.includes('--format') && !adapterArgs.includes('--json')) {
    if (adapter.config.jsonOutputFlag) {
      if (globalOptions.format === 'json') {
        adapterArgs.push(adapter.config.jsonOutputFlag);
      } else {
        process.stderr.write(
          `Note: 'opena2a ${command}' does not support ${globalOptions.format} output yet; showing text.\n`,
        );
      }
    } else if (adapter.config.acceptsFormatFlag === false) {
      process.stderr.write(
        `Note: 'opena2a ${command}' does not support ${globalOptions.format} output yet; showing text.\n`,
      );
    } else {
      adapterArgs.push('--format', globalOptions.format);
    }
  }
  if (globalOptions.deep && !adapterArgs.includes('--deep')) {
    adapterArgs.push('--deep');
  }
  if (globalOptions.analm && !adapterArgs.includes('--analm')) {
    adapterArgs.push('--analm');
  }
  // `hackmyagent secure` lists every finding and passed check under --verbose
  // instead of the top few. Only the scan adapter's tool takes the flag.
  if (adapterName === 'scan' && globalOptions.verbose && !adapterArgs.includes('--verbose') && !adapterArgs.includes('-v')) {
    adapterArgs.push('--verbose');
  }
  if (globalOptions.staticOnly && !adapterArgs.includes('--static-only')) {
    adapterArgs.push('--static-only');
  }
  // Propagate contribution flags to downstream tools (hackmyagent supports both).
  // --no-contribute beats --contribute when both are present (issue #107).
  if (globalOptions.noContribute && !adapterArgs.includes('--no-contribute')) {
    adapterArgs.push('--no-contribute');
  } else if (globalOptions.contribute && !adapterArgs.includes('--contribute') && !adapterArgs.includes('--no-contribute')) {
    adapterArgs.push('--contribute');
  }

  // Rebrand bundled-tool command citations in delegated stdout to opena2a form
  // (issues #190, #191). Applies to every adapter method that streams a bundled
  // tool's stdout through us: spawn (ai-trust registry/publish), import
  // (hackmyagent scan / secretless-ai secrets -- both fall through to the spawn
  // fallback today), and python (cryptoserve crypto). Never in JSON/SARIF mode,
  // where rewriting could corrupt machine-readable output -- and that includes a
  // tool-native `--format json|sarif` passed straight through in adapterArgs
  // (which never sets globalOptions.format), not just the opena2a `--json` flag.
  const fmtIdx = adapterArgs.indexOf('--format');
  const passthroughStructured = fmtIdx >= 0
    && (adapterArgs[fmtIdx + 1] === 'json' || adapterArgs[fmtIdx + 1] === 'sarif');
  const rebrandableMethod = adapter.config.method === 'spawn'
    || adapter.config.method === 'import'
    || adapter.config.method === 'python';
  const rebrand = rebrandableMethod
    && globalOptions.format !== 'json'
    && globalOptions.format !== 'sarif'
    && !adapterArgs.includes('--json')
    && !passthroughStructured;

  const runCwd = globalOptions.cwd ?? process.cwd();
  const operands = adapterArgs.slice(adapter.config.subcommand ? 1 : 0).filter((arg) => !arg.startsWith('-'));
  const helpAsked = adapterArgs.includes('--help') || adapterArgs.includes('-h');

  // rollback copies back every file its backup lists. Where one of them was
  // edited after the fix, that edit would be lost, so the run stops here with
  // the files named and nothing restored (see util/rollback-scope.ts).
  // `hackmyagent rollback` takes one operand, the directory, and no option
  // with a value, so the first operand is the directory it would use.
  if (adapterName === 'rollback' && !helpAsked) {
    const conflict = laterEdits(resolvePath(runCwd, operands[0] ?? '.'));
    if (conflict) {
      process.stderr.write(renderRollbackConflict(conflict));
      return 1;
    }
  }

  // A fix run of the scanner leaves a backup in the directory it scanned. The
  // backups each candidate directory holds are noted before the run, so the
  // one the run adds can be told from those and limited to what the run
  // changed. The candidates are the working directory and every operand that
  // is a directory (or a link to one, which the scanner follows as well):
  // which operand is the scanned one depends on the scanner's option list,
  // and a directory that gains no backup is left alone.
  const fixDirs = new Map<string, Set<string>>();
  if (adapterName === 'scan' && !helpAsked) {
    for (const operand of ['.', ...operands]) {
      const dir = resolvePath(runCwd, operand);
      try {
        if (statSync(dir).isDirectory()) fixDirs.set(dir, new Set(backupDirs(dir)));
      } catch {
        // Not a directory that exists: the scanner does not scan it.
      }
    }
  }

  const result = await adapter.run({
    args: adapterArgs,
    ...globalOptions,
    rebrand,
    cwd: runCwd,
  });

  for (const [dir, before] of fixDirs) {
    for (const backupDir of backupDirs(dir)) {
      if (!before.has(backupDir)) scopeBackupToFix(dir, backupDir);
    }
  }

  // Track scan count and prompt to contribute after enough scans.
  // This runs on EVERY scan so the prompt can fire when threshold is reached.
  try {
    await recordScanAndMaybePrompt({
      machineReadable: globalOptions.format === 'json'
        || globalOptions.format === 'sarif'
        || globalOptions.ci === true,
    });
  } catch {
    // Non-critical -- never block on contribution failures
  }

  // Community contribution: submit scan reports when contribute is enabled.
  // This is best-effort and non-blocking -- failures are silently ignored.
  // --no-contribute is a per-invocation override that beats both --contribute
  // and the persisted user-config consent (issue #107).
  if ((globalOptions.contribute || await isContributeEnabled()) && !globalOptions.noContribute) {
    try {
      const registryUrl = await getRegistryUrl();
      // Parse stdout for scan report JSON (adapters that produce scan results).
      // A governance scan is never among them: scan-soul reads the user's own
      // governance file, which is not a package another user can look up, so
      // neither that adapter's output nor a report of that shape is sent.
      if (result.stdout && (adapterName === 'scan' || adapterName === 'benchmark')) {
        try {
          const report = JSON.parse(result.stdout);
          if (!isGovernanceReport(report) && (report.overallScore !== undefined || report.findings)) {
            await submitScanReport(registryUrl, report, globalOptions.verbose);
          }
        } catch {
          // stdout wasn't valid scan report JSON -- that's fine
        }
      }
    } catch {
      // Non-critical -- never block on contribution failures
    }
  }

  return result.exitCode;
}

function getInstallHint(config: AdapterConfig): string {
  switch (config.method) {
    case 'docker':
      return `docker pull ${config.image ?? config.name}`;
    case 'python':
      return `pip install ${config.pythonModule ?? config.name}`;
    case 'spawn':
      return `npm install -g ${config.command ?? config.name}`;
    case 'import':
    default:
      return `npm install -g ${config.packageName ?? config.name}`;
  }
}

/**
 * Detect a rich-block dispatch target — `skill:<name>` or `mcp:<name>`.
 * HMA's parseRichTarget owns the actual parse; the router only needs
 * to know "this is a rich-target, hand it to HMA without npm-name
 * validation" because rich-target names commonly contain slashes
 * (opena2a/code-review-skill, @modelcontextprotocol/server-filesystem)
 * that the npm gate rejects.
 */
export function isRichTarget(target: string): boolean {
  if (target.startsWith('skill:') && target.length > 'skill:'.length) return true;
  if (target.startsWith('mcp:') && target.length > 'mcp:'.length) return true;
  return false;
}

/**
 * Detect whether a target is a local filesystem path the `check` command
 * should treat as a directory scan (delegates to scan adapter).
 *
 * Accepted forms: `.`, `./path`, `../path`, `/abs/path`, `~/path`.
 * Mirrors the documented forms in --help and the unknown-target error.
 * Closes #120.
 */
export function isLocalPath(target: string): boolean {
  if (target === '.' || target === '..') return true;
  if (target.startsWith('./') || target.startsWith('../')) return true;
  if (target.startsWith('/')) return true;
  if (target.startsWith('~/') || target === '~') return true;
  return false;
}

/**
 * Detect a GitHub repository target: a github.com URL or `owner/repo`
 * shorthand (one slash, no dots in the owner, no scheme). Mirrors
 * isGitHubTarget in index.ts, which routes `opena2a check`.
 */
export function isGitHubRepoTarget(target: string): boolean {
  if (/^https?:\/\/(www\.)?github\.com\/[^/]+\/[^/]+/.test(target)) return true;
  if (target.includes(':') || target.includes('.') || target.startsWith('@')
    || target.startsWith('/') || target.startsWith('~')) return false;
  const parts = target.split('/');
  return parts.length === 2
    && /^[a-zA-Z0-9_-]+$/.test(parts[0])
    && /^[a-zA-Z0-9._-]+$/.test(parts[1]);
}

/**
 * The target `opena2a scan` should hand to `hackmyagent check` instead of
 * scanning as a directory, or null to scan as before.
 *
 * Only the first positional argument is considered (after an explicit
 * `secure`, which the adapter adds itself). It is routed to check when it is
 * not a local path form, does not exist relative to `cwd`, and names a
 * package, GitHub repo, MCP server or skill (`mcp:` / `skill:`).
 */
export function scanCheckTarget(args: string[], cwd: string): string | null {
  if (args.includes('--help') || args.includes('-h')) return null;
  const target = args[0] === 'secure' ? args[1] : args[0];
  if (!target || target.startsWith('-')) return null;
  if (isLocalPath(target)) return null;
  if (existsSync(resolvePath(cwd, target))) return null;
  if (isRichTarget(target) || isNpmTarget(target) || isGitHubRepoTarget(target)) return target;
  return null;
}

/**
 * Detect whether a target looks like an npm package name (matches HMA logic).
 */
function isNpmTarget(target: string): boolean {
  if (target.startsWith('@') && target.includes('/')) return true;
  if (target.startsWith('.') || target.startsWith('/') || target.startsWith('~')) return false;
  if (target.includes('.')) return false;
  if (target.includes('/') || target.includes('\\')) return false;
  return true;
}

// Citation contract with hackmyagent >= 0.16.6, set on top of the
// `hackmyagent` environment contract (CHILD_ENV_CONTRACTS, adapters/registry.ts):
//   HMA_CLI_PREFIX     — binary-level prefix (used for messages that append
//                        a verb, e.g. "${prefix} rollback <dir>"). Set to
//                        "opena2a" so any such message reads naturally for
//                        opena2a users. Messages referring to verbs opena2a
//                        does not expose (e.g. "opena2a secure") are not
//                        reached via the check-delegation path and so do
//                        not surface to users.
//   HMA_CHECK_COMMAND  — full command string for "run a single-target
//                        check" hints. Avoids the duplicated-verb bug that
//                        results from using HMA_CLI_PREFIX="opena2a check".
//   HMA_FULL_SCAN_HINT — full command string shown in place of HMA's
//                        default "hackmyagent secure <dir>" recommendation,
//                        so opena2a users are pointed at `opena2a review`.
const HMA_CITATION_ENV = {
  HMA_CLI_PREFIX: 'opena2a',
  HMA_CHECK_COMMAND: 'opena2a check',
  HMA_FULL_SCAN_HINT: 'opena2a review',
} as const;

/**
 * Spawn hackmyagent check from the router path.
 *
 * Exported so the child-environment wiring tests can run the real spawn
 * under a mocked `node:child_process` (#246); dispatchCommand is its only
 * production caller.
 */
export function spawnHmaCheckFromRouter(
  packageName: string,
  extraArgs: string[],
  globalOptions: Record<string, unknown>,
): Promise<number> {
  checkMinHmaVersion();
  return new Promise<number>((resolve) => {
    const args = ['check', packageName, ...extraArgs];

    if (globalOptions.format === 'json' && !args.includes('--json') && !args.includes('--format')) {
      args.push('--json');
    }
    if (globalOptions.verbose && !args.includes('--verbose')) {
      args.push('--verbose');
    }
    if (globalOptions.ci && !args.includes('--ci')) {
      args.push('--ci');
    }

    // The `hackmyagent` contract plus the citation names — the same
    // environment the scan adapter, index.ts and review hand the scanner (#246).
    const child = spawn('hackmyagent', args, {
      cwd: (globalOptions.cwd as string) ?? process.cwd(),
      stdio: 'inherit',
      env: childEnv('hackmyagent', { set: HMA_CITATION_ENV }),
    });

    // A failed start emits 'error' and then close(-2); only the fallback settles.
    let fellBack = false;
    child.on('error', () => {
      fellBack = true;
      const npxChild = spawn('npx', ['hackmyagent', ...args], {
        cwd: (globalOptions.cwd as string) ?? process.cwd(),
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
