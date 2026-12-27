/**
 * The automation contract printed at the end of every subcommand's --help:
 * the exit codes the command returns, what --json does to it, and what --ci
 * does to it. A CI job author reads this block to know which status fails a
 * pipeline and whether the output can be parsed, without reading the source.
 *
 * Each entry states what the command does today, traced to its handler. A
 * command whose behaviour changes updates its entry in the same change; the
 * help-layout test fails for any registered command without one.
 */

import { wordWrap } from './format.js';
import { HELP_WIDTH } from './subcommand-help.js';
import type { AdapterMethod } from '../adapters/types.js';

export interface HelpContract {
  /** Exit status (or `engine` for a passed-through status) and its condition. */
  exit: ReadonlyArray<readonly [code: string, meaning: string]>;
  /** What `--json` (or `--format json`) does to this command. */
  json: string;
  /** What `--ci` does to this command. */
  ci: string;
}

/**
 * A command that runs a delegated tool returns the engine's exit status, adds
 * 1 when the engine cannot be started, and does not pass --ci on: the only
 * --ci effect is that the share prompt after a run stays quiet.
 */
function engineContract(engine: string, unavailable: string, json: string): HelpContract {
  return {
    exit: [
      ['engine', `the exit status of ${engine}, passed through unchanged`],
      ['1', unavailable],
    ],
    json,
    ci: `not passed to ${engine}; only skips the prompt to share scan results`,
  };
}

export const HELP_CONTRACTS: Readonly<Record<string, HelpContract>> = {
  scan: engineContract(
    'hackmyagent secure',
    'hackmyagent is not installed or could not start',
    'passed to hackmyagent secure as --format json',
  ),
  rollback: engineContract(
    'hackmyagent rollback',
    'hackmyagent is not installed or could not start, or a file rollback would restore was edited after the fix (nothing is restored)',
    'not supported; a note is printed and the output stays text',
  ),
  'fix-all': engineContract(
    'hackmyagent fix-all',
    'hackmyagent is not installed or could not start',
    'passed to hackmyagent fix-all as --json',
  ),
  nanomind: engineContract(
    'hackmyagent nanomind',
    'hackmyagent is not installed or could not start',
    'not supported; a note is printed and the output stays text',
  ),
  secrets: engineContract(
    'secretless-ai',
    'secretless-ai is not installed or could not start',
    'passed to secretless-ai as --format json',
  ),
  registry: {
    exit: [
      ['engine', 'the exit status of ai-trust check, passed through unchanged'],
      ['0', 'no package name was given (usage is printed)'],
      ['1', 'ai-trust is not installed or could not start'],
    ],
    json: 'passed to ai-trust check as --json',
    ci: 'not passed to ai-trust check; only skips the prompt to share scan results',
  },
  train: engineContract(
    'the opena2a/dvaa container',
    'Docker is not installed or not running; a docker run that fails passes its own status through',
    'passed to the container as --format json',
  ),
  crypto: engineContract(
    'cryptoserve',
    'the cryptoserve Python module is not installed or could not start',
    'passed to cryptoserve as --format json',
  ),
  broker: engineContract(
    'secretless-ai broker',
    'secretless-ai is not installed or could not start',
    'passed to secretless-ai broker as --format json',
  ),
  telemetry: {
    exit: [
      ['0', 'the setting was shown or changed, also for an unknown action (the message names the valid ones)'],
      ['1', 'the telemetry config file could not be written'],
    ],
    json: 'prints the setting as JSON; an unknown action prints an error object',
    ci: 'no effect',
  },
  protect: {
    exit: [
      ['0', 'credentials migrated, nothing found, a --dry-run that found text credentials, or you declined at the prompt'],
      ['1', 'a migration failed, no store accepted a credential (reported as skipped, it stays in the source and is written nowhere else), the directory does not exist, or no text credential was found but key files were that protect cannot migrate (also with --dry-run)'],
      ['2', 'cannot prompt (stdin is not a terminal and --ci was not given), the prompt was aborted, or the --atx file for --grant is missing or invalid'],
      ['3', 'the broker denied the --grant'],
      ['4', 'the broker is unreachable, rejected the token (401), answered 200 without a JSON body, or its socket belongs to another user'],
      ['5', 'the --grant check failed unexpectedly'],
      ['6', 'the broker answered with a status other than 200, 401 or 403'],
      ['7', 'with --ci on a machine enrolled with an AIM server (opena2a enroll): the server says the machine is suspended or removed, no policy from the server is available, or the stored enrolment cannot be read'],
    ],
    json: 'prints the result as JSON and skips the confirmation prompt; when stdin is not a terminal, --ci is still needed',
    ci: 'migrates without prompting (needed when stdin is not a terminal), does not print the finding explanations, and skips the vault upgrade offer after a migration',
  },
  comply: {
    exit: [
      ['0', 'CLEAN: no findings, safe to forward'],
      ['1', 'VIOLATION or DENY: findings present'],
      ['2', 'usage error: a bad or oversize path, no input on a terminal, every input 0 bytes, a read error, or a classification failure (fails closed)'],
    ],
    json: 'prints the verdicts as JSON',
    ci: 'no effect on verdicts or exit codes (comply never prompts)',
  },
  check: {
    exit: [
      ['engine', 'the exit status of hackmyagent (check for a package or repository, secure for a directory), passed through unchanged; when hackmyagent is not on PATH for a package or repository, the exit status of the npx fallback'],
      ['1', 'the target is not a recognised form, hackmyagent could not start for a directory, or neither hackmyagent nor npx could start for a package or repository'],
    ],
    json: 'passed to hackmyagent as --format json for a directory and as --json for a package or repository',
    ci: 'passed to hackmyagent check for a package or repository; for a directory it only skips the prompt to share scan results',
  },
  status: {
    exit: [
      ['0', 'the status was printed'],
      ['1', 'the directory cannot be accessed'],
    ],
    json: 'prints the status as JSON',
    ci: 'no effect',
  },
  publish: {
    exit: [
      ['engine', 'the exit status of ai-trust check, passed through unchanged; with no name, the package named in ./package.json is checked'],
      ['1', 'no name was given and no package.json in the current directory names a package, or ai-trust is not installed or could not start'],
    ],
    json: 'passed to ai-trust check as --json; a missing name prints an error object',
    ci: 'not passed to ai-trust check; only skips the prompt to share scan results',
  },
  init: {
    exit: [
      ['0', 'the assessment ran and found no critical next step'],
      ['1', 'a critical next step was found, or the directory does not exist'],
      ['2', 'an unsupported --format'],
      ['7', 'with --ci on a machine enrolled with an AIM server (opena2a enroll): the server says the machine is suspended or removed, no policy from the server is available, or the stored enrolment cannot be read'],
    ],
    json: 'prints the assessment as JSON',
    ci: 'no effect',
  },
  guard: {
    exit: [
      ['0', 'the files verify clean, also with unsigned files the guard policy does not require, or the subcommand succeeded; with --skills or --heartbeats, no signature store and none of the files guard signs by default present, verify checks the hash pins without a store and exits 0 when every pin passes, no pin names a signature store (one that does stops verify before any pin is checked; a pin of a kind that was not asked for is not read) and no guard policy (.opena2a/guard/policy.json) with blockOnUnsigned requires a file, since with no store every required file is unsigned and fails verify'],
      ['1', 'tampered, missing or policy-violating files (verify), tampered or missing signed files (status), changes found by diff, a changed, unpinned or expired hash pin, no signature store (unless --skills or --heartbeats check only the pins), a hash pin that names a signature store which is absent (where --skills or --heartbeats would check only the pins: nothing is verified), no SKILL.md or HEARTBEAT.md to check with no store, no signed file left for watch to watch, findings harden left unresolved, a declined resign, a re-sign by sign or resign that cannot be confirmed (no terminal, or --json, without --ci), the directory does not exist, an unknown subcommand or action, or an error'],
      ['3', 'verify --enforce found tampered or missing files, unsigned files the guard policy requires, a failed pin, or a hash pin that names a signature store which is absent (quarantine mode); with no signature store only where --skills or --heartbeats have the pins alone to check, since elsewhere a missing or unreadable signature store still exits 1'],
    ],
    json: 'prints JSON for every subcommand except hook',
    ci: 'sign and resign re-sign changed files without asking for confirmation',
  },
  runtime: {
    exit: [
      ['0', 'the subcommand succeeded'],
      ['1', 'a missing or unknown subcommand, start found hackmyagent not installed, no ARP configuration, monitoring failed to start, or init could not write arp.yaml'],
    ],
    json: 'prints JSON',
    ci: 'no effect',
  },
  login: {
    exit: [
      ['0', 'logged in, or already logged in to this server'],
      ['1', 'login failed, was denied or timed out, or --ci was given without a stored login'],
    ],
    json: 'prints the result as JSON',
    ci: 'does not start the browser login; exits 1 unless already logged in',
  },
  logout: {
    exit: [
      ['0', 'stored credentials were removed, or there were none'],
      ['1', 'the stored login file could not be removed'],
    ],
    json: 'prints the result as JSON',
    ci: 'no effect',
  },
  whoami: {
    exit: [
      ['0', 'the output says whether you are logged in; a login file that cannot be read reads as not logged in'],
      ['1', 'a login file in the older format could not be rewritten in the current one'],
    ],
    json: 'prints the login state as JSON',
    ci: 'no effect',
  },
  enroll: {
    exit: [
      ['0', 'the machine was enrolled, it was already enrolled with that server, or status was printed'],
      ['1', 'no --server, no enrolment token, the server refused the enrolment or could not be reached, the machine is enrolled with another server, the stored enrolment cannot be read, or an unknown action'],
    ],
    json: 'prints the result as JSON',
    ci: 'does not ask for the enrolment token; without OPENA2A_ENROLL_TOKEN it exits 1',
  },
  unenroll: {
    exit: [
      ['0', 'the enrolment was removed from this machine, also when the server could not be told, or there was none'],
      ['1', 'the enrolment could not be removed'],
    ],
    json: 'prints the result as JSON',
    ci: 'no effect',
  },
  identity: {
    exit: [
      ['0', 'the subcommand succeeded'],
      ['1', 'an error, not logged in, check denied the capability, verify found an invalid signature, revoke without --ci or --json, an unknown subcommand, or no subcommand'],
    ],
    json: 'prints JSON; check and verify then exit 0 and report the result in the allowed or valid field, and revoke proceeds without the confirmation step',
    ci: 'revoke proceeds without the confirmation step',
  },
  shield: {
    exit: [
      ['0', 'the subcommand succeeded'],
      ['1', "init found hardcoded credentials, init was given more than one directory or a path that is not a directory, status found Shield in lockdown, selfcheck found Shield compromised or in lockdown, evaluate blocked the action, no policy is loaded, policy diff or accept found a policy that does not parse or was given --dir, policy accept was not given the policy's hash or ran in lockdown or could not log the policy.accepted event, recover --verify failed, recover --archive-log found no event log, a log it could not read or an intact hash chain, suggest, explain or triage have no LLM backend, an unknown policy action, or an unknown subcommand"],
    ],
    json: 'prints JSON',
    ci: 'init prints JSON, rewrites an existing policy unless it changed since it was recorded, and skips --shell-hook and --ai-tools; other subcommands are unchanged',
  },
  review: {
    exit: [
      ['0', 'the composite score is 50 or higher'],
      ['1', 'the score is below 50'],
      ['2', 'the directory does not exist, an unsupported --format, --quiet together with --verbose, or the HTML report could not be written'],
      ['7', 'with --ci on a machine enrolled with an AIM server (opena2a enroll): the server says the machine is suspended or removed, no policy from the server is available, or the stored enrolment cannot be read'],
    ],
    json: 'prints the results as JSON; the HTML report is written only with --report',
    ci: 'does not open the report in a browser',
  },
  'scan-soul': {
    exit: [
      ['0', 'the governance score is 60 or higher (with --strict, also no critical control missing)'],
      ['1', 'the score is below 60, a critical control is missing under --strict, --tier is not a known tier, the scanner is unavailable, or the scan failed'],
    ],
    json: 'prints the scan result as JSON',
    ci: 'no effect',
  },
  'harden-soul': {
    exit: [
      ['0', 'the governance file was written, or previewed with --dry-run'],
      ['1', '--tier is not a known tier, the scanner is unavailable, generation failed, or the write was refused (an unwritable directory or file); the file is unchanged'],
      ['2', 'the target does not exist, is not a directory or could not be read; nothing was written'],
    ],
    json: 'prints the result as JSON; when the target is refused (exit 2) no document is written',
    ci: 'no effect',
  },
  'harden-skill': {
    exit: [
      ['0', 'the skill file was hardened (findings are informational)'],
      ['1', 'the file does not exist, or no skill file is in the current directory'],
    ],
    json: 'prints the result as JSON',
    ci: 'does not list the skill files before hardening several',
  },
  benchmark: {
    exit: [
      ['0', 'the benchmark ran (the score does not change the exit status)'],
      ['1', 'hackmyagent is unavailable, the --level is invalid, or the run failed'],
      ['2', 'the target does not exist, is not a directory or could not be read; nothing was scanned'],
    ],
    json: 'prints the results as JSON; when the target is refused (exit 2) no document is written',
    ci: 'no effect',
  },
  'self-register': {
    exit: [
      ['0', 'every tool was processed, or a --dry-run listed the tools it would register; a registration the registry refused or that could not reach it is shown as [SKIP] and still exits 0'],
      ['1', 'no tool matched --only, an invalid --registry-url (both also with --dry-run), or processing a tool threw an error'],
      ['2', 'not confirmed: declined at the prompt, or a non-interactive run without --yes'],
    ],
    json: 'prints the result as JSON; never prompts, so pass --yes to write',
    ci: 'never prompts; without --yes or --dry-run it exits 2 before writing anything',
  },
  verify: {
    exit: [
      ['0', 'the registry reported no hash mismatch: each hash matched, had no record or could not be looked up, or the package is not installed'],
      ['1', 'the registry reported that a package entry file hash does not match its record (tamper detected), or an invalid registry URL in --registry-url (one that does not parse, or plain http to a host other than localhost)'],
    ],
    json: 'prints the results as JSON',
    ci: 'prints no heading or progress lines',
  },
  trust: {
    exit: [
      ['0', 'the trust profile was found and shown'],
      ['1', 'an invalid --source, no package name given or found, the package is not in the registry, or the lookup failed'],
    ],
    json: 'prints the profile as JSON',
    ci: 'shows no spinner',
  },
  claim: {
    exit: [
      ['0', 'the claim was registered'],
      ['1', 'no package name, the package is not in the registry or is already claimed, ownership could not be verified, or the claim request failed'],
    ],
    json: 'prints the result as JSON',
    ci: 'prints no spinner and no keypair progress line; in text mode the "Registering claim" line is still printed',
  },
  admin: {
    exit: [
      ['0', 'the operation succeeded, or usage was printed as text'],
      ['1', 'no admin key, an invalid --registry or sensor id, a registry or network error, approve or reject declined or refused without --yes, an unknown subcommand, or a usage error under --json'],
    ],
    json: 'prints the result as JSON; approve and reject then need --yes',
    ci: 'approve and reject refuse to run without --yes',
  },
  baselines: {
    exit: [
      ['0', 'observations were collected'],
      ['1', 'no --package was given, community contributions are not enabled, or the package is installed neither in the node_modules of the current project nor where opena2a-cli is installed'],
    ],
    json: 'prints the result as JSON',
    ci: 'prints no heading or spinner',
  },
  detect: {
    exit: [
      ['0', 'discovery finished'],
      ['1', 'the directory cannot be read, or the --export-csv file could not be written'],
      ['2', 'an unsupported --format, or the --report file could not be written'],
    ],
    json: 'prints the result as JSON',
    ci: 'never asks before scanning unknown MCP packages, does not open the --report file, and does not share the summary, and does not print the hint to install hackmyagent when --auto-scan finds it missing; with --auto-scan and contributions enabled, each unknown server scan is still shared',
  },
  setup: {
    exit: [
      ['0', 'the agent is set up'],
      ['1', 'no stored login under --json or --ci, login failed, or the identity could not be created'],
    ],
    json: 'prints the result as JSON',
    ci: 'exits 1 instead of starting a browser login when no stored login exists',
  },
  watch: {
    exit: [
      ['0', 'stopped with Ctrl+C'],
      ['1', 'not logged in, no agent is registered, or the server refused 3 polls in a row (401, 403 or 404)'],
    ],
    json: 'prints one JSON object per event line (NDJSON)',
    ci: 'no effect',
  },
  demo: {
    exit: [
      ['0', 'the demo finished'],
      ['1', 'an unknown scenario, or the demo failed'],
    ],
    json: 'prints the demo result as JSON',
    ci: 'runs without pauses and ignores --interactive',
  },
  config: {
    exit: [
      ['0', 'the setting was changed or shown'],
      ['1', 'no action, an unknown action, an unknown key or value, or config set without its key or value'],
    ],
    json: 'not used; config show always prints JSON',
    ci: 'no effect',
  },
  skill: {
    exit: [
      ['0', 'the skill was created'],
      ['1', 'a missing or unknown subcommand, a non-empty target directory without --force, a target that is not a directory, the scaffold files could not be written, or a critical warning in the scaffold'],
    ],
    json: 'prints the result as JSON',
    ci: 'creates without prompts from the given name and --template, or the defaults (also when CI is set)',
  },
  mcp: {
    exit: [
      ['0', 'the audit finished, the server was signed, or verify passed'],
      ['1', 'verify failed, the server or its identity was not found, no server name was given, an unknown subcommand, or an error'],
    ],
    json: 'prints JSON',
    ci: 'audit and verify skip the registry trust-score lookup',
  },
};

/** Two-column rows with a hanging indent, so wrapped text stays in its column. */
function formatRows(rows: ReadonlyArray<readonly [string, string]>, width: number): string[] {
  const labelWidth = Math.max(...rows.map(([label]) => label.length));
  const column = 2 + labelWidth + 2;
  return rows.map(([label, text]) => {
    const wrapped = wordWrap(text, width, column);
    return `  ${label.padEnd(labelWidth + 2)}${wrapped.slice(column)}`;
  });
}

/** The `Exit codes:` and `Automation:` sections, wrapped to `width` columns. */
export function formatHelpContract(contract: HelpContract, width: number = HELP_WIDTH): string {
  return [
    'Exit codes:',
    ...formatRows(contract.exit, width),
    '',
    'Automation:',
    ...formatRows([['--json', contract.json], ['--ci', contract.ci]], width),
  ].join('\n');
}

/**
 * The line an adapter command's --help prints to say which tool it runs and
 * how that tool gets onto the machine. npm tools (hackmyagent, secretless-ai,
 * ai-trust) are dependencies installed with opena2a-cli; cryptoserve is a
 * Python package run with python3 or pipx; DVAA is a Docker image.
 */
export function adapterSourceLine(method: AdapterMethod, tool: string): string {
  switch (method) {
    case 'docker':
      return `This command runs the ${tool} Docker image, so it needs Docker.`;
    case 'python':
      return (
        `This command runs the ${tool} Python package as \`python3 -m ${tool}\` ` +
        `(install it with \`pip install ${tool}\`), or as \`pipx run ${tool}\` ` +
        'when no Python 3 is found.'
      );
    default:
      return `This command runs ${tool}, an npm dependency installed with opena2a-cli.`;
  }
}
