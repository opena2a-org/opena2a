/**
 * opena2a runtime -- ARP (Agent Runtime Protection) wrapper.
 *
 * Subcommands:
 * - start:  Start ARP monitoring (dynamic import of hackmyagent/arp)
 * - status: Show protection status, monitors, budget
 * - tail:   Read last N events from .opena2a/arp/events.jsonl
 * - init:   Auto-generate arp.yaml from detected project type
 */

import * as fs from 'node:fs';
import * as path from 'node:path';
import { bold, green, yellow, red, dim, gray, cyan } from '../util/colors.js';
import { severityColor } from '../util/format.js';
import * as yaml from 'js-yaml';
import { detectProject } from '../util/detect.js';
import { arpDataDir, liveArpMonitor, startArpMonitorWitness } from '../shield/arp-monitor.js';

// --- ARP config shape ---
//
// These predicates MUST mirror how the ARP engine constructs monitors in
// @opena2a/aim-sdk/arp (AgentRuntimeProtection constructor): polling monitors
// run unless `enabled` is explicitly false; interceptors and AI-layer scanners
// run only when `enabled` is exactly true. `status` applies the same predicates
// to the same file, so the two cannot disagree about what a given config asks
// for. It is not a report on a live process: a running engine may have been
// started from a different path, or from an object passed in code.

interface EnabledBlock { enabled?: boolean }

function monitorOn(block: unknown): boolean {
  return !isRecord(block) || block.enabled !== false;
}

function interceptorOn(block: unknown): boolean {
  return isRecord(block) && block.enabled === true;
}

function isRecord(v: unknown): v is Record<string, unknown> & EnabledBlock {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

/**
 * The arp.yaml `init` wrote before the template had an `intelligence` block,
 * and still the first part of the one it writes now. Emitted in the exact
 * shape the engine consumes:
 * every interceptor and aiLayer entry is an object with an `enabled` field,
 * and the aiLayer keys are `prompt`, `mcp`, `a2a`. A bare boolean or a
 * `mcp-protocol` key parses fine and then silently builds no interceptor.
 *
 * Both groups are in-process, though differently: the interceptors patch the
 * Node module registry of the process ARP starts in, and the AI-layer classes
 * expose scan methods the host application calls. Either way the CLI can only
 * reach the CLI process, so init ships them off with a pointer to the library
 * path rather than writing a detector that cannot see the agent.
 */
function buildEarlierInitConfig(agentName: string, hasMcp: boolean): string {
  return [
    `agentName: ${agentName}`,
    '',
    '# Polling monitors. Active unless enabled is false.',
    'monitors:',
    '  process: { enabled: true, intervalMs: 5000 }',
    '  network: { enabled: true, intervalMs: 10000 }',
    '  filesystem: { enabled: true }',
    '',
    '# In-process hooks. Only cover the process ARP is started in, so they are',
    '# off for CLI use. Turn on when embedding ARP in the agent as a library:',
    '#   https://opena2a.org/docs/arp',
    'interceptors:',
    '  process: { enabled: false }',
    '  network: { enabled: false }',
    '  filesystem: { enabled: false }',
    '',
    '# AI-layer scanning. Also in-process; see the note above.',
    'aiLayer:',
    '  prompt: { enabled: false }',
    `  mcp: { enabled: false }${hasMcp ? '  # MCP detected in this project' : ''}`,
    '  a2a: { enabled: false }',
    '',
  ].join('\n');
}

/**
 * The arp.yaml `init` writes. It ends with a cap of 0 model calls an hour:
 * the engine's own default is the model layer on, sending to whichever model
 * vendor has a key in the environment.
 */
function buildInitConfig(agentName: string, hasMcp: boolean): string {
  return buildEarlierInitConfig(agentName, hasMcp) + [
    '',
    '# Model-assisted analysis (L2). No adapter is named, so it is allowed no call.',
    '# To use it, name intelligence.adapter and raise maxCallsPerHour.',
    'intelligence:',
    '  maxCallsPerHour: 0',
    '',
  ].join('\n');
}

/**
 * True when `content` is an arp.yaml `init` wrote, with this template or the
 * earlier one, and nobody has edited.
 */
export function isGeneratedInitConfig(content: string): boolean {
  const name = /^agentName: (.*)\n/.exec(content)?.[1];
  if (name === undefined) return false;
  return [buildInitConfig, buildEarlierInitConfig].some(
    (build) => content === build(name, false) || content === build(name, true),
  );
}

/**
 * What `runtime start` builds the engine from: the config file as the ARP
 * module loads it, with the model layer (L2) allowed no call unless the file
 * names an adapter. `agent-proxy` counts as naming none: it is the engine's
 * default, and it picks the destination from the model keys in the
 * environment. `capped` says whether the cap was set here.
 */
export function runtimeEngineConfig(
  arpModule: { loadConfig?: unknown },
  configPath: string,
): { config: Record<string, unknown>; capped: boolean } {
  if (typeof arpModule.loadConfig !== 'function') {
    throw new Error('ARP module does not export loadConfig.');
  }
  const config = arpModule.loadConfig(configPath) as Record<string, unknown>;
  const intelligence = isRecord(config.intelligence) ? config.intelligence : {};
  if (intelligence.adapter && intelligence.adapter !== 'agent-proxy') {
    return { config, capped: false };
  }
  return { config: { ...config, intelligence: { ...intelligence, maxCallsPerHour: 0 } }, capped: true };
}

// --- Types ---

export interface RuntimeOptions {
  subcommand: 'start' | 'status' | 'tail' | 'init';
  configPath?: string;
  count?: number;
  targetDir?: string;
  ci?: boolean;
  format?: 'text' | 'json';
  verbose?: boolean;
  force?: boolean;
}

interface RuntimeStatus {
  running: boolean;
  monitors: string[];
  interceptors: string[];
  eventCount: number;
  configFile: string | null;
}

// --- Core ---

export async function runtime(options: RuntimeOptions): Promise<number> {
  const targetDir = path.resolve(options.targetDir ?? process.cwd());

  switch (options.subcommand) {
    case 'start':
      return runtimeStart(targetDir, options);
    case 'status':
      return runtimeStatus(targetDir, options);
    case 'tail':
      return runtimeTail(targetDir, options);
    case 'init':
      return runtimeInit(targetDir, options);
    default:
      process.stderr.write(red(`Unknown runtime subcommand: ${options.subcommand}\n\n`));
      process.stderr.write('Usage: opena2a runtime <subcommand> [directory]\n\n');
      process.stderr.write('Subcommands:\n');
      process.stderr.write('  start   Start ARP monitoring\n');
      process.stderr.write('  status  Show protection status, monitors, budget\n');
      process.stderr.write('  tail    Read last N events from event log\n');
      process.stderr.write('  init    Auto-generate arp.yaml from detected project type\n');
      return 1;
  }
}

// --- Start ---

async function runtimeStart(targetDir: string, options: RuntimeOptions): Promise<number> {
  const isJson = options.format === 'json';

  // Check for ARP installation
  let arp: any;
  try {
    arp = await import('hackmyagent/arp') as any;
  } catch {
    if (isJson) {
      process.stdout.write(JSON.stringify({ error: 'hackmyagent not installed' }, null, 2) + '\n');
    } else {
      process.stderr.write(red('hackmyagent is not installed.\n'));
      process.stderr.write('\nInstall it:\n');
      process.stderr.write(dim('  npm install -g hackmyagent\n'));
      process.stderr.write('\nOr generate config first:\n');
      process.stderr.write(dim('  opena2a runtime init\n'));
    }
    return 1;
  }

  // Find config file
  const configPath = options.configPath ?? findConfigFile(targetDir);
  if (!configPath) {
    if (isJson) {
      process.stdout.write(JSON.stringify({ error: 'No ARP config found. Run: opena2a runtime init' }, null, 2) + '\n');
    } else {
      process.stderr.write(yellow('No ARP configuration found.\n'));
      process.stderr.write(dim('Generate one: opena2a runtime init\n'));
    }
    return 1;
  }

  if (!isJson) {
    process.stdout.write(bold('Starting ARP monitoring...') + '\n');
    process.stdout.write(dim(`Config: ${configPath}\n`));
  }

  // Start ARP
  try {
    const mod = 'default' in arp ? arp.default : arp;

    // AgentRuntimeProtection is a class — instantiate it with the loaded config
    const ARPClass = mod.AgentRuntimeProtection ?? arp.AgentRuntimeProtection;
    if (!ARPClass) {
      process.stderr.write(red('ARP module does not export AgentRuntimeProtection class.\n'));
      return 1;
    }

    const { config, capped } = runtimeEngineConfig(mod, configPath);
    if (capped && !isJson) {
      process.stdout.write(`Model-assisted analysis (L2): no call allowed, no adapter is named in ${configPath}.\n`);
    }

    const instance = new ARPClass(config);
    await instance.start();

    // The witness that this monitor is running, kept beside the events it
    // records and removed when it stops. `status` reports "monitoring" from
    // it, never from the events file a stopped monitor leaves behind.
    const configuredDataDir: unknown = instance.config?.dataDir;
    const witness = startArpMonitorWitness(
      typeof configuredDataDir === 'string' && configuredDataDir !== '' ? configuredDataDir : arpDataDir(),
    );

    const status = instance.getStatus();
    const monitorCount = status.monitors?.length ?? 0;

    if (isJson) {
      process.stdout.write(JSON.stringify({
        running: true,
        monitors: status.monitors,
        budget: status.budget,
      }, null, 2) + '\n');
    } else {
      process.stdout.write(green(`ARP monitoring active.`) + ` ${monitorCount} monitors running.\n`);
      for (const m of (status.monitors ?? [])) {
        process.stdout.write(dim(`  - ${m.type}: ${m.running ? 'running' : 'stopped'}\n`));
      }
      process.stdout.write('\n' + dim('Press Ctrl+C to stop monitoring.\n'));
    }

    // Keep the process alive until interrupted
    await new Promise<void>((resolve) => {
      const shutdown = async () => {
        if (!isJson) {
          process.stdout.write('\n' + dim('Stopping ARP monitoring...\n'));
        }
        try {
          await instance.stop();
        } finally {
          witness.stop();
        }
        if (!isJson) {
          process.stdout.write(green('ARP monitoring stopped.\n'));
        }
        resolve();
      };
      process.on('SIGINT', shutdown);
      process.on('SIGTERM', shutdown);
    });
    return 0;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (isJson) {
      process.stdout.write(JSON.stringify({ error: msg }, null, 2) + '\n');
    } else {
      process.stderr.write(red(`Failed to start ARP: ${msg}\n`));
    }
    return 1;
  }
}

// --- Status ---

async function runtimeStatus(targetDir: string, options: RuntimeOptions): Promise<number> {
  const isJson = options.format === 'json';
  const configPath = findConfigFile(targetDir);
  const eventsPath = path.join(targetDir, '.opena2a/arp/events.jsonl');
  const eventCount = countEvents(eventsPath);

  const monitors: string[] = [];
  const interceptors: string[] = [];

  // Read config through the same predicates the engine uses, so status can
  // not list a detector AgentRuntimeProtection would not build from this file.
  if (configPath) {
    try {
      const raw = fs.readFileSync(configPath, 'utf-8');
      const cfg: unknown = configPath.endsWith('.json')
        ? JSON.parse(raw)
        : yaml.load(raw);

      if (isRecord(cfg)) {
        const mc = isRecord(cfg.monitors) ? cfg.monitors : {};
        for (const name of ['process', 'network', 'filesystem'] as const) {
          if (monitorOn(mc[name])) monitors.push(name);
        }

        const ic = isRecord(cfg.interceptors) ? cfg.interceptors : {};
        for (const name of ['process', 'network', 'filesystem'] as const) {
          if (interceptorOn(ic[name])) interceptors.push(`${name} (hook)`);
        }

        const al = isRecord(cfg.aiLayer) ? cfg.aiLayer : {};
        for (const name of ['prompt', 'mcp', 'a2a'] as const) {
          if (interceptorOn(al[name])) interceptors.push(name);
        }
      }
    } catch {
      // Config unreadable or not parseable: report nothing rather than guess.
    }
  }

  // Running means a monitor's witness is live in this directory. Events say
  // only that one ran: a quiet monitor records none for minutes, and a
  // stopped one leaves its last events behind.
  const running = liveArpMonitor(arpDataDir(targetDir)) !== null;

  const status: RuntimeStatus = {
    running,
    monitors,
    interceptors,
    eventCount,
    configFile: configPath,
  };

  if (isJson) {
    process.stdout.write(JSON.stringify(status, null, 2) + '\n');
  } else {
    process.stdout.write(bold('ARP Runtime Status') + '\n');
    process.stdout.write(gray('-'.repeat(40)) + '\n');
    process.stdout.write(`  ${dim('Config')}         ${configPath ?? yellow('not found')}\n`);
    process.stdout.write(`  ${dim('Monitors')}       ${monitors.length > 0 ? monitors.join(', ') : dim('none configured')}\n`);
    process.stdout.write(`  ${dim('Interceptors')}   ${interceptors.length > 0 ? interceptors.join(', ') : dim('none configured')}\n`);
    process.stdout.write(`  ${dim('Events')}         ${eventCount}\n`);
    process.stdout.write(gray('-'.repeat(40)) + '\n');
  }

  return 0;
}

// --- Tail ---

async function runtimeTail(targetDir: string, options: RuntimeOptions): Promise<number> {
  const isJson = options.format === 'json';
  const eventsPath = path.join(targetDir, '.opena2a/arp/events.jsonl');
  const count = options.count ?? 20;

  if (!fs.existsSync(eventsPath)) {
    if (isJson) {
      process.stdout.write(JSON.stringify({ events: [], error: 'No events file found' }, null, 2) + '\n');
    } else {
      process.stdout.write(yellow('No events found.') + ' ' + dim('Start monitoring: opena2a runtime start') + '\n');
    }
    return 0;
  }

  const content = fs.readFileSync(eventsPath, 'utf-8');
  const lines = content.trim().split('\n').filter(Boolean);
  const lastN = lines.slice(-count);

  if (isJson) {
    const events = lastN.map(line => {
      try { return JSON.parse(line); } catch { return { raw: line }; }
    });
    process.stdout.write(JSON.stringify({ events, total: lines.length }, null, 2) + '\n');
  } else {
    process.stdout.write(bold(`Last ${Math.min(count, lastN.length)} events`) + dim(` (${lines.length} total)`) + '\n');
    process.stdout.write(gray('-'.repeat(60)) + '\n');
    for (const line of lastN) {
      try {
        const event = JSON.parse(line);
        const ts = event.timestamp ? dim(event.timestamp.slice(11, 19)) + ' ' : '';
        const sev = event.severity ?? 'info';
        const severity = severityColor(sev)(sev);
        process.stdout.write(`  ${ts}${severity.padEnd(16)} ${event.message ?? event.type ?? line}\n`);
      } catch {
        process.stdout.write(`  ${dim(line)}\n`);
      }
    }
    process.stdout.write(gray('-'.repeat(60)) + '\n');
  }

  return 0;
}

// --- Init ---

async function runtimeInit(targetDir: string, options: RuntimeOptions): Promise<number> {
  const isJson = options.format === 'json';
  const project = detectProject(targetDir);
  const configPath = path.join(targetDir, 'arp.yaml');

  if (fs.existsSync(configPath) && !options.force) {
    if (isJson) {
      process.stdout.write(JSON.stringify({ exists: true, path: configPath }, null, 2) + '\n');
    } else {
      process.stdout.write(yellow(`Config already exists: ${configPath}\n`));
      process.stdout.write(dim('Use --force to overwrite.\n'));
    }
    return 0;
  }

  const agentName = project.name ?? path.basename(targetDir);
  const hasMcp = project.hasMcp;

  const config = buildInitConfig(agentName, hasMcp);

  fs.writeFileSync(configPath, config, 'utf-8');

  if (isJson) {
    process.stdout.write(JSON.stringify({ created: true, path: configPath, agentName }, null, 2) + '\n');
  } else {
    process.stdout.write(green(`Created ARP config: ${configPath}\n`));
    process.stdout.write(dim(`Agent name: ${agentName}\n`));
    if (hasMcp) {
      process.stdout.write(dim('MCP protocol monitoring enabled.\n'));
    }
    process.stdout.write('\nStart monitoring:\n');
    process.stdout.write(dim('  opena2a runtime start\n'));
  }

  return 0;
}

// --- Silent init (for shield init integration) ---

/**
 * Initialize ARP config without any stdout output. Returns what was created.
 * Used by shield init to silently create ARP config as part of the init flow.
 */
export async function runtimeInitSilent(targetDir: string): Promise<{ created: boolean; path: string; agentName?: string }> {
  const project = detectProject(targetDir);
  const configPath = path.join(targetDir, 'arp.yaml');

  if (fs.existsSync(configPath)) {
    return { created: false, path: configPath };
  }

  const agentName = project.name ?? path.basename(targetDir);
  const hasMcp = project.hasMcp;

  const config = buildInitConfig(agentName, hasMcp);

  fs.writeFileSync(configPath, config, 'utf-8');

  return { created: true, path: configPath, agentName };
}

// --- Helpers ---

function findConfigFile(dir: string): string | null {
  const candidates = ['arp.yaml', 'arp.yml', 'arp.json'];
  for (const name of candidates) {
    const fullPath = path.join(dir, name);
    if (fs.existsSync(fullPath)) return fullPath;
  }
  return null;
}

function countEvents(eventsPath: string): number {
  if (!fs.existsSync(eventsPath)) return 0;
  try {
    const content = fs.readFileSync(eventsPath, 'utf-8');
    return content.trim().split('\n').filter(Boolean).length;
  } catch {
    return 0;
  }
}

// --- Testable internals ---

export const _internals = {
  findConfigFile,
  countEvents,
};
