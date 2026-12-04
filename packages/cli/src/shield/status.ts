import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { homedir } from 'node:os';
import { execFileSync } from 'node:child_process';
import { type ShieldStatus, type ToolStatus, type PolicyMode, type ShieldIntegrityStatus, SHIELD_EVENTS_FILE, SHIELD_REPORTS_DIR } from './types.js';
import { runIntegrityChecks } from './integrity.js';
import { VERSION_PROBE_TIMEOUT_MS } from './detect.js';
import { loadPolicy, policyModeOf } from './policy.js';
import { arpEventsPath, formatAge, lastEventTime, liveMonitor } from './arp-monitor.js';
import { CHILD_ENV_CONTRACTS } from '../adapters/registry.js';
import { probeEnv } from '../util/child-env.js';
import { getAimCoreDir } from '../util/aim-core-dir.js';
import { programOnPath, withAbsolutePathDirs, withEmptyWorkDir, type EmptyWorkDir } from '../util/program-on-path.js';

function getShieldDir(): string {
  return join(homedir(), '.opena2a', 'shield');
}

/**
 * A helper tool's `--version` output, or null. The helper is looked up only
 * in PATH's absolute directories and started by that absolute path (no
 * `which`, no bare name), without shell interpretation, with the probe
 * environment (credential-named variables dropped, PATH narrowed to its
 * absolute directories) in the run's empty working directory. Nothing is
 * started when the helper is not found there or the run has no working
 * directory, so a program reachable only through an empty or relative PATH
 * entry, resolved against the directory the command was started in, never
 * runs.
 *
 * The probe may run for VERSION_PROBE_TIMEOUT_MS; a helper that has not
 * answered by then is killed and reported installed with no version, so a hung
 * helper cannot stall `shield status`, `init` or `review`.
 */
function helperVersion(
  name: 'secretless-ai' | 'hackmyagent',
  workDir: EmptyWorkDir,
): { installed: boolean; version: string | null } {
  const binaryPath = programOnPath(name);
  if (binaryPath === null || workDir.path === null) return { installed: false, version: null };
  try {
    const version = execFileSync(binaryPath, ['--version'], {
      encoding: 'utf-8',
      stdio: ['pipe', 'pipe', 'pipe'],
      cwd: workDir.path,
      env: probeEnv(CHILD_ENV_CONTRACTS[name].envAllowPrefixes, withAbsolutePathDirs()),
      timeout: VERSION_PROBE_TIMEOUT_MS,
      killSignal: 'SIGKILL',
    }).trim();
    return { installed: true, version };
  } catch (err) {
    const timedOut = (err as NodeJS.ErrnoException | null)?.code === 'ETIMEDOUT';
    return { installed: timedOut, version: null };
  }
}

function detectTool(name: string, workDir: EmptyWorkDir): ToolStatus {
  switch (name) {
    case 'Secretless': {
      const { installed, version } = helperVersion('secretless-ai', workDir);
      const configExists = existsSync(join(process.cwd(), '.secretless.json')) ||
        existsSync(join(homedir(), '.secretless', 'config.json'));
      return {
        name: 'Secretless',
        installed,
        active: configExists,
        version,
        keyMetric: configExists ? 'configured' : 'not configured',
      };
    }

    case 'AIM Core': {
      const dataDir = getAimCoreDir();
      const hasIdentity = existsSync(join(dataDir, 'identity.json')) ||
        existsSync(join(dataDir, 'keypair.json'));
      return {
        name: 'AIM Core (Identity)',
        installed: hasIdentity,
        active: hasIdentity,
        version: null,
        keyMetric: hasIdentity ? 'Ed25519 identity active' : 'no local identity',
      };
    }

    case 'ARP': {
      const configExists = existsSync(join(process.cwd(), '.arp.yaml')) ||
        existsSync(join(process.cwd(), 'arp.yaml'));
      // An events file outlives the monitor that wrote it, so it is not
      // evidence of monitoring. Only the witness a running `runtime start`
      // keeps (its pid alive on this host, touched recently) is.
      const monitoring = liveMonitor(process.cwd()) !== null;
      let keyMetric: string;
      if (monitoring) {
        keyMetric = 'monitoring';
      } else {
        const now = Date.now();
        const last = lastEventTime(arpEventsPath(process.cwd()), now);
        keyMetric = last !== null
          ? `events recorded, no monitor running (last event ${formatAge(now - last)} ago)`
          : configExists ? 'configured' : 'not configured';
      }
      return {
        name: 'Runtime Guard (ARP)',
        installed: configExists,
        active: monitoring,
        version: null,
        keyMetric,
      };
    }

    case 'Browser Guard': {
      const configPaths = [
        join(homedir(), '.config', 'opena2a', 'browser-guard.json'),
        join(homedir(), '.opena2a', 'browser-guard.json'),
      ];
      const found = configPaths.some(p => existsSync(p));
      return {
        name: 'Browser Guard',
        installed: found,
        active: found,
        version: null,
        keyMetric: found ? 'active' : 'not installed',
      };
    }

    case 'HMA': {
      // Prefer workspace version over stale global binary
      let version: string | null = null;
      let installed = false;
      try {
        // resolve from CLI's own location (not cwd) to find workspace hackmyagent
        const entryPath = require.resolve('hackmyagent', { paths: [__dirname, process.cwd()] });
        let dir = entryPath;
        for (let i = 0; i < 10; i++) {
          dir = join(dir, '..');
          const pkgPath = join(dir, 'package.json');
          if (existsSync(pkgPath)) {
            const hmaPkg = JSON.parse(readFileSync(pkgPath, 'utf-8'));
            if (hmaPkg.name === 'hackmyagent') {
              version = hmaPkg.version ?? null;
              break;
            }
          }
        }
        installed = version !== null;
      } catch {
        // Fall back to global binary
        ({ installed, version } = helperVersion('hackmyagent', workDir));
      }
      return {
        name: 'HackMyAgent',
        installed,
        active: installed,
        version,
        keyMetric: version ? `v${version}` : installed ? 'version unknown' : 'not installed',
      };
    }

    case 'Registry': {
      // Registry is typically a remote service; check if CLI supports it.
      // A lookup in PATH's absolute directories; nothing is started.
      const hasRegistry = programOnPath('opena2a') !== null;
      return {
        name: 'Registry',
        installed: hasRegistry,
        active: false,
        version: null,
        keyMetric: hasRegistry ? 'available' : 'not available',
      };
    }

    case 'ConfigGuard': {
      const sigFile = join(process.cwd(), '.opena2a', 'guard', 'signatures.json');
      let fileCount = 0;
      if (existsSync(sigFile)) {
        try {
          const store = JSON.parse(readFileSync(sigFile, 'utf-8'));
          fileCount = Array.isArray(store.signatures) ? store.signatures.length : 0;
        } catch { /* ok */ }
      }
      return {
        name: 'ConfigGuard',
        installed: true, // Built into CLI
        active: fileCount > 0,
        version: null,
        keyMetric: fileCount > 0 ? `${fileCount} files signed` : 'no signatures',
      };
    }

    default:
      return { name, installed: false, active: false, version: null, keyMetric: 'unknown' };
  }
}

export function getShieldStatus(targetDir?: string): ShieldStatus {
  const shieldDir = getShieldDir();
  // One empty working directory for this run's helper probes, removed when
  // they finish; without one, no helper is started.
  const tools: ToolStatus[] = withEmptyWorkDir('opena2a-shield-status-', (workDir) => [
    detectTool('Secretless', workDir),
    detectTool('AIM Core', workDir),
    detectTool('ARP', workDir),
    detectTool('Browser Guard', workDir),
    detectTool('HMA', workDir),
    detectTool('Registry', workDir),
    detectTool('ConfigGuard', workDir),
  ]);

  // Policy status: the policy `shield policy` loads for the same directory
  // (the project's .opena2a/shield/policy.yaml, else the user's), so the two
  // commands give one answer. A file that does not parse is not a loaded
  // policy for either of them.
  const policy = loadPolicy(targetDir);
  const policyLoaded = policy !== null;
  const policyMode: PolicyMode | null = policy ? policyModeOf(policy) : null;

  // Shell integration
  const shell = process.env.SHELL?.includes('zsh') ? 'zsh'
    : process.env.SHELL?.includes('bash') ? 'bash'
    : null;

  let shellIntegration = false;
  if (shell) {
    const rcFile = shell === 'zsh'
      ? join(homedir(), '.zshrc')
      : join(homedir(), '.bashrc');
    try {
      const content = readFileSync(rcFile, 'utf-8');
      shellIntegration = content.includes('opena2a_shield_preexec') ||
        content.includes('opena2a_shield_debug');
    } catch { /* ok */ }
  }

  // Integrity status: the verdict `shield selfcheck` computes, from the same
  // function with the same shell (lockdown short-circuits there too). Never a
  // default: printing a state that was not measured is a fail-open verdict.
  let integrityStatus: ShieldIntegrityStatus;
  try {
    integrityStatus = runIntegrityChecks({ shell: shell ?? undefined }).status;
  } catch {
    integrityStatus = 'not-checked';
  }

  // Last report
  let lastReportScore: number | null = null;
  let lastReportDate: string | null = null;
  const reportsDir = join(shieldDir, SHIELD_REPORTS_DIR);
  if (existsSync(reportsDir)) {
    try {
      const files = readdirSync(reportsDir)
        .filter(f => f.endsWith('.json'))
        .sort()
        .reverse();
      if (files.length > 0) {
        const latestReport = JSON.parse(readFileSync(join(reportsDir, files[0]), 'utf-8'));
        lastReportScore = latestReport.posture?.score ?? null;
        lastReportDate = latestReport.generatedAt ?? null;
      }
    } catch { /* ok */ }
  }

  return {
    timestamp: new Date().toISOString(),
    tools,
    policyLoaded,
    policyMode,
    shellIntegration,
    integrityStatus,
    lastReportScore,
    lastReportDate,
  };
}

export function formatStatus(status: ShieldStatus, format: 'text' | 'json'): string {
  if (format === 'json') {
    return JSON.stringify(status, null, 2);
  }

  const lines: string[] = [];
  lines.push('Shield Status\n');

  // Tools table
  lines.push('Tools:');
  for (const p of status.tools) {
    const state = p.active ? 'ACTIVE' : p.installed ? 'INSTALLED' : '  --  ';
    lines.push(`  ${state.padEnd(10)} ${p.name.padEnd(22)} ${p.keyMetric}`);
  }
  lines.push('');

  // Policy
  if (status.policyLoaded) {
    lines.push(`Policy: loaded (${status.policyMode ?? 'unknown'} mode)`);
  } else {
    lines.push('Policy: not loaded (run: opena2a shield init)');
  }

  // Shell integration
  lines.push(`Shell integration: ${status.shellIntegration ? 'active' : 'inactive'}`);

  // Integrity
  const integrityLabel = status.integrityStatus === 'not-checked'
    ? 'NOT CHECKED'
    : status.integrityStatus.toUpperCase();
  lines.push(`Integrity: ${integrityLabel}`);

  // Last report
  if (status.lastReportScore !== null) {
    lines.push(`Last report: ${status.lastReportScore}/100 (${status.lastReportDate ?? 'unknown'})`);
  }

  // Recommendations
  const recs: string[] = [];
  if (!status.policyLoaded) recs.push('Run: opena2a shield init');
  // Shell hooks are opt-in -- don't recommend installation unless user has opted in before
  if (status.integrityStatus === 'lockdown') recs.push('LOCKDOWN active. Run: opena2a shield recover --verify');
  if (status.integrityStatus === 'compromised' || status.integrityStatus === 'degraded') {
    recs.push('Integrity issues detected. Run: opena2a shield selfcheck');
  }
  if (status.integrityStatus === 'not-checked') recs.push('Integrity was not checked. Run: opena2a shield selfcheck');

  const inactiveTools = status.tools.filter(p => !p.active && p.name !== 'Registry');
  if (inactiveTools.length > 0) {
    const toolInfo: Record<string, { desc: string; setup: string }> = {
      'Secretless':          { desc: 'credential protection',    setup: 'opena2a secrets init' },
      'Runtime Guard (ARP)': { desc: 'runtime monitoring',       setup: 'opena2a runtime init' },
      'Browser Guard':       { desc: 'browser extension',        setup: 'Install from opena2a.org' },
      'ConfigGuard':         { desc: 'config file integrity',    setup: 'opena2a guard sign' },
      'AIM Core (Identity)': { desc: 'agent identity',           setup: 'opena2a identity init' },
      'HackMyAgent':         { desc: 'security scanning',        setup: 'opena2a secure' },
    };
    // Build per-tool lines with description and setup command
    const toolLines: string[] = ['Inactive tools:'];
    for (const tool of inactiveTools) {
      const info = toolInfo[tool.name];
      if (info) {
        const name = tool.name.padEnd(22);
        const desc = info.desc.padEnd(28);
        // A configured runtime guard that is not running needs starting, not
        // another init.
        const setup = tool.name === 'Runtime Guard (ARP)' && tool.installed
          ? 'opena2a runtime start'
          : info.setup;
        toolLines.push(`    ${name}${desc}${setup}`);
      } else {
        toolLines.push(`    ${tool.name}`);
      }
    }
    recs.push(toolLines.join('\n'));
  }

  if (recs.length > 0) {
    lines.push('');
    lines.push('Recommendations:');
    for (const r of recs) {
      lines.push(`  - ${r}`);
    }
  }

  return lines.join('\n');
}
