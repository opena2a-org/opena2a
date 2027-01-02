import { existsSync, mkdirSync, writeFileSync, appendFileSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { homedir } from 'node:os';
import type {
  EnvironmentScan,
  ShieldPolicy,
  DetectedCli,
  DetectedAssistant,
  DetectedMcpServer,
  DetectedOAuthSession,
} from './types.js';
import { SHIELD_DIR, SHIELD_SCAN_FILE, SHIELD_POLICY_FILE, SHIELD_LLM_CACHE_FILE } from './types.js';
import { detectEnvironment } from './detect.js';
import { generatePolicyFromScan, savePolicy } from './policy.js';
import { writeEvent, getShieldDir } from './events.js';
import { recordPolicyHash, getExpectedHookContent, policyChangedSinceRecorded } from './integrity.js';
import { signAllArtifacts, signArtifact, loadSignatures, saveSignatures } from './signing.js';
import { configureAiTools, holdsOnlyManagedSections } from './ai-tool-config.js';
import type { AiToolConfigResult } from './ai-tool-config.js';
import { bold, dim, green, yellow, red, cyan } from '../util/colors.js';
import { Spinner } from '../util/spinner.js';
import { getAimCoreDir, displayAimCoreDir } from '../util/aim-core-dir.js';
import { runtimeInitSilent, isGeneratedInitConfig } from '../commands/runtime.js';
import { scanMcpCredentialsWithCoverage, loadMcpScanCatalog } from '../util/ai-config.js';

/**
 * The rerun the credential audit suggests when it read no file. The directory
 * is a shell parameter that refuses when unset: pasted before PROJECT_DIR is
 * set, the shell prints the message and runs nothing.
 */
export const SHIELD_INIT_PROJECT_DIR_COMMAND =
  'opena2a shield init --dir "${PROJECT_DIR:?set PROJECT_DIR to the folder that holds your code}"';

interface InitResult {
  scan: EnvironmentScan;
  /** The policy at `policyPath`; null when init kept a file there that holds
   *  no JSON object. */
  policy: ShieldPolicy | null;
  shellHookInstalled: boolean;
  policyPath: string;
  secretlessConfigured: boolean;
  identityCreated: boolean;
  aiToolsConfigured: boolean;
  /** `kept` lists the changed signed files left on their stored signature: re-signing them needs consent. */
  configSigning: { signed: number; files: string[]; kept?: { filePath: string; sizeChange: number }[] } | null;
  arpInit: { created: boolean; path: string; agentName?: string } | null;
  /** Files the credential audit opened and read; null when the audit did not
   *  run. Zero findings over zero files is "nothing examined", not "clean". */
  credentialFilesScanned: number | null;
  /** Credentials the audit found, in source files and in MCP configs. */
  credentialFindings: number;
  /** `Policy generation` is `skipped` when the policy already on disk was kept.
   *  `mcpConfigsScanned` is present, and false, only on a `Credential audit`
   *  whose scan of the MCP configs failed: the step is `warn`, and the files
   *  the source audit read are all that was examined. */
  steps: { name: string; status: 'done' | 'skipped' | 'warn'; mcpConfigsScanned?: false }[];
}

export async function shieldInit(options: {
  targetDir?: string;
  ci?: boolean;
  format?: string;
  verbose?: boolean;
  shellHook?: boolean;
  aiTools?: boolean;
}): Promise<{ exitCode: number; result: InitResult }> {
  const targetDir = options.targetDir ?? process.cwd();
  const ci = options.ci ?? false;
  const format = options.format ?? 'text';
  const isText = format === 'text' && !ci;
  const steps: InitResult['steps'] = [];

  // --- Step 1: Environment Detection ---
  if (isText) process.stdout.write(bold('\nShield Init\n\n'));

  const spinner = isText ? new Spinner('Scanning environment...') : null;
  spinner?.start();

  const scan = detectEnvironment(targetDir);

  spinner?.stop();
  steps.push({ name: 'Environment scan', status: 'done' });

  if (isText) {
    process.stdout.write(bold('Step 1: Environment Detection\n'));
    // CLIs
    if (scan.clis.length > 0) {
      process.stdout.write(`  CLIs found: ${scan.clis.map((c: DetectedCli) => c.name).join(', ')}\n`);
    } else {
      process.stdout.write(`  No cloud CLIs detected\n`);
    }
    // Assistants
    const activeAssistants = scan.assistants.filter((a: DetectedAssistant) => a.detected);
    if (activeAssistants.length > 0) {
      process.stdout.write(`  AI assistants: ${activeAssistants.map((a: DetectedAssistant) => a.name).join(', ')}\n`);
    }
    // MCP servers
    if (scan.mcpServers.length > 0) {
      process.stdout.write(`  MCP servers: ${scan.mcpServers.map((s: DetectedMcpServer) => s.name).join(', ')}\n`);
    }
    // OAuth sessions
    const activeSessions = scan.oauthSessions.filter((s: DetectedOAuthSession) => s.hasActiveSession);
    if (activeSessions.length > 0) {
      process.stdout.write(yellow(`  Active OAuth sessions: ${activeSessions.map((s: DetectedOAuthSession) => s.provider).join(', ')}\n`));
    }
    // Project
    process.stdout.write(`  Project: ${scan.projectName ?? 'unknown'} (${scan.projectType})\n`);
    process.stdout.write('\n');
  }

  // --- Step 2: Credential Audit ---
  if (isText) process.stdout.write(bold('Step 2: Credential Audit\n'));
  let credentialFindings = 0;
  let credentialFilesScanned: number | null = null;
  // The message of the error that stopped the scan of the MCP configs; null
  // when that scan ran to its end.
  let mcpScanError: string | null = null;
  try {
    const { scanCredentialsWithCoverage } = await import('../util/credential-patterns.js');
    // A file an earlier init wrote here is scanned but not counted: on a
    // second run over a directory of skipped files it is all the audit reads,
    // and reading it says nothing about the user's code.
    const ownFiles: string[] = [];
    const sourceScan = await scanCredentialsWithCoverage(targetDir, {
      notCounted: (filePath, content) => {
        const own = isShieldInitOutput(targetDir, filePath, content);
        if (own) ownFiles.push(relative(targetDir, filePath));
        return own;
      },
    });
    const matches = sourceScan.matches;
    let filesScanned = sourceScan.filesScanned;
    // The MCP configs, as `opena2a init` adds them: the source walk skips the
    // dot-named ones, so their matches are added by value and the configs
    // this scan alone read are added to the count. A scan that throws leaves
    // the source audit's findings standing and is reported below, so the
    // step does not read as clean.
    try {
      const mcpScan = scanMcpCredentialsWithCoverage(targetDir, await loadMcpScanCatalog());
      const seenValues = new Set(matches.map(m => m.value));
      for (const mc of mcpScan.matches) {
        if (seenValues.has(mc.value)) continue;
        matches.push(mc);
        seenValues.add(mc.value);
      }
      // A config an earlier init wrote is read but not counted, like the
      // files of the walk above.
      const ownConfigs = mcpScan.configsRead.filter(name => {
        const filePath = join(targetDir, name);
        try {
          return isShieldInitOutput(targetDir, filePath, readFileSync(filePath, 'utf-8'));
        } catch {
          return false;
        }
      });
      ownFiles.push(...ownConfigs);
      filesScanned += mcpScan.filesRead - ownConfigs.length;
    } catch (err) {
      mcpScanError = (err instanceof Error ? err.message : String(err)).split('\n')[0];
    }
    credentialFindings = matches.length;
    credentialFilesScanned = filesScanned;
    if (isText) {
      if (matches.length === 0 && filesScanned === 0) {
        // The step status stays `done` and the exit code stays 0; only the
        // wording stops calling an unread directory clean.
        process.stdout.write(yellow('  No files were scanned for credentials, so this is not a clean result.\n'));
        if (ownFiles.length > 0) {
          process.stdout.write(dim(`  The only files read were ones shield init wrote (${ownFiles.sort().join(', ')}), so they are not counted.\n`));
          process.stdout.write(dim('  Everything else in this directory is a file type or folder the audit skips\n'));
        } else {
          process.stdout.write(dim('  Everything in this directory is a file type or folder the audit skips\n'));
        }
        process.stdout.write(dim('  (for example images, lockfiles, dependency and test folders, and\n'));
        process.stdout.write(dim('  dotfiles other than .env). Run it on the folder that holds your code:\n'));
        process.stdout.write(`    ${cyan(SHIELD_INIT_PROJECT_DIR_COMMAND)}\n`);
      } else if (matches.length === 0) {
        // Not a clean result when the MCP configs were not scanned.
        if (mcpScanError === null) process.stdout.write(green('  No hardcoded credentials found\n'));
      } else {
        process.stdout.write(yellow(`  ${matches.length} credential${matches.length !== 1 ? 's' : ''} found\n`));
        for (const m of matches.slice(0, 5)) {
          process.stdout.write(`    ${m.severity.toUpperCase()}: ${m.title} in ${m.filePath}:${m.line}\n`);
        }
        if (matches.length > 5) {
          process.stdout.write(dim(`    ... and ${matches.length - 5} more\n`));
        }
        process.stdout.write(dim('  Run: opena2a protect\n'));
      }
      if (mcpScanError !== null) {
        process.stdout.write(yellow(`  MCP configs could not be scanned: ${mcpScanError}\n`));
      }
    }
  } catch {
    if (isText) process.stdout.write(dim('  Credential scan skipped (module unavailable)\n'));
  }
  steps.push(mcpScanError !== null
    ? { name: 'Credential audit', status: 'warn', mcpConfigsScanned: false }
    : { name: 'Credential audit', status: credentialFindings > 0 ? 'warn' : 'done' });
  if (isText) process.stdout.write('\n');

  // --- Step 3: Credential Protection (Secretless) ---
  if (isText) process.stdout.write(bold('Step 3: Credential Protection\n'));
  let secretlessConfigured = false;
  try {
    const secretless = await import('secretless-ai');
    if (typeof secretless.init === 'function') {
      const result = secretless.init(targetDir);
      secretlessConfigured = true;
      if (isText) {
        process.stdout.write(green('  Secretless configured\n'));
        if (result && typeof result === 'object') {
          if ('toolsConfigured' in result && Array.isArray(result.toolsConfigured)) {
            process.stdout.write(`  Tools: ${result.toolsConfigured.join(', ')}\n`);
          }
          if ('secretsFound' in result && typeof result.secretsFound === 'number' && result.secretsFound > 0) {
            process.stdout.write(`  Secrets protected: ${result.secretsFound}\n`);
          }
        }
        // Check backend — guide users to authenticate for their configured backend
        try {
          const { readBackendConfig } = await import('secretless-ai');
          if (typeof readBackendConfig === 'function') {
            const backend = readBackendConfig();
            if (backend === '1password') {
              process.stdout.write('\n');
              process.stdout.write(bold('  1Password backend detected.\n'));
              process.stdout.write('  Run once at the start of each session to pre-authenticate\n');
              process.stdout.write('  and avoid repeated Touch ID prompts during development:\n\n');
              process.stdout.write('    ' + cyan('opena2a secrets warm') + '\n\n');
              process.stdout.write(dim('  This loads all secrets into an encrypted local cache.\n'));
              process.stdout.write(dim('  Touch ID is only prompted once per session (default: 8h).\n'));
            } else if (backend === 'gcp-sm') {
              process.stdout.write('\n');
              process.stdout.write(bold('  GCP Secret Manager backend configured.\n'));
              process.stdout.write('  Ensure your GCP credentials are active:\n\n');
              process.stdout.write('    ' + cyan('gcloud auth application-default login') + '\n\n');
              process.stdout.write(dim('  Secrets are stored in GCP Secret Manager and injected at runtime.\n'));
            } else if (backend === 'vault') {
              process.stdout.write('\n');
              process.stdout.write(bold('  HashiCorp Vault backend configured.\n'));
              process.stdout.write('  Ensure VAULT_ADDR and VAULT_TOKEN are set in your shell:\n\n');
              process.stdout.write('    ' + cyan('export VAULT_ADDR=https://vault.example.com') + '\n');
              process.stdout.write('    ' + cyan('export VAULT_TOKEN=<your-token>') + '\n\n');
              process.stdout.write(dim('  Secrets are stored in Vault KV v2 and injected at runtime.\n'));
            }
          }
        } catch {
          // backend check is best-effort
        }
      }
    } else {
      // Secretless module found but no init function -- try CLI fallback
      secretlessConfigured = false;
      if (isText) process.stdout.write(dim('  Secretless module found but init not available\n'));
    }
  } catch {
    if (isText) {
      process.stdout.write(dim('  Secretless not installed (optional)\n'));
      process.stdout.write(dim('  Install: npm install -g secretless-ai\n'));
    }
  }
  steps.push({ name: 'Credential protection', status: secretlessConfigured ? 'done' : 'skipped' });
  if (isText) process.stdout.write('\n');

  // --- Step 4: Agent Identity (aim-core) ---
  if (isText) process.stdout.write(bold('Step 4: Agent Identity\n'));
  let identityCreated = false;
  let identityPublicKey: string | null = null;
  try {
    const aimCore = await import('@opena2a/aim-core');
    if (typeof aimCore.getOrCreateIdentity === 'function') {
      const identity = aimCore.getOrCreateIdentity({
        agentName: 'shield',
        dataDir: getAimCoreDir(),
      });
      identityCreated = true;
      if (identity && typeof identity === 'object' && 'publicKey' in identity) {
        const pk = String(identity.publicKey);
        identityPublicKey = pk.length > 16 ? pk.slice(0, 8) + '...' + pk.slice(-8) : pk;
      }
      if (isText) {
        process.stdout.write(green('  Local Ed25519 identity ready\n'));
        if (identityPublicKey) {
          process.stdout.write(`  Public key: ${identityPublicKey}\n`);
        }
        process.stdout.write(`  Storage: ${displayAimCoreDir()}\n`);
      }
      // Log identity event
      if (typeof aimCore.logEvent === 'function') {
        aimCore.logEvent({
          type: 'shield.init',
          agent: 'shield',
          detail: { targetDir },
        });
      }
    } else if (typeof aimCore.createIdentity === 'function') {
      // Alternative API shape
      const identity = aimCore.createIdentity('shield');
      identityCreated = true;
      if (isText) {
        process.stdout.write(green('  Local Ed25519 identity created\n'));
        process.stdout.write(`  Storage: ${displayAimCoreDir()}\n`);
      }
    } else {
      if (isText) process.stdout.write(dim('  aim-core module found but identity API not available\n'));
    }
  } catch {
    if (isText) {
      process.stdout.write(dim('  aim-core not installed (optional)\n'));
      process.stdout.write(dim('  Install: npm install @opena2a/aim-core\n'));
    }
  }
  steps.push({ name: 'Agent identity', status: identityCreated ? 'done' : 'skipped' });
  if (isText) process.stdout.write('\n');

  // --- Step 5: Config Integrity Baseline ---
  if (isText) process.stdout.write(bold('Step 5: Config Integrity Baseline\n'));
  let configSigningResult: InitResult['configSigning'] = null;
  try {
    const { signConfigFilesSilent } = await import('../commands/guard.js');
    // A changed signed file is not re-signed without consent; it is listed instead.
    configSigningResult = await signConfigFilesSilent(targetDir, { report: isText ? 'stdout' : 'stderr', indent: '  ' });
    steps.push({ name: 'Config signing', status: 'done' });
    if (isText) {
      if (configSigningResult.signed > 0) {
        process.stdout.write(green(`  Signed ${configSigningResult.signed} config file${configSigningResult.signed === 1 ? '' : 's'} (${configSigningResult.files.join(', ')})\n`));
      } else if ((configSigningResult.kept ?? []).length === 0) {
        process.stdout.write(dim('  No config files found to sign\n'));
      }
    }
  } catch {
    steps.push({ name: 'Config signing', status: 'skipped' });
    if (isText) process.stdout.write(dim('  Config signing skipped\n'));
  }
  if (isText) process.stdout.write('\n');
  // --- Step 6: Generate Policy ---
  if (isText) process.stdout.write(bold('Step 6: Generate Policy\n'));

  let policy: ShieldPolicy | null;
  let policyKept = true;
  const shieldDir = getShieldDir();
  const policyPath = join(shieldDir, SHIELD_POLICY_FILE);
  // A policy edited after it was recorded is kept as it is, under --ci too,
  // and is neither recorded nor signed here: that would turn its selfcheck
  // rows green on a change nobody was shown. `shield policy diff` shows the
  // change and `shield policy accept` records it.
  const policyChanged = existsSync(policyPath) && policyChangedSinceRecorded(policyPath);

  if (policyChanged) {
    policy = readKeptPolicy(policyPath);
    const kept = '  Existing policy kept. It has changed since it was recorded.\n' +
      '  See what changed: opena2a shield policy diff\n';
    if (isText) {
      process.stdout.write(yellow(kept));
      process.stdout.write(dim('  To regenerate: delete ~/.opena2a/shield/policy.yaml and re-run init\n'));
    } else {
      // stdout carries the JSON result.
      process.stderr.write(kept);
    }
  } else if (existsSync(policyPath) && !ci) {
    policy = readKeptPolicy(policyPath);
    if (isText) {
      process.stdout.write(yellow('  Existing policy found. Preserving current policy.\n'));
      process.stdout.write(dim('  To regenerate: delete ~/.opena2a/shield/policy.yaml and re-run init\n'));
    }
  } else {
    const generated = generatePolicyFromScan(scan);
    policy = generated;
    policyKept = false;
    savePolicy(generated, policyPath);
    // Records the hash and keeps a copy of the bytes for `shield policy diff`.
    recordPolicyHash(policyPath);
    if (isText) {
      process.stdout.write(green('  Policy generated (adaptive mode)\n'));
      process.stdout.write(`  Shield will learn agent behavior before suggesting rules.\n`);
      const denyProcs = generated.default.processes.deny;
      if (denyProcs.length > 0) {
        process.stdout.write(`  Recommended blocks: ${denyProcs.join(', ')}\n`);
      }
    }
  }
  steps.push({ name: 'Policy generation', status: policyKept ? 'skipped' : 'done' });
  if (isText) process.stdout.write('\n');

  // --- Step 7: Shell Integration (opt-in via --shell-hook) ---
  if (isText) process.stdout.write(bold('Step 7: Shell Integration\n'));
  let shellHookInstalled = false;

  const shell = process.env.SHELL?.includes('zsh') ? 'zsh' as const
    : process.env.SHELL?.includes('bash') ? 'bash' as const
    : null;

  if (options.shellHook && shell && !ci) {
    const rcFile = shell === 'zsh'
      ? join(homedir(), '.zshrc')
      : join(homedir(), '.bashrc');

    let rcContent = '';
    if (existsSync(rcFile)) {
      try { rcContent = readFileSync(rcFile, 'utf-8'); } catch {
        if (isText) process.stdout.write(yellow('  Cannot read rc file, skipping shell hooks\n'));
        steps.push({ name: 'Shell integration', status: 'skipped' });
        if (isText) process.stdout.write('\n');
        rcContent = '';
      }
    }

    if (rcContent.includes('opena2a_shield_preexec') || rcContent.includes('opena2a_shield_debug')) {
      shellHookInstalled = true;
      if (isText) process.stdout.write(green('  Shell hooks already installed\n'));
      if (isText) process.stdout.write(dim('  The hook records the policy verdict for each interactive command; by default zsh and bash still run a denied command.\n'));
    } else {
      const hookContent = getExpectedHookContent(shell);
      appendFileSync(rcFile, '\n' + hookContent + '\n', { mode: 0o600 });
      shellHookInstalled = true;
      if (isText) process.stdout.write(green(`  Shell hooks installed in ~/.${shell}rc\n`));
      if (isText) process.stdout.write(dim('  The hook records the policy verdict for each interactive command; by default zsh and bash still run a denied command.\n'));
    }
  } else if (!options.shellHook) {
    if (isText) process.stdout.write(dim('  Skipped (opt-in: use --shell-hook to install)\n'));
  } else if (ci) {
    if (isText) process.stdout.write(dim('  Shell hooks skipped (CI mode)\n'));
  } else {
    if (isText) process.stdout.write(dim('  Shell not detected (zsh or bash required)\n'));
  }
  steps.push({ name: 'Shell integration', status: shellHookInstalled ? 'done' : 'skipped' });
  if (isText) process.stdout.write('\n');

  // --- Step 8: ARP Initialization ---
  if (isText) process.stdout.write(bold('Step 8: Runtime Protection\n'));
  let arpInitResult: { created: boolean; path: string; agentName?: string } | null = null;
  try {
    arpInitResult = await runtimeInitSilent(targetDir);
    steps.push({ name: 'ARP init', status: 'done' });
    if (isText) {
      if (arpInitResult.created) {
        process.stdout.write(green(`  ARP config created at ${arpInitResult.path}\n`));
      } else {
        process.stdout.write(dim(`  ARP config already exists at ${arpInitResult.path}\n`));
      }
    }
  } catch {
    steps.push({ name: 'ARP init', status: 'skipped' });
    if (isText) process.stdout.write(dim('  ARP initialization skipped\n'));
  }
  if (isText) process.stdout.write('\n');
  // --- Step 9: AI Tool Configuration (opt-in via --ai-tools) ---
  if (isText) process.stdout.write(bold('Step 9: AI Tool Configuration\n'));
  let aiToolsConfigured = false;
  let aiToolResult: AiToolConfigResult | null = null;

  if (options.aiTools && !ci) {
    const detectedAssistants = scan.assistants
      .filter((a: DetectedAssistant) => a.detected)
      .map((a: DetectedAssistant) => a.name);

    aiToolResult = configureAiTools(targetDir, detectedAssistants);
    aiToolsConfigured = aiToolResult.toolsConfigured.length > 0;

    if (isText) {
      if (aiToolResult.toolsConfigured.length > 0) {
        process.stdout.write(green(`  Configured: ${aiToolResult.toolsConfigured.join(', ')}\n`));
      }
      if (aiToolResult.toolsSkipped.length > 0) {
        process.stdout.write(dim(`  Skipped: ${aiToolResult.toolsSkipped.join(', ')}\n`));
      }
      if (aiToolResult.toolsConfigured.length === 0 && aiToolResult.toolsSkipped.length === 0) {
        process.stdout.write(dim('  No AI tools detected\n'));
      }
    }
  } else if (!options.aiTools) {
    if (isText) process.stdout.write(dim('  Skipped (opt-in: use --ai-tools to configure)\n'));
  } else {
    if (isText) process.stdout.write(dim('  AI tool configuration skipped (CI mode)\n'));
  }
  steps.push({ name: 'AI tool config', status: aiToolsConfigured ? 'done' : 'skipped' });
  if (isText) process.stdout.write('\n');

  // --- Step 10: Browser Guard ---
  if (isText) process.stdout.write(bold('Step 10: Browser Guard\n'));
  const hasBrowserGuard = existsSync(join(homedir(), '.config', 'opena2a', 'browser-guard.json')) ||
    existsSync(join(homedir(), '.opena2a', 'browser-guard.json'));
  if (hasBrowserGuard) {
    steps.push({ name: 'Browser Guard', status: 'done' });
    if (isText) process.stdout.write(green('  Browser Guard detected\n'));
  } else {
    steps.push({ name: 'Browser Guard', status: 'skipped' });
    if (isText) {
      process.stdout.write(dim('  Browser Guard not installed\n'));
      process.stdout.write(dim('  Browser session protection is optional.\n'));
    }
  }
  if (isText) process.stdout.write('\n');

  // --- Step 11: Summary ---
  // Save scan results
  const scanPath = join(shieldDir, SHIELD_SCAN_FILE);
  writeFileSync(scanPath, JSON.stringify(scan, null, 2) + '\n', { mode: 0o600 });

  // Sign all Shield artifacts (policy.yaml, scan.json, llm-cache.json). A
  // policy kept because it changed since it was recorded keeps the signature
  // entry it has.
  if (policyChanged) {
    signArtifactsKeepingPolicyEntry(shieldDir);
  } else {
    signAllArtifacts();
  }

  // Write init event
  writeEvent({
    source: 'shield',
    category: 'shield.init',
    severity: 'info',
    agent: null,
    sessionId: null,
    action: 'shield.init',
    target: targetDir,
    outcome: 'allowed',
    detail: {
      clis: scan.clis.length,
      assistants: scan.assistants.filter((a: DetectedAssistant) => a.detected).length,
      mcpServers: scan.mcpServers.length,
      oauthSessions: scan.oauthSessions.filter((s: DetectedOAuthSession) => s.hasActiveSession).length,
      credentialFindings,
      shellHookInstalled,
      secretlessConfigured,
      identityCreated,
      aiToolsConfigured,
    },
    orgId: null,
    managed: false,
    agentId: null,
  });

  steps.push({ name: 'Summary', status: 'done' });

  if (isText) {
    process.stdout.write(bold('Step 11: Summary\n'));
    const doneCount = steps.filter(s => s.status === 'done').length;
    const warnCount = steps.filter(s => s.status === 'warn').length;
    const skippedCount = steps.filter(s => s.status === 'skipped').length;
    process.stdout.write(`  ${green(`${doneCount} steps completed`)}`);
    if (warnCount > 0) process.stdout.write(`, ${yellow(`${warnCount} warnings`)}`);
    if (skippedCount > 0) process.stdout.write(`, ${dim(`${skippedCount} skipped`)}`);
    process.stdout.write('\n');
    process.stdout.write(`  Policy: ${policyPath}\n`);
    process.stdout.write(`  Events: ${join(shieldDir, 'events.jsonl')}\n`);
    process.stdout.write('\n');
    process.stdout.write(cyan('  Shield is now in adaptive mode. It will learn your agent behavior\n'));
    process.stdout.write(cyan('  and suggest a policy once patterns stabilize.\n'));
    process.stdout.write('\n');
    process.stdout.write(dim('  View status:  opena2a shield status\n'));
    process.stdout.write(dim('  View events:  opena2a shield log\n'));
    process.stdout.write(dim('  Run check:    opena2a shield selfcheck\n'));
    process.stdout.write('\n');
  }

  const result: InitResult = {
    scan,
    policy,
    shellHookInstalled,
    policyPath,
    secretlessConfigured,
    identityCreated,
    aiToolsConfigured,
    configSigning: configSigningResult,
    arpInit: arpInitResult,
    credentialFilesScanned,
    credentialFindings,
    steps,
  };

  if (format === 'json' || ci) {
    process.stdout.write(JSON.stringify(result, null, 2) + '\n');
  }

  const hasFailure = credentialFindings > 0;
  return { exitCode: hasFailure ? 1 : 0, result };
}

/**
 * True when `filePath` is a file shield init writes into the project and its
 * content is still what init wrote: the ARP config from step 8, a CLAUDE.md
 * holding only the Secretless (step 3) and Shield (step 9) sections, or a
 * `.claude/settings.json` holding only the hooks and permissions Secretless
 * (step 3) writes. A file the user has edited is theirs and is counted.
 */
export function isShieldInitOutput(targetDir: string, filePath: string, content: string): boolean {
  const rel = relative(targetDir, filePath);
  if (rel === 'arp.yaml') return isGeneratedInitConfig(content);
  if (rel === 'CLAUDE.md') return holdsOnlyManagedSections(content);
  if (rel === join('.claude', 'settings.json')) return holdsOnlySecretlessSettings(content);
  return false;
}

/**
 * True for Claude Code settings that hold what Secretless writes and nothing
 * else: a `hooks` section that names Secretless, with or without
 * `permissions`. Settings with any other key (an MCP server, say) are the
 * user's.
 */
function holdsOnlySecretlessSettings(content: string): boolean {
  let parsed: unknown;
  try {
    parsed = JSON.parse(content);
  } catch {
    return false;
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) return false;
  const settings = parsed as Record<string, unknown>;
  if (!Object.keys(settings).every(key => key === 'hooks' || key === 'permissions')) return false;
  return JSON.stringify(settings['hooks'] ?? null).includes('secretless');
}

/** The policy init kept at `policyPath`, or null when the file cannot be read as a JSON object. */
function readKeptPolicy(policyPath: string): ShieldPolicy | null {
  try {
    const parsed: unknown = JSON.parse(readFileSync(policyPath, 'utf-8'));
    return typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)
      ? parsed as ShieldPolicy
      : null;
  } catch {
    return null;
  }
}

/**
 * Sign the artifacts signAllArtifacts signs other than policy.yaml (scan.json
 * and llm-cache.json, where they exist), and carry the policy.yaml entry
 * signatures.json holds over as it is, or leave it absent when there is none.
 * Signing the policy here would record a change nobody was shown.
 */
function signArtifactsKeepingPolicyEntry(shieldDir: string): void {
  const kept = loadSignatures()?.signatures.find((s) => s.filePath === SHIELD_POLICY_FILE);
  const signatures = kept ? [kept] : [];
  for (const file of [SHIELD_SCAN_FILE, SHIELD_LLM_CACHE_FILE]) {
    const fullPath = join(shieldDir, file);
    if (existsSync(fullPath)) signatures.push(signArtifact(fullPath));
  }
  saveSignatures({ version: 1, signatures, updatedAt: new Date().toISOString() });
}
