import * as fs from 'node:fs';
import * as path from 'node:path';
import * as os from 'node:os';
import * as crypto from 'node:crypto';
import { bold, dim, green, yellow, red, cyan, gray } from '../util/colors.js';
import { getVersion } from '../util/version.js';
import { registryNameFor } from '../util/mcp-registry-name.js';
import {
  TRUST_NOT_IN_REGISTRY,
  describeTrustAnswer,
  loadTrustWords,
  paintTrust,
  trustAdviceLine,
  trustNextStep,
  type TrustAnswerView,
} from '../util/trust-answer.js';
import {
  findMcpIdentityFile,
  legacyMcpIdentityPath,
  mcpIdentityStoreDir,
  mcpIdentityStorePath,
} from '../util/mcp-identity-store.js';

// No local default: the registry host is resolved once, centrally, so this
// command cannot drift onto a different answer than `trust` / `claim` / `config
// show` — which is how the CLI came to advertise two conflicting registries.

interface McpCommandOptions {
  subcommand: string;
  server?: string;
  targetDir: string;
  ci?: boolean;
  format?: string;
  verbose?: boolean;
}

interface McpServerEntry {
  name: string;
  transport: 'stdio' | 'sse';
  command?: string;
  args?: string[];
  url?: string;
  env?: Record<string, string>;
  capabilities?: string[];
  pinnedVersion: boolean;
  sourceFile: string;
  sourceLabel: string;
}

interface McpIdentity {
  serverName: string;
  publicKey: string;
  privateKey: string;
  configHash: string;
  signature: string;
  createdAt: string;
}

/**
 * MCP server identity audit, sign, and verify.
 */
export async function mcpCommand(options: McpCommandOptions): Promise<number> {
  switch (options.subcommand) {
    case 'audit':
      return handleAudit(options);
    case 'sign':
      return handleSign(options);
    case 'verify':
      return handleVerify(options);
    default:
      process.stderr.write(`Unknown mcp subcommand: ${options.subcommand}\n`);
      process.stderr.write('\nUsage: opena2a mcp <audit|sign|verify>\n\n');
      process.stderr.write('  audit               Audit MCP server configurations\n');
      process.stderr.write('  sign <server>       Sign an MCP server with AIM identity\n');
      process.stderr.write('  verify <server>     Verify server signature and trust score\n');
      return 1;
  }
}

// ── Config discovery ──────────────────────────────────────────────────

interface ConfigSource {
  filePath: string;
  label: string;
}

function getConfigSources(targetDir: string): ConfigSource[] {
  const home = os.homedir();
  return [
    { filePath: path.join(home, '.claude', 'mcp_servers.json'), label: 'Claude Code' },
    { filePath: path.join(home, '.cursor', 'mcp.json'), label: 'Cursor' },
    { filePath: path.join(home, '.config', 'windsurf', 'mcp.json'), label: 'Windsurf' },
    { filePath: path.join(targetDir, 'mcp.json'), label: 'project-local' },
    { filePath: path.join(targetDir, '.mcp.json'), label: 'project-local' },
    { filePath: path.join(targetDir, '.mcp', 'config.json'), label: 'project-local (.mcp/)' },
  ];
}

function parseConfigFile(filePath: string, label: string): McpServerEntry[] {
  try {
    const raw = fs.readFileSync(filePath, 'utf-8');
    const parsed = JSON.parse(raw);
    const servers: Record<string, any> = parsed.mcpServers ?? parsed;
    if (typeof servers !== 'object' || servers === null) return [];

    const entries: McpServerEntry[] = [];
    for (const [name, config] of Object.entries(servers)) {
      if (typeof config !== 'object' || config === null) continue;

      const hasUrl = typeof config.url === 'string';
      const hasCommand = typeof config.command === 'string';
      if (!hasUrl && !hasCommand) continue;

      const transport: 'stdio' | 'sse' = hasUrl ? 'sse' : 'stdio';
      const args = Array.isArray(config.args) ? config.args.map(String) : undefined;
      const capabilities = extractCapabilities(config);
      const pinnedVersion = detectPinnedVersion(config.command, args);

      entries.push({
        name,
        transport,
        command: config.command,
        args,
        url: config.url,
        env: config.env,
        capabilities,
        pinnedVersion,
        sourceFile: filePath,
        sourceLabel: label,
      });
    }
    return entries;
  } catch {
    return [];
  }
}

function extractCapabilities(config: any): string[] {
  const caps: string[] = [];
  if (config.tools) caps.push('tools');
  if (config.resources) caps.push('resources');
  if (config.prompts) caps.push('prompts');
  return caps;
}

function detectPinnedVersion(command?: string, args?: string[]): boolean {
  if (!args) return false;
  // Look for version specifiers like @1.2.3 in package names
  for (const arg of args) {
    if (arg.match(/@\d+\.\d+/)) return true;
  }
  return false;
}

/** Where `mcp sign` writes identities: the per-project user store, outside the project tree. */
function getIdentityDir(targetDir: string): string {
  return mcpIdentityStoreDir(targetDir);
}

/**
 * Write a file that holds a private key: created at mode 600 by the open that
 * creates it, then renamed into place, so no reader ever sees it at a wider mode
 * and a re-sign does not inherit the mode of the file it replaces.
 */
function writePrivateFile(filePath: string, content: string): void {
  const tmpPath = `${filePath}.tmp.${process.pid}`;
  fs.rmSync(tmpPath, { force: true });
  fs.writeFileSync(tmpPath, content, { encoding: 'utf-8', mode: 0o600, flag: 'wx' });
  fs.renameSync(tmpPath, filePath);
}

function getIdentityPath(targetDir: string, serverName: string): string {
  return mcpIdentityStorePath(targetDir, serverName);
}

/** The identity to read for a server: the store's, else one an older release left in the project tree. */
function findIdentityPath(targetDir: string, serverName: string): string | null {
  return findMcpIdentityFile(targetDir, serverName);
}

function computeConfigHash(entry: McpServerEntry): string {
  const data = entry.transport === 'stdio'
    ? JSON.stringify({ command: entry.command, args: entry.args })
    : JSON.stringify({ url: entry.url });
  return crypto.createHash('sha256').update(data).digest('hex');
}

// ── Registry trust score ──────────────────────────────────────────────

/**
 * scored: the registry holds a record and a score. notScanned: it holds a
 * record that was never scanned (verdict "listed"), whose score of 0 measures
 * nothing. notInRegistry: it answered and holds no record. noPackage: the
 * server is not started from an npm package, so there is no name to look up.
 * failed: the lookup did not get an answer. skipped: --ci, which sends no
 * lookup.
 */
type TrustLookup = 'scored' | 'notScanned' | 'notInRegistry' | 'noPackage' | 'failed' | 'skipped';

interface TrustResult {
  registryName: string | null;
  trustLookup: TrustLookup;
  trustScore: number | null;
  /**
   * The answer's level in words. Present where the registry holds a record
   * with a score, one it never scanned, or one it blocks or warns about.
   */
  answer?: TrustAnswerView;
}

interface TrustClient {
  checkTrust(name: string, type?: string): Promise<{ found: boolean; trustScore: number; trustLevel?: number; verdict: string }>;
}

/** One registry client per command run, created by the first lookup and shared by the rest. */
function trustClientOnce(): () => Promise<TrustClient> {
  let client: Promise<TrustClient> | undefined;
  return () => (client ??= (async () => {
    const { RegistryClient } = await import('@opena2a/registry-client');
    const { getRegistryUrl } = await import('../util/report-submission.js');
    return new RegistryClient({
      baseUrl: await getRegistryUrl(),
      userAgent: `opena2a-cli/${getVersion()}`,
      timeoutMs: 5000,
    });
  })());
}

/**
 * Look the server up under the package it runs, never under its config key:
 * the key is a label the user chose and names nothing in the registry.
 * A null client means no lookup is sent (--ci).
 */
async function lookupTrust(
  server: McpServerEntry | null,
  getClient: (() => Promise<TrustClient>) | null,
): Promise<TrustResult> {
  const registryName = server ? registryNameFor(server) : null;
  if (!registryName) return { registryName: null, trustLookup: 'noPackage', trustScore: null };
  if (!getClient) return { registryName, trustLookup: 'skipped', trustScore: null };
  try {
    const client = await getClient();
    const data = await client.checkTrust(registryName, 'mcp_server');
    if (!data.found) return { registryName, trustLookup: 'notInRegistry', trustScore: null };
    const answer = describeTrustAnswer(await loadTrustWords(), data);
    if (data.verdict === 'listed' || !answer.scanned) return { registryName, trustLookup: 'notScanned', trustScore: null, answer };
    // trustScore is 0-1 from the registry, convert to 0-100
    if (typeof data.trustScore !== 'number') {
      // A Blocked or Warning answer is shown even when it carries no score.
      return { registryName, trustLookup: 'failed', trustScore: null, ...(answer.needsAction ? { answer } : {}) };
    }
    return { registryName, trustLookup: 'scored', trustScore: Math.round(data.trustScore * 100), answer };
  } catch (err) {
    // A 404 is an answer: the registry holds no record of the package.
    const notFound = (err as { code?: unknown } | null)?.code === 'not_found';
    return { registryName, trustLookup: notFound ? 'notInRegistry' : 'failed', trustScore: null };
  }
}

/**
 * A registry answer as the level's name beside its number, with the score
 * where one was measured: "Scanned (level 3 of 4), trust score 79 / 100".
 * Null where the lookup produced no answer to put in words.
 */
function trustAnswerText(result: TrustResult | undefined): string | null {
  const answer = result?.answer;
  if (!result || !answer) return null;
  if (!answer.scanned || result.trustScore === null) return answer.label;
  const score = `trust score ${result.trustScore} / 100`;
  return answer.level === null ? `${score}, ${answer.label}` : `${answer.label}, ${score}`;
}

/** The line under a Blocked or Warning row: what it means and the one command to run next. */
function trustAdvice(result: TrustResult | undefined): string | null {
  return result?.answer ? trustAdviceLine(result.answer, result.registryName) : null;
}

/** The fields a JSON document adds for the answer's level; all null where there is no answer. */
function trustAnswerJson(result: TrustResult | undefined): {
  trustLevel: number | null;
  trustLevelName: string | null;
  trustNextStep: string | null;
} {
  const answer = result?.answer;
  return {
    trustLevel: answer?.level ?? null,
    trustLevelName: answer?.levelName ?? null,
    trustNextStep: answer?.needsAction && result?.registryName ? trustNextStep(result.registryName) : null,
  };
}

function trustLabel(result: TrustResult | undefined): string {
  const text = trustAnswerText(result);
  if (text !== null && result?.answer) return paintTrust(result.answer.tone, text);
  switch (result?.trustLookup) {
    case 'notScanned': return dim('listed, not scanned');
    case 'notInRegistry': return dim(TRUST_NOT_IN_REGISTRY);
    case 'noPackage': return dim('no package to look up');
    case 'skipped': return dim('not looked up (--ci)');
    default: return yellow('lookup failed');
  }
}

// ── Subcommand: audit ─────────────────────────────────────────────────

async function handleAudit(options: McpCommandOptions): Promise<number> {
  const sources = getConfigSources(options.targetDir);
  const isJson = options.format === 'json';

  // Collect all servers grouped by source
  const grouped: { source: ConfigSource; servers: McpServerEntry[] }[] = [];
  for (const source of sources) {
    const servers = parseConfigFile(source.filePath, source.label);
    if (servers.length > 0) {
      grouped.push({ source, servers });
    }
  }

  const allServers = grouped.flatMap(g => g.servers);

  // Check identity status for each server
  const identityStatus: Map<string, { signed: boolean; verified: boolean; idPath: string | null }> = new Map();
  for (const server of allServers) {
    const idPath = findIdentityPath(options.targetDir, server.name);
    const signed = idPath !== null;
    let verified = false;
    if (idPath) {
      try {
        const identity: McpIdentity = JSON.parse(fs.readFileSync(idPath, 'utf-8'));
        const currentHash = computeConfigHash(server);
        verified = identity.configHash === currentHash;
      } catch {
        verified = false;
      }
    }
    identityStatus.set(server.name, { signed, verified, idPath });
  }

  // Look up trust scores (best-effort, parallel); --ci sends no lookup
  const trustResults: Map<McpServerEntry, TrustResult> = new Map();
  const getClient = options.ci ? null : trustClientOnce();
  await Promise.all(allServers.map(async (s) => {
    trustResults.set(s, await lookupTrust(s, getClient));
  }));

  // Count summary
  const total = allServers.length;
  const signedCount = [...identityStatus.values()].filter(s => s.signed).length;
  const verifiedCount = [...identityStatus.values()].filter(s => s.verified).length;
  const lookups = [...trustResults.values()].map(r => r.trustLookup);
  const trustCount = lookups.filter(l => l === 'scored').length;
  const notScannedCount = lookups.filter(l => l === 'notScanned').length;
  const noPackageCount = lookups.filter(l => l === 'noPackage').length;
  const failedCount = lookups.filter(l => l === 'failed').length;
  const lookedUpCount = options.ci ? 0 : total - noPackageCount;

  if (isJson) {
    const result = {
      servers: allServers.map(s => ({
        name: s.name,
        transport: s.transport,
        command: s.transport === 'stdio' ? [s.command, ...(s.args ?? [])].join(' ') : undefined,
        url: s.url,
        sourceFile: s.sourceFile,
        sourceLabel: s.sourceLabel,
        pinnedVersion: s.pinnedVersion,
        capabilities: s.capabilities,
        signed: identityStatus.get(s.name)?.signed ?? false,
        verified: identityStatus.get(s.name)?.verified ?? false,
        registryName: trustResults.get(s)?.registryName ?? null,
        trustLookup: trustResults.get(s)?.trustLookup ?? 'failed',
        trustScore: trustResults.get(s)?.trustScore ?? null,
        ...trustAnswerJson(trustResults.get(s)),
      })),
      summary: {
        total,
        signed: signedCount,
        verified: verifiedCount,
        trustScores: trustCount,
        lookedUp: lookedUpCount,
        notScanned: notScannedCount,
        lookupsFailed: failedCount,
        noPackage: noPackageCount,
      },
    };
    process.stdout.write(JSON.stringify(result, null, 2) + '\n');
    return 0;
  }

  // Text output
  if (total === 0) {
    process.stdout.write(bold('MCP Server Audit') + '\n');
    process.stdout.write(gray('='.repeat(50)) + '\n\n');
    process.stdout.write(dim('No MCP server configurations found.') + '\n');
    process.stdout.write(dim('Checked locations:') + '\n');
    for (const source of sources) {
      process.stdout.write(dim(`  ${source.filePath}`) + '\n');
    }
    process.stdout.write('\n');
    process.stdout.write(bold('Next Steps') + '\n');
    process.stdout.write(`  ${cyan('Add MCP servers:')}    Register servers in ${dim('~/.cursor/mcp.json')}\n`);
    process.stdout.write(`                      or ${dim('~/.claude/mcp.json')}\n`);
    process.stdout.write(`  ${cyan('Full command list:')}  opena2a --help\n`);
    return 0;
  }

  process.stdout.write(bold('MCP Server Audit') + '\n');
  process.stdout.write(gray('='.repeat(50)) + '\n\n');

  for (const group of grouped) {
    const shortPath = group.source.filePath.replace(os.homedir(), '~');
    process.stdout.write(bold(`Source: ${shortPath}`) + dim(` (${group.source.label})`) + '\n');

    for (const server of group.servers) {
      const status = identityStatus.get(server.name);
      const signLabel = status?.signed ? green('signed') : yellow('not signed');

      const commandStr = server.transport === 'stdio'
        ? [server.command, ...(server.args ?? [])].filter(a => a !== '-y').join(' ')
        : server.url ?? '';

      const nameCol = server.name.padEnd(20);
      const transportCol = server.transport.padEnd(8);

      process.stdout.write(`  ${nameCol} ${dim(transportCol)} ${dim(commandStr.substring(0, 45).padEnd(45))}  ${signLabel}  ${trustLabel(trustResults.get(server))}\n`);
      const advice = trustAdvice(trustResults.get(server));
      if (advice !== null) {
        process.stdout.write(`                     ${paintTrust(trustResults.get(server)!.answer!.tone, advice)}\n`);
      }

      if (options.verbose) {
        if (server.pinnedVersion) {
          process.stdout.write(dim(`                     version pinned`) + '\n');
        }
        if (server.capabilities && server.capabilities.length > 0) {
          process.stdout.write(dim(`                     capabilities: ${server.capabilities.join(', ')}`) + '\n');
        }
        if (server.env) {
          const envKeys = Object.keys(server.env);
          process.stdout.write(dim(`                     env vars: ${envKeys.join(', ')}`) + '\n');
        }
        if (status?.idPath) {
          process.stdout.write(dim(`                     identity: ${status.idPath.replace(os.homedir(), '~')}`) + '\n');
        }
        const fullCmd = server.transport === 'stdio'
          ? [server.command, ...(server.args ?? [])].join(' ')
          : server.url ?? '';
        if (fullCmd.length > 45) {
          process.stdout.write(dim(`                     full command: ${fullCmd}`) + '\n');
        }
      }
    }
    process.stdout.write('\n');
  }

  process.stdout.write(bold('Summary') + '\n');
  process.stdout.write(`  Servers found:     ${total}\n`);
  process.stdout.write(`  Signed:            ${signedCount} / ${total}\n`);
  process.stdout.write(`  Verified:          ${verifiedCount} / ${total}\n`);
  // Only servers started from an npm package can be looked up, so the count
  // is out of those, and the rest are named rather than counted as misses.
  const noPackageNote = noPackageCount > 0
    ? `; ${noPackageCount} ${noPackageCount === 1 ? 'server has' : 'servers have'} no package name`
    : '';
  const notScannedNote = notScannedCount > 0 ? `; ${notScannedCount} listed, not scanned` : '';
  const failedNote = failedCount > 0
    ? `; ${failedCount} ${failedCount === 1 ? 'lookup' : 'lookups'} failed`
    : '';
  const trustLine = options.ci
    ? `not looked up (--ci)${noPackageNote}`
    : `${trustCount} / ${lookedUpCount} looked up${notScannedNote}${failedNote}${noPackageNote}`;
  process.stdout.write(`  Trust scores:      ${trustLine}\n`);
  process.stdout.write('\n');

  // The server name is a shell parameter that refuses when unset: pasted
  // before MCP_SERVER is set, the shell prints the message and runs nothing.
  const serverOperand = '"${MCP_SERVER:?set MCP_SERVER to a server name listed above}"';
  process.stdout.write(bold('Next Steps') + '\n');
  process.stdout.write('  Sign an MCP server with AIM identity:\n');
  process.stdout.write(`    ${cyan(`opena2a mcp sign ${serverOperand}`)}\n`);
  process.stdout.write('  Verify server signature and trust score:\n');
  process.stdout.write(`    ${cyan(`opena2a mcp verify ${serverOperand}`)}\n`);

  return 0;
}

// ── Subcommand: sign ──────────────────────────────────────────────────

async function handleSign(options: McpCommandOptions): Promise<number> {
  const serverName = options.server;
  if (!serverName) {
    process.stderr.write('Missing required argument: <server-name>\n');
    process.stderr.write('Usage: opena2a mcp sign <server-name>\n');
    return 1;
  }

  // Find the server in configs
  const server = findServer(options.targetDir, serverName);
  if (!server) {
    process.stderr.write(`MCP server "${serverName}" not found in any configuration file.\n`);
    process.stderr.write('Run "opena2a mcp audit" to see available servers.\n');
    return 1;
  }

  // Load aim-core
  const aimCore = await loadAimCore();
  if (!aimCore) return 1;

  const isJson = options.format === 'json';

  try {
    // Generate Ed25519 keypair
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    const pubKeyDer = publicKey.export({ type: 'spki', format: 'der' });
    const privKeyDer = privateKey.export({ type: 'pkcs8', format: 'der' });
    const pubKeyHex = pubKeyDer.toString('hex');
    const privKeyHex = privKeyDer.toString('hex');

    // Compute config hash
    const configHash = computeConfigHash(server);

    // Sign the config hash
    const signature = crypto.sign(null, Buffer.from(configHash), privateKey).toString('hex');

    // Compute fingerprint
    const fingerprint = crypto.createHash('sha256').update(pubKeyDer).digest('hex').substring(0, 16);

    // Store identity. The file holds the private key, so it goes to the
    // per-project user store, never the project tree, and is created
    // owner-only by the write that creates it.
    const identityDir = getIdentityDir(options.targetDir);
    fs.mkdirSync(identityDir, { recursive: true, mode: 0o700 });

    const identity: McpIdentity = {
      serverName,
      publicKey: pubKeyHex,
      privateKey: privKeyHex,
      configHash,
      signature,
      createdAt: new Date().toISOString(),
    };

    const idPath = getIdentityPath(options.targetDir, serverName);
    writePrivateFile(idPath, JSON.stringify(identity, null, 2));

    // An older release wrote this server's identity, private key included,
    // into the project tree. It is superseded now; name it so it is removed.
    const legacyPath = legacyMcpIdentityPath(options.targetDir, serverName);
    const legacyInTree = fs.existsSync(legacyPath) ? legacyPath : null;

    if (isJson) {
      process.stdout.write(JSON.stringify({
        status: 'signed',
        serverName,
        fingerprint,
        configHash,
        identityFile: idPath,
        containsPrivateKey: true,
        legacyIdentityFile: legacyInTree,
      }, null, 2) + '\n');
      return 0;
    }

    process.stdout.write(green('MCP server signed successfully') + '\n\n');
    process.stdout.write(`  Server:       ${bold(serverName)}\n`);
    process.stdout.write(`  Transport:    ${server.transport}\n`);
    process.stdout.write(`  Fingerprint:  ${cyan(fingerprint)}\n`);
    process.stdout.write(`  Config hash:  ${dim(configHash.substring(0, 32) + '...')}\n`);
    process.stdout.write(`  Private key:  ${dim(idPath)}\n`);
    process.stdout.write(dim('  This file holds the server\'s private signing key. It is kept in your user store, outside the project tree.') + '\n');
    process.stdout.write('\n');
    if (legacyInTree) {
      process.stdout.write(yellow(`An older identity file is still in the project tree and holds a private key: ${legacyInTree}`) + '\n');
      process.stdout.write(dim('  It is no longer used. Delete it, and remove it from version control if it was committed.') + '\n');
      process.stdout.write('\n');
    }
    process.stdout.write(dim('Tip: To manage signatures automatically across all files, create an agent identity:\n'));
    process.stdout.write(dim('  opena2a identity create --name ' + serverName + '\n'));
    process.stdout.write(dim('  Then: hackmyagent fix-all --with-aim\n'));
    return 0;
  } catch (err) {
    process.stderr.write(`Failed to sign server: ${err instanceof Error ? err.message : String(err)}\n`);
    return 1;
  }
}

// ── Subcommand: verify ────────────────────────────────────────────────

async function handleVerify(options: McpCommandOptions): Promise<number> {
  const serverName = options.server;
  if (!serverName) {
    process.stderr.write('Missing required argument: <server-name>\n');
    process.stderr.write('Usage: opena2a mcp verify <server-name>\n');
    return 1;
  }

  const isJson = options.format === 'json';

  // Check identity file exists
  const idPath = findIdentityPath(options.targetDir, serverName);
  if (!idPath) {
    if (isJson) {
      process.stdout.write(JSON.stringify({
        status: 'not_signed',
        serverName,
        message: 'No identity file found. Run "opena2a mcp sign" first.',
      }, null, 2) + '\n');
      return 1;
    }
    process.stderr.write(`No identity found for MCP server "${serverName}".\n`);
    process.stderr.write(`Run "opena2a mcp sign ${serverName}" to create one.\n`);
    return 1;
  }

  // Load identity
  let identity: McpIdentity;
  try {
    identity = JSON.parse(fs.readFileSync(idPath, 'utf-8'));
  } catch {
    process.stderr.write(`Failed to read identity file: ${idPath}\n`);
    return 1;
  }

  // Find server in configs
  const server = findServer(options.targetDir, serverName);

  // Verify signature
  let signatureValid = false;
  let configMatch = false;

  try {
    const pubKeyObj = crypto.createPublicKey({
      key: Buffer.from(identity.publicKey, 'hex'),
      type: 'spki',
      format: 'der',
    });

    signatureValid = crypto.verify(
      null,
      Buffer.from(identity.configHash),
      pubKeyObj,
      Buffer.from(identity.signature, 'hex'),
    );
  } catch {
    signatureValid = false;
  }

  if (server) {
    const currentHash = computeConfigHash(server);
    configMatch = currentHash === identity.configHash;
  }

  // Look up the trust score of the package the server runs
  const trust = await lookupTrust(server, trustClientOnce());

  // Compute fingerprint
  let fingerprint = '';
  try {
    const pubKeyDer = Buffer.from(identity.publicKey, 'hex');
    fingerprint = crypto.createHash('sha256').update(pubKeyDer).digest('hex').substring(0, 16);
  } catch {
    fingerprint = 'unknown';
  }

  const passed = signatureValid && configMatch;

  if (isJson) {
    process.stdout.write(JSON.stringify({
      status: passed ? 'verified' : 'failed',
      serverName,
      signatureValid,
      configMatch,
      configFound: server !== null,
      fingerprint,
      trustScore: trust.trustScore,
      registryName: trust.registryName,
      trustLookup: trust.trustLookup,
      ...trustAnswerJson(trust),
      createdAt: identity.createdAt,
    }, null, 2) + '\n');
    return passed ? 0 : 1;
  }

  process.stdout.write(bold('MCP Server Verification') + '\n');
  process.stdout.write(gray('='.repeat(50)) + '\n\n');

  process.stdout.write(`  Server:          ${bold(serverName)}\n`);
  process.stdout.write(`  Fingerprint:     ${cyan(fingerprint)}\n`);
  process.stdout.write(`  Created:         ${dim(identity.createdAt)}\n\n`);

  process.stdout.write(`  Signature:       ${signatureValid ? green('valid') : red('invalid')}\n`);
  process.stdout.write(`  Config match:    ${configMatch ? green('current config matches signed config') : (server ? red('config has changed since signing') : yellow('server not found in current configs'))}\n`);

  const lookedUpAs = trust.registryName ? dim(` (${trust.registryName})`) : '';
  process.stdout.write(`  Trust:           ${trustLabel(trust)}${lookedUpAs}\n`);
  const advice = trustAdvice(trust);
  if (advice !== null && trust.answer) {
    process.stdout.write(`                   ${paintTrust(trust.answer.tone, advice)}\n`);
  }

  process.stdout.write('\n');

  if (passed) {
    process.stdout.write(green('PASS') + ' -- server identity verified\n');
  } else {
    process.stdout.write(red('FAIL') + ' -- verification failed\n');
    if (!signatureValid) {
      process.stdout.write(dim('  The cryptographic signature could not be verified.') + '\n');
    }
    if (!configMatch && server) {
      process.stdout.write(dim('  The server configuration has changed since it was signed.') + '\n');
      process.stdout.write(dim('  Run "opena2a mcp sign ' + serverName + '" to re-sign.') + '\n');
    }
    if (!server) {
      process.stdout.write(dim('  The server was not found in any configuration file.') + '\n');
    }
  }

  return passed ? 0 : 1;
}

// ── Helpers ───────────────────────────────────────────────────────────

function findServer(targetDir: string, serverName: string): McpServerEntry | null {
  const sources = getConfigSources(targetDir);
  for (const source of sources) {
    const servers = parseConfigFile(source.filePath, source.label);
    const found = servers.find(s => s.name === serverName);
    if (found) return found;
  }
  return null;
}

async function loadAimCore(): Promise<any | null> {
  try {
    return await import('@opena2a/aim-core');
  } catch {
    process.stderr.write('aim-core is not available.\n');
    process.stderr.write('Install: npm install @opena2a/aim-core\n');
    return null;
  }
}

// ── Exports for testing ───────────────────────────────────────────────

export const _internals = {
  parseConfigFile,
  getConfigSources,
  computeConfigHash,
  findServer,
  getIdentityPath,
  getIdentityDir,
  findIdentityPath,
  extractCapabilities,
  detectPinnedVersion,
  lookupTrust,
  registryNameFor,
};
