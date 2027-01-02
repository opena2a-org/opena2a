import * as path from 'path';
import * as fs from 'fs';
import { bold, dim, green, yellow, red, gray, cyan } from '../util/colors.js';
import { resolveServerUrl } from '../util/server-url.js';
import {
  AimClient,
  AimServerError,
  loadServerConfig,
  saveServerConfig,
  removeServerConfig,
  type AimCredential,
  type ServerConfig,
} from '../util/aim-client.js';
import {
  authFor,
  loginServerUrl,
  storedServerUrl,
  refreshExpiredLogin,
  envApiKey,
  AIM_API_KEY_ENV,
  UnusableEnvApiKeyError,
} from '../util/identity-auth-lookup.js';
import { describeProxyRoute } from '../util/env-proxy.js';
import { displayAimCoreDir } from '../util/aim-core-dir.js';
import { printable } from '../util/printable.js';
import { parsePolicyFile, policyFileFormat, PolicyFileError, type Policy } from '../identity/policy-file.js';
import {
  AGENT_TYPES,
  isAgentType,
  readStoredIdentity,
  type AgentType,
} from '../identity/agent-type.js';

/** The file of the aim-core data directory that holds the identity and its key pair. */
const IDENTITY_FILE = 'identity.json';

/**
 * Commands and flags this file prints for the reader to run next. Every
 * operand the reader supplies is a shell parameter that refuses when unset:
 * pasted before it is set, the shell prints the message and runs nothing.
 */
const SERVER_URL_OPERAND = '"${AIM_SERVER_URL:?set AIM_SERVER_URL to the URL of your AIM server}"';
const API_KEY_OPERAND = '"${AIM_API_KEY:?set AIM_API_KEY to your API key for that AIM server}"';
export const IDENTITY_NEXT_STEPS = {
  connect: `opena2a identity connect ${SERVER_URL_OPERAND} --api-key ${API_KEY_OPERAND}`,
  connectLocal: `opena2a identity connect localhost:8080 --api-key ${API_KEY_OPERAND}`,
  serverFlag: `--server ${SERVER_URL_OPERAND}`,
  apiKeyFlag: `--api-key ${API_KEY_OPERAND}`,
  logEvent: 'opena2a identity log'
    + ' --action "${AUDIT_ACTION:?set AUDIT_ACTION to the action to record, for example db:read}"'
    + ' --target "${AUDIT_TARGET:?set AUDIT_TARGET to what it acted on, for example customers}"',
  createAgent: 'opena2a identity create --name "${AGENT_NAME:?set AGENT_NAME to a name for the new agent}" --server cloud',
} as const;

interface IdentityOptions {
  subcommand: string;
  name?: string;
  /** Agent type to record (create): one of AGENT_TYPES. */
  type?: string;
  /** Lowest passing trust score, 0 to 1, as typed (check-trust). */
  minScore?: string;
  limit?: number;
  dir?: string;
  ci?: boolean;
  format?: string;
  verbose?: boolean;
  capability?: string;
  plugin?: string;
  action?: string;
  target?: string;
  result?: string;
  file?: string;
  data?: string;
  signature?: string;
  publicKey?: string;
  tools?: string;
  all?: boolean;
  autoSync?: boolean;
  server?: string;
  apiKey?: string;
  /**
   * The server --api-key was typed with: the --server value, kept when the
   * subcommand does not take --server, so the key goes to no other server.
   */
  apiKeyServer?: string;
  json?: boolean;
  /** Positional args passed from Commander (e.g. connect <url>) */
  args?: string[];
}

const USAGE = [
  '',
  'Usage: opena2a identity <subcommand>',
  '',
  'Identity & Keys',
  '  list                           Show local agent identity',
  '  create <name>                  Create a new agent identity (alias: init)',
  '  sign --data <data>             Sign a string with agent private key',
  '  sign --file <path>             Sign a file with agent private key',
  '  verify --data <data> --signature <sig> --public-key <key>',
  '                                 Verify a signature against a public key',
  '',
  'Trust & Audit',
  '  trust                          Show trust score with factor breakdown',
  '  check-trust --min-score <n>    Exit 1 when the trust score is below <n>',
  '  audit [--limit <n>]            Show recent audit events',
  '  log --action <action>          Log an audit event manually',
  '',
  'Policy',
  '  policy                         Show current capability policy',
  '  policy --file <path>           Load a YAML or JSON capability policy',
  '  policy --server <url>          List server security policies',
  '  check <capability>             Check if a capability is allowed',
  '',
  'Cross-Tool Integration',
  '  integrate [--tools <list>]     Wire tools to identity (audit + trust)',
  '  integrate --all                Enable all detected tools',
  '  detach                         Remove cross-tool wiring',
  '  sync                           Sync events from enabled tools',
  '',
  'Server Integration',
  '  connect <url> --api-key <key>  Connect local identity to an AIM server',
  '  disconnect                     Remove server association (keep local identity)',
  '',
  'Tags',
  '  tag list                       List all tags in organization',
  '  tag add <name>                 Create a tag and add to current agent',
  '  tag remove <name>              Remove a tag from current agent',
  '',
  'MCPs',
  '  mcp list                       List agent MCP server connections',
  '  mcp add <id>                   Add an MCP server to agent',
  '  mcp remove <id>                Remove an MCP server from agent',
  '  mcp attach                     Auto-discover and attach all MCP servers',
  '',
  'Lifecycle',
  '  suspend                        Ask the AIM server to suspend the agent',
  '  reactivate                     Reactivate a suspended or revoked agent',
  '  revoke                         Revoke agent on server',
  '',
  'Activity',
  '  activity [--limit <n>]         View recent agent activity events',
  '',
  'Server Flags (for create, list, trust, policy):',
  '  --server <url>                 AIM server URL (e.g. localhost:8080, cloud)',
  '  --api-key <key>                AIM API key for that server',
  '',
  'tag, mcp, activity, suspend, reactivate and revoke act on the agent',
  'connected to the AIM server. Log in first with opena2a login.',
  '',
  'With OPENA2A_INTERNAL_API_KEY set, each request a command above sends to the',
  'AIM server it acts on carries that key in the X-API-Key header, beside the',
  'login. The request that renews an expired login does not carry it.',
  'create and connect register the agent with the --api-key key when you type one.',
  '',
].join('\n');

export async function identity(options: IdentityOptions): Promise<number> {
  try {
    return await runIdentity(options);
  } catch (err) {
    // OPENA2A_INTERNAL_API_KEY is read before the first request to an AIM
    // server: before the renewal of an expired login, which any subcommand
    // sends first, and before a subcommand's own requests. A value that
    // cannot be a header is refused there: nothing is sent, and the message
    // names the variable only.
    if (!(err instanceof UnusableEnvApiKeyError)) throw err;
    process.stderr.write(`${err.message}\n`);
    return 1;
  }
}

async function runIdentity(options: IdentityOptions): Promise<number> {
  // Normalize --json flag to format
  if (options.json) {
    options.format = 'json';
  }

  // Auto-refresh expired OAuth tokens before dispatching subcommands. The
  // refresh never carries the key in OPENA2A_INTERNAL_API_KEY.
  await refreshExpiredLogin();

  // Resolve --server URL when provided
  if (options.server) {
    options.server = resolveServerUrl(options.server);
    options.apiKeyServer = options.server;

    const serverCommands = ['init', 'create', 'list', 'show', 'trust', 'tag', 'mcp', 'activity', 'policy', 'suspend', 'reactivate', 'revoke'];
    if (!serverCommands.includes(options.subcommand)) {
      options.server = undefined;
      // audit still reads the stored connection's server; say which one.
      const connected = options.subcommand === 'audit' ? auditServer(options) : undefined;
      const instead = connected
        ? `Reading the audit log from the connected AIM server ${connected.client.serverUrl} instead.`
        : 'Operating in local mode.';
      process.stderr.write(yellow(`Warning: --server is not supported for "identity ${options.subcommand}". ${instead}`) + '\n\n');
    }
  }

  const sub = options.subcommand;
  // No subcommand: print the usage, as guard, runtime and shield do.
  if (!sub) {
    process.stderr.write(USAGE + '\n');
    return 1;
  }
  switch (sub) {
    case 'list':
    case 'show':
      return handleList(options);
    case 'init':
    case 'create':
      return handleCreate(options);
    case 'trust':
      return handleTrust(options);
    case 'check-trust':
      return handleCheckTrust(options);
    case 'audit':
      return handleAudit(options);
    case 'log':
      return handleLog(options);
    case 'policy':
      return handlePolicy(options);
    case 'check':
      return handleCheck(options);
    case 'sign':
      return handleSign(options);
    case 'verify':
      return handleVerify(options);
    case 'integrate':
    case 'attach':  // backwards-compatible alias
      return handleAttach(options);
    case 'detach':
      return handleDetach(options);
    case 'sync':
      return handleSync(options);
    case 'connect':
      return handleConnect(options);
    case 'disconnect':
      return handleDisconnect(options);
    case 'tag':
      return handleTag(options);
    case 'mcp':
      return handleMcp(options);
    case 'activity':
      return handleActivity(options);
    case 'suspend':
      return handleSuspend(options);
    case 'reactivate':
      return handleReactivate(options);
    case 'revoke':
      return handleRevoke(options);
    default:
      process.stderr.write(`Unknown identity subcommand: ${sub}\n`);
      process.stderr.write(USAGE + '\n');
      return 1;
  }
}

async function loadAimCore(): Promise<typeof import('@opena2a/aim-core') | null> {
  try {
    return await import('@opena2a/aim-core');
  } catch {
    process.stderr.write('aim-core is not available.\n');
    process.stderr.write('Install: npm install @opena2a/aim-core\n');
    return null;
  }
}

// ---------------------------------------------------------------------------
// Server helpers
// ---------------------------------------------------------------------------

/**
 * The AIM server a command sends to: the one --server names, else the stored
 * one (the agent connection's, else the login's).
 */
function targetServerUrl(options: IdentityOptions): string | undefined {
  return options.server ? resolveServerUrl(options.server) : storedServerUrl();
}

/**
 * Build an AimClient for the server a command sends to, signed in with what
 * is stored for that server. With OPENA2A_INTERNAL_API_KEY set, every request
 * of the client also carries that key in X-API-Key. Returns null if no server
 * is specified and none is stored.
 */
function getServerClient(options: IdentityOptions): AimClient | null {
  const serverUrl = targetServerUrl(options);
  if (!serverUrl) return null;
  const { apiKey, token, envKey } = authFor(serverUrl, options);
  return new AimClient(serverUrl, apiKey ? { apiKey, requestKey: envKey } : { accessToken: token, requestKey: envKey });
}

/**
 * The client a tag, mcp, activity, suspend, reactivate or revoke command
 * sends with: signed in with the token stored for the server the command acts
 * on, and the agent connected to that server. With OPENA2A_INTERNAL_API_KEY
 * set, every request also carries that key in X-API-Key, beside the token
 * when one is stored. No client when there is neither a token nor that key.
 */
function signedInToServer(options: IdentityOptions): { serverUrl?: string; client?: AimClient; agentId?: string } {
  const serverUrl = targetServerUrl(options);
  if (!serverUrl) return {};
  const { token, agentId, envKey } = authFor(serverUrl, options);
  const client = token || envKey ? new AimClient(serverUrl, { accessToken: token, requestKey: envKey }) : undefined;
  return { serverUrl, client, agentId };
}

/**
 * The server identity audit reads its log from: the stored one, when an agent
 * is connected to it and a sign-in is stored for it. Without one, audit shows
 * the local log only.
 */
function auditServer(options: IdentityOptions): { client: AimClient; agentId: string; credential: AimCredential } | undefined {
  const client = getServerClient(options);
  if (!client) return undefined;
  const { token, apiKey, agentId, envKey } = authFor(client.serverUrl, options);
  // The key in the environment comes before a stored or typed one.
  const key = envKey ?? apiKey;
  const credential = token ?? (key ? { apiKey: key } : undefined);
  return agentId && credential ? { client, agentId, credential } : undefined;
}

function writeNotLoggedIn(serverUrl: string | undefined): void {
  if (serverUrl) {
    process.stderr.write(`Not logged in to ${serverUrl}. Run: opena2a login --server ${serverUrl}\n`);
  } else {
    process.stderr.write('Not authenticated. Run: opena2a login\n');
  }
}

/**
 * Check server health. Returns true if reachable, false otherwise.
 * On failure, writes a clear error message.
 */
async function checkServerHealth(client: AimClient, serverUrl: string): Promise<boolean> {
  try {
    await client.health();
    return true;
  } catch (err) {
    if (err instanceof AimServerError && err.proxyRoute) {
      // The request failed to connect while a proxy applied: name the proxy
      // and the variable it came from, as `opena2a login` does.
      process.stderr.write(`Cannot connect to AIM server at ${serverUrl}.\n`);
      process.stderr.write(`  ${describeProxyRoute(err.proxyRoute, serverUrl)}\n`);
      if (err.serverMessage) process.stderr.write(`  Detail: ${err.serverMessage}\n`);
    } else if (err instanceof AimServerError && err.serverMessage) {
      process.stderr.write(`Cannot connect to AIM server at ${serverUrl}. Verify the server is running.\n`);
      process.stderr.write(`  Detail: ${err.serverMessage}\n`);
    } else {
      process.stderr.write(`Cannot connect to AIM server at ${serverUrl}. Verify the server is running.\n`);
    }
    return false;
  }
}

/**
 * Format server error for display.
 */
function formatServerError(err: unknown): string {
  if (err instanceof AimServerError) {
    if (err.statusCode === 401) {
      // With OPENA2A_INTERNAL_API_KEY set, the refused request carried its key: name it first.
      const check = envApiKey() ? `the key in ${AIM_API_KEY_ENV}, or your --api-key` : 'your --api-key';
      return `Authentication failed. Check ${check}, or reconnect: ${IDENTITY_NEXT_STEPS.connect}`;
    }
    if (err.statusCode === 403) {
      return 'Access denied. Your API key may lack required permissions.';
    }
    if (err.statusCode === 404) {
      return 'Agent not found on server. It may have been deleted or never registered.';
    }
    return err.message;
  }
  return err instanceof Error ? err.message : String(err);
}

// ---------------------------------------------------------------------------
// list / show
// ---------------------------------------------------------------------------

async function handleList(options: IdentityOptions): Promise<number> {
  const mod = await loadAimCore();
  if (!mod) return 1;

  const isJson = options.format === 'json';

  try {
    const aim = new mod.AIMCore({ agentName: 'default' });

    // Check if identity file exists before calling getIdentity(),
    // which auto-creates one if none exists.
    const identityFile = path.join(aim.getDataDir(), 'identity.json');
    if (!fs.existsSync(identityFile)) {
      if (isJson) {
        process.stdout.write(JSON.stringify({ error: 'no identity found' }, null, 2) + '\n');
      } else {
        process.stdout.write('No identity found. Create one with: opena2a identity create --name my-agent\n');
      }
      return 0;
    }

    const id = aim.getIdentity();
    // The type identity create --type stored in this identity, if any.
    const typeLine = id.agentType ? `  Type:        ${printable(id.agentType)}\n` : '';

    // If server is configured, fetch enriched data
    const client = getServerClient(options);
    // A stored token, API key or agent ID goes only to the server it was
    // stored for, and the agent connection is shown only for that server.
    const { token, apiKey: storedOrTypedKey, agentId, envKey } = client ? authFor(client.serverUrl, options) : {};
    // The key in the environment comes before a stored or typed one.
    const apiKey = envKey ?? storedOrTypedKey;
    // A token or the environment key lists the server's agents when no agent
    // is connected to it; the client sends the environment key beside a token.
    const listCredential: AimCredential | undefined = token ?? (envKey ? { apiKey: envKey } : undefined);
    let serverAgent = null;
    let serverAgentList = null;
    const effectiveServerUrl = client?.serverUrl;

    // If we have a server client with auth, try to fetch server data
    if (client && listCredential && (token || !agentId)) {
      try {
        if (agentId) {
          // Fetch specific agent if we have a registered agent ID
          serverAgent = await client.getAgent(listCredential, agentId);
        } else {
          // No agent registered on this server — list all agents from server
          serverAgentList = await client.listAgents(listCredential);
        }
      } catch (err) {
        if (!isJson) {
          process.stderr.write(yellow(`Warning: Could not fetch server data: ${formatServerError(err)}`) + '\n');
          process.stderr.write(yellow('Showing local identity only.') + '\n\n');
        }
      }
    } else if (client && agentId && apiKey) {
      try {
        serverAgent = await client.getAgent({ apiKey }, agentId);
      } catch (err) {
        if (!isJson) {
          process.stderr.write(yellow(`Warning: Could not fetch server data: ${formatServerError(err)}`) + '\n');
          process.stderr.write(yellow('Showing local identity only.') + '\n\n');
        }
      }
    }

    // If server returned a list of agents (from global auth), show them
    if (serverAgentList && serverAgentList.agents?.length > 0) {
      if (isJson) {
        process.stdout.write(JSON.stringify({
          local: id,
          server: { url: effectiveServerUrl, agents: serverAgentList.agents, total: serverAgentList.total },
        }, null, 2) + '\n');
        return 0;
      }

      process.stdout.write(bold('Local Identity') + '\n');
      process.stdout.write(gray('-'.repeat(50)) + '\n');
      process.stdout.write(`  Agent ID:    ${cyan(id.agentId)}\n`);
      process.stdout.write(`  Name:        ${id.agentName}\n`);
      process.stdout.write(typeLine);
      process.stdout.write(`  Public Key:  ${dim(id.publicKey.slice(0, 32) + '...')}\n`);
      process.stdout.write(`  Created:     ${id.createdAt}\n`);
      process.stdout.write(gray('-'.repeat(50)) + '\n\n');

      process.stdout.write(bold(`Server Agents (${effectiveServerUrl})`) + '\n');
      process.stdout.write(gray('-'.repeat(50)) + '\n');
      for (const agent of serverAgentList.agents) {
        const statusColor = agent.status === 'verified' ? green : agent.status === 'active' ? cyan : yellow;
        process.stdout.write(`  ${cyan(agent.name)} (${dim(agent.id)})\n`);
        process.stdout.write(`    Status: ${statusColor(agent.status)}  Trust: ${agent.trustScore}\n`);
      }
      process.stdout.write(gray('-'.repeat(50)) + '\n');
      process.stdout.write(dim(`  ${serverAgentList.total} agent(s) total`) + '\n');
      return 0;
    }

    if (isJson) {
      const result: Record<string, unknown> = { ...id };
      if (serverAgent) {
        result.server = {
          id: serverAgent.id,
          name: serverAgent.name,
          trustScore: serverAgent.trustScore,
          status: serverAgent.status,
          serverUrl: effectiveServerUrl,
        };
      }
      process.stdout.write(JSON.stringify(result, null, 2) + '\n');
      return 0;
    }

    process.stdout.write(bold('Agent Identity') + '\n');
    process.stdout.write(gray('-'.repeat(50)) + '\n');
    process.stdout.write(`  Agent ID:    ${cyan(id.agentId)}\n`);
    process.stdout.write(`  Name:        ${id.agentName}\n`);
    process.stdout.write(typeLine);
    process.stdout.write(`  Public Key:  ${dim(id.publicKey.slice(0, 32) + '...')}\n`);
    process.stdout.write(`  Created:     ${id.createdAt}\n`);
    process.stdout.write(`  Data Dir:    ${dim(aim.getDataDir())}\n`);

    if (serverAgent && client && agentId) {
      process.stdout.write('\n' + bold('  Server') + '\n');
      process.stdout.write(`  Server URL:  ${cyan(client.serverUrl)}\n`);
      process.stdout.write(`  Server ID:   ${serverAgent.id}\n`);
      process.stdout.write(`  Status:      ${serverAgent.status === 'verified' ? green(serverAgent.status) : yellow(serverAgent.status)}\n`);
      process.stdout.write(`  Trust Score: ${serverAgent.trustScore}\n`);
    } else if (client && agentId) {
      process.stdout.write('\n' + bold('  Server') + '\n');
      process.stdout.write(`  Server URL:  ${cyan(client.serverUrl)}\n`);
      process.stdout.write(`  Server ID:   ${agentId}\n`);
      process.stdout.write(`  Status:      ${dim('offline or unreachable')}\n`);
    }

    process.stdout.write(gray('-'.repeat(50)) + '\n');
    return 0;
  } catch (err) {
    process.stderr.write(`Failed to load identity: ${err instanceof Error ? err.message : String(err)}\n`);
    return 1;
  }
}

// ---------------------------------------------------------------------------
// create
// ---------------------------------------------------------------------------

async function handleCreate(options: IdentityOptions): Promise<number> {
  const mod = await loadAimCore();
  if (!mod) return 1;

  const name = options.name ?? options.args?.[0];
  if (!name) {
    process.stderr.write('Missing required option: --name <name>\n');
    process.stderr.write('Usage: opena2a identity create --name my-agent\n');
    process.stderr.write('       opena2a identity create my-agent\n');
    process.stderr.write('       opena2a identity create --name my-agent --server cloud\n');
    return 1;
  }

  // --type is checked before anything is created or sent.
  const type = options.type;
  if (type !== undefined && !isAgentType(type)) {
    process.stderr.write(`Invalid --type value: ${printable(type)}\n`);
    process.stderr.write(`Valid values: ${AGENT_TYPES.join(', ')}\n`);
    return 1;
  }

  const isJson = options.format === 'json';

  try {
    const dataDir = new mod.AIMCore({ agentName: name }).getDataDir();

    // aim-core writes a new key pair over an identity file it cannot read.
    // The file may hold the only copy of a key, so create refuses before
    // anything is written or sent, and says so.
    const fault = identityFileFault(dataDir);
    if (fault) {
      process.stderr.write(`An identity file already exists at ${path.join(dataDir, IDENTITY_FILE)}, but ${fault}.\n`);
      process.stderr.write('  Refused: the file was kept as it is and no new keys were written.\n');
      process.stderr.write('  Restore the file, or move it away and re-run to create a new identity.\n');
      return 1;
    }

    // An identity keeps the type it was given: a second create with another
    // --type changes nothing, so it is refused, not answered as a success.
    if (type) {
      const recorded = readStoredIdentity(dataDir)?.agentType;
      if (recorded && recorded !== type) {
        process.stderr.write(`The identity that already exists has the type ${printable(recorded)}; --type ${type} was not applied.\n`);
        process.stderr.write('  aim-core uses a single identity per data directory.\n');
        process.stderr.write(`  To start fresh, remove ${displayAimCoreDir()} and re-run.\n`);
        return 1;
      }
    }

    // If --server is provided or a login exists, register on the server
    if (options.server || loginServerUrl()) {
      return handleServerCreate(options, name, isJson, type);
    }

    // Local-only creation
    const aim = new mod.AIMCore({ agentName: name, agentType: type });

    const existing = fs.existsSync(path.join(dataDir, IDENTITY_FILE));

    // A new identity is written with the type; one that exists without a type
    // gets it now. Without --type, the type it has is shown.
    let id = aim.getIdentity();
    if (type && !id.agentType) id = aim.setAgentType(type);

    if (isJson) {
      process.stdout.write(JSON.stringify({ ...id, created: !existing }, null, 2) + '\n');
      return 0;
    }

    if (existing) {
      process.stdout.write(yellow('Identity already exists') + '\n');
      process.stdout.write('  Kept as it is: no new keys were written.\n');
      if (id.agentName !== name) {
        process.stdout.write(`  The name "${printable(name)}" was not applied: the identity keeps the name "${printable(id.agentName)}".\n`);
      }
      process.stdout.write(dim('  aim-core uses a single identity per data directory.') + '\n');
      process.stdout.write(dim(`  To start fresh, remove ${displayAimCoreDir()} and re-run.`) + '\n\n');
    } else {
      process.stdout.write(green('Identity created') + '\n');
    }
    process.stdout.write(`  Agent ID:    ${cyan(id.agentId)}\n`);
    process.stdout.write(`  Name:        ${id.agentName}\n`);
    if (id.agentType) process.stdout.write(`  Type:        ${printable(id.agentType)}\n`);
    process.stdout.write(`  Public Key:  ${dim(id.publicKey.slice(0, 32) + '...')}\n`);
    process.stdout.write(`  Stored in:   ${dim(aim.getDataDir())}\n`);
    return 0;
  } catch (err) {
    process.stderr.write(`Failed to create identity: ${err instanceof Error ? err.message : String(err)}\n`);
    return 1;
  }
}

/**
 * What is wrong with the identity file in dataDir, when one is there that
 * aim-core would write a new key pair over: it cannot be read, it is not
 * JSON, or it is the JSON null. Undefined when there is no file, or aim-core
 * loads what the file holds. Only reads, and returns nothing of the content.
 */
function identityFileFault(dataDir: string): string | undefined {
  let raw: string;
  try {
    raw = fs.readFileSync(path.join(dataDir, IDENTITY_FILE), 'utf-8');
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === 'ENOENT') return undefined;
    return `it cannot be read${code ? ` (${printable(code)})` : ''}`;
  }
  try {
    return JSON.parse(raw) === null ? 'it holds no identity' : undefined;
  } catch {
    return 'it is not valid JSON';
  }
}

/**
 * Register agent on the AIM server and store the result locally.
 */
async function handleServerCreate(options: IdentityOptions, name: string, isJson: boolean, type?: AgentType): Promise<number> {
  // Resolve server URL from flag or the login
  const serverUrl = options.server ? resolveServerUrl(options.server) : loginServerUrl() ?? '';

  if (!serverUrl) {
    process.stderr.write(`No server specified. Use ${IDENTITY_NEXT_STEPS.serverFlag} or run: opena2a login\n`);
    return 1;
  }

  // Sign in with what is stored for this server, or the key typed with --api-key
  // or the key in OPENA2A_INTERNAL_API_KEY, which the client sends in X-API-Key
  const { token, apiKey, envKey } = authFor(serverUrl, options);
  if (!token && !apiKey && !envKey) {
    process.stderr.write(`Not logged in to ${serverUrl}.\n`);
    process.stderr.write(`Run "opena2a login --server ${serverUrl}" first, or use ${IDENTITY_NEXT_STEPS.apiKeyFlag}\n`);
    return 1;
  }

  // Build client with OAuth token or API key
  const client = token
    ? new AimClient(serverUrl, { accessToken: token, requestKey: envKey })
    : new AimClient(serverUrl, { apiKey, requestKey: envKey });

  // 1. Health check
  if (!(await checkServerHealth(client, serverUrl))) {
    return 1;
  }

  try {
    // 2. Register on server, with the login when there is one. Without a login,
    // a key typed with --api-key registers the agent, else the environment key,
    // which the client sends itself, else the key stored for this server.
    const registerKey = options.apiKey || (envKey ? undefined : apiKey);
    // The registration carries the --type value; without --type the client
    // sends its default, custom, as before.
    const registration = {
      name,
      displayName: name,
      description: `Agent ${name} registered via OpenA2A CLI`,
      ...(type ? { agentType: type } : {}),
    };
    let resp: any;
    if (token || !registerKey) {
      resp = await client.createAgent(registration);
    } else {
      resp = await client.register(registration, registerKey);
    }

    // Normalize response - server may return different shapes
    const agentId = resp.agentId ?? resp.id ?? resp.agent?.id;
    const agentName = resp.name ?? resp.agent?.name ?? name;

    // 3. Also create local identity via aim-core
    const mod = await loadAimCore();
    const aim = mod ? new mod.AIMCore({ agentName: name, agentType: type }) : null;
    let localId = aim ? aim.getIdentity() : null;

    // 4. Store server config locally
    const config: ServerConfig = {
      serverUrl,
      agentId: agentId,
      apiKey,
      registeredAt: new Date().toISOString(),
    };
    saveServerConfig(config);

    // 5. A local identity that existed without a type gets it too. The agent is
    // registered by now, so a type that cannot be written is reported as that.
    if (type && aim && localId && !localId.agentType) {
      try {
        localId = aim.setAgentType(type);
      } catch (err) {
        process.stderr.write(`Agent registered on ${serverUrl} as ${agentId}, but its type was not recorded locally: ${err instanceof Error ? err.message : String(err)}\n`);
        return 1;
      }
    }

    if (isJson) {
      process.stdout.write(JSON.stringify({
        created: true,
        server: {
          id: agentId,
          name: agentName,
          ...(type ? { agentType: type } : {}),
          displayName: resp.displayName ?? agentName,
          publicKey: resp.publicKey,
          trustScore: resp.trustScore,
          status: resp.status,
          serverUrl,
        },
        local: localId ? {
          agentId: localId.agentId,
          agentName: localId.agentName,
          ...(localId.agentType ? { agentType: localId.agentType } : {}),
          publicKey: localId.publicKey,
        } : null,
      }, null, 2) + '\n');
      return 0;
    }

    process.stdout.write(green('Agent registered on AIM server') + '\n');
    process.stdout.write(gray('-'.repeat(50)) + '\n');
    process.stdout.write(`  Server ID:    ${cyan(agentId)}\n`);
    process.stdout.write(`  Name:         ${agentName}\n`);
    if (type) process.stdout.write(`  Type:         ${type}\n`);
    process.stdout.write(`  Display Name: ${resp.displayName ?? agentName}\n`);
    process.stdout.write(`  Public Key:   ${dim((resp.publicKey ?? '').slice(0, 32) + '...')}\n`);
    process.stdout.write(`  Trust Score:  ${resp.trustScore ?? 'pending'}\n`);
    process.stdout.write(`  Status:       ${(resp.status === 'verified' ? green(resp.status) : yellow(resp.status ?? 'pending'))}\n`);
    process.stdout.write(`  Server URL:   ${dim(serverUrl)}\n`);
    if (localId) {
      process.stdout.write(`\n  Local ID:     ${dim(localId.agentId)}\n`);
    }
    process.stdout.write(gray('-'.repeat(50)) + '\n');
    process.stdout.write(dim(`Server config stored in ${path.join(displayAimCoreDir(), 'identities', 'server.json')}`) + '\n');
    return 0;
  } catch (err) {
    process.stderr.write(`Failed to register on server: ${formatServerError(err)}\n`);
    return 1;
  }
}

// ---------------------------------------------------------------------------
// trust
// ---------------------------------------------------------------------------

async function handleTrust(options: IdentityOptions): Promise<number> {
  const mod = await loadAimCore();
  if (!mod) return 1;

  const isJson = options.format === 'json';

  try {
    const aim = new mod.AIMCore({ agentName: 'default' });
    aim.getIdentity(); // ensure identity exists

    // If server is configured, fetch server-side trust data
    const client = getServerClient(options);
    // The agent connection is read only from the server it was made to: its
    // agent ID is never sent to a server --server names.
    const { token, apiKey: storedOrTypedKey, agentId, envKey } = client ? authFor(client.serverUrl, options) : {};
    // The key in the environment comes before a stored or typed one.
    const apiKey = envKey ?? storedOrTypedKey;
    let serverAgent = null;

    if (client && agentId) {
      try {
        if (token) {
          serverAgent = await client.getAgent(token, agentId);
        } else if (apiKey) {
          serverAgent = await client.getAgent({ apiKey }, agentId);
        }
      } catch (err) {
        if (!isJson) {
          process.stderr.write(yellow(`Warning: Could not fetch server trust data: ${formatServerError(err)}`) + '\n\n');
        }
      }
    }

    const targetDir = path.resolve(options.dir ?? process.cwd());
    const { trust, hasManifest } = await calculateLocalTrust(aim, targetDir);

    if (isJson) {
      const result: Record<string, unknown> = { ...trust, attached: hasManifest };
      if (serverAgent) {
        result.server = {
          trustScore: serverAgent.trustScore,
          status: serverAgent.status,
          serverUrl: client?.serverUrl,
        };
      }
      process.stdout.write(JSON.stringify(result, null, 2) + '\n');
      return 0;
    }

    const displayScore = trust.score ?? Math.round((trust.overall ?? 0) * 100);
    const displayGrade = trust.grade ?? scoreToGrade(displayScore);
    const gradeColor = displayScore >= 80 ? green : displayScore >= 60 ? yellow : red;

    process.stdout.write(bold('Trust Score') + '\n');
    process.stdout.write(gray('-'.repeat(50)) + '\n');
    process.stdout.write(`  Score:  ${gradeColor(bold(String(displayScore) + '/100'))}  (${gradeColor(displayGrade)})\n`);

    // Show server trust score if available
    if (serverAgent) {
      const serverScore = serverAgent.trustScore;
      const serverColor = serverScore >= 80 ? green : serverScore >= 60 ? yellow : red;
      process.stdout.write(`  Server: ${serverColor(bold(String(serverScore) + '/100'))}  ${dim('(from AIM server)')}\n`);
    }

    process.stdout.write('\n');
    process.stdout.write(bold('  Factors:') + '\n');
    for (const [factor, value] of Object.entries(trust.factors)) {
      const label = factor.replace(/([A-Z])/g, ' $1').toLowerCase().trim();
      const pct = Math.round((value as number) * 100);
      const bar = progressBar(pct, 20);
      process.stdout.write(`    ${label.padEnd(18)} ${bar} ${pct}%\n`);
    }
    process.stdout.write(gray('-'.repeat(50)) + '\n');

    if (options.verbose) {
      if (trust.calculatedAt) {
        process.stdout.write(dim(`  Calculated: ${trust.calculatedAt}`) + '\n');
      }
      const zeroFactors = Object.entries(trust.factors).filter(([, v]) => (v as number) === 0);
      if (zeroFactors.length > 0) {
        process.stdout.write('\n' + bold('  How to improve:') + '\n');
        const factorSuggestions: Record<string, string> = {
          secretsManaged: 'opena2a secrets init',
          configSigned: 'opena2a guard sign',
          skillsVerified: 'opena2a secure',
          networkControlled: 'opena2a runtime --init',
          heartbeatMonitored: 'opena2a shield init',
        };
        for (const [factor] of zeroFactors) {
          const suggestion = factorSuggestions[factor];
          if (suggestion) {
            const label = factor.replace(/([A-Z])/g, ' $1').toLowerCase().trim();
            process.stdout.write(`    ${label.padEnd(18)} ${dim(suggestion)}\n`);
          }
        }
      }
    }

    if (!hasManifest) {
      process.stdout.write('\n' + dim('  No tools attached. Run: opena2a identity attach --all') + '\n');
      process.stdout.write(dim('  Attaching tools improves trust by syncing real security state.') + '\n');
    }

    // The run is counted toward the prompt that offers sharing, and nothing
    // about it is sent to the Registry: trust factors describe this agent,
    // not a package another user can look up.
    try {
      const { recordScanAndMaybePrompt } = await import('../util/report-submission.js');
      await recordScanAndMaybePrompt();
    } catch {
      // Non-critical
    }

    return 0;
  } catch (err) {
    process.stderr.write(`Failed to calculate trust: ${err instanceof Error ? err.message : String(err)}\n`);
    return 1;
  }
}

/**
 * The local trust score of the identity, as identity trust shows it and
 * identity check-trust compares it: with the trust hints of the tools
 * integrated in targetDir, and after their events are synced when autoSync is
 * set.
 */
async function calculateLocalTrust(
  aim: InstanceType<typeof import('@opena2a/aim-core').AIMCore>,
  targetDir: string,
): Promise<{ trust: ReturnType<InstanceType<typeof import('@opena2a/aim-core').AIMCore>['calculateTrust']>; hasManifest: boolean }> {
  // Auto-sync trust hints if a manifest exists (tools are attached)
  let hasManifest = false;
  try {
    const { readManifest } = await import('../identity/manifest.js');
    const { collectTrustHints } = await import('../identity/trust-collector.js');
    const manifest = readManifest(targetDir);
    if (manifest) {
      hasManifest = true;
      const { hints } = collectTrustHints(targetDir, manifest);
      (aim as any).setTrustHints(hints);
    }
  } catch {
    // Identity module not available or manifest missing
  }

  // With autoSync set at integrate, bring the tools' events into the
  // audit log before the score is calculated from it.
  if (hasManifest) await autoSyncToolEvents(aim, targetDir);

  return { trust: aim.calculateTrust(), hasManifest };
}

// ---------------------------------------------------------------------------
// check-trust -- fail a pipeline step on a low local trust score
// ---------------------------------------------------------------------------

/**
 * Exit codes of identity check-trust. Every code but 0 fails a pipeline
 * step; 2 says the score was not compared at all.
 */
export const TRUST_CHECK_EXIT = { passed: 0, below: 1, notChecked: 2 } as const;

/** --min-score as a number from 0 to 1, or null when it is not one. */
function parseMinScore(value: string): number | null {
  return /^(?:0(?:\.\d+)?|1(?:\.0+)?|\.\d+)$/.test(value) ? Number(value) : null;
}

async function handleCheckTrust(options: IdentityOptions): Promise<number> {
  const isJson = options.format === 'json';

  // The check was not made: say why, and exit 2. Under --format json the
  // reason is the one document on stdout.
  const notChecked = (reason: string, hint?: string): number => {
    if (isJson) {
      process.stdout.write(JSON.stringify({ checked: false, passed: false, error: reason }, null, 2) + '\n');
    } else {
      process.stderr.write(`${reason}\n`);
      if (hint) process.stderr.write(`${hint}\n`);
    }
    return TRUST_CHECK_EXIT.notChecked;
  };

  // Without a threshold there is nothing to compare against: no default
  // passes a pipeline that left the flag out or mistyped it.
  if (options.minScore === undefined) {
    return notChecked(
      'Missing required option: --min-score <score>',
      'Usage: opena2a identity check-trust --min-score 0.7',
    );
  }
  const minScore = parseMinScore(options.minScore);
  if (minScore === null) {
    return notChecked(
      `Invalid --min-score value: ${printable(options.minScore)}`,
      'It is a number from 0 to 1, for example 0.7.',
    );
  }

  const mod = await loadAimCore();
  if (!mod) return TRUST_CHECK_EXIT.notChecked;

  try {
    const aim = new mod.AIMCore({ agentName: 'default' });

    // Only read: a check never creates the identity it is asked about.
    const stored = readStoredIdentity(aim.getDataDir());
    if (!stored) {
      return notChecked(
        'No identity found. Trust was not checked.',
        'Create one with: opena2a identity create --name my-agent',
      );
    }
    // One identity is stored per data directory. A --name that is not its
    // name asks about an agent this machine holds no score for.
    if (options.name !== undefined && options.name !== stored.agentName) {
      return notChecked(
        `The local identity is named ${printable(stored.agentName)}, not ${printable(options.name)}. Trust was not checked.`,
      );
    }

    const targetDir = path.resolve(options.dir ?? process.cwd());
    const { trust, hasManifest } = await calculateLocalTrust(aim, targetDir);
    const score = trust.overall;
    if (typeof score !== 'number' || !Number.isFinite(score)) {
      return notChecked('The local trust score could not be calculated. Trust was not checked.');
    }

    const passed = score >= minScore;
    if (isJson) {
      process.stdout.write(JSON.stringify({
        checked: true,
        passed,
        score,
        minScore,
        agentId: stored.agentId,
        agentName: stored.agentName,
        grade: trust.grade,
        factors: trust.factors,
        attached: hasManifest,
        calculatedAt: trust.calculatedAt,
      }, null, 2) + '\n');
    } else if (passed) {
      process.stdout.write(green(`Trust check passed: the local trust score ${score.toFixed(2)} is at or above the minimum ${options.minScore}.`) + '\n');
    } else {
      process.stdout.write(red(`Trust check failed: the local trust score ${score.toFixed(2)} is below the minimum ${options.minScore}.`) + '\n');
      process.stdout.write(dim('  See what the score is made of: opena2a identity trust') + '\n');
    }
    return passed ? TRUST_CHECK_EXIT.passed : TRUST_CHECK_EXIT.below;
  } catch (err) {
    return notChecked(`Failed to check trust: ${err instanceof Error ? err.message : String(err)}`);
  }
}

// ---------------------------------------------------------------------------
// audit
// ---------------------------------------------------------------------------

async function handleAudit(options: IdentityOptions): Promise<number> {
  const mod = await loadAimCore();
  if (!mod) return 1;

  const isJson = options.format === 'json';
  const limit = options.limit ?? 10;
  const targetDir = path.resolve(options.dir ?? process.cwd());

  // If server is configured, fetch server-side audit logs
  const server = auditServer(options);

  if (server) {
    const { client, agentId, credential } = server;
    try {
      const resp = await client.getAuditLogs(credential, agentId, { pageSize: limit });

      if (isJson) {
        process.stdout.write(JSON.stringify({
          source: 'server',
          serverUrl: client.serverUrl,
          total: resp.total,
          auditLogs: resp.auditLogs,
        }, null, 2) + '\n');
        return 0;
      }

      process.stdout.write(bold(`Server Audit Log (${resp.auditLogs.length} of ${resp.total})`) + '\n');
      process.stdout.write(dim(`  Server: ${client.serverUrl}`) + '\n');
      process.stdout.write(gray('-'.repeat(70)) + '\n');

      if (resp.auditLogs.length === 0) {
        process.stdout.write(dim('  No server audit events recorded yet.') + '\n');
      } else {
        for (const e of resp.auditLogs) {
          const ts = (e.createdAt ?? e.timestamp ?? '').slice(0, 19).replace('T', ' ');
          const resource = e.resource ?? (e.resourceType ? `${e.resourceType}:${(e.resourceId ?? '').slice(0, 8)}` : '');
          const details = e.details ?? (e.metadata?.action ? `[${e.metadata.action}]` : '');
          process.stdout.write(`  ${dim(ts)}  ${(e.action ?? '').padEnd(16)} ${resource.padEnd(20)} ${dim(details)}\n`);
        }
      }
      process.stdout.write(gray('-'.repeat(70)) + '\n');

      // Also show local audit events if --verbose
      if (options.verbose) {
        process.stdout.write('\n');
        return showLocalAudit(mod, limit, isJson, targetDir);
      }
      return 0;
    } catch (err) {
      if (!isJson) {
        process.stderr.write(yellow(`Warning: Could not fetch server audit logs: ${formatServerError(err)}`) + '\n');
        process.stderr.write(yellow('Showing local audit log.') + '\n\n');
      }
    }
  }

  return showLocalAudit(mod, limit, isJson, targetDir);
}

async function showLocalAudit(mod: typeof import('@opena2a/aim-core'), limit: number, isJson: boolean, targetDir: string): Promise<number> {
  try {
    const aim = new mod.AIMCore({ agentName: 'default' });
    // With autoSync set at integrate, bring the tools' events into the
    // audit log before it is read.
    await autoSyncToolEvents(aim, targetDir);
    const events = aim.readAuditLog({ limit });

    if (isJson) {
      process.stdout.write(JSON.stringify(events, null, 2) + '\n');
      return 0;
    }

    if (events.length === 0) {
      process.stdout.write(dim('No audit events recorded yet.') + '\n');
      process.stdout.write(dim(`Log events with: ${IDENTITY_NEXT_STEPS.logEvent}`) + '\n');
      return 0;
    }

    process.stdout.write(bold(`Audit Log (last ${events.length})`) + '\n');
    process.stdout.write(gray('-'.repeat(70)) + '\n');
    for (const e of events) {
      const ts = e.timestamp.slice(0, 19).replace('T', ' ');
      const resultColor = e.result === 'allowed' ? green : e.result === 'denied' ? red : yellow;
      const pluginLabel = e.plugin && e.plugin !== 'unknown' ? dim(` [${e.plugin}]`) : '';
      process.stdout.write(`  ${dim(ts)}  ${(e.action ?? '').padEnd(16)} ${(e.target ?? '').padEnd(16)} ${resultColor(e.result ?? '')}${pluginLabel}\n`);
    }
    process.stdout.write(gray('-'.repeat(70)) + '\n');
    return 0;
  } catch (err) {
    process.stderr.write(`Failed to read audit log: ${err instanceof Error ? err.message : String(err)}\n`);
    return 1;
  }
}

// ---------------------------------------------------------------------------
// log -- write an audit event
// ---------------------------------------------------------------------------

async function handleLog(options: IdentityOptions): Promise<number> {
  const mod = await loadAimCore();
  if (!mod) return 1;

  const action = options.action;
  if (!action) {
    process.stderr.write('Missing required option: --action <action>\n');
    process.stderr.write('Usage: opena2a identity log --action db:read --target customers [--result allowed]\n');
    return 1;
  }

  const isJson = options.format === 'json';

  try {
    const aim = new mod.AIMCore({ agentName: 'default' });
    aim.getIdentity(); // ensure identity exists

    const validResults = ['allowed', 'denied', 'error'] as const;
    const resultInput = options.result ?? 'allowed';
    if (!validResults.includes(resultInput as typeof validResults[number])) {
      process.stderr.write(`Invalid --result value: ${resultInput}\n`);
      process.stderr.write('Valid values: allowed, denied, error\n');
      return 1;
    }

    const event = aim.logEvent({
      action,
      target: options.target ?? '',
      result: resultInput as 'allowed' | 'denied' | 'error',
      plugin: options.plugin ?? 'cli',
    });

    if (isJson) {
      process.stdout.write(JSON.stringify(event, null, 2) + '\n');
      return 0;
    }

    process.stdout.write(green('Event logged') + '\n');
    process.stdout.write(`  Action:  ${event.action}\n`);
    process.stdout.write(`  Target:  ${event.target}\n`);
    process.stdout.write(`  Result:  ${event.result}\n`);
    process.stdout.write(`  Time:    ${dim(event.timestamp)}\n`);
    return 0;
  } catch (err) {
    process.stderr.write(`Failed to log event: ${err instanceof Error ? err.message : String(err)}\n`);
    return 1;
  }
}

// ---------------------------------------------------------------------------
// connect -- connect existing local identity to an AIM server
// ---------------------------------------------------------------------------

async function handleConnect(options: IdentityOptions): Promise<number> {
  const mod = await loadAimCore();
  if (!mod) return 1;

  // The URL comes from the positional arg or --server flag
  const rawUrl = options.args?.[0] ?? options.server;
  if (!rawUrl) {
    process.stderr.write('Missing server URL.\n');
    process.stderr.write('Usage: opena2a identity connect <url> --api-key <key>\n');
    process.stderr.write(`       ${IDENTITY_NEXT_STEPS.connectLocal}\n`);
    return 1;
  }

  const apiKey = options.apiKey;
  if (!apiKey) {
    process.stderr.write('Missing required option: --api-key <key>\n');
    process.stderr.write('The AIM server requires an API key for agent registration.\n');
    return 1;
  }

  const serverUrl = resolveServerUrl(rawUrl);
  // The key typed with --api-key is the one registered with and stored. With
  // OPENA2A_INTERNAL_API_KEY set, the health check carries that key.
  const client = new AimClient(serverUrl, { requestKey: envApiKey() });
  const isJson = options.format === 'json';

  // 1. Health check
  if (!(await checkServerHealth(client, serverUrl))) {
    return 1;
  }

  try {
    // 2. Load local identity
    const aim = new mod.AIMCore({ agentName: 'default' });
    const identityFile = path.join(aim.getDataDir(), 'identity.json');
    if (!fs.existsSync(identityFile)) {
      process.stderr.write('No local identity found. Create one first: opena2a identity create --name my-agent\n');
      return 1;
    }
    const id = aim.getIdentity();

    // 3. Register on server
    const resp = await client.register(
      { name: id.agentName, displayName: id.agentName, description: `Agent ${id.agentName} registered via OpenA2A CLI` },
      apiKey,
    );

    // 4. Store server config
    const config: ServerConfig = {
      serverUrl,
      agentId: resp.agentId,
      apiKey,
      registeredAt: new Date().toISOString(),
    };
    saveServerConfig(config);

    // 5. Log the connect event
    aim.logEvent({
      action: 'identity.connect',
      target: serverUrl,
      result: 'allowed',
      plugin: 'opena2a-cli',
    });

    if (isJson) {
      process.stdout.write(JSON.stringify({
        connected: true,
        localAgentId: id.agentId,
        serverAgentId: resp.agentId,
        serverUrl,
        trustScore: resp.trustScore,
        status: resp.status,
      }, null, 2) + '\n');
      return 0;
    }

    process.stdout.write(green('Connected to AIM server') + '\n');
    process.stdout.write(gray('-'.repeat(50)) + '\n');
    process.stdout.write(`  Local ID:    ${cyan(id.agentId)}\n`);
    process.stdout.write(`  Server ID:   ${cyan(resp.agentId)}\n`);
    process.stdout.write(`  Server URL:  ${dim(serverUrl)}\n`);
    process.stdout.write(`  Trust Score: ${resp.trustScore ?? 'pending'}\n`);
    process.stdout.write(`  Status:      ${resp.status === 'verified' ? green(resp.status) : yellow(resp.status ?? 'pending')}\n`);
    process.stdout.write(gray('-'.repeat(50)) + '\n');
    process.stdout.write(dim('Future commands will automatically use this server.') + '\n');
    process.stdout.write(dim('Disconnect with: opena2a identity disconnect') + '\n');
    return 0;
  } catch (err) {
    process.stderr.write(`Failed to connect to server: ${formatServerError(err)}\n`);
    return 1;
  }
}

// ---------------------------------------------------------------------------
// disconnect -- remove server association
// ---------------------------------------------------------------------------

async function handleDisconnect(options: IdentityOptions): Promise<number> {
  const isJson = options.format === 'json';
  const config = loadServerConfig();

  if (!config) {
    if (isJson) {
      process.stdout.write(JSON.stringify({ disconnected: false, reason: 'no server configured' }, null, 2) + '\n');
    } else {
      process.stdout.write('No server connection configured.\n');
    }
    return 0;
  }

  const removed = removeServerConfig();

  // Log the disconnect event
  try {
    const mod = await loadAimCore();
    if (mod) {
      const aim = new mod.AIMCore({ agentName: 'default' });
      aim.logEvent({
        action: 'identity.disconnect',
        target: config.serverUrl,
        result: 'allowed',
        plugin: 'opena2a-cli',
      });
    }
  } catch {
    // Non-critical
  }

  if (isJson) {
    process.stdout.write(JSON.stringify({
      disconnected: removed,
      serverUrl: config.serverUrl,
      agentId: config.agentId,
    }, null, 2) + '\n');
  } else {
    process.stdout.write(green('Disconnected from AIM server') + '\n');
    process.stdout.write(`  Server URL: ${dim(config.serverUrl)}\n`);
    process.stdout.write(`  Server ID:  ${dim(config.agentId)}\n`);
    process.stdout.write(dim('\n  Local identity and audit log are preserved.') + '\n');
    process.stdout.write(dim('  Only the server association was removed.') + '\n');
  }
  return 0;
}

// ---------------------------------------------------------------------------
// policy -- show or load capability policy
// ---------------------------------------------------------------------------

async function handlePolicy(options: IdentityOptions): Promise<number> {
  const isJson = options.format === 'json';

  // When --server is specified, fetch server security policies
  if (options.server) {
    return handleServerPolicies(options);
  }

  const mod = await loadAimCore();
  if (!mod) return 1;

  const args = options.file ? ['load', options.file] : [];

  // If first positional arg is "load", load a YAML policy
  if (args[0] === 'load' || options.file) {
    return handlePolicyLoad(mod, options);
  }

  // Otherwise show the current local policy
  try {
    const aim = new mod.AIMCore({ agentName: 'default' });
    const p = aim.loadPolicy() as Policy;

    if (isJson) {
      process.stdout.write(JSON.stringify(p, null, 2) + '\n');
      return 0;
    }

    process.stdout.write(bold('Capability Policy') + '\n');
    process.stdout.write(gray('-'.repeat(50)) + '\n');
    process.stdout.write(`  Default: ${p.defaultAction === 'deny' ? red('deny') : green('allow')}\n`);
    process.stdout.write(`  Rules:   ${p.rules.length}\n`);
    process.stdout.write('\n');

    if (p.rules.length === 0) {
      process.stdout.write(dim('  No rules defined.') + '\n');
      process.stdout.write(dim('  Load a policy: opena2a identity policy --file policy.yaml') + '\n');
    } else {
      for (const rule of p.rules) {
        const actionColor = rule.action === 'allow' ? green : red;
        const pluginNote = rule.plugins?.length ? dim(` (plugins: ${rule.plugins.join(', ')})`) : '';
        process.stdout.write(`  ${actionColor(rule.action.padEnd(5))}  ${rule.capability}${pluginNote}\n`);
      }
    }
    process.stdout.write(gray('-'.repeat(50)) + '\n');
    return 0;
  } catch (err) {
    process.stderr.write(`Failed to read policy: ${err instanceof Error ? err.message : String(err)}\n`);
    return 1;
  }
}

async function handleServerPolicies(options: IdentityOptions): Promise<number> {
  const isJson = options.format === 'json';

  // Query the server --server names, with --api-key or a token stored for it.
  // With OPENA2A_INTERNAL_API_KEY set, the request carries that key in
  // X-API-Key, and the stored token stays beside it, typed --api-key or not.
  const serverUrl = resolveServerUrl(options.server!);
  const { token, envKey } = authFor(serverUrl);
  const accessToken = options.apiKey && !envKey ? undefined : token;
  if (!options.apiKey && !accessToken && !envKey) {
    process.stderr.write(`Not logged in to ${serverUrl}.\n`);
    process.stderr.write(`Run: opena2a login --server ${serverUrl}\n`);
    process.stderr.write(`  or: opena2a identity policy --server ${serverUrl} ${IDENTITY_NEXT_STEPS.apiKeyFlag}\n`);
    return 1;
  }

  const authedClient = new AimClient(serverUrl, { apiKey: options.apiKey, accessToken, requestKey: envKey });

  try {
    const resp = await authedClient.listPolicies();
    const policies = resp.policies ?? [];

    if (isJson) {
      process.stdout.write(JSON.stringify({ policies }, null, 2) + '\n');
      return 0;
    }

    process.stdout.write(bold(`Server Policies (${serverUrl})`) + '\n');
    process.stdout.write(gray('-'.repeat(50)) + '\n');

    if (policies.length === 0) {
      process.stdout.write(dim('  No policies found.') + '\n');
    } else {
      for (const p of policies) {
        const name = p.name ?? 'unnamed';
        const id = p.id ?? '';
        const pType = p.type ?? p.policyType ?? 'unknown';
        const status = p.enabled !== undefined
          ? (p.enabled ? 'active' : 'inactive')
          : (p.status ?? 'unknown');
        const statusColor = status === 'active' ? green : status === 'inactive' ? dim : yellow;
        const rules = p.rules ?? [];
        const allowCount = rules.filter((r: any) => r.action === 'allow').length;
        const denyCount = rules.filter((r: any) => r.action === 'deny').length;

        process.stdout.write(`  ${bold(name)} ${dim(`(id: ${id})`)}\n`);
        process.stdout.write(`    Type: ${pType} | Status: ${statusColor(status)}\n`);
        process.stdout.write(`    Rules: ${allowCount} allow, ${denyCount} deny\n`);
      }
    }

    process.stdout.write(gray('-'.repeat(50)) + '\n');
    process.stdout.write(dim(`  ${policies.length} ${policies.length === 1 ? 'policy' : 'policies'} total`) + '\n');
    return 0;
  } catch (err) {
    process.stderr.write(`Failed to list server policies: ${formatServerError(err)}\n`);
    return 1;
  }
}

async function handlePolicyLoad(mod: typeof import('@opena2a/aim-core'), options: IdentityOptions): Promise<number> {
  const filePath = options.file;
  if (!filePath) {
    process.stderr.write('Missing file path.\n');
    process.stderr.write('Usage: opena2a identity policy --file policy.yaml\n');
    return 1;
  }

  const isJson = options.format === 'json';
  const resolved = path.resolve(filePath);

  if (!fs.existsSync(resolved)) {
    process.stderr.write(`File not found: ${resolved}\n`);
    return 1;
  }

  const format = policyFileFormat(resolved);
  if (!format) {
    process.stderr.write('Unsupported file format. Use .json or .yaml/.yml\n');
    return 1;
  }

  try {
    // The whole file is read and checked before the store is touched: a file
    // that is refused replaces nothing, and what is saved is the policy the
    // check returned, never the text or the object the file held.
    let parsed: Policy;
    try {
      parsed = parsePolicyFile(fs.readFileSync(resolved, 'utf-8'), format);
    } catch (err) {
      if (!(err instanceof PolicyFileError)) throw err;
      process.stderr.write(`Policy not loaded: ${printable(resolved)}: ${err.message}\n`);
      process.stderr.write('The policy in use is unchanged.\n');
      return 1;
    }

    const aim = new mod.AIMCore({ agentName: 'default' });
    aim.savePolicy(parsed);

    if (isJson) {
      process.stdout.write(JSON.stringify({ loaded: true, rules: parsed.rules.length, path: resolved }, null, 2) + '\n');
      return 0;
    }

    process.stdout.write(green('Policy loaded') + '\n');
    process.stdout.write(`  File:    ${dim(resolved)}\n`);
    process.stdout.write(`  Default: ${parsed.defaultAction}\n`);
    process.stdout.write(`  Rules:   ${parsed.rules.length}\n`);
    return 0;
  } catch (err) {
    process.stderr.write(`Failed to load policy: ${err instanceof Error ? err.message : String(err)}\n`);
    return 1;
  }
}

// ---------------------------------------------------------------------------
// check -- check if a capability is allowed
// ---------------------------------------------------------------------------

async function handleCheck(options: IdentityOptions): Promise<number> {
  const mod = await loadAimCore();
  if (!mod) return 1;

  const capability = options.capability;
  if (!capability) {
    process.stderr.write('Missing capability to check.\n');
    process.stderr.write('Usage: opena2a identity check <capability> [--plugin <name>]\n');
    return 1;
  }

  const isJson = options.format === 'json';

  try {
    const aim = new mod.AIMCore({ agentName: 'default' });
    aim.loadPolicy(); // load from file

    const allowed = aim.checkCapability(capability, options.plugin);

    if (isJson) {
      process.stdout.write(JSON.stringify({ capability, allowed, plugin: options.plugin ?? null }, null, 2) + '\n');
      return 0;
    }

    const label = allowed ? green('ALLOWED') : red('DENIED');
    process.stdout.write(`${label}  ${capability}`);
    if (options.plugin) process.stdout.write(dim(` (plugin: ${options.plugin})`));
    process.stdout.write('\n');
    return allowed ? 0 : 1;
  } catch (err) {
    process.stderr.write(`Failed to check capability: ${err instanceof Error ? err.message : String(err)}\n`);
    return 1;
  }
}

// ---------------------------------------------------------------------------
// sign -- sign data with agent private key
// ---------------------------------------------------------------------------

async function handleSign(options: IdentityOptions): Promise<number> {
  const mod = await loadAimCore();
  if (!mod) return 1;

  let data: string | undefined = options.data;
  let label = data;
  let dataBytes: Uint8Array;

  if (options.file && options.subcommand === 'sign') {
    // Sign file contents
    const resolved = path.resolve(options.file);
    if (!fs.existsSync(resolved)) {
      process.stderr.write(`File not found: ${resolved}\n`);
      return 1;
    }
    const fileContents = fs.readFileSync(resolved);
    dataBytes = new Uint8Array(fileContents);
    label = path.basename(resolved);
  } else if (data) {
    dataBytes = new TextEncoder().encode(data);
  } else {
    process.stderr.write('Missing required option: --data <string> or --file <path>\n');
    process.stderr.write('Usage:\n');
    process.stderr.write('  opena2a identity sign --data "message to sign"\n');
    process.stderr.write('  opena2a identity sign --file ./config.json\n');
    return 1;
  }

  const isJson = options.format === 'json';

  try {
    const aim = new mod.AIMCore({ agentName: 'default' });
    const id = aim.getIdentity();
    const signature = aim.sign(dataBytes);
    const sigBase64 = Buffer.from(signature).toString('base64');

    if (isJson) {
      process.stdout.write(JSON.stringify({
        ...(options.file ? { file: path.resolve(options.file) } : { data }),
        signature: sigBase64,
        publicKey: id.publicKey,
        agentId: id.agentId,
      }, null, 2) + '\n');
      return 0;
    }

    process.stdout.write(bold('Signature') + '\n');
    const displayLabel = label && label.length > 60 ? label.slice(0, 60) + '...' : (label ?? '');
    if (options.file) {
      process.stdout.write(`  File:       ${dim(path.resolve(options.file))}\n`);
    } else {
      process.stdout.write(`  Data:       ${dim(displayLabel)}\n`);
    }
    process.stdout.write(`  Signature:  ${sigBase64}\n`);
    process.stdout.write(`  Public Key: ${dim(id.publicKey)}\n`);
    return 0;
  } catch (err) {
    process.stderr.write(`Failed to sign: ${err instanceof Error ? err.message : String(err)}\n`);
    return 1;
  }
}

// ---------------------------------------------------------------------------
// verify -- verify a signature
// ---------------------------------------------------------------------------

async function handleVerify(options: IdentityOptions): Promise<number> {
  const mod = await loadAimCore();
  if (!mod) return 1;

  const data = options.data;
  const signature = options.signature;
  const publicKey = options.publicKey;

  if (!data || !signature || !publicKey) {
    process.stderr.write('Missing required options.\n');
    process.stderr.write('Usage: opena2a identity verify --data "message" --signature <base64> --public-key <base64>\n');
    return 1;
  }

  const isJson = options.format === 'json';

  try {
    const aim = new mod.AIMCore({ agentName: 'default' });
    const dataBytes = new TextEncoder().encode(data);
    const sigBytes = new Uint8Array(Buffer.from(signature, 'base64'));
    const pkBytes = new Uint8Array(Buffer.from(publicKey, 'base64'));
    const valid = aim.verify(dataBytes, sigBytes, pkBytes);

    if (isJson) {
      process.stdout.write(JSON.stringify({ valid, data, publicKey }, null, 2) + '\n');
      return 0;
    }

    if (valid) {
      process.stdout.write(green('VALID') + '  Signature verified\n');
    } else {
      process.stdout.write(red('INVALID') + '  Signature verification failed\n');
    }
    return valid ? 0 : 1;
  } catch (err) {
    process.stderr.write(`Failed to verify: ${err instanceof Error ? err.message : String(err)}\n`);
    return 1;
  }
}

// ---------------------------------------------------------------------------
// attach -- wire tools to identity
// ---------------------------------------------------------------------------

async function handleAttach(options: IdentityOptions): Promise<number> {
  const mod = await loadAimCore();
  if (!mod) return 1;

  const isJson = options.format === 'json';
  const targetDir = path.resolve(options.dir ?? process.cwd());

  try {
    // 1. Get or create identity
    const agentName = options.name ?? 'default';
    const aim = new mod.AIMCore({ agentName });
    const id = aim.getIdentity();

    if (!isJson) {
      process.stdout.write(bold('Attaching identity to tools') + '\n');
      process.stdout.write(gray('-'.repeat(60)) + '\n');
      process.stdout.write(`  Agent:     ${cyan(id.agentId)}\n`);
      process.stdout.write(`  Name:      ${id.agentName}\n`);
      process.stdout.write(`  Directory: ${dim(targetDir)}\n\n`);
    }

    // 2. Determine which tools to enable
    const { readManifest, writeManifest } = await import('../identity/manifest.js');
    const { collectTrustHints } = await import('../identity/trust-collector.js');
    const { importAllToolEvents } = await import('../identity/bridges.js');

    const existing = readManifest(targetDir);
    let enabledTools = {
      secretless: false,
      configguard: false,
      arp: false,
      hma: false,
      shield: false,
    };

    if (options.all) {
      enabledTools = { secretless: true, configguard: true, arp: true, hma: true, shield: true };
    } else if (options.tools) {
      const requested = options.tools.split(',').map(t => t.trim().toLowerCase());
      const knownTools = ['secretless', 'configguard', 'guard', 'arp', 'hma', 'hackmyagent', 'shield'];
      const unknown = requested.filter(t => !knownTools.includes(t));
      if (unknown.length > 0) {
        process.stderr.write(`Unknown tool(s): ${unknown.join(', ')}\n`);
        process.stderr.write(`Valid tools: secretless, configguard, arp, hma, shield\n`);
        return 1;
      }
      if (existing) {
        enabledTools = { ...existing.tools };
      }
      for (const tool of requested) {
        if (tool === 'secretless') enabledTools.secretless = true;
        if (tool === 'configguard' || tool === 'guard') enabledTools.configguard = true;
        if (tool === 'arp') enabledTools.arp = true;
        if (tool === 'hma' || tool === 'hackmyagent') enabledTools.hma = true;
        if (tool === 'shield') enabledTools.shield = true;
      }
    } else if (existing) {
      enabledTools = existing.tools;
    } else {
      enabledTools = { secretless: true, configguard: true, arp: true, hma: true, shield: true };
    }

    // 3. Collect trust hints from enabled tools
    const manifest = {
      version: '1',
      agent: { name: id.agentName, agentId: id.agentId, publicKey: id.publicKey, created: id.createdAt },
      tools: enabledTools,
      // --auto-sync / --no-auto-sync set it; without either, keep the saved setting.
      bridging: { autoSync: options.autoSync ?? existing?.bridging.autoSync ?? true, lastSyncAt: null as string | null },
      registry: { contribute: false, gtin: false, sensorToken: null },
    };

    const { hints, details } = collectTrustHints(targetDir, manifest);

    if (!isJson) {
      if (options.tools) {
        process.stdout.write(bold('  Requested tools: ') + options.tools + '\n\n');
      }
      process.stdout.write(bold('  Tool Detection:') + '\n');

      const allToolNames = [
        { key: 'secretless' as const, label: 'Secretless' },
        { key: 'configguard' as const, label: 'ConfigGuard' },
        { key: 'arp' as const, label: 'ARP' },
        { key: 'hma' as const, label: 'HMA' },
        { key: 'shield' as const, label: 'Shield' },
      ];
      for (const t of allToolNames) {
        const isEnabled = enabledTools[t.key];
        const detail = details.find(d => d.tool === t.label);
        let icon: string;
        let reason: string;
        if (!isEnabled) {
          icon = dim(' SKIP ');
          reason = 'not requested';
        } else if (detail?.active) {
          icon = green('ACTIVE');
          reason = detail.reason;
        } else {
          icon = yellow(' OFF  ');
          reason = detail?.reason ?? 'not detected';
        }
        const suffix = '';
        process.stdout.write(`    ${icon}  ${t.label.padEnd(14)} ${dim(reason)}${suffix}\n`);
      }
      process.stdout.write('\n');
    }

    // 4. Apply trust hints
    (aim as any).setTrustHints(hints);

    // 5. Calculate trust score BEFORE sync
    const trustBefore = aim.calculateTrust();

    // 6. Import events from enabled tools
    const bridgeResults = importAllToolEvents(aim, targetDir, enabledTools);

    // 7. Calculate trust score AFTER sync
    const trustAfter = aim.calculateTrust();

    // 8. Write manifest
    manifest.bridging.lastSyncAt = new Date().toISOString();
    writeManifest(targetDir, manifest);

    // 9. Log the attach event
    aim.logEvent({
      action: 'identity.attach',
      target: targetDir,
      result: 'allowed',
      plugin: 'opena2a-cli',
    });

    if (isJson) {
      process.stdout.write(JSON.stringify({
        agentId: id.agentId,
        name: id.agentName,
        tools: enabledTools,
        hints,
        bridgeResults: bridgeResults.total,
        trustBefore: { score: trustBefore.score, grade: trustBefore.grade },
        trustAfter: { score: trustAfter.score, grade: trustAfter.grade },
        manifestPath: path.join(targetDir, '.opena2a', 'agent.yaml'),
      }, null, 2) + '\n');
      return 0;
    }

    // 10. Display results
    if (bridgeResults.total.imported > 0) {
      process.stdout.write(bold('  Event Sync:') + '\n');
      const tools = ['shield', 'arp', 'hma', 'configguard', 'secretless'] as const;
      for (const t of tools) {
        const r = bridgeResults[t];
        if (r.imported > 0 || r.skipped > 0) {
          process.stdout.write(`    ${t.padEnd(14)} ${green(`+${r.imported}`)} imported${r.skipped > 0 ? dim(`, ${r.skipped} skipped`) : ''}\n`);
        }
      }
      process.stdout.write('\n');
    }
    writeUnverifiedShieldNotice(bridgeResults.total.unverified, '  ');

    process.stdout.write(bold('  Trust Score:') + '\n');
    const beforeColor = trustBefore.score >= 60 ? yellow : red;
    const afterColor = trustAfter.score >= 80 ? green : trustAfter.score >= 60 ? yellow : red;
    const delta = trustAfter.score - trustBefore.score;
    const deltaLabel = delta > 0 ? green(`+${delta}`) : delta < 0 ? red(`${delta}`) : dim('+0');

    process.stdout.write(`    ${beforeColor(String(trustBefore.score))} -> ${afterColor(bold(String(trustAfter.score)))} (${deltaLabel})\n`);
    process.stdout.write(`    Grade: ${afterColor(trustAfter.grade)}\n\n`);

    // Active hints
    const activeHintCount = Object.values(hints).filter(Boolean).length;
    const totalHintCount = Object.keys(hints).length;
    process.stdout.write(`  Trust factors active: ${green(String(activeHintCount))}/${totalHintCount}\n`);

    process.stdout.write(gray('-'.repeat(60)) + '\n');
    process.stdout.write(dim(`  Manifest: ${path.join(targetDir, '.opena2a', 'agent.yaml')}`) + '\n');

    // Suggestions for inactive tools
    const inactiveTools = details.filter(d => !d.active);
    if (inactiveTools.length > 0) {
      process.stdout.write('\n' + dim('  To improve your trust score:') + '\n');
      for (const t of inactiveTools) {
        const suggestion = getToolSuggestion(t.tool);
        if (suggestion) {
          process.stdout.write(dim(`    ${t.tool}: ${suggestion}`) + '\n');
        }
      }
    }

    return 0;
  } catch (err) {
    process.stderr.write(`Failed to attach: ${err instanceof Error ? err.message : String(err)}\n`);
    return 1;
  }
}

function getToolSuggestion(tool: string): string | null {
  switch (tool) {
    case 'Secretless': return 'opena2a secrets init';
    case 'ConfigGuard': return 'opena2a guard sign';
    case 'ARP': return 'opena2a runtime --init';
    case 'HMA': return 'opena2a secure';
    case 'Shield': return 'opena2a shield init';
    default: return null;
  }
}

// ---------------------------------------------------------------------------
// detach -- remove cross-tool wiring
// ---------------------------------------------------------------------------

async function handleDetach(options: IdentityOptions): Promise<number> {
  const mod = await loadAimCore();
  if (!mod) return 1;

  const isJson = options.format === 'json';
  const targetDir = path.resolve(options.dir ?? process.cwd());

  try {
    const { readManifest, removeManifest } = await import('../identity/manifest.js');

    const manifest = readManifest(targetDir);
    if (!manifest) {
      if (isJson) {
        process.stdout.write(JSON.stringify({ detached: false, reason: 'no manifest found' }, null, 2) + '\n');
      } else {
        process.stderr.write('No identity attachment found in this directory.\n');
        process.stderr.write(dim('Run: opena2a identity attach') + '\n');
      }
      return 1;
    }

    // Log detach event before removing
    const aim = new mod.AIMCore({ agentName: manifest.agent.name });
    aim.logEvent({
      action: 'identity.detach',
      target: targetDir,
      result: 'allowed',
      plugin: 'opena2a-cli',
    });

    // Clear trust hints
    (aim as any).setTrustHints({});

    // Remove manifest
    removeManifest(targetDir);

    if (isJson) {
      process.stdout.write(JSON.stringify({ detached: true, agentId: manifest.agent.agentId }, null, 2) + '\n');
    } else {
      process.stdout.write(green('Identity detached') + '\n');
      process.stdout.write(`  Agent:     ${manifest.agent.agentId}\n`);
      process.stdout.write(`  Directory: ${dim(targetDir)}\n`);
      process.stdout.write(dim('\n  Identity, audit log, and tool configs are preserved.') + '\n');
      process.stdout.write(dim('  Only the cross-tool wiring was removed.') + '\n');
    }
    return 0;
  } catch (err) {
    process.stderr.write(`Failed to detach: ${err instanceof Error ? err.message : String(err)}\n`);
    return 1;
  }
}

// ---------------------------------------------------------------------------
// sync -- re-sync events from enabled tools
// ---------------------------------------------------------------------------

async function handleSync(options: IdentityOptions): Promise<number> {
  const mod = await loadAimCore();
  if (!mod) return 1;

  const isJson = options.format === 'json';
  const targetDir = path.resolve(options.dir ?? process.cwd());

  try {
    const { readManifest, writeManifest } = await import('../identity/manifest.js');
    const { applyTrustHints } = await import('../identity/trust-collector.js');
    const { importAllToolEvents } = await import('../identity/bridges.js');

    const manifest = readManifest(targetDir);
    if (!manifest) {
      if (isJson) {
        process.stdout.write(JSON.stringify({ synced: false, reason: 'no manifest found' }, null, 2) + '\n');
      } else {
        process.stderr.write('No identity attachment found. Run: opena2a identity attach\n');
      }
      return 1;
    }

    const aim = new mod.AIMCore({ agentName: manifest.agent.name });

    // Refresh trust hints
    const { hints, score } = applyTrustHints(aim, targetDir, manifest);

    // Import new events
    const bridgeResults = importAllToolEvents(aim, targetDir, manifest.tools);

    // Update manifest sync timestamp
    manifest.bridging.lastSyncAt = new Date().toISOString();
    writeManifest(targetDir, manifest);

    if (isJson) {
      process.stdout.write(JSON.stringify({
        synced: true,
        imported: bridgeResults.total.imported,
        skipped: bridgeResults.total.skipped,
        unverified: bridgeResults.total.unverified,
        trustScore: score.score,
        trustGrade: score.grade,
      }, null, 2) + '\n');
      return 0;
    }

    process.stdout.write(green('Sync complete') + '\n');
    process.stdout.write(`  Events imported: ${bridgeResults.total.imported}\n`);
    if (bridgeResults.total.skipped > 0) {
      process.stdout.write(`  Skipped (dedup): ${bridgeResults.total.skipped}\n`);
    }
    writeUnverifiedShieldNotice(bridgeResults.total.unverified, '  ');

    const scoreColor = score.score >= 80 ? green : score.score >= 60 ? yellow : red;
    process.stdout.write(`  Trust score:     ${scoreColor(bold(`${score.score}/100`))} (${scoreColor(score.grade)})\n`);

    const activeHints = Object.entries(hints).filter(([, v]) => v).map(([k]) => k);
    if (activeHints.length > 0) {
      process.stdout.write(`  Active factors:  ${activeHints.join(', ')}\n`);
    }
    return 0;
  } catch (err) {
    process.stderr.write(`Failed to sync: ${err instanceof Error ? err.message : String(err)}\n`);
    return 1;
  }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function scoreToGrade(score: number): string {
  if (score >= 80) return 'strong';
  if (score >= 60) return 'good';
  if (score >= 40) return 'moderate';
  if (score >= 20) return 'improving';
  return 'needs-attention';
}

/**
 * The Shield events an import left out because they lie at or after an
 * event-log chain break, with the commands to inspect the log and start a
 * fresh chain.  Prints nothing when there are none.
 */
/**
 * When the project in targetDir was integrated with autoSync set, import the
 * integrated tools' new events into the AIM audit log, as `identity sync`
 * does, and record the sync time in the manifest. Returns the import totals,
 * or null when there is no manifest or autoSync is off. Never throws: a
 * failed sync leaves the audit log as it was.
 */
async function autoSyncToolEvents(
  aim: Parameters<typeof import('../identity/bridges.js').importAllToolEvents>[0],
  targetDir: string,
): Promise<{ imported: number; skipped: number; errors: number; unverified: number } | null> {
  try {
    const { readManifest, writeManifest } = await import('../identity/manifest.js');
    const { importAllToolEvents } = await import('../identity/bridges.js');
    const manifest = readManifest(targetDir);
    if (!manifest || !manifest.bridging.autoSync) return null;

    const results = importAllToolEvents(aim, targetDir, manifest.tools);
    manifest.bridging.lastSyncAt = new Date().toISOString();
    writeManifest(targetDir, manifest);
    return results.total;
  } catch {
    return null;
  }
}

function writeUnverifiedShieldNotice(count: number, indent: string): void {
  if (count === 0) return;
  const subject = count === 1 ? '1 Shield event' : `${count} Shield events`;
  process.stdout.write(`${indent}${yellow(`${subject} past an event-log chain break not imported (unverified)`)}\n`);
  process.stdout.write(`${indent}${dim('  Inspect:     opena2a shield selfcheck')}\n`);
  process.stdout.write(`${indent}${dim('  Fresh chain: opena2a shield recover --archive-log')}\n\n`);
}

function progressBar(pct: number, width: number): string {
  const filled = Math.round((pct / 100) * width);
  const empty = width - filled;
  return green('#'.repeat(filled)) + dim('.'.repeat(empty));
}

// ---------------------------------------------------------------------------
// tag
// ---------------------------------------------------------------------------

async function handleTag(options: IdentityOptions): Promise<number> {
  const isJson = options.format === 'json';
  const args = options.args ?? [];
  const sub = args[0];

  if (!sub || !['list', 'add', 'remove'].includes(sub)) {
    process.stderr.write('Usage: opena2a identity tag <list|add|remove> [name]\n');
    process.stderr.write('\n');
    process.stderr.write('  list               List all tags in organization\n');
    process.stderr.write('  add <name>         Create a tag and add to current agent\n');
    process.stderr.write('  remove <name>      Remove a tag from current agent\n');
    return 1;
  }

  if (!targetServerUrl(options)) {
    process.stderr.write('No server configured. Run: opena2a login\n');
    return 1;
  }

  const { serverUrl, client: authedClient, agentId } = signedInToServer(options);
  if (!authedClient) {
    writeNotLoggedIn(serverUrl);
    return 1;
  }

  if (sub === 'list') {
    try {
      const resp = await authedClient.listTags();
      const tags = resp.tags ?? [];
      if (isJson) {
        process.stdout.write(JSON.stringify({ tags }, null, 2) + '\n');
        return 0;
      }
      process.stdout.write(bold('Organization Tags') + '\n');
      process.stdout.write(gray('-'.repeat(50)) + '\n');
      if (tags.length === 0) {
        process.stdout.write(dim('  No tags found.') + '\n');
      } else {
        for (const tag of tags) {
          const color = tag.color ? dim(` (${tag.color})`) : '';
          const label = tag.key ? `${tag.key}=${tag.value}` : (tag.name ?? tag.id);
          process.stdout.write(`  ${cyan(label)}${color}  ${dim(tag.id)}\n`);
        }
      }
      process.stdout.write(gray('-'.repeat(50)) + '\n');
      process.stdout.write(dim(`  ${tags.length} tag(s)`) + '\n');
      return 0;
    } catch (err) {
      process.stderr.write(`Failed to list tags: ${formatServerError(err)}\n`);
      return 1;
    }
  }

  const tagArg = args[1];
  if (!tagArg) {
    process.stderr.write(`Usage: opena2a identity tag ${sub} <key=value>\n`);
    process.stderr.write('  Examples: tag add environment=production\n');
    process.stderr.write('           tag add security    (shorthand for security=true)\n');
    return 1;
  }

  // Parse key=value format; bare name becomes key=true
  const eqIdx = tagArg.indexOf('=');
  const tagKey = eqIdx > 0 ? tagArg.slice(0, eqIdx) : tagArg;
  const tagValue = eqIdx > 0 ? tagArg.slice(eqIdx + 1) : 'true';
  const tagName = tagArg; // for display / matching

  if (sub === 'add') {
    if (!agentId) {
      process.stderr.write(`No agent ID found. Register an agent first: ${IDENTITY_NEXT_STEPS.createAgent}\n`);
      return 1;
    }
    try {
      // List existing tags to check if one with this key+value already exists
      const existing = await authedClient.listTags();
      let tag = (existing.tags ?? []).find((t: any) =>
        (t.key === tagKey && t.value === tagValue) || t.name === tagName
      );
      if (!tag) {
        tag = await authedClient.createTag(tagKey, tagValue);
      }
      await authedClient.addTagsToAgent(agentId, [tag.id]);
      if (isJson) {
        process.stdout.write(JSON.stringify({ action: 'added', tag, agentId }, null, 2) + '\n');
        return 0;
      }
      process.stdout.write(green(`Tag "${tagName}" added to agent ${agentId}.`) + '\n');
      return 0;
    } catch (err) {
      process.stderr.write(`Failed to add tag: ${formatServerError(err)}\n`);
      return 1;
    }
  }

  if (sub === 'remove') {
    if (!agentId) {
      process.stderr.write(`No agent ID found. Register an agent first: ${IDENTITY_NEXT_STEPS.createAgent}\n`);
      return 1;
    }
    try {
      // Find tag by key+value or name from agent's current tags
      const agentTags = await authedClient.getAgentTags(agentId);
      const tag = (agentTags.tags ?? []).find((t: any) =>
        (t.key === tagKey && t.value === tagValue) || t.name === tagName
      );
      if (!tag) {
        process.stderr.write(`Tag "${tagName}" not found on this agent.\n`);
        return 1;
      }
      await authedClient.removeTagFromAgent(agentId, tag.id);
      if (isJson) {
        process.stdout.write(JSON.stringify({ action: 'removed', tagName, tagId: tag.id, agentId }, null, 2) + '\n');
        return 0;
      }
      process.stdout.write(green(`Tag "${tagName}" removed from agent ${agentId}.`) + '\n');
      return 0;
    } catch (err) {
      process.stderr.write(`Failed to remove tag: ${formatServerError(err)}\n`);
      return 1;
    }
  }

  return 0;
}

// ---------------------------------------------------------------------------
// mcp
// ---------------------------------------------------------------------------

async function handleMcp(options: IdentityOptions): Promise<number> {
  const isJson = options.format === 'json';
  const args = options.args ?? [];
  const sub = args[0];

  if (!sub || !['list', 'add', 'remove', 'attach'].includes(sub)) {
    process.stderr.write('Usage: opena2a identity mcp <list|add|remove|attach> [id]\n');
    process.stderr.write('\n');
    process.stderr.write('  list               List agent MCP server connections\n');
    process.stderr.write('  add <id>           Add an MCP server to agent\n');
    process.stderr.write('  remove <id>        Remove an MCP server from agent\n');
    process.stderr.write('  attach             Auto-discover and attach all MCP servers\n');
    return 1;
  }

  if (!targetServerUrl(options)) {
    process.stderr.write('No server configured. Run: opena2a login\n');
    return 1;
  }

  const { serverUrl, client: authedClient, agentId } = signedInToServer(options);
  if (!authedClient) {
    writeNotLoggedIn(serverUrl);
    return 1;
  }
  if (!agentId) {
    process.stderr.write(`No agent ID found. Register an agent first: ${IDENTITY_NEXT_STEPS.createAgent}\n`);
    return 1;
  }

  if (sub === 'list') {
    try {
      const resp = await authedClient.getAgentMCPs(agentId);
      const mcps = resp.mcpServers ?? [];
      if (isJson) {
        process.stdout.write(JSON.stringify({ agentId, mcpServers: mcps }, null, 2) + '\n');
        return 0;
      }
      process.stdout.write(bold('Agent MCP Servers') + '\n');
      process.stdout.write(gray('-'.repeat(50)) + '\n');
      if (mcps.length === 0) {
        process.stdout.write(dim('  No MCP servers connected.') + '\n');
      } else {
        for (const mcp of mcps) {
          const name = mcp.name ? `  ${cyan(mcp.name)}` : '';
          process.stdout.write(`  ${dim(mcp.id)}${name}\n`);
        }
      }
      process.stdout.write(gray('-'.repeat(50)) + '\n');
      process.stdout.write(dim(`  ${mcps.length} MCP server(s)`) + '\n');
      return 0;
    } catch (err) {
      process.stderr.write(`Failed to list MCP servers: ${formatServerError(err)}\n`);
      return 1;
    }
  }

  if (sub === 'attach') {
    try {
      // Import scanMcpServers from detect module
      const { scanMcpServers } = await import('./detect.js');
      const targetDir = options.dir ?? process.cwd();
      const discovered = scanMcpServers(targetDir);

      if (discovered.length === 0) {
        if (isJson) {
          process.stdout.write(JSON.stringify({ agentId, discovered: 0, attached: 0, servers: [] }, null, 2) + '\n');
        } else {
          process.stdout.write(dim('  No MCP servers discovered.') + '\n');
        }
        return 0;
      }

      // A request that never reached the server (connection refused, DNS
      // failure, proxy refusal, timeout) fails every later request the same
      // way, so report it once and stop instead of marking each server failed.
      const unreachable = (err: unknown): boolean => err instanceof AimServerError && err.statusCode === 0;
      // The org-level registry routes are not agent routes: a 404 there is
      // not "agent not found", so keep the client's message for it.
      const orgError = (err: unknown): string =>
        err instanceof AimServerError && err.statusCode === 404 ? err.message : formatServerError(err);

      // Get already-attached MCPs to deduplicate
      let existingNames: Set<string>;
      try {
        const existing = await authedClient.getAgentMCPs(agentId);
        existingNames = new Set((existing.mcpServers ?? []).map((m: any) => m.name));
      } catch (err) {
        process.stderr.write(`Failed to list the agent's MCP servers: ${formatServerError(err)}\n`);
        return 1;
      }

      // Get existing org-level MCP server entities for name→ID lookup
      const orgMcpMap: Map<string, string> = new Map();
      try {
        const orgMcps = await authedClient.listOrgMcpServers();
        for (const m of orgMcps.mcpServers ?? []) {
          orgMcpMap.set(m.name, m.id);
        }
      } catch (err) {
        process.stderr.write(`Failed to list the organization's MCP servers: ${orgError(err)}\n`);
        return 1;
      }

      const results: { name: string; status: string; error?: string }[] = [];

      for (const server of discovered) {
        if (existingNames.has(server.name)) {
          results.push({ name: server.name, status: 'already attached' });
          continue;
        }

        // Ensure MCP exists as org-level entity, then attach by ID
        let mcpEntityId = orgMcpMap.get(server.name);
        if (!mcpEntityId) {
          try {
            const created = await authedClient.createOrgMcpServer({
              name: server.name,
              description: `${server.name} (discovered by opena2a)`,
              url: `${server.transport ?? 'stdio'}://${server.name}`,
              transport: server.transport ?? 'stdio',
            });
            mcpEntityId = created.id;
          } catch (err) {
            if (unreachable(err)) {
              process.stderr.write(`Failed to create MCP server "${server.name}": ${formatServerError(err)}\n`);
              return 1;
            }
            results.push({ name: server.name, status: 'failed', error: `create: ${orgError(err)}` });
            continue;
          }
        }

        try {
          await authedClient.addMCPsToAgent(agentId, [mcpEntityId!]);
          results.push({ name: server.name, status: 'attached' });
        } catch (err) {
          if (unreachable(err)) {
            process.stderr.write(`Failed to attach MCP server "${server.name}": ${formatServerError(err)}\n`);
            return 1;
          }
          results.push({ name: server.name, status: 'failed', error: `attach: ${formatServerError(err)}` });
        }
      }

      const failedCount = results.filter(r => r.status === 'failed').length;

      if (isJson) {
        process.stdout.write(JSON.stringify({
          agentId,
          discovered: discovered.length,
          attached: results.filter(r => r.status === 'attached').length,
          servers: results,
        }, null, 2) + '\n');
        return failedCount > 0 ? 1 : 0;
      }

      process.stdout.write(bold('MCP Server Discovery') + '\n');
      process.stdout.write(gray('-'.repeat(50)) + '\n');
      for (const r of results) {
        const icon = r.status === 'attached' ? green('attached')
          : r.status === 'already attached' ? dim('already attached')
          : red('failed');
        process.stdout.write(`  ${cyan(r.name)} (${icon})\n`);
        if (r.error) process.stdout.write(`    ${red(r.error)}\n`);
      }
      process.stdout.write(gray('-'.repeat(50)) + '\n');
      const newCount = results.filter(r => r.status === 'attached').length;
      const failedNote = failedCount > 0 ? `, ${failedCount} failed` : '';
      process.stdout.write(dim(`  ${discovered.length} discovered, ${newCount} newly attached${failedNote}`) + '\n');
      return failedCount > 0 ? 1 : 0;
    } catch (err) {
      process.stderr.write(`Failed to discover MCP servers: ${err instanceof Error ? err.message : String(err)}\n`);
      return 1;
    }
  }

  const mcpId = args[1];
  if (!mcpId) {
    process.stderr.write(`Usage: opena2a identity mcp ${sub} <id>\n`);
    return 1;
  }

  if (sub === 'add') {
    try {
      await authedClient.addMCPsToAgent(agentId, [mcpId]);
      if (isJson) {
        process.stdout.write(JSON.stringify({ action: 'added', mcpServerId: mcpId, agentId }, null, 2) + '\n');
        return 0;
      }
      process.stdout.write(green(`MCP server "${mcpId}" added to agent ${agentId}.`) + '\n');
      return 0;
    } catch (err) {
      process.stderr.write(`Failed to add MCP server: ${formatServerError(err)}\n`);
      return 1;
    }
  }

  if (sub === 'remove') {
    try {
      await authedClient.removeMCPFromAgent(agentId, mcpId);
      if (isJson) {
        process.stdout.write(JSON.stringify({ action: 'removed', mcpServerId: mcpId, agentId }, null, 2) + '\n');
        return 0;
      }
      process.stdout.write(green(`MCP server "${mcpId}" removed from agent ${agentId}.`) + '\n');
      return 0;
    } catch (err) {
      process.stderr.write(`Failed to remove MCP server: ${formatServerError(err)}\n`);
      return 1;
    }
  }

  return 0;
}

// ---------------------------------------------------------------------------
// activity
// ---------------------------------------------------------------------------

async function handleActivity(options: IdentityOptions): Promise<number> {
  const isJson = options.format === 'json';
  const limit = options.limit ?? 10;

  if (!targetServerUrl(options)) {
    process.stderr.write('No server configured. Run: opena2a login\n');
    return 1;
  }

  const { serverUrl, client: authedClient, agentId } = signedInToServer(options);
  if (!authedClient) {
    writeNotLoggedIn(serverUrl);
    return 1;
  }
  if (!agentId) {
    process.stderr.write(`No agent ID found. Register an agent first: ${IDENTITY_NEXT_STEPS.createAgent}\n`);
    return 1;
  }

  try {
    const resp = await authedClient.getAgentActivity(agentId, { pageSize: limit });
    const events = resp.events ?? resp.activity ?? [];
    const total = resp.total ?? events.length;

    if (isJson) {
      process.stdout.write(JSON.stringify({ agentId, total, events }, null, 2) + '\n');
      return 0;
    }

    process.stdout.write(bold(`Agent Activity (${events.length} of ${total})`) + '\n');
    process.stdout.write(dim(`  Agent: ${agentId}`) + '\n');
    process.stdout.write(gray('-'.repeat(70)) + '\n');

    if (events.length === 0) {
      process.stdout.write(dim('  No activity events recorded.') + '\n');
    } else {
      for (const e of events) {
        const ts = (e.createdAt ?? e.timestamp ?? '').slice(0, 19).replace('T', ' ');
        const action = (e.action ?? e.type ?? '').padEnd(20);
        const detail = e.details ?? e.description ?? '';
        process.stdout.write(`  ${dim(ts)}  ${action} ${dim(detail)}\n`);
      }
    }
    process.stdout.write(gray('-'.repeat(70)) + '\n');
    return 0;
  } catch (err) {
    process.stderr.write(`Failed to fetch activity: ${formatServerError(err)}\n`);
    return 1;
  }
}

// ---------------------------------------------------------------------------
// suspend -- suspend agent on server
// ---------------------------------------------------------------------------

async function handleSuspend(options: IdentityOptions): Promise<number> {
  const isJson = options.format === 'json';

  const { serverUrl, client: authedClient, agentId } = signedInToServer(options);
  if (!authedClient) {
    writeNotLoggedIn(serverUrl);
    return 1;
  }
  if (!agentId) {
    process.stderr.write(`No agent connected to server. Run: ${IDENTITY_NEXT_STEPS.createAgent}\n`);
    return 1;
  }

  try {
    const resp = await authedClient.suspendAgent(agentId);

    if (isJson) {
      // The CLI's own keys come last, so a server member of the same name
      // cannot replace them; a body that is not an object adds nothing.
      const serverFields = resp && typeof resp === 'object' && !Array.isArray(resp) ? resp : {};
      process.stdout.write(JSON.stringify({ ...serverFields, action: 'suspended', agentId }, null, 2) + '\n');
      return 0;
    }

    process.stdout.write(green(`Agent ${agentId} suspended.`) + '\n');
    process.stdout.write(dim('  All operations for this agent are now paused.') + '\n');
    process.stdout.write(dim('  To reactivate: opena2a identity reactivate') + '\n');
    return 0;
  } catch (err) {
    process.stderr.write(`Failed to suspend agent: ${formatServerError(err)}\n`);
    return 1;
  }
}

// ---------------------------------------------------------------------------
// reactivate -- reactivate a suspended agent on server
// ---------------------------------------------------------------------------

async function handleReactivate(options: IdentityOptions): Promise<number> {
  const isJson = options.format === 'json';

  const { serverUrl, client: authedClient, agentId } = signedInToServer(options);
  if (!authedClient) {
    writeNotLoggedIn(serverUrl);
    return 1;
  }
  if (!agentId) {
    process.stderr.write(`No agent connected to server. Run: ${IDENTITY_NEXT_STEPS.createAgent}\n`);
    return 1;
  }

  try {
    const resp = await authedClient.reactivateAgent(agentId);

    if (isJson) {
      // The CLI's own keys come last, so a server member of the same name
      // cannot replace them; a body that is not an object adds nothing.
      const serverFields = resp && typeof resp === 'object' && !Array.isArray(resp) ? resp : {};
      process.stdout.write(JSON.stringify({ ...serverFields, action: 'reactivated', agentId }, null, 2) + '\n');
      return 0;
    }

    process.stdout.write(green(`Agent ${agentId} reactivated.`) + '\n');
    process.stdout.write(dim('  Agent operations have been resumed.') + '\n');
    return 0;
  } catch (err) {
    process.stderr.write(`Failed to reactivate agent: ${formatServerError(err)}\n`);
    return 1;
  }
}

// ---------------------------------------------------------------------------
// revoke -- revoke an agent on server
// ---------------------------------------------------------------------------

async function handleRevoke(options: IdentityOptions): Promise<number> {
  const isJson = options.format === 'json';

  const { serverUrl, client: authedClient, agentId } = signedInToServer(options);
  if (!authedClient) {
    writeNotLoggedIn(serverUrl);
    return 1;
  }
  if (!agentId) {
    process.stderr.write(`No agent connected to server. Run: ${IDENTITY_NEXT_STEPS.createAgent}\n`);
    return 1;
  }

  // Require --ci or explicit confirmation via --name matching
  if (!options.ci && !isJson) {
    process.stderr.write(red('WARNING: This will revoke the agent on the server.') + '\n');
    process.stderr.write('\n');
    process.stderr.write(`To confirm, run: opena2a identity revoke --ci\n`);
    process.stderr.write(`To temporarily disable instead: opena2a identity suspend\n`);
    return 1;
  }

  try {
    const resp = await authedClient.revokeAgent(agentId);

    if (isJson) {
      // The CLI states no retention period of its own: any time value in the
      // output is the server's, under the server's own member name. The CLI's
      // own keys come last, so a server member of the same name cannot
      // replace them.
      const serverFields = resp && typeof resp === 'object' && !Array.isArray(resp) ? resp : {};
      process.stdout.write(JSON.stringify({ ...serverFields, action: 'revoked', agentId }, null, 2) + '\n');
      return 0;
    }

    process.stdout.write(red(`Agent ${agentId} revoked.`) + '\n');
    process.stdout.write(dim('  To reactivate: opena2a identity reactivate') + '\n');
    return 0;
  } catch (err) {
    process.stderr.write(`Failed to revoke agent: ${formatServerError(err)}\n`);
    return 1;
  }
}
