/**
 * The agent type `opena2a identity create --type <type>` records for the
 * local identity.
 *
 * aim-core's identity.json holds the key pair and has no type field, so the
 * type is kept beside it in agent-type.json, in the same data directory,
 * together with the ID of the identity it was given to. A type recorded for
 * one identity is never read as the type of another: when identity.json is
 * replaced, the agent ID changes and the old record no longer applies.
 */
import * as fs from 'node:fs';
import * as path from 'node:path';

/** The agent types of AIP section 3.4: the only values --type takes. */
export const AGENT_TYPES = [
  'claude',
  'gpt',
  'gemini',
  'langchain',
  'crewai',
  'autogen',
  'semantic-kernel',
  'mcp-server',
  'a2a-agent',
  'custom',
] as const;

export type AgentType = (typeof AGENT_TYPES)[number];

/** The file in the aim-core data directory that holds the recorded type. */
export const AGENT_TYPE_FILE = 'agent-type.json';

const IDENTITY_FILE = 'identity.json';

export function isAgentType(value: unknown): value is AgentType {
  return typeof value === 'string' && (AGENT_TYPES as ReadonlyArray<string>).includes(value);
}

/**
 * The ID and name of the identity stored in dataDir, or null when there is
 * no identity file or it cannot be read as one. Only reads: unlike aim-core's
 * getIdentity(), asking never creates an identity. The secret key in the
 * file is not returned.
 */
export function readStoredIdentity(dataDir: string): { agentId: string; agentName: string } | null {
  try {
    const parsed: unknown = JSON.parse(fs.readFileSync(path.join(dataDir, IDENTITY_FILE), 'utf-8'));
    if (typeof parsed !== 'object' || parsed === null) return null;
    const { agentId, agentName } = parsed as { agentId?: unknown; agentName?: unknown };
    if (typeof agentId !== 'string' || agentId === '') return null;
    return { agentId, agentName: typeof agentName === 'string' ? agentName : '' };
  } catch {
    return null;
  }
}

/**
 * The type recorded for the identity `agentId`, or undefined when none is
 * recorded for it: no file, a file that cannot be read, a record made for
 * another identity, or a value outside AGENT_TYPES.
 */
export function readAgentType(dataDir: string, agentId: string): AgentType | undefined {
  try {
    const parsed: unknown = JSON.parse(fs.readFileSync(path.join(dataDir, AGENT_TYPE_FILE), 'utf-8'));
    if (typeof parsed !== 'object' || parsed === null) return undefined;
    const record = parsed as { agentId?: unknown; agentType?: unknown };
    if (record.agentId !== agentId) return undefined;
    return isAgentType(record.agentType) ? record.agentType : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Record `agentType` as the type of the identity `agentId`. The file is
 * written beside identity.json, owner-only, through a temporary file that is
 * renamed into place, so a reader sees the old record or the new one.
 */
export function writeAgentType(dataDir: string, agentId: string, agentType: AgentType): void {
  fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  const file = path.join(dataDir, AGENT_TYPE_FILE);
  const tmp = `${file}.tmp.${process.pid}`;
  fs.rmSync(tmp, { force: true });
  fs.writeFileSync(tmp, `${JSON.stringify({ agentId, agentType }, null, 2)}\n`, {
    encoding: 'utf-8',
    mode: 0o600,
    flag: 'wx',
  });
  fs.renameSync(tmp, file);
}
