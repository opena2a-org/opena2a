/**
 * The agent type `opena2a identity create --type <type>` records for the
 * local identity.
 *
 * aim-core stores the type in identity.json, as given. Which types the option
 * takes is decided here.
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

const IDENTITY_FILE = 'identity.json';

export function isAgentType(value: unknown): value is AgentType {
  return typeof value === 'string' && (AGENT_TYPES as ReadonlyArray<string>).includes(value);
}

/**
 * The ID, name and type (when it has one) of the identity stored in dataDir,
 * or null when there is no identity file or it cannot be read as one. Only reads: unlike aim-core's
 * getIdentity(), asking never creates an identity. The secret key in the
 * file is not returned.
 */
export function readStoredIdentity(dataDir: string): { agentId: string; agentName: string; agentType?: string } | null {
  try {
    const parsed: unknown = JSON.parse(fs.readFileSync(path.join(dataDir, IDENTITY_FILE), 'utf-8'));
    if (typeof parsed !== 'object' || parsed === null) return null;
    const { agentId, agentName, agentType } = parsed as { agentId?: unknown; agentName?: unknown; agentType?: unknown };
    if (typeof agentId !== 'string' || agentId === '') return null;
    return {
      agentId,
      agentName: typeof agentName === 'string' ? agentName : '',
      ...(typeof agentType === 'string' && agentType !== '' ? { agentType } : {}),
    };
  } catch {
    return null;
  }
}
