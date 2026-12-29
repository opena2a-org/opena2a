/** Options for creating an AIMCore instance */
export interface AIMCoreOptions {
  /** Human-readable agent name */
  agentName: string;
  /** Directory for identity keys, audit log, and config. Defaults to $OPENA2A_HOME/aim-core, or ~/.opena2a/aim-core when OPENA2A_HOME is unset */
  dataDir?: string;
  /** Optional AIM server URL for fleet reporting */
  serverUrl?: string;
  /** Agent type to store with the identity when this instance creates it. An identity that already exists is not changed: use setAgentType() for that */
  agentType?: string;
}

/** Ed25519 identity for an agent */
export interface AIMIdentity {
  /** Agent's unique identifier (derived from public key) */
  agentId: string;
  /** Ed25519 public key (base64) */
  publicKey: string;
  /** Agent name from config */
  agentName: string;
  /** Agent type (e.g. "custom"), when one was given. Informational: it is stored as given and not verified */
  agentType?: string;
  /** ISO timestamp of identity creation */
  createdAt: string;
}

/** Stored identity (includes secret key — never exported via getIdentity) */
export interface StoredIdentity extends AIMIdentity {
  /** Ed25519 secret key (base64) — 64 bytes: 32 private + 32 public */
  secretKey: string;
}

/** A single audit event */
export interface AuditEvent {
  /** ISO timestamp */
  timestamp: string;
  /** Plugin that generated the event */
  plugin: string;
  /** Action performed */
  action: string;
  /** Target resource */
  target: string;
  /** Result: allowed, denied, error */
  result: 'allowed' | 'denied' | 'error';
  /** Event type in the vocabulary of AIP section 9 (e.g. "identity_created"), on the events that have one */
  type?: string;
  /** ID of the agent the event is about, on the events that have a type */
  agentId?: string;
  /** Optional metadata */
  metadata?: Record<string, unknown>;
  /** Position in the chain, counted from 1. Absent on lines written before the chain began */
  seq?: number;
  /** SHA-256 (hex) of the bytes of the previous line; 64 zeros on the first line of a log */
  prevHash?: string;
  /** Ed25519 signature (base64) by the agent key over the line without `sig`. Absent on lines written before the agent had a key */
  sig?: string;
}

/** Input for logging an event (timestamp and the chain fields are added automatically) */
export type AuditEventInput = Omit<AuditEvent, 'timestamp' | 'seq' | 'prevHash' | 'sig'>;

/** The first line that fails in verifyAuditLog() */
export interface AuditVerifyFailure {
  /** Name of the file the line is in (audit.jsonl or a rotated file) */
  file: string;
  /** Position of the line in that file, counted from 1 */
  line: number;
  /** The `seq` the line carries, when it has a usable one */
  seq?: number;
  /** What did not match */
  reason: string;
}

/** Result of verifyAuditLog() */
export interface AuditVerifyResult {
  /** true when no line failed */
  ok: boolean;
  /** The first line that failed; absent when ok is true */
  failure?: AuditVerifyFailure;
  /** Lines read, the failing one included */
  lines: number;
  /** Chained lines whose `sig` matched the agent key */
  signed: number;
  /** Chained lines without `sig`, accepted as written before the agent had a key: no signed line comes before them and, when the directory holds a key, each is dated before the key was created */
  unsigned: number;
  /** Lines without `seq` and `prevHash`: written before the chain began */
  beforeChain: number;
  /** true when the first chained line continues from a file that is gone, so the log was checked from that line on */
  predecessorMissing: boolean;
  /** The counts above in words, and a line that says so when the log was read without the writers' lock */
  notes: string[];
}

/** Options for reading audit events */
export interface AuditReadOptions {
  /** Maximum number of events to return */
  limit?: number;
  /** Only return events after this ISO timestamp */
  since?: string;
}

/** Capability policy loaded from YAML */
export interface CapabilityPolicy {
  /** Policy version */
  version: string;
  /** Default action when no rule matches */
  defaultAction: 'allow' | 'deny';
  /** Capability rules (evaluated in order, first match wins) */
  rules: CapabilityRule[];
}

/** A single capability rule */
export interface CapabilityRule {
  /** Capability pattern (e.g., "db:read", "net:*", "fs:write:/tmp/*") */
  capability: string;
  /** Action for this rule */
  action: 'allow' | 'deny';
  /** Optional: restrict to specific plugins */
  plugins?: string[];
}

/** Trust score result */
export interface TrustScore {
  /** Overall trust score (0-1) */
  overall: number;
  /** Trust score as integer (0-100) */
  score: number;
  /** Descriptive grade: strong (80-100), good (60-79), moderate (40-59), improving (20-39), needs-attention (0-19) */
  grade: string;
  /** Individual factor scores */
  factors: TrustFactors;
  /** ISO timestamp of calculation */
  calculatedAt: string;
}

/** Individual trust factor scores (each 0-1) */
export interface TrustFactors {
  /** Identity verified (Ed25519 key exists and is valid) */
  identity: number;
  /** Capabilities declared and enforced */
  capabilities: number;
  /** Audit logging active */
  auditLog: number;
  /** Secrets managed (not hardcoded) */
  secretsManaged: number;
  /** Configuration signed */
  configSigned: number;
  /** Skills integrity verified */
  skillsVerified: number;
  /** Network access controlled */
  networkControlled: number;
  /** Heartbeat monitoring active */
  heartbeatMonitored: number;
}

/** Hints provided by plugins to inform trust calculation */
export interface TrustHints {
  // Core factors (mapped to trust score weights)
  secretsManaged?: boolean;
  configSigned?: boolean;
  skillsVerified?: boolean;
  networkControlled?: boolean;
  heartbeatMonitored?: boolean;

  // Extended plugin signals (8-plugin coverage)
  sessionsProtected?: boolean;
  promptsGuarded?: boolean;
  daemonHardened?: boolean;
  dlpEnabled?: boolean;
  runtimeProtected?: boolean;
}
