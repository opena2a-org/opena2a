/**
 * The contribution format as it leaves the machine.
 *
 * `types.ts` describes the format to the compiler; this file is the same
 * format at run time. `toWire` builds the request body from a batch by
 * copying only the keys listed here, so a key that is not in the list is
 * not sent, whatever object a caller hands to `submitBatch`.
 *
 * The README carries the same list as a table; a test fails when the two
 * differ.
 */

import type { ContributionBatch } from './types.js';
import { CONTRIBUTION_ORIGINS, SEND_ORIGIN } from './origin.js';

/** What a key holds. A value of another kind is not copied. */
type Kind = 'string' | 'number' | 'boolean' | 'object' | 'list of objects' | 'list of strings';

const EVENT = 'events[].';
const SCAN = `${EVENT}scanSummary.`;

function suppressionRow(prefix: string): Array<[string, Kind]> {
  return [
    [`${prefix}checkId`, 'string'],
    [`${prefix}name`, 'string'],
    [`${prefix}category`, 'string'],
    [`${prefix}severity`, 'string'],
    [`${prefix}count`, 'number'],
    [`${prefix}suppressedBy`, 'string'],
  ];
}

/** Every key of the format, by its path in the batch, with the kind of value it holds. */
const FORMAT: ReadonlyMap<string, Kind> = new Map<string, Kind>([
  // The batch
  ['contributorToken', 'string'],
  ['events', 'list of objects'],
  ['submittedAt', 'string'],
  // Copied only while `SEND_ORIGIN` is on; see `toWire`.
  ['origin', 'string'],

  // An event
  [`${EVENT}type`, 'string'],
  [`${EVENT}tool`, 'string'],
  [`${EVENT}toolVersion`, 'string'],
  [`${EVENT}timestamp`, 'string'],

  [`${EVENT}package`, 'object'],
  [`${EVENT}package.name`, 'string'],
  [`${EVENT}package.version`, 'string'],
  [`${EVENT}package.ecosystem`, 'string'],

  // Scan summary
  [`${EVENT}scanSummary`, 'object'],
  [`${SCAN}totalChecks`, 'number'],
  [`${SCAN}passed`, 'number'],
  [`${SCAN}critical`, 'number'],
  [`${SCAN}high`, 'number'],
  [`${SCAN}medium`, 'number'],
  [`${SCAN}low`, 'number'],
  [`${SCAN}score`, 'number'],
  [`${SCAN}verdict`, 'string'],
  [`${SCAN}durationMs`, 'number'],
  [`${SCAN}exitCode`, 'number'],
  [`${SCAN}rawScore`, 'number'],
  [`${SCAN}scoreClamped`, 'boolean'],
  [`${SCAN}suppressed`, 'list of objects'],
  ...suppressionRow(`${SCAN}suppressed[].`),
  [`${SCAN}outOfScope`, 'list of objects'],
  ...suppressionRow(`${SCAN}outOfScope[].`),

  // Detection summary
  [`${EVENT}detectionSummary`, 'object'],
  [`${EVENT}detectionSummary.agentsFound`, 'number'],
  [`${EVENT}detectionSummary.mcpServersFound`, 'number'],
  [`${EVENT}detectionSummary.frameworkTypes`, 'list of strings'],

  // Behavior summary
  [`${EVENT}behaviorSummary`, 'object'],
  [`${EVENT}behaviorSummary.interactions`, 'number'],
  [`${EVENT}behaviorSummary.successRate`, 'number'],
  [`${EVENT}behaviorSummary.anomalies`, 'number'],
  [`${EVENT}behaviorSummary.protocols`, 'list of strings'],

  // Adoption summary
  [`${EVENT}adoptionSummary`, 'object'],
  [`${EVENT}adoptionSummary.backendType`, 'string'],
]);

/**
 * Every key allowed in a batch, an event, each summary and a suppression
 * row, written as its path in the batch (`events[].package.name`). Nothing
 * outside this list is sent. `origin` is in the list and is sent only while
 * `SEND_ORIGIN` is on.
 */
export const CONTRIBUTION_WIRE_KEYS: readonly string[] = Object.freeze([...FORMAT.keys()]);

/** The values `events[].type` may hold. */
export const CONTRIBUTION_TYPES: readonly string[] = Object.freeze([
  'scan_result',
  'scan_ping',
  'detection',
  'behavior',
  'interaction',
  'adoption',
]);

/**
 * The values `events[].scanSummary.verdict` may hold: the spellings the
 * OpenA2A tools send today.
 */
export const CONTRIBUTION_VERDICTS: readonly string[] = Object.freeze([
  'pass',
  'warn',
  'warnings',
  'warning',
  'fail',
  'safe',
  'blocked',
]);

/**
 * The values `events[].package.ecosystem` may hold. The Registry keeps an
 * event for `npm`, `pypi` or `github`; the rest are the package kinds the
 * OpenA2A tools put in this key today when a scan has no ecosystem.
 */
export const CONTRIBUTION_ECOSYSTEMS: readonly string[] = Object.freeze([
  'npm',
  'pypi',
  'github',
  'mcp_server',
  'a2a_agent',
  'skill',
  'ai_tool',
  'llm',
  'library',
  'governance',
  'trust',
]);

/** The values a suppression row's `severity` may hold. */
export const CONTRIBUTION_SEVERITIES: readonly string[] = Object.freeze([
  'critical',
  'high',
  'medium',
  'low',
  'info',
]);

/** Letters, digits and `.` `_` `-` `@` `/`: what `tool`, `checkId` and `package.name` may be made of. */
const NAME_CHARACTERS = /^[A-Za-z0-9._\-@/]*$/;

/** An event `toWire` left out of the body, by its place in the batch, and why. */
export interface DroppedEvent {
  /** Index of the event in the batch handed to `toWire`. */
  index: number;
  /** The key that ruled the event out and what was wrong with it. Never the value. */
  reason: string;
}

export interface WireResult {
  /** The body to send: allowed keys only, dropped events left out. */
  batch: ContributionBatch;
  dropped: DroppedEvent[];
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Copy the allowed keys of `source`, in the order `source` has them. A key
 * is kept when its path is in the format and its value is of the kind the
 * format gives it, or `null`.
 */
function copyAllowed(source: Record<string, unknown>, prefix: string): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(source)) {
    const path = prefix + key;
    const kind = FORMAT.get(path);
    if (kind === undefined) continue;
    if (value === null) {
      out[key] = null;
      continue;
    }
    switch (kind) {
      case 'string':
      case 'number':
      case 'boolean':
        if (typeof value === kind) out[key] = value;
        break;
      case 'object':
        if (isRecord(value)) out[key] = copyAllowed(value, `${path}.`);
        break;
      case 'list of objects':
        if (Array.isArray(value)) {
          out[key] = value.filter(isRecord).map((row) => copyAllowed(row, `${path}[].`));
        }
        break;
      case 'list of strings':
        if (Array.isArray(value)) out[key] = value.filter((item) => typeof item === 'string');
        break;
    }
  }
  return out;
}

function nameProblem(key: string, value: unknown): string | null {
  if (typeof value !== 'string') return `${key} is not a string`;
  if (!NAME_CHARACTERS.test(value)) {
    return `${key} has a character outside letters, digits, . _ - @ /`;
  }
  return null;
}

function listProblem(key: string, value: unknown, allowed: readonly string[]): string | null {
  return typeof value === 'string' && allowed.includes(value) ? null : `${key} is not an allowed value`;
}

/** Why a copied event may not be sent, or null when it may. */
function eventProblem(event: Record<string, unknown>): string | null {
  let problem = listProblem('type', event.type, CONTRIBUTION_TYPES) ?? nameProblem('tool', event.tool);
  if (problem) return problem;

  const pkg = event.package;
  if (isRecord(pkg)) {
    problem = nameProblem('package.name', pkg.name);
    if (problem) return problem;
    if (pkg.ecosystem !== undefined && pkg.ecosystem !== null) {
      problem = listProblem('package.ecosystem', pkg.ecosystem, CONTRIBUTION_ECOSYSTEMS);
      if (problem) return problem;
    }
  }

  const scan = event.scanSummary;
  if (isRecord(scan)) {
    problem = listProblem('scanSummary.verdict', scan.verdict, CONTRIBUTION_VERDICTS);
    if (problem) return problem;
    for (const list of ['suppressed', 'outOfScope']) {
      const rows = scan[list];
      if (!Array.isArray(rows)) continue;
      for (const row of rows as Array<Record<string, unknown>>) {
        problem =
          listProblem(`scanSummary.${list}[].severity`, row.severity, CONTRIBUTION_SEVERITIES) ??
          nameProblem(`scanSummary.${list}[].checkId`, row.checkId);
        if (problem) return problem;
      }
    }
  }

  return null;
}

/**
 * The body `submitBatch` sends for `batch`.
 *
 * Copies only the keys in `CONTRIBUTION_WIRE_KEYS`, in the order the batch
 * has them, so a batch that already holds nothing else comes out the same.
 * An event is left out, and reported in `dropped`, when its `type`, its
 * `scanSummary.verdict`, its `package.ecosystem` or a suppression row's
 * `severity` is not in the closed list for that key, or when its `tool`,
 * its `package.name` or a suppression row's `checkId` has a character
 * outside letters, digits, `.`, `_`, `-`, `@`, `/`.
 *
 * `origin` is copied only while `SEND_ORIGIN` is on and only when it holds
 * one of `CONTRIBUTION_ORIGINS`. Otherwise the key alone is left out: it
 * never causes an event or the batch to be dropped.
 */
export function toWire(batch: ContributionBatch): WireResult {
  const dropped: DroppedEvent[] = [];
  const source = batch as unknown as Record<string, unknown>;
  const events: Array<Record<string, unknown>> = [];

  const given: unknown[] = Array.isArray(source.events) ? source.events : [];
  given.forEach((entry, index) => {
    if (!isRecord(entry)) {
      dropped.push({ index, reason: 'event is not an object' });
      return;
    }
    const event = copyAllowed(entry, EVENT);
    const problem = eventProblem(event);
    if (problem) {
      dropped.push({ index, reason: problem });
      return;
    }
    events.push(event);
  });

  const out = copyAllowed({ ...source, events: null }, '');
  out.events = events;
  if (!SEND_ORIGIN || !(CONTRIBUTION_ORIGINS as readonly unknown[]).includes(out.origin)) {
    delete out.origin;
  }
  return { batch: out as unknown as ContributionBatch, dropped };
}
