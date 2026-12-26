import { readFileSync, writeFileSync, mkdirSync, existsSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { homedir } from 'node:os';

export interface ScanEntry {
  timestamp: string;
  command: string;
  target: string;
  findings: {
    critical: number;
    high: number;
    medium: number;
    low: number;
  };
  duration: number;
  contributed: boolean;
}

/**
 * One scan the Registry accepted from this machine. The entry is written to
 * the history file on this machine and is never sent anywhere.
 */
export interface SharedScanEntry {
  /** When the Registry accepted the scan, ISO 8601. */
  timestamp: string;
  /** Name of the package the scan was shared under. */
  packageName: string;
  /** Version of that package, when the request named one. */
  packageVersion?: string;
  /** Ecosystem the request named (`npm`, `pypi` or `github`), when it named one. */
  ecosystem?: string;
  /** The tool that made the scan. */
  tool: string;
  /** The URL the scan was sent to. */
  endpoint: string;
}

/** Lookups the Registry answered for this machine, counted on this machine. */
export interface LookupCounts {
  /** Packages the Registry returned an answer for. */
  answered: number;
  /** Those of them whose answer carried at least one shared scan. */
  withSharedScans: number;
}

export interface ScanHistory {
  version: 1;
  entries: ScanEntry[];
  /** The most recent shared scans, oldest first, capped like `entries`. */
  shared?: SharedScanEntry[];
  /** Every shared scan ever recorded here, including those the cap dropped. */
  sharedTotal?: number;
  lookups?: LookupCounts;
}

/** What `opena2a config contribute` prints, read from the history file alone. */
export interface SharedScanSummary {
  /** Scans the Registry accepted from this machine. */
  shared: number;
  /** When the last of them was accepted, or null when there is none. */
  lastSharedAt: string | null;
  /** Lookups the Registry answered. */
  lookups: number;
  /** Lookups whose answer carried at least one shared scan. */
  lookupsWithSharedScans: number;
}

const MAX_ENTRIES = 100;

function getHistoryPath(): string {
  return join(homedir(), '.opena2a', 'history.json');
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** A whole number of zero or more, or 0 for anything else. */
function wholeNumber(value: unknown): number {
  return typeof value === 'number' && Number.isInteger(value) && value >= 0 ? value : 0;
}

function isSharedScanEntry(value: unknown): value is SharedScanEntry {
  if (!isRecord(value)) return false;
  return (
    typeof value.timestamp === 'string' &&
    !Number.isNaN(Date.parse(value.timestamp)) &&
    typeof value.packageName === 'string' &&
    value.packageName !== '' &&
    typeof value.tool === 'string' &&
    typeof value.endpoint === 'string'
  );
}

/**
 * The history file as it is on disk. A file that is missing, is not JSON or
 * is not a history object reads as an empty history. A part of it that is
 * not what this file writes (a `shared` list that is not a list, an entry
 * with no package name, a count that is not a whole number) is left out, so
 * that a damaged file never stops the command that reads it.
 */
export function loadScanHistory(): ScanHistory {
  const historyPath = getHistoryPath();
  let raw: unknown;
  try {
    raw = JSON.parse(readFileSync(historyPath, 'utf-8'));
  } catch {
    return { version: 1, entries: [] };
  }
  if (!isRecord(raw)) return { version: 1, entries: [] };

  const history: ScanHistory = {
    version: 1,
    entries: Array.isArray(raw.entries) ? (raw.entries as ScanEntry[]) : [],
  };
  if (Array.isArray(raw.shared)) {
    history.shared = raw.shared.filter(isSharedScanEntry);
  }
  if (raw.sharedTotal !== undefined) {
    history.sharedTotal = wholeNumber(raw.sharedTotal);
  }
  if (isRecord(raw.lookups)) {
    const answered = wholeNumber(raw.lookups.answered);
    history.lookups = {
      answered,
      withSharedScans: Math.min(wholeNumber(raw.lookups.withSharedScans), answered),
    };
  }
  return history;
}

function saveScanHistory(history: ScanHistory): void {
  const historyPath = getHistoryPath();
  const historyDir = dirname(historyPath);

  if (!existsSync(historyDir)) {
    mkdirSync(historyDir, { recursive: true, mode: 0o700 });
  }

  writeFileSync(historyPath, JSON.stringify(history, null, 2) + '\n', {
    mode: 0o600,
  });
}

export function appendScanEntry(entry: ScanEntry): void {
  const history = loadScanHistory();
  history.entries.push(entry);

  // Keep only the most recent entries
  if (history.entries.length > MAX_ENTRIES) {
    history.entries = history.entries.slice(-MAX_ENTRIES);
  }

  saveScanHistory(history);
}

export function getLastScan(): ScanEntry | null {
  const history = loadScanHistory();
  return history.entries.length > 0
    ? history.entries[history.entries.length - 1]
    : null;
}

export function getRecentScans(count: number = 10): ScanEntry[] {
  const history = loadScanHistory();
  return history.entries.slice(-count);
}

/**
 * Writes one accepted share to the history file: the time, the package name,
 * the version and ecosystem when the request named them, the tool and the
 * endpoint. Only these six fields are kept, whatever else the caller's
 * object carries, and an entry with no package name or no readable time is
 * not written. The list keeps the most recent 100 shares; `sharedTotal`
 * counts every share, so the number shown does not stop at the cap. Nothing
 * is sent and nothing is printed.
 */
export function recordSharedScan(entry: SharedScanEntry): void {
  // An entry this file would not read back is not written or counted.
  if (!isSharedScanEntry(entry)) return;
  const history = loadScanHistory();
  const kept: SharedScanEntry = {
    timestamp: entry.timestamp,
    packageName: entry.packageName,
    tool: entry.tool,
    endpoint: entry.endpoint,
  };
  if (typeof entry.packageVersion === 'string' && entry.packageVersion !== '') kept.packageVersion = entry.packageVersion;
  if (typeof entry.ecosystem === 'string' && entry.ecosystem !== '') kept.ecosystem = entry.ecosystem;

  const before = history.shared ?? [];
  history.sharedTotal = Math.max(history.sharedTotal ?? 0, before.length) + 1;
  history.shared = [...before, kept].slice(-MAX_ENTRIES);

  saveScanHistory(history);
}

/**
 * Counts lookups the Registry answered, in the history file. `sharedScans`
 * holds one number for each package the Registry returned an answer for: the
 * count of shared scans that answer carried. A lookup with no answer is not
 * counted, and an empty list writes nothing. Only the two totals are kept,
 * not the packages looked up. Nothing is sent and nothing is printed.
 */
export function recordLookups(sharedScans: readonly number[]): void {
  if (sharedScans.length === 0) return;
  const history = loadScanHistory();
  const lookups = history.lookups ?? { answered: 0, withSharedScans: 0 };
  history.lookups = {
    answered: lookups.answered + sharedScans.length,
    withSharedScans: lookups.withSharedScans + sharedScans.filter((n) => typeof n === 'number' && n > 0).length,
  };
  saveScanHistory(history);
}

/** The counts `opena2a config contribute` prints, from the history file alone. */
export function getSharedScanSummary(): SharedScanSummary {
  const history = loadScanHistory();
  const shared = history.shared ?? [];
  return {
    shared: Math.max(history.sharedTotal ?? 0, shared.length),
    lastSharedAt: shared.length > 0 ? shared[shared.length - 1].timestamp : null,
    lookups: history.lookups?.answered ?? 0,
    lookupsWithSharedScans: history.lookups?.withSharedScans ?? 0,
  };
}

/** Whether two URLs name the same host and port, whatever their path or the case of the host. */
function sameEndpointHost(a: string, b: string): boolean {
  try {
    return new URL(a).host.toLowerCase() === new URL(b).host.toLowerCase();
  } catch {
    return false;
  }
}

/**
 * When this machine last shared a scan of the package a lookup asks about,
 * or null when the history file holds no such share. The package name must
 * match exactly. When the lookup names an ecosystem, only a share recorded
 * with that ecosystem matches, so a scan of an npm package is not reported
 * for a PyPI package of the same name. When the lookup names the Registry it
 * asked, only a share sent to that host matches.
 */
export function findSharedScan(
  packageName: string,
  where: { ecosystem?: string; registryUrl?: string } = {},
): string | null {
  const shared = loadScanHistory().shared ?? [];
  for (let i = shared.length - 1; i >= 0; i--) {
    const entry = shared[i];
    if (entry.packageName !== packageName) continue;
    if (where.ecosystem !== undefined && entry.ecosystem !== where.ecosystem) continue;
    if (where.registryUrl !== undefined && !sameEndpointHost(entry.endpoint, where.registryUrl)) continue;
    return entry.timestamp;
  }
  return null;
}
