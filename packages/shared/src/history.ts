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
 * One scan the Registry accepted from this machine. These five fields are the
 * whole record of a share. It is written to the history file on this machine
 * and read from there; nothing sends it anywhere.
 */
export interface SharedScan {
  /** When the scan was shared, ISO 8601. */
  timestamp: string;
  /** Name of the package the scan describes. */
  packageName: string;
  /** Version of that package, when the scan named one. */
  packageVersion?: string;
  /** The scanner that produced the scan. */
  tool: string;
  /** The URL that accepted the scan. */
  endpoint: string;
}

/** Registry lookups made from this machine, counted on this machine. */
export interface LookupCounts {
  /** Lookups the Registry answered. */
  answered: number;
  /** Those answers that counted at least one shared scan. */
  withSharedScans: number;
}

export interface ScanHistory {
  version: 1;
  entries: ScanEntry[];
  /** The most recent accepted shares, oldest first; at most MAX_ENTRIES. */
  shared?: SharedScan[];
  /** Every accepted share, including those no longer listed in `shared`. */
  sharedCount?: number;
  lookups?: LookupCounts;
}

/** What `opena2a config contribute` prints about sharing, read from the history file. */
export interface SharingSummary {
  /** Scans the Registry accepted from this machine. */
  sharedCount: number;
  /** Time of the most recent accepted share, or null when there is none. */
  lastSharedAt: string | null;
  lookupsAnswered: number;
  lookupsWithSharedScans: number;
}

const MAX_ENTRIES = 100;

function getHistoryPath(): string {
  return join(homedir(), '.opena2a', 'history.json');
}

function count(value: unknown): number {
  return typeof value === 'number' && Number.isFinite(value) && value > 0 ? Math.floor(value) : 0;
}

function isSharedScan(value: unknown): value is SharedScan {
  if (typeof value !== 'object' || value === null) return false;
  const s = value as Record<string, unknown>;
  return typeof s.timestamp === 'string' && typeof s.packageName === 'string';
}

export function loadScanHistory(): ScanHistory {
  const historyPath = getHistoryPath();
  try {
    const raw = readFileSync(historyPath, 'utf-8');
    const parsed: unknown = JSON.parse(raw);
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
      return { version: 1, entries: [] };
    }
    // A file written by hand or cut short may lack a list; every reader
    // below is given one.
    const history = parsed as ScanHistory;
    if (!Array.isArray(history.entries)) history.entries = [];
    return history;
  } catch {
    return { version: 1, entries: [] };
  }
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

function sharedScans(history: ScanHistory): SharedScan[] {
  return Array.isArray(history.shared) ? history.shared.filter(isSharedScan) : [];
}

/**
 * Add one accepted share to the history file: its time, package name,
 * package version, tool and endpoint. The list keeps the most recent
 * MAX_ENTRIES shares; `sharedCount` goes on counting past that.
 */
export function recordSharedScan(share: SharedScan): void {
  const history = loadScanHistory();
  const listed = sharedScans(history);
  const entry: SharedScan = {
    timestamp: share.timestamp,
    packageName: share.packageName,
    ...(share.packageVersion ? { packageVersion: share.packageVersion } : {}),
    tool: share.tool,
    endpoint: share.endpoint,
  };
  history.shared = [...listed, entry].slice(-MAX_ENTRIES);
  history.sharedCount = Math.max(count(history.sharedCount), listed.length) + 1;
  saveScanHistory(history);
}

/**
 * Count Registry lookups made from this machine: `answered` lookups the
 * Registry answered, `withSharedScans` of which counted at least one shared
 * scan. Only the two totals are kept, not the packages looked up.
 */
export function recordLookups(answered: number, withSharedScans: number): void {
  const add = count(answered);
  if (add === 0) return;
  const history = loadScanHistory();
  history.lookups = {
    answered: count(history.lookups?.answered) + add,
    withSharedScans: count(history.lookups?.withSharedScans) + Math.min(count(withSharedScans), add),
  };
  saveScanHistory(history);
}

/** The most recent share of `packageName` listed in the history file, or null. */
export function getLastSharedScan(packageName: string): SharedScan | null {
  const listed = sharedScans(loadScanHistory());
  for (let i = listed.length - 1; i >= 0; i--) {
    if (listed[i].packageName === packageName) return listed[i];
  }
  return null;
}

/** The counts `opena2a config contribute` prints, all read from the history file. */
export function getSharingSummary(): SharingSummary {
  const history = loadScanHistory();
  const listed = sharedScans(history);
  const answered = count(history.lookups?.answered);
  return {
    sharedCount: Math.max(count(history.sharedCount), listed.length),
    lastSharedAt: listed.length > 0 ? listed[listed.length - 1].timestamp : null,
    lookupsAnswered: answered,
    lookupsWithSharedScans: Math.min(count(history.lookups?.withSharedScans), answered),
  };
}
