/**
 * The local record of what this machine shared with the Registry, and of the
 * lookups the Registry answered for it.
 *
 * Both are kept in the history file on this machine
 * (`~/.opena2a/history.json`) and read by `opena2a config contribute`, and by
 * `opena2a detect --registry` for the packages it looks up. The
 * file is never sent: nothing here makes a request, and nothing here prints.
 * A record that cannot be written is dropped without an error, so a share or
 * a lookup ends the same way with or without it.
 */

interface SharedHistory {
  recordSharedScan?: (entry: {
    timestamp: string;
    packageName: string;
    packageVersion?: string;
    ecosystem?: string;
    tool: string;
    endpoint: string;
  }) => void;
  recordLookups?: (sharedScans: readonly number[]) => void;
  getSharedScanSummary?: () => ShareSummary;
  findSharedScan?: (packageName: string, where?: { ecosystem?: string; registryUrl?: string }) => string | null;
}

/** The counts `opena2a config contribute` prints. */
export interface ShareSummary {
  /** Scans the Registry accepted from this machine. */
  shared: number;
  /** When the last of them was accepted (ISO 8601), or null when there is none. */
  lastSharedAt: string | null;
  /** Lookups the Registry answered. */
  lookups: number;
  /** Lookups whose answer carried at least one shared scan. */
  lookupsWithSharedScans: number;
}

/**
 * The history functions of `@opena2a/shared`. The package is CommonJS, and a
 * loader may put its exports on the module, on `default`, or on both, so each
 * function is taken from wherever it is one. A copy of the package that has
 * no such function gives none, and the callers below then do nothing.
 */
async function loadHistory(): Promise<SharedHistory> {
  const shared = (await import('@opena2a/shared')) as any;
  const pick = (name: keyof SharedHistory): any => {
    for (const source of [shared, shared?.default]) {
      try {
        if (typeof source?.[name] === 'function') return source[name];
      } catch {
        // A module that refuses the read has no such function.
      }
    }
    return undefined;
  };
  return {
    recordSharedScan: pick('recordSharedScan'),
    recordLookups: pick('recordLookups'),
    getSharedScanSummary: pick('getSharedScanSummary'),
    findSharedScan: pick('findSharedScan'),
  };
}

/** One share the Registry accepted, as the local record keeps it. */
export interface AcceptedShare {
  /** Name of the package the scan was shared under. */
  packageName: string;
  /** Version of that package, when the request named one. */
  packageVersion?: string | null;
  /** Ecosystem the request named, when it named one. */
  ecosystem?: string;
  /** The tool that made the scan. */
  tool: string;
  /** The URL the scan was sent to. */
  endpoint: string;
}

/**
 * Writes one accepted share to the history file: the time of this call, the
 * package name, the version and ecosystem when the request named them, the
 * tool and the endpoint. Call it only after the Registry accepted the scan.
 */
export async function recordAcceptedShare(share: AcceptedShare): Promise<void> {
  // A report parsed from a scanner's JSON carries whatever the scanner
  // printed; a share with no package name is not a share of a package.
  if (typeof share.packageName !== 'string' || share.packageName === '') return;
  try {
    const history = await loadHistory();
    if (typeof history.recordSharedScan !== 'function') return;
    history.recordSharedScan({
      timestamp: new Date().toISOString(),
      packageName: share.packageName,
      packageVersion: typeof share.packageVersion === 'string' ? share.packageVersion : undefined,
      ecosystem: share.ecosystem,
      tool: typeof share.tool === 'string' ? share.tool : 'opena2a-cli',
      endpoint: share.endpoint,
    });
  } catch {
    // The share itself is done; only the local note of it is missing.
  }
}

/**
 * Adds lookups the Registry answered to the two counts in the history file:
 * how many packages it returned an answer for, and how many of those answers
 * carried at least one shared scan. `sharedScans` holds, for each answer, the
 * number of shared scans it carried. The package names are not kept.
 */
export async function recordAnsweredLookups(sharedScans: readonly number[]): Promise<void> {
  if (sharedScans.length === 0) return;
  try {
    const history = await loadHistory();
    if (typeof history.recordLookups !== 'function') return;
    history.recordLookups(sharedScans);
  } catch {
    // A count that cannot be written is not a reason to fail the lookup.
  }
}

/** The counts in the history file, or null when they cannot be read. */
export async function readShareSummary(): Promise<ShareSummary | null> {
  try {
    const history = await loadHistory();
    if (typeof history.getSharedScanSummary !== 'function') return null;
    return history.getSharedScanSummary();
  } catch {
    return null;
  }
}

/** The span the Registry's count of shared scans covers. */
const SHARED_SCANS_WINDOW_MS = 90 * 24 * 60 * 60 * 1000;

/**
 * The time of a share as a lookup may show it, or null when the count of
 * shared scans cannot include it: not a time, a time in the future, or one
 * older than the 90 days the count covers. The same rule as the Scans row of
 * the check block in `@opena2a/cli-ui`.
 */
function shareInsideWindow(raw: unknown, now: number): string | null {
  if (typeof raw !== 'string') return null;
  const t = Date.parse(raw);
  if (Number.isNaN(t) || t > now || now - t > SHARED_SCANS_WINDOW_MS) return null;
  return new Date(t).toISOString();
}

/** Where a lookup asked: the ecosystem of the package and the Registry it was sent to. */
export interface LookupPlace {
  ecosystem: string;
  registryUrl: string;
}

/**
 * When this machine last shared a scan of a package a lookup asked about,
 * read from the history file, or null. A share counts only when it names the
 * same package in the same ecosystem, went to the Registry the lookup asked,
 * and is no older than the 90 days the Registry's count covers. Nothing is
 * sent and nothing is printed.
 */
export async function findOwnShare(packageName: string, where: LookupPlace): Promise<string | null> {
  if (typeof packageName !== 'string' || packageName === '') return null;
  try {
    const history = await loadHistory();
    if (typeof history.findSharedScan !== 'function') return null;
    return shareInsideWindow(history.findSharedScan(packageName, where), Date.now());
  } catch {
    // A record that cannot be read leaves the lookup as it was.
    return null;
  }
}

/**
 * What a lookup adds after its count of shared scans when this machine
 * shared one of them: " · includes your scan of <date>", the UTC day of the
 * share. Empty when there is no share to name. The words are those of the
 * Scans row of the check block in `@opena2a/cli-ui`.
 */
export function ownScanSuffix(sharedAt: string | null | undefined, now: number = Date.now()): string {
  const inside = shareInsideWindow(sharedAt, now);
  return inside === null ? '' : ` · includes your scan of ${inside.slice(0, 10)}`;
}

/**
 * The commands of this CLI that send a package lookup to the Registry
 * themselves and add its answer to the two lookup counts. Their answers can
 * carry a count of shared scans.
 */
export const COUNTED_LOOKUP_COMMANDS = ['detect --registry', 'mcp audit', 'mcp verify', 'verify'] as const;

/**
 * The commands that send a package lookup themselves and are not counted:
 * the endpoint they read (`TrustLookupResponse` in commands/atp-types.ts)
 * answers with no count of shared scans, so it cannot say whether a shared
 * scan was part of it.
 */
export const UNCOUNTED_LOOKUP_COMMANDS = ['trust', 'claim'] as const;

/** "a", "a and b", "a, b and c". */
function listed(words: readonly string[]): string {
  return words.length < 2 ? words.join('') : `${words.slice(0, -1).join(', ')} and ${words[words.length - 1]}`;
}

/**
 * The lines `opena2a config contribute` prints under the state: how many
 * scans the Registry accepted from this machine and the day of the last one,
 * how many answered lookups carried a shared scan, and where both numbers
 * come from, command by command. The day is the UTC date of the stored time.
 */
export function shareSummaryLines(summary: ShareSummary): string[] {
  const scans = `${summary.shared} scan${summary.shared === 1 ? '' : 's'}`;
  const last = summary.lastSharedAt === null ? NaN : Date.parse(summary.lastSharedAt);
  const lastOn = Number.isNaN(last) ? '' : `, last on ${new Date(last).toISOString().slice(0, 10)}`;
  return [
    `Shared from this machine: ${scans}${lastOn}`,
    `Lookups answered with shared scans: ${summary.lookupsWithSharedScans} of ${summary.lookups}`,
    'Both numbers are counted in ~/.opena2a/history.json on this machine and that file is never sent.',
    `They count what opena2a sends itself: scans shared by detect and scan --json, and lookups by ${listed(COUNTED_LOOKUP_COMMANDS)}.`,
    `Lookups by ${listed(UNCOUNTED_LOOKUP_COMMANDS)} are not counted: their answers carry no count of shared scans.`,
    'A scan or lookup sent by a scanner that opena2a hands a command to, as opena2a check <package> does, is not counted.',
  ];
}
