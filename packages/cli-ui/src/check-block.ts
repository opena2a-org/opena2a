/**
 * Check block — unified output schema for the `check <pkg>` command.
 *
 * Shared across hackmyagent, opena2a-cli (via hma delegation), and ai-trust,
 * so the three CLIs follow the same two rules:
 *   - one canonical output schema, conditional sections, missing = hidden
 *   - trust/security meter suppressed when `scanStatus !== completed|warnings`
 *     ("a number implies measurement")
 *
 * Returns structured lines. The CLI applies its own chalk palette so the
 * package stays a rendering library, not a color library. Values that
 * require the shared meter / legend helpers are pre-rendered by those
 * helpers (which own their own chalk) and passed through as `value`.
 */

import { scoreMeter } from "./meters.js";
import { trustLevelLabel, trustLevelLegend } from "./trust-level.js";
import { formatScanAge } from "./scan-age.js";
import { normalizeVerdict } from "./verdict.js";
import { sanitizeForTerminal } from "./terminal-safe.js";
import { NO_SCAN_RESULT_TEXT } from "./no-scan-result-text.js";

export type CheckTone = "default" | "good" | "warning" | "critical" | "dim";

/** Revocation input for `renderCheckBlock`. `listedAt` is the source's listing time, ISO 8601. */
export type CheckRevocation =
  | { state: "listed"; source: string; listedAt: string }
  | { state: "not-listed"; source: string }
  | { state: "not-checked"; reason?: string };

/**
 * Input shape for `renderCheckBlock`.
 *
 * Required fields mirror what `@opena2a/registry-client`'s `TrustAnswer`
 * always populates for a registered package. Optional fields cover the
 * extended surface: publisher, permissions, revocation.
 * These are stubs for v0.3.0: the caller passes them when available
 * (e.g. agent / skill paths), otherwise the renderer hides the row.
 */
export interface CheckBlockInput {
  /** Package name as the user typed it (used in the header). */
  name: string;
  /** Package type from the registry — "mcp_server", "ai_tool", "library", "skill", etc. */
  packageType?: string;
  /** Optional package version, shown in header meta when present. */
  version?: string;
  /** Trust level 0-4. Always shown. */
  trustLevel: number;
  /** Trust score 0-1 (the registry's canonical scale). Rendered 0-100 for the meter. */
  trustScore: number;
  /** Registry verdict string: "passed" | "warning" | "warnings" | "blocked" | "listed" | ... */
  verdict: string;
  /**
   * Scan status from the registry — controls whether the Trust meter is rendered.
   * Meter shown iff `completed` or `warnings`. Other values (`pending`, `unscanned`,
   * undefined) hide the meter and emit the `NO_SCAN_RESULT_TEXT` line instead.
   */
  scanStatus?: string;
  /** Number of shared scans the Registry counts for the package in the last 90 days; absent when they carry fewer than three distinct contributor tokens. The Registry does not verify them. */
  communityScans?: number;
  /**
   * When this machine last shared a scan of the package, ISO 8601, read by
   * the caller from its own local record of accepted shares. The block sends
   * and reads nothing itself. With a value, the Scans row ends with
   * "includes your scan of <date>", the UTC day of that time. The words are
   * left out when there is no Scans row, when the value is not a time, when
   * it is in the future, and when it is more than 90 days old, the span the
   * count covers.
   */
  ownScanSharedAt?: string;
  /** ISO timestamp of the most recent scan. Rendered via `formatScanAge`. */
  lastScannedAt?: string;
  /**
   * Publisher identity. Stub for v0.3.0 — most call sites won't populate this yet.
   * When `undefined`, the row is hidden. M3 expands the registry surface to
   * provide verified-publisher data consistently.
   */
  publisher?: { name: string; verified?: boolean };
  /**
   * Permissions declared by the artifact (agents / skills only).
   * When `undefined` or empty, the row is hidden. Libraries don't have
   * permissions; this block is only emitted for agent-shaped artifacts.
   */
  permissions?: string[];
  /**
   * Revocation, from a named source only.
   * - `listed`: the source lists the artifact. One critical row, and a less
   *   severe verdict line is lifted to critical.
   * - `not-listed`: the source does not list it. No row.
   * - `not-checked`: no source was read. No row.
   * When `undefined`, no row. No state renders a positive signal.
   */
  revocation?: CheckRevocation;
}

/** One rendered line in the check block. */
export interface CheckBlockLine {
  label: string;
  /**
   * Pre-composed value string. May contain chalk ANSI for the Trust meter
   * and trust-level legend, which own their own color internally. The CLI
   * applies its own chalk only to the `label` and to plain values.
   */
  value: string;
  tone: CheckTone;
}

/** Rendered check block — the shape `check` commands consume. */
export interface RenderedCheck {
  /** Header line components. CLI composes `<name>  <meta.join(' · ')>`. */
  header: { name: string; meta: string[] };
  /** Plain-English verdict ("No known issues", "Warning — review...", "Blocked by registry"). */
  verdict: { text: string; tone: CheckTone };
  /** Rendering-ordered lines. Empty when a given field is undefined ("missing = hidden"). */
  lines: CheckBlockLine[];
  /**
   * True when the Trust meter line was emitted. Useful for callers
   * that want a structural assertion on meter gating in parity tests.
   */
  meterShown: boolean;
}

/** Normalize a score from the registry's 0-1 scale to the meter's 0-100 scale. */
function normalizeScore(raw: number): number {
  if (raw <= 1) return Math.round(raw * 100);
  return Math.round(raw);
}

/** Decide whether the Trust meter should render based on scan status. */
function shouldShowMeter(scanStatus?: string): boolean {
  if (!scanStatus) return false;
  return scanStatus === "completed" || scanStatus === "warnings";
}

/** Build the verdict line from the registry verdict string. */
function buildVerdict(verdict: string): { text: string; tone: CheckTone } {
  const normalized = normalizeVerdict(verdict);
  switch (normalized) {
    case "safe":
      return { text: "No known issues", tone: "good" };
    case "warning":
      return { text: "Warning — review before installing", tone: "warning" };
    case "blocked":
      return { text: "Blocked by registry", tone: "critical" };
    case "listed":
      return { text: "Listed — limited signal", tone: "default" };
    default:
      return { text: "Unknown verdict", tone: "dim" };
  }
}

// A malformed date or an empty source never hides a listing: hiding it would
// fail open on the one signal that says "do not install", and throwing would
// replace the warning with an error.
function revocationSource(raw: string): string {
  const s = sanitizeForTerminal(raw).replace(/\s+/g, " ").trim();
  return s === "" ? "an unnamed source" : s;
}
function revocationDay(raw: string): string {
  const t = Date.parse(raw);
  return Number.isNaN(t) ? "an unrecorded date" : new Date(t).toISOString().slice(0, 10);
}

/** The span the Registry's count of shared scans covers. */
const SHARED_SCANS_WINDOW_MS = 90 * 24 * 60 * 60 * 1000;

/**
 * What a count of shared scans adds when the reader's own machine shared one
 * of them: "includes your scan of <date>", the UTC day of `sharedAt`. Null
 * when the count cannot include it: no time given, not a time, a time in the
 * future, or one older than the 90 days the count covers. Both check blocks
 * take the words from here. It reads no file and sends nothing: the caller
 * reads the time from its own local record.
 */
export function ownScanNote(sharedAt: string | undefined, now: number = Date.now()): string | null {
  if (typeof sharedAt !== "string") return null;
  const t = Date.parse(sharedAt);
  if (Number.isNaN(t) || t > now || now - t > SHARED_SCANS_WINDOW_MS) return null;
  return `includes your scan of ${new Date(t).toISOString().slice(0, 10)}`;
}

export function renderCheckBlock(input: CheckBlockInput): RenderedCheck {
  const {
    name,
    packageType,
    version,
    trustLevel,
    trustScore,
    verdict,
    scanStatus,
    communityScans,
    ownScanSharedAt,
    lastScannedAt,
    publisher,
    permissions,
    revocation,
  } = input;

  // --- Header ----------------------------------------------------------------
  const meta: string[] = [];
  if (version) meta.push(`v${version}`);
  if (packageType) meta.push(packageType.replace(/_/g, " "));

  // --- Verdict ---------------------------------------------------------------
  const registryVerdict = buildVerdict(verdict);
  const verdictLine: { text: string; tone: CheckTone } =
    revocation?.state === "listed" && registryVerdict.tone !== "critical"
      ? { text: "Revoked — do not install", tone: "critical" }
      : registryVerdict;

  // --- Lines -----------------------------------------------------------------
  const lines: CheckBlockLine[] = [];

  // Trust meter — governed by scanStatus (a number implies measurement).
  const meterShown = shouldShowMeter(scanStatus);
  if (meterShown) {
    const score = normalizeScore(trustScore);
    lines.push({
      label: "Trust",
      value: scoreMeter(score, 100),
      tone: score >= 70 ? "good" : score >= 40 ? "warning" : "critical",
    });
  } else {
    lines.push({
      label: "Trust",
      value: NO_SCAN_RESULT_TEXT,
      tone: "dim",
    });
  }

  // Trust level is always shown (canonical schema: "Level always present; one truth").
  lines.push({
    label: "Level",
    value: `${trustLevelLabel(trustLevel)}  ${trustLevelLegend(trustLevel)}`,
    tone: trustLevel >= 3 ? "good" : trustLevel >= 1 ? "warning" : "critical",
  });

  // Publisher — shown only when known ("missing = hidden").
  if (publisher && publisher.name) {
    const verifiedSuffix =
      publisher.verified === true
        ? " · verified"
        : publisher.verified === false
          ? " · unverified"
          : "";
    lines.push({
      label: "Publisher",
      value: `${publisher.name}${verifiedSuffix}`,
      tone: publisher.verified === true ? "good" : publisher.verified === false ? "warning" : "default",
    });
  }

  // Permissions — agents/skills only.
  if (permissions && permissions.length > 0) {
    lines.push({
      label: "Permissions",
      value: permissions.join(", "),
      tone: "default",
    });
  }

  // Revocation: one row, only for `listed` from a named source.
  if (revocation && revocation.state === "listed") {
    lines.push({
      label: "Revoked",
      value: `by ${revocationSource(revocation.source)} on ${revocationDay(revocation.listedAt)} — do not install`,
      tone: "critical",
    });
  }

  // Community scans — shown when > 0. When the caller's local record holds a
  // share of this package inside the span the count covers, the row says so.
  if (typeof communityScans === "number" && communityScans > 0) {
    const ownNote = ownScanNote(ownScanSharedAt);
    lines.push({
      label: "Scans",
      value:
        `${communityScans} shared scan${communityScans === 1 ? "" : "s"} (unverified)` +
        (ownNote ? ` · ${ownNote}` : ""),
      tone: "default",
    });
  }

  // Last scanned — shown when known.
  const age = formatScanAge(lastScannedAt);
  if (age) {
    const isStale = age.includes("stale");
    lines.push({
      label: "Last scan",
      value: age,
      tone: isStale ? "warning" : "default",
    });
  }

  return { header: { name, meta }, verdict: verdictLine, lines, meterShown };
}
