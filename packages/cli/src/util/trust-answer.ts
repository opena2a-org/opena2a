/**
 * One way to show a registry trust answer in `detect --registry`,
 * `mcp audit`, `mcp verify` and `verify`.
 *
 * The level's word comes from @opena2a/cli-ui (`trustLevelLabel`), the same
 * source `check` renders from, so there is no second table of words here.
 * cli-ui is ESM and this CLI is CommonJS: a command loads the words once with
 * `loadTrustWords()` and passes them to the pure functions below.
 *
 * The rules each command follows:
 *   - a level is shown as its word beside its number ("Blocked (level 0 of 4)"),
 *     never as a bare number or a colour alone;
 *   - a Blocked or Warning answer is red or yellow, never neutral, and is
 *     followed by one command the user can run (`opena2a check <package>`,
 *     named in each command's --help);
 *   - a package the registry lists but never scanned is "not scanned", in a
 *     neutral colour, with no score.
 */

import { dim, green, red, yellow } from './colors.js';

/** The two cli-ui functions the answer is worded with. */
export interface TrustWords {
  trustLevelLabel(level: number): string;
  normalizeVerdict(verdict: string): string;
}

/** Load the words from @opena2a/cli-ui, the source `check` uses. */
export async function loadTrustWords(): Promise<TrustWords> {
  const ui = await import('@opena2a/cli-ui');
  return { trustLevelLabel: ui.trustLevelLabel, normalizeVerdict: ui.normalizeVerdict };
}

/** The highest level on the registry's 0-4 scale. */
export const TOP_TRUST_LEVEL = 4;

/** How the answer is painted: red, yellow, green, or no colour. */
export type TrustTone = 'critical' | 'warning' | 'good' | 'neutral';

export interface TrustAnswerView {
  /** The level on the 0-4 scale, or null when the answer gives none. */
  level: number | null;
  /** The level's word from cli-ui ("Blocked"), or "Unknown". */
  word: string;
  /** The word beside its number, and what it means: "Blocked (level 0 of 4), do not use". */
  text: string;
  tone: TrustTone;
  /** Listed by the registry and never scanned: no score is shown. */
  notScanned: boolean;
  /** Blocked or Warning: a next step is shown. */
  needsAction: boolean;
}

/** The command help names as the next step for a Blocked or Warning answer. */
export const TRUST_NEXT_STEP_HELP = 'opena2a check <package>';

/** The sentence each command's --help carries about that next step. */
export const TRUST_NEXT_STEP_HELP_TEXT =
  `A Blocked or Warning registry answer is followed by the command that shows why: ${TRUST_NEXT_STEP_HELP}`;

const MEANING: Record<number, string> = {
  0: 'do not use',
  1: 'review before use',
  2: 'not scanned',
};

function levelOf(raw: unknown): number | null {
  return typeof raw === 'number' && Number.isInteger(raw) && raw >= 0 && raw <= TOP_TRUST_LEVEL ? raw : null;
}

/**
 * Word a registry answer. The level and the verdict are both read, and the
 * worse of the two wins: a "blocked" verdict is Blocked whatever the level
 * says. A "listed" verdict is Listed, not scanned. An answer with neither a level nor a verdict cli-ui knows is
 * "Unknown", never Blocked: a missing level is not a bad result.
 */
export function describeTrustAnswer(
  answer: { trustLevel?: unknown; verdict?: unknown },
  words: TrustWords,
): TrustAnswerView {
  const verdict = typeof answer.verdict === 'string' && answer.verdict !== ''
    ? words.normalizeVerdict(answer.verdict)
    : '';
  const fromVerdict: number | null =
    verdict === 'blocked' ? 0
    : verdict === 'warning' ? 1
    : verdict === 'listed' ? 2
    : null;
  const fromLevel = levelOf(answer.trustLevel);
  let level: number | null;
  // A "listed" verdict means never scanned: a low level beside it measures
  // nothing, so it is not shown as a bad result.
  if (verdict === 'listed') level = 2;
  else if (fromVerdict !== null && fromLevel !== null) level = Math.min(fromVerdict, fromLevel);
  else level = fromVerdict ?? fromLevel;
  // A passed verdict with no level says it was scanned, no more.
  if (level === null && verdict === 'safe') level = 3;

  if (level === null) {
    return { level: null, word: 'Unknown', text: 'Unknown level', tone: 'neutral', notScanned: false, needsAction: false };
  }

  const word = words.trustLevelLabel(level);
  const meaning = MEANING[level];
  const text = `${word} (level ${level} of ${TOP_TRUST_LEVEL})${meaning ? `, ${meaning}` : ''}`;
  const tone: TrustTone = level === 0 ? 'critical' : level === 1 ? 'warning' : level === 2 ? 'neutral' : 'good';
  return { level, word, text, tone, notScanned: level === 2, needsAction: level <= 1 };
}

/** Paint text in the answer's tone. Neutral is left as it is. */
export function paintTrust(view: Pick<TrustAnswerView, 'tone'>, text: string): string {
  switch (view.tone) {
    case 'critical': return red(text);
    case 'warning': return yellow(text);
    case 'good': return green(text);
    default: return text;
  }
}

/** A package name as it is pasted: plain npm names bare, anything else quoted. */
function packageWord(name: string): string {
  if (/^(@[a-z0-9][a-z0-9._~-]*\/)?[a-z0-9][a-z0-9._~-]*$/i.test(name)) return name;
  return `'${name.replace(/'/g, `'\\''`)}'`;
}

/** The next step for a Blocked or Warning answer about `packageName`. */
export function trustNextStep(packageName: string): string {
  return `opena2a check ${packageWord(packageName)}`;
}

/** "Next: opena2a check <pkg>", dimmed label, for the line under an answer. */
export function trustNextStepLine(packageName: string): string {
  return `${dim('Next:')} ${trustNextStep(packageName)}`;
}
