/**
 * A Registry trust answer in words, for `detect --registry`, `mcp audit`,
 * `mcp verify` and `verify`.
 *
 * The four printed a bare number in one neutral colour: a package the
 * Registry blocks read `trust: 5` in cyan, and one it lists but never scanned
 * read `0 / 100` in red. Here the answer is the level's name beside its
 * number, in the tone `check` gives it, and a Blocked or Warning answer
 * carries the command that shows why.
 *
 * No word for a level is written in this file. The level names, the sentence
 * for a verdict, its tone and the words for "no scan result" are the ones
 * @opena2a/cli-ui holds for the check block, so the four commands and `check`
 * cannot come to say different things about one answer.
 *
 * A level is worded only for a package the Registry holds a record of. For a
 * name it has no record of, the Registry's answer still carries a level of 0
 * and the verdict "unknown"; that 0 is the absence of a record, not Blocked,
 * and the answer reads "not in registry".
 */

import { dim, green, red, yellow } from './colors.js';
import { hasNpmPackageNameForm } from './mcp-registry-name.js';
import { shellWord } from './shell-word.js';

/** The highest trust level; the lowest is 0. */
export const TRUST_LEVEL_MAX = 4;

/** The level a package holds when the Registry lists it and has not scanned it. */
const LISTED_LEVEL = 2;

/**
 * The next step of a Blocked or Warning answer, in the form the four
 * commands' --help prints it. The printed line carries the package's own
 * name where this has `<package>`.
 */
export const TRUST_NEXT_STEP_USAGE = 'opena2a check <package>';

/** The line each of the four commands' --help gives the next step. */
export const TRUST_NEXT_STEP_HELP =
  `A Blocked or Warning trust level is followed by the command that shows why:\n  $ ${TRUST_NEXT_STEP_USAGE}`;

export type TrustTone = 'good' | 'warning' | 'critical' | 'default' | 'dim';

/** What stands where the level's name would, for an answer that names no level this CLI knows. */
export const TRUST_LEVEL_NOT_GIVEN = 'level not given by the registry';

/** What stands where the level's name would, for a package the Registry holds no record of. */
export const TRUST_NOT_IN_REGISTRY = 'not in registry';

/** The part of @opena2a/cli-ui the words are read from. */
export interface TrustWords {
  trustLevelLabel(level: number): string;
  normalizeVerdict(verdict: string): string;
  renderCheckBlock(input: { name: string; trustLevel: number; trustScore: number; verdict: string }): {
    verdict: { text: string; tone: string };
  };
  NO_SCAN_RESULT_SHORT_TEXT: string;
}

/** What the Registry answered for one package. A field it did not give is absent or null. */
export interface TrustAnswerInput {
  trustLevel?: unknown;
  verdict?: unknown;
  /**
   * The registry client's `found`. False means the Registry holds no record
   * of the package, and the level and verdict beside it say nothing.
   */
  found?: unknown;
}

export interface TrustAnswerView {
  /** False when the Registry holds no record of the package: there is no level, score or verdict to show. */
  inRegistry: boolean;
  /** 0 to 4, or null when the answer names no level this CLI knows, or the Registry holds no record. */
  level: number | null;
  /** The level's name as the check block prints it; null with a null level. */
  levelName: string | null;
  /** False for a package the Registry lists and never scanned, or holds no record of: its score measures nothing. */
  scanned: boolean;
  /** True for Blocked and Warning: the answer asks the reader to act. */
  needsAction: boolean;
  /** The name beside the number, e.g. "Blocked (level 0 of 4)". */
  label: string;
  tone: TrustTone;
  /** The check block's sentence for a Blocked or Warning answer; null for any other. */
  advice: string | null;
}

/** @opena2a/cli-ui is pure ESM and this CLI is CommonJS, so it is loaded when first needed. */
export async function loadTrustWords(): Promise<TrustWords> {
  return import('@opena2a/cli-ui');
}

function isLevel(value: unknown): value is number {
  return typeof value === 'number' && Number.isInteger(value) && value >= 0 && value <= TRUST_LEVEL_MAX;
}

/** The level a verdict names: its position among the level names, or null for a verdict that names none. */
function levelOfVerdict(words: TrustWords, verdict: unknown): number | null {
  if (typeof verdict !== 'string' || verdict === '') return null;
  const normalized = words.normalizeVerdict(verdict.toLowerCase());
  for (let level = 0; level <= TRUST_LEVEL_MAX; level++) {
    if (words.trustLevelLabel(level).toLowerCase() === normalized) return level;
  }
  return null;
}

/**
 * The level the answer is shown at. The Registry's number is the level,
 * except that a verdict naming a lower level than Scanned wins over a higher
 * number: an answer that says "blocked" anywhere is shown as Blocked.
 */
function shownLevel(words: TrustWords, input: TrustAnswerInput): number | null {
  const stated = isLevel(input.trustLevel) ? input.trustLevel : null;
  const named = levelOfVerdict(words, input.verdict);
  if (stated === null) return named;
  if (named !== null && named <= LISTED_LEVEL) return Math.min(stated, named);
  return stated;
}

function toneOf(tone: string): TrustTone {
  return tone === 'good' || tone === 'warning' || tone === 'critical' || tone === 'dim' ? tone : 'default';
}

/** Put one Registry answer in the check block's words. */
export function describeTrustAnswer(words: TrustWords, input: TrustAnswerInput): TrustAnswerView {
  // No record is not a verdict: the 0 the Registry sends with it is not Blocked.
  if (input.found === false) {
    return {
      inRegistry: false,
      level: null,
      levelName: null,
      scanned: false,
      needsAction: false,
      label: TRUST_NOT_IN_REGISTRY,
      tone: 'dim',
      advice: null,
    };
  }

  const level = shownLevel(words, input);
  if (level === null) {
    return {
      inRegistry: true,
      level: null,
      levelName: null,
      scanned: true,
      needsAction: false,
      label: TRUST_LEVEL_NOT_GIVEN,
      tone: 'dim',
      advice: null,
    };
  }

  const levelName = words.trustLevelLabel(level);
  // The check block words a verdict, not a level: below Scanned the verdict
  // carries the level's own name, and from Scanned up it is "passed".
  const verdict = level > LISTED_LEVEL ? 'passed' : levelName.toLowerCase();
  const sentence = words.renderCheckBlock({ name: '', trustLevel: level, trustScore: 0, verdict }).verdict;
  const scanned = level !== LISTED_LEVEL;
  const needsAction = level < LISTED_LEVEL;
  const position = `level ${level} of ${TRUST_LEVEL_MAX}`;

  return {
    inRegistry: true,
    level,
    levelName,
    scanned,
    needsAction,
    label: scanned
      ? `${levelName} (${position})`
      : `${words.NO_SCAN_RESULT_SHORT_TEXT} (${levelName}, ${position})`,
    // A listed package was not examined: it gets no colour of a result, good or bad.
    tone: scanned ? toneOf(sentence.tone) : 'dim',
    advice: needsAction ? sentence.text : null,
  };
}

/** The colour of a tone. Blocked is red and Warning yellow; neither is ever cyan or plain. */
export function paintTrust(tone: TrustTone, text: string): string {
  switch (tone) {
    case 'good': return green(text);
    case 'warning': return yellow(text);
    case 'critical': return red(text);
    case 'dim': return dim(text);
    default: return text;
  }
}

/**
 * The command that shows why a package is Blocked or carries a Warning, with
 * the package's own name as its operand. A name that is not of npm's form is
 * written as one shell word, so the line can be pasted as printed.
 */
export function trustNextStep(packageName: string): string {
  const operand = hasNpmPackageNameForm(packageName) ? packageName : shellWord(packageName);
  return TRUST_NEXT_STEP_USAGE.replace('<package>', () => operand);
}

/**
 * The line under a Blocked or Warning answer: the check block's sentence and
 * the one command to run next. Null for an answer that asks for nothing, and
 * when there is no package name to give the command.
 */
export function trustAdviceLine(view: TrustAnswerView, packageName: string | null | undefined): string | null {
  if (!view.needsAction || view.advice === null || !packageName) return null;
  return `${view.advice}. Next: ${trustNextStep(packageName)}`;
}
