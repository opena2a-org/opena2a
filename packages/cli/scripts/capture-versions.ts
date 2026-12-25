/**
 * Which CLI releases a capture shown in the docs may come from.
 *
 * The guides show output kept under docs/captures: hand runs in prepared
 * environments, each described in its sidecar. What a reader needs from them
 * is that they are real output of a build the reader can install.
 *
 * The CLI's version in packages/cli/package.json has to rise before anything
 * can be published, and from that commit until the release is out the newest
 * build a reader can install is the release before it. A capture of that
 * release is still a capture of an installable build, so it is admitted; one
 * older than that is not, and neither is one that names a version higher than
 * the manifest's, which no build can print.
 *
 *   current   the version in packages/cli/package.json
 *   previous  the highest dated heading of the root CHANGELOG.md
 *             (`## [X.Y.Z] - YYYY-MM-DD`) whose version is lower than current
 *   admitted  previous <= version <= current, compared as numbers
 *
 * The rule covers the CLI's own captures only. A capture of a tool the CLI
 * depends on is held to the exact version packages/cli/package.json pins, by
 * the test that reads it.
 *
 * Nothing here starts a process or reaches the network. The tests under
 * __tests__/docs and __tests__/repo import it; docs/testing/release-smoke.md
 * and packages/cli/docs/testing/release-smoke.md describe the rule.
 */
import * as fs from 'node:fs';
import * as path from 'node:path';

/** The file the release before the current one is read from, relative to the repository root. */
export const CHANGELOG = 'CHANGELOG.md';

/** The manifest the current version is read from, relative to the repository root. */
export const CLI_MANIFEST = 'packages/cli/package.json';

/** A release heading with its date: `## [X.Y.Z] - YYYY-MM-DD`. */
const DATED_HEADING = /^## \[(\d+\.\d+\.\d+)\] - \d{4}-\d{2}-\d{2}\s*$/gm;

const PLAIN_VERSION = /^\d+\.\d+\.\d+$/;

export interface CliVersionRange {
  /** The release before `current`: the lowest version a capture may come from. */
  readonly previous: string;
  /** The version packages/cli/package.json names: the highest. */
  readonly current: string;
}

function parts(version: string): number[] {
  if (!PLAIN_VERSION.test(version)) throw new Error(`"${version}" is not a version of the form X.Y.Z`);
  return version.split('.').map(Number);
}

/** Negative when `a` is the lower version, positive when it is the higher, 0 when equal; each part compared as a number. */
export function compareVersions(a: string, b: string): number {
  const x = parts(a);
  const y = parts(b);
  for (let i = 0; i < x.length; i++) {
    if (x[i] !== y[i]) return x[i] - y[i];
  }
  return 0;
}

/** Every version a changelog gives a dated heading, in the order of the text. */
export function datedReleases(changelog: string): string[] {
  return [...changelog.matchAll(DATED_HEADING)].map((m) => m[1]);
}

/**
 * The range a CLI capture may come from, for `current` and a changelog text.
 * Throws, naming `changelogName`, when the text has no dated heading below
 * `current`: without one there is no release before to admit.
 */
export function admittedRange(current: string, changelog: string, changelogName: string = CHANGELOG): CliVersionRange {
  const lower = datedReleases(changelog).filter((v) => compareVersions(v, current) < 0);
  if (lower.length === 0) {
    throw new Error(
      `${changelogName} has no dated heading "## [X.Y.Z] - YYYY-MM-DD" with a version lower than ${current}, so the release before ${current} cannot be read from it`,
    );
  }
  const previous = lower.reduce((best, v) => (compareVersions(v, best) > 0 ? v : best));
  return { previous, current };
}

/** True when `version` is `previous`, `current` or between them. Text that is not X.Y.Z is never admitted. */
export function isAdmitted(version: string, range: CliVersionRange): boolean {
  if (!PLAIN_VERSION.test(version)) return false;
  return compareVersions(version, range.previous) >= 0 && compareVersions(version, range.current) <= 0;
}

/** The range in words, for a failure message. */
export function describeRange(range: CliVersionRange): string {
  return `${range.previous} (the release before, from ${CHANGELOG}) to ${range.current} (${CLI_MANIFEST})`;
}

/** The range for the tree at `repoRoot`, read from its manifest and its changelog. */
export function cliVersionRange(repoRoot: string): CliVersionRange {
  const manifest = path.join(repoRoot, CLI_MANIFEST);
  const pkg = JSON.parse(fs.readFileSync(manifest, 'utf-8')) as { version?: unknown };
  if (typeof pkg.version !== 'string') throw new Error(`${manifest} declares no "version"`);
  return admittedRange(pkg.version, fs.readFileSync(path.join(repoRoot, CHANGELOG), 'utf-8'), CHANGELOG);
}

/** One place a document states the CLI version of something it shows. */
export interface VersionMention {
  /** `file:line`, or the path of a sidecar. */
  readonly where: string;
  /** The version stated there, without a `v`. */
  readonly version: string;
}

/**
 * One guide, one version. Given every place `doc` states the CLI version of a
 * capture, a label or a line inside a capture, returns nothing when they all
 * name the same version, and otherwise one line per place, so a guide that
 * shows a capture of one release beside a capture of another is reported with
 * both.
 */
export function mixedVersions(doc: string, mentions: readonly VersionMention[]): string[] {
  const versions = [...new Set(mentions.map((m) => m.version))].sort(compareVersions);
  if (versions.length <= 1) return [];
  return mentions.map(
    (m) => `${m.where} names opena2a-cli ${m.version}; ${doc} shows captures of ${versions.join(' and ')}, and a guide shows one release`,
  );
}

/** `Captured from opena2a-cli vX.Y.Z`, the label a guide writes above a capture of the CLI. */
const CLI_CAPTURE_LABEL = /Captured from opena2a-cli v(\d+\.\d+\.\d+)/g;

/** Every capture label of the CLI in `markdown`, each with the line of `doc` it stands on. */
export function labelMentions(doc: string, markdown: string): VersionMention[] {
  const out: VersionMention[] = [];
  markdown.split('\n').forEach((text, i) => {
    for (const m of text.matchAll(CLI_CAPTURE_LABEL)) out.push({ where: `${doc}:${i + 1}`, version: m[1] });
  });
  return out;
}
