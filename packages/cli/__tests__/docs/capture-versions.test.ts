import { describe, it, expect } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import {
  CHANGELOG,
  CLI_MANIFEST,
  admittedRange,
  cliVersionRange,
  compareVersions,
  datedReleases,
  isAdmitted,
  labelMentions,
  mixedVersions,
} from '../../scripts/capture-versions.js';

/**
 * The range of CLI versions a capture in the docs may come from
 * (scripts/capture-versions.ts): the version packages/cli/package.json names,
 * or the release before it. use-case-expected-output-captures.test.ts and
 * repo/getting-started-doc.test.ts apply it to the tree; this file holds the
 * rule itself, on versions and changelog texts planted here, and holds the two
 * release checklists to saying it.
 *
 * The versions below are planted examples. That one of them is the tree's own
 * version today is of no use to the rule, which reads none of them.
 */

const REPO_ROOT = path.resolve(__dirname, '..', '..', '..', '..');

/** A changelog with an undated heading on top and one dated heading per version given, newest first. */
function changelogWith(...versions: string[]): string {
  return [
    '# Changelog',
    '',
    '## [Unreleased]',
    '',
    '### Fixed',
    '- A line that names 0.1.2 and is not a heading.',
    '',
    ...versions.flatMap((v, i) => [`## [${v}] - 2026-0${(i % 9) + 1}-05`, '', '### Fixed', `- Something in ${v}.`, '']),
  ].join('\n');
}

describe('the CLI versions a capture may come from', () => {
  it('admits the current version and the release before it, and nothing else', () => {
    const range = admittedRange('0.10.14', changelogWith('0.10.14', '0.10.13', '0.10.12'));
    expect(range).toEqual({ previous: '0.10.13', current: '0.10.14' });
    expect(isAdmitted('0.10.13', range)).toBe(true);
    expect(isAdmitted('0.10.14', range)).toBe(true);
    expect(isAdmitted('0.10.12', range)).toBe(false);
    expect(isAdmitted('0.10.15', range)).toBe(false);
  });

  it('with no heading for the current version yet, the release before is still the highest one below it', () => {
    const range = admittedRange('0.10.13', changelogWith('0.10.13', '0.10.12', '0.8.0'));
    expect(range).toEqual({ previous: '0.10.12', current: '0.10.13' });
    expect(isAdmitted('0.10.13', range)).toBe(true);
    expect(isAdmitted('0.10.12', range)).toBe(true);
    expect(isAdmitted('0.8.0', range)).toBe(false);

    // The version rose and its heading is not written yet.
    expect(admittedRange('0.10.14', changelogWith('0.10.13', '0.10.12'))).toEqual({ previous: '0.10.13', current: '0.10.14' });
  });

  it('a minor release admits the last patch release before it, and not the one before that', () => {
    const range = admittedRange('0.11.0', changelogWith('0.11.0', '0.10.14', '0.10.13'));
    expect(range).toEqual({ previous: '0.10.14', current: '0.11.0' });
    expect(isAdmitted('0.10.14', range)).toBe(true);
    expect(isAdmitted('0.11.0', range)).toBe(true);
    expect(isAdmitted('0.10.13', range)).toBe(false);
  });

  it('compares each part as a number, so 0.9.0 is below 0.10.0', () => {
    expect(compareVersions('0.9.0', '0.10.0')).toBeLessThan(0);
    expect(compareVersions('0.10.0', '0.9.0')).toBeGreaterThan(0);
    expect(compareVersions('0.10.0', '0.10.0')).toBe(0);
    expect('0.9.0' < '0.10.0', 'as text the order is the other way round').toBe(false);

    const range = admittedRange('0.10.0', changelogWith('0.10.0', '0.9.0', '0.8.12'));
    expect(range).toEqual({ previous: '0.9.0', current: '0.10.0' });
    expect(isAdmitted('0.9.0', range)).toBe(true);
    expect(isAdmitted('0.9.7', range)).toBe(true);
    expect(isAdmitted('0.10.0', range)).toBe(true);
    expect(isAdmitted('0.8.12', range)).toBe(false);
    expect(isAdmitted('0.10.1', range)).toBe(false);
    expect(isAdmitted('0.11.0', range)).toBe(false);
  });

  it('the order of the headings in the text does not decide which is the release before', () => {
    expect(admittedRange('0.10.14', changelogWith('0.10.12', '0.10.14', '0.10.13')).previous).toBe('0.10.13');
  });

  it('reads dated headings only', () => {
    const text = [
      '## [Unreleased]',
      '## [0.10.13]',
      '## 0.10.12 - 2026-07-29',
      '### [0.10.11] - 2026-07-01',
      'See ## [0.10.10] - 2026-06-01 in the text.',
      '## [0.10.9] - 2026-05-01',
    ].join('\n');
    expect(datedReleases(text)).toEqual(['0.10.9']);
    expect(admittedRange('0.10.13', text).previous).toBe('0.10.9');
  });

  it('fails, naming the changelog, when no dated heading is below the current version', () => {
    expect(() => admittedRange('0.10.13', changelogWith('0.10.13'))).toThrow(CHANGELOG);
    expect(() => admittedRange('0.10.13', changelogWith('0.10.13', '0.10.14'))).toThrow(/no dated heading.*lower than 0\.10\.13/);
    expect(() => admittedRange('0.10.13', '## [Unreleased]\n', 'some/other/CHANGELOG.md')).toThrow('some/other/CHANGELOG.md');
  });

  it('never admits text that is not a version', () => {
    const range = admittedRange('0.10.14', changelogWith('0.10.13'));
    for (const text of ['', 'v0.10.13', '0.10', '0.10.13-rc.1', 'undefined', '0.10.13 ']) {
      expect(isAdmitted(text, range), JSON.stringify(text)).toBe(false);
    }
  });

  it('reads this tree: the manifest version and a release before it in the root changelog', () => {
    const manifest = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, CLI_MANIFEST), 'utf-8')) as { version: string };
    const range = cliVersionRange(REPO_ROOT);
    expect(range.current).toBe(manifest.version);
    expect(compareVersions(range.previous, range.current)).toBeLessThan(0);
    expect(datedReleases(fs.readFileSync(path.join(REPO_ROOT, CHANGELOG), 'utf-8'))).toContain(range.previous);
    expect(isAdmitted(range.current, range)).toBe(true);
    expect(isAdmitted(range.previous, range)).toBe(true);
  });
});

describe('one guide, one version', () => {
  const DOC = 'docs/use-cases/planted.md';
  const guide = (first: string, second: string): string =>
    [
      '# A guide',
      '',
      `Captured from opena2a-cli v${first} on 2026-11-25 ([capture](../captures/one.txt)):`,
      '',
      '```',
      'output of one command',
      '```',
      '',
      'Captured from hackmyagent v0.33.0 on 2026-12-23 ([capture](../captures/other-tool.txt)):',
      '',
      `Captured from opena2a-cli v${second} on 2026-12-20 ([capture](../captures/two.txt)):`,
    ].join('\n');

  it('a guide with a label of one release and a label of the next is reported with both lines', () => {
    const mentions = labelMentions(DOC, guide('0.10.13', '0.10.14'));
    expect(mentions).toEqual([
      { where: `${DOC}:3`, version: '0.10.13' },
      { where: `${DOC}:11`, version: '0.10.14' },
    ]);

    // Each of the two is admitted on its own; it is the guide that is refused.
    const range = admittedRange('0.10.14', changelogWith('0.10.14', '0.10.13'));
    expect(mentions.every((m) => isAdmitted(m.version, range))).toBe(true);

    const reported = mixedVersions(DOC, mentions);
    expect(reported).toHaveLength(2);
    expect(reported[0]).toContain(`${DOC}:3 names opena2a-cli 0.10.13`);
    expect(reported[1]).toContain(`${DOC}:11 names opena2a-cli 0.10.14`);
    for (const line of reported) expect(line).toContain('0.10.13 and 0.10.14');
  });

  it('a sidecar of another release than the labels is reported beside them', () => {
    const reported = mixedVersions(DOC, [
      ...labelMentions(DOC, guide('0.10.14', '0.10.14')),
      { where: 'docs/captures/two.json', version: '0.10.13' },
    ]);
    expect(reported).toHaveLength(3);
    expect(reported[2]).toContain('docs/captures/two.json names opena2a-cli 0.10.13');
  });

  it('a guide whose labels all name one release is not reported, whichever release it is', () => {
    expect(mixedVersions(DOC, labelMentions(DOC, guide('0.10.13', '0.10.13')))).toEqual([]);
    expect(mixedVersions(DOC, labelMentions(DOC, guide('0.10.14', '0.10.14')))).toEqual([]);
    expect(mixedVersions(DOC, [])).toEqual([]);
  });
});

describe('the release checklists say which captures a release may keep', () => {
  const SECTION = '## Captures in the guides';

  for (const file of ['docs/testing/release-smoke.md', 'packages/cli/docs/testing/release-smoke.md']) {
    it(`${file} has the section, and the section names the rule and where it is kept`, () => {
      const text = fs.readFileSync(path.join(REPO_ROOT, file), 'utf-8');
      const start = text.indexOf(`\n${SECTION}\n`);
      expect(start, `${file}: no "${SECTION}" section`).toBeGreaterThan(-1);
      const rest = text.slice(start + SECTION.length + 2);
      const section = rest.slice(0, rest.search(/^## /m)).replace(/\s+/g, ' ');

      expect(section).toContain('A release may keep the captures of the release before it.');
      expect(section).toContain('After the release, take the captures again from the published CLI');
      expect(section).toContain('as an ordinary change');
      expect(section).toContain('One guide, one version.');
      expect(section, 'the file the rule is kept in').toContain('`packages/cli/scripts/capture-versions.ts`');
      expect(section, 'the file the current version is read from').toContain(`\`${CLI_MANIFEST}\``);
      expect(section, 'the file the release before is read from').toContain(`\`${CHANGELOG}\``);
      expect(fs.existsSync(path.join(REPO_ROOT, 'packages/cli/scripts/capture-versions.ts'))).toBe(true);
    });
  }
});
