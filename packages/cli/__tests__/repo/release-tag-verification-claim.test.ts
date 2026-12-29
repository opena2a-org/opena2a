/**
 * The project's release tags carry no signature, so a reader told to verify
 * one runs `git verify-tag`, reads `error: no signature found` and cannot
 * finish the step. This suite reads the three documents a user starts from
 * and fails, naming the file and line, when one of them sends a reader to
 * verify a release tag or a tag's signature, or says the tags are signed.
 *
 * What a reader can complete is the cosign check of a published tarball that
 * docs/verifying-npm-packages.md gives; that page stays free to name the tag
 * a release workflow ran for, and any page stays free to say that release
 * tags are not signed.
 *
 * Each rule is a function over text, so the planted cases run on text held
 * in memory.
 */
import { describe, it, expect } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';

const REPO_ROOT = path.resolve(__dirname, '..', '..', '..', '..');

/** The documents a user reads first: the repository's page, the npm page, the verification page. */
const FILES = ['README.md', 'packages/cli/README.md', 'docs/verifying-npm-packages.md'];

interface Finding {
  /** 1-based line the instruction starts on. */
  line: number;
  rule: string;
  /** The matched text, on one line. */
  text: string;
}

const DETERMINER = String.raw`(?:(?:the|a|an|each|every|any|all|that|this|its|our|your)\s+)?`;
const QUALIFIER = String.raw`(?:(?:git|release|version|signed|annotated|latest|newest|current|cli|package|[\w@/.-]+'s)\s+){0,3}`;
const TAG = String.raw`${DETERMINER}${QUALIFIER}tags?(?![\w-])`;
const VERIFY = String.raw`(?:verify|verifies|verifying|verified|verification\s+of)`;
const INSPECT = String.raw`(?:${VERIFY}|check|checks|checking|validate|validates|validating|confirm|confirms|confirming)`;
const KEY_KIND = String.raw`(?:(?:gpg|pgp|ssh|cryptographic)\s+)?`;
const SIGNED = String.raw`(?:(?:gpg|pgp|ssh|cryptographically)[-\s])?signed`;

/** A git command that verifies a tag; a command is an instruction wherever it stands. */
const COMMAND_RULES: Array<[string, RegExp]> = [
  ['git verify-tag', /\bgit\s+verify-tag\b/gi],
  ['git tag -v', /\bgit\s+tag\b[^\n|;&]*?\s(?:-v|--verify)(?=[\s`'")]|$)/gim],
];

/** Prose that sends a reader to verify a tag, or says a tag is signed. */
const PROSE_RULES: Array<[string, RegExp]> = [
  ['verify a tag', new RegExp(String.raw`\b${VERIFY}\s+${TAG}`, 'gi')],
  [
    "verify a tag's signature",
    new RegExp(
      String.raw`\b${INSPECT}\s+${DETERMINER}${KEY_KIND}signatures?\s+(?:of|on|for)\s+${TAG}`,
      'gi',
    ),
  ],
  [
    "verify a tag's signature",
    new RegExp(String.raw`\b${INSPECT}\s+${TAG}(?:'s)?\s+${KEY_KIND}signatures?\b`, 'gi'),
  ],
  [
    'signed tag',
    new RegExp(String.raw`(?<![\w-])${SIGNED}\s+(?:(?:git|release|version|annotated)\s+){0,3}tags?(?![\w-])`, 'gi'),
  ],
  [
    'tags are signed',
    new RegExp(
      String.raw`\btags?\s+(?:is|are|was|were|will\s+be|has\s+been|have\s+been|come|comes)\s+${SIGNED}\b`,
      'gi',
    ),
  ],
];

/** Says the tags carry no signature; a prose line that says so may name the command. */
const NOT_SIGNED = /\bunsigned\b|\bnot\s+(?:\w+\s+)?signed\b|\bno\s+(?:\w+\s+)?signatures?\b/i;

/** A word that turns the clause into a statement of what cannot be done or is not there. */
const NEGATION = /\b(?:not|no|never|cannot|without|neither|nor|none)\b|n't\b/i;

/** "do not skip", "never forget": a negation that still sends the reader to do it. */
const URGING = /\b(?:not|never)\s+(?:forget|skip|omit|fail)\b/gi;

/** 1-based numbers of the lines inside a fenced code block, fence lines included. */
function fencedLines(lines: string[]): Set<number> {
  const fenced = new Set<number>();
  let open: string | null = null;
  lines.forEach((line, i) => {
    const fence = /^\s*(`{3,}|~{3,})/.exec(line)?.[1];
    if (open) {
      fenced.add(i + 1);
      if (fence && fence[0] === open[0] && fence.length >= open.length) open = null;
    } else if (fence) {
      open = fence;
      fenced.add(i + 1);
    }
  });
  return fenced;
}

/** The words of the clause that lead up to the position: back to the last , . ; : ! ? or blank line. */
function clauseBefore(text: string, index: number): string {
  const before = text.slice(0, index);
  const cut = Math.max(
    before.lastIndexOf('\n\n'),
    ...[',', '.', ';', ':', '!', '?'].map((mark) => before.lastIndexOf(mark)),
  );
  return before.slice(cut + 1);
}

/** Every place the text sends a reader to verify a tag or says a tag is signed, in line order. */
function tagVerificationClaims(markdown: string): Finding[] {
  const text = markdown.replace(/\r\n/g, '\n');
  const lines = text.split('\n');
  const fenced = fencedLines(lines);
  const lineOf = (index: number): number => text.slice(0, index).split('\n').length;
  const findings: Finding[] = [];
  const add = (rule: string, match: RegExpMatchArray): void => {
    const line = lineOf(match.index ?? 0);
    if (findings.some((f) => f.line === line && f.rule === rule)) return;
    findings.push({ line, rule, text: match[0].replace(/\s+/g, ' ') });
  };

  for (const [rule, pattern] of COMMAND_RULES) {
    for (const match of text.matchAll(pattern)) {
      const line = lineOf(match.index ?? 0);
      if (!fenced.has(line) && NOT_SIGNED.test(lines[line - 1])) continue;
      add(rule, match);
    }
  }
  for (const [rule, pattern] of PROSE_RULES) {
    for (const match of text.matchAll(pattern)) {
      const lead = clauseBefore(text, match.index ?? 0).replace(URGING, '');
      if (NEGATION.test(lead)) continue;
      add(rule, match);
    }
  }
  return findings.sort((a, b) => a.line - b.line);
}

/** One line per finding, in the form a reader can open: file:line. */
function report(file: string, findings: Finding[]): string[] {
  return findings.map((f) => `${file}:${f.line}: ${f.rule}: "${f.text}"`);
}

describe('no user-facing document sends a reader to verify a release tag', () => {
  it.each(FILES)('%s holds no instruction to verify a tag or its signature', (file) => {
    const markdown = fs.readFileSync(path.join(REPO_ROOT, file), 'utf-8');
    expect(markdown.trim().length, `${file} is empty`).toBeGreaterThan(0);
    const found = report(file, tagVerificationClaims(markdown));
    expect(
      found,
      `Release tags are not signed, so a reader cannot complete this step:\n${found.join('\n')}`,
    ).toEqual([]);
  });

  it('docs/verifying-npm-packages.md still gives the check a reader can complete', () => {
    const doc = fs.readFileSync(path.join(REPO_ROOT, 'docs/verifying-npm-packages.md'), 'utf-8');
    expect(doc).toContain('cosign verify-blob-attestation');
    expect(doc).toContain('Verified OK');
  });

  describe('a planted instruction is seen', () => {
    it.each([
      ['git verify-tag $(git describe --tags --abbrev=0)', 'git verify-tag'],
      ['Run `git verify-tag cli-v0.10.13` before you install.', 'git verify-tag'],
      ['git tag -v v0.8.24', 'git tag -v'],
      ['    git tag --verify cli-v0.10.13', 'git tag -v'],
      ['Verify the release tag before you install.', 'verify a tag'],
      ['Before building, verify the tag.', 'verify a tag'],
      ['Verifying a release tag takes one command.', 'verify a tag'],
      ['After cloning, verify the latest CLI release tag.', 'verify a tag'],
      ['Do not skip this: verify the release tag.', 'verify a tag'],
      ['Never forget to verify the release tag.', 'verify a tag'],
      ['Release tags are not signed, so verify the release tag by hand.', 'verify a tag'],
      ['Check the signature on the release tag.', "verify a tag's signature"],
      ['Verify the GPG signature of each release tag.', "verify a tag's signature"],
      ["Check the tag's signature first.", "verify a tag's signature"],
      ['Confirm the release tag signature with git.', "verify a tag's signature"],
      ['Every release is cut from a signed tag.', 'signed tag'],
      ['Releases come from GPG-signed release tags.', 'signed tag'],
      ['Release tags are signed by the maintainers.', 'tags are signed'],
      ['Each tag is GPG-signed.', 'tags are signed'],
    ])('%s', (planted, rule) => {
      const found = tagVerificationClaims(`# Install\n\n${planted}\n`);
      expect(found.map((f) => f.rule)).toContain(rule);
      expect(found.every((f) => f.line === 3)).toBe(true);
    });

    it('inside a fenced block, with the line it stands on', () => {
      const planted = [
        '# Verify',
        '',
        '```bash',
        'git fetch --tags',
        'git verify-tag cli-v0.10.13   # tags are not signed yet',
        '```',
        '',
      ].join('\n');
      expect(tagVerificationClaims(planted)).toEqual([
        { line: 5, rule: 'git verify-tag', text: 'git verify-tag' },
      ]);
    });

    it('in a sentence wrapped over two lines, at the line it starts on', () => {
      const planted = 'Install from npm.\n\nBefore you build from a clone, verify\nthe release tag.\n';
      expect(tagVerificationClaims(planted)).toEqual([
        { line: 3, rule: 'verify a tag', text: 'verify the release tag' },
      ]);
    });

    it('is reported as file:line', () => {
      const planted = 'one\ntwo\nVerify the release tag.\n';
      expect(report('README.md', tagVerificationClaims(planted))).toEqual([
        'README.md:3: verify a tag: "Verify the release tag"',
      ]);
    });
  });

  describe('an honest statement passes', () => {
    it.each([
      'Release tags are not signed.',
      'The release tags are unsigned.',
      'This project does not publish signed tags.',
      'There are no signed release tags.',
      'You cannot verify a release tag, because release tags carry no signature.',
      'The check does not verify the signature of a tag.',
      'Release tags are not signed, so `git verify-tag` prints `error: no signature found`.',
      'The attestation was signed with a certificate that Sigstore issued to the workflow and tag named in the identity.',
      "The registry's tarball for that version is the one the release workflow published for that version's tag.",
      'The check relies on control of who can push release tags in the repositories.',
      'The attestation was signed for a different repository, workflow or tag from the one in the block.',
      'Its releases have used two tag forms, `cli-v` and `v` followed by the version.',
      'cosign verify-blob-attestation --certificate-identity "https://github.com/o/r/.github/workflows/release.yml@refs/tags/v$v"',
      "git tag --list 'cli-v*'",
      'git describe --tags --abbrev=0',
      '| `mcp` | MCP Security | Audit, sign, and verify MCP server configurations |',
      'To check where a release came from, see the verification page.',
      'Verify the tarball the registry serves against its provenance attestation.',
    ])('%s', (honest) => {
      expect(tagVerificationClaims(`# Notes\n\n${honest}\n`)).toEqual([]);
    });
  });
});
