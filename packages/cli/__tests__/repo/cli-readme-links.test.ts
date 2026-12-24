/**
 * packages/cli/README.md is the npm page of opena2a-cli. The package ships
 * dist/ and the README only, so a relative link to a page elsewhere in the
 * repository leads nowhere on npm. This suite fails when a relative link does
 * not resolve inside packages/cli, and when a link to a file of this
 * repository on GitHub names a file the repository does not hold.
 *
 * Nothing is fetched: the GitHub links are checked against the working tree.
 */
import { describe, it, expect } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';

const CLI_ROOT = path.resolve(__dirname, '..', '..');
const REPO_ROOT = path.resolve(CLI_ROOT, '..', '..');
const BLOB_MAIN = 'https://github.com/opena2a-org/opena2a/blob/main/';

/** Targets of inline links and images, and of reference definitions; code is not a link. */
function linkTargets(markdown: string): string[] {
  const prose = markdown
    .replace(/^(`{3,}|~{3,})[\s\S]*?^\1/gm, '')
    .replace(/(`+)[^`\n]+\1(?!`)/g, 'code');
  const inline = [...prose.matchAll(/\]\(\s*<?([^\s<>)]+)/g)].map((m) => m[1]);
  const definitions = [...prose.matchAll(/^ {0,3}\[[^\]\n]+\]:\s*<?([^\s<>]+)/gm)].map((m) => m[1]);
  return [...inline, ...definitions];
}

/** The path of a link target, without its query or anchor. */
function filePath(target: string): string {
  return decodeURIComponent(target.replace(/[?#].*$/, ''));
}

/** True when `relative` names something that exists inside `root`. */
function existsInside(root: string, relative: string): boolean {
  const resolved = path.resolve(root, relative);
  return resolved.startsWith(root + path.sep) && fs.existsSync(resolved);
}

describe('packages/cli/README.md links', () => {
  const targets = linkTargets(fs.readFileSync(path.join(CLI_ROOT, 'README.md'), 'utf-8'));

  it('every link in packages/cli/README.md is absolute or resolves inside packages/cli', () => {
    expect(targets.length, 'no link was found in the README').toBeGreaterThan(0);

    const broken = targets
      .filter((t) => !t.startsWith('#') && !/^https?:\/\//i.test(t))
      .filter((t) => !existsInside(CLI_ROOT, filePath(t)));
    expect(broken, 'relative links that do not exist under packages/cli').toEqual([]);

    const missing = targets
      .filter((t) => t.startsWith(BLOB_MAIN))
      .filter((t) => {
        const file = filePath(t.slice(BLOB_MAIN.length));
        return !existsInside(REPO_ROOT, file) || !fs.statSync(path.join(REPO_ROOT, file)).isFile();
      });
    expect(missing, 'GitHub links to files the repository does not hold').toEqual([]);
  });
});
