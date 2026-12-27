/**
 * A reader who starts from README.md finds llm-instructions.md in its
 * Documentation section. This suite fails when the link is gone, sits in
 * another section, or leads to a file the repository does not hold.
 *
 * Each rule is a function over text, so the negative cases run on a planted
 * README held in memory.
 */
import { describe, it, expect } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';

const REPO_ROOT = path.resolve(__dirname, '..', '..', '..', '..');
const DOC = 'llm-instructions.md';

interface Link {
  target: string;
  /** Title of the level-two section the link sits in; '' above the first one. */
  section: string;
}

/** The inline links whose target ends in llm-instructions.md; fenced code holds no link. */
function docLinks(markdown: string): Link[] {
  const prose = markdown.replace(/^(`{3,}|~{3,})[\s\S]*?^\1/gm, '');
  const links: Link[] = [];
  let section = '';
  for (const line of prose.split(/\r?\n/)) {
    const heading = /^##\s+(.+?)\s*$/.exec(line);
    if (heading) section = heading[1];
    for (const [, target] of line.matchAll(/\]\(([^)\s]+)\)/g)) {
      if (target.endsWith(DOC)) links.push({ target, section });
    }
  }
  return links;
}

/** True when the target, resolved from the repository's root, is a file inside it. */
function isRepoFile(target: string): boolean {
  const resolved = path.resolve(REPO_ROOT, target);
  return (
    resolved.startsWith(REPO_ROOT + path.sep) &&
    fs.statSync(resolved, { throwIfNoEntry: false })?.isFile() === true
  );
}

describe('README.md link to llm-instructions.md', () => {
  const readme = fs.readFileSync(path.join(REPO_ROOT, 'README.md'), 'utf-8');

  it('sits inside the Documentation section', () => {
    const links = docLinks(readme);
    expect(links.length, `README.md has no link to ${DOC}`).toBeGreaterThan(0);
    expect(links.map((l) => l.section)).toContain('Documentation');
  });

  it('leads to a file that exists, resolved from the root of the repository', () => {
    const targets = docLinks(readme).map((l) => l.target);
    expect(targets.length, `README.md has no link to ${DOC}`).toBeGreaterThan(0);
    expect(targets.filter((t) => !isRepoFile(t))).toEqual([]);
  });

  describe('a planted fault is seen', () => {
    it('a link in another section', () => {
      const planted = `## Install\n\n[x](${DOC})\n\n## Documentation\n\n- none\n`;
      expect(docLinks(planted)).toEqual([{ target: DOC, section: 'Install' }]);
    });

    it('a name without a link, and a link inside a fence', () => {
      const planted = `## Documentation\n\n${DOC}\n\n\`\`\`md\n[x](${DOC})\n\`\`\`\n`;
      expect(docLinks(planted)).toEqual([]);
    });

    it.each([`docs/no-such/${DOC}`, `https://example.com/${DOC}`, `../${DOC}`])(
      'a target that is no file of the repository: %s',
      (target) => {
        expect(isRepoFile(target)).toBe(false);
      },
    );
  });
});
