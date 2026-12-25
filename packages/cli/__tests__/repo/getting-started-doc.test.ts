import { describe, it, expect } from 'vitest';
import { createHash } from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { isKnownCommand } from '../../src/natural/known-commands.js';
import { cliVersionRange, describeRange, isAdmitted } from '../../scripts/capture-versions.js';

/**
 * docs/getting-started.md is the first page a new user follows. Each numbered
 * step gives a command and a "Confirm" line that says what to look for, and
 * whatever the page quotes as output is in the capture it links.
 *
 * It reads files only. Nothing here starts a process or reaches the network.
 */

const REPO_ROOT = path.resolve(__dirname, '..', '..', '..', '..');
const DOCS_DIR = path.join(REPO_ROOT, 'docs');
const PAGE = path.join(DOCS_DIR, 'getting-started.md');
const CONFIRM = '**Confirm:** ';

interface Fence {
  readonly info: string;
  readonly lines: string[];
}

interface Step {
  readonly title: string;
  readonly fences: Fence[];
  readonly prose: string[];
}

/** The page cut at its `## ` headings, each step's fenced blocks apart from its prose. */
function stepsOf(markdown: string): Step[] {
  const steps: Step[] = [];
  let fence: Fence | null = null;
  for (const line of markdown.split('\n')) {
    const step = steps[steps.length - 1];
    if (line.startsWith('```')) {
      if (fence === null) {
        fence = { info: line.slice(3).trim(), lines: [] };
        step?.fences.push(fence);
      } else {
        fence = null;
      }
    } else if (fence !== null) {
      fence.lines.push(line);
    } else if (line.startsWith('## ')) {
      steps.push({ title: line.slice(3), fences: [], prose: [] });
    } else {
      step?.prose.push(line);
    }
  }
  return steps;
}

function codeSpans(line: string): string[] {
  return [...line.matchAll(/`([^`]+)`/g)].map((m) => m[1]);
}

/** Link targets, without the ones that carry a scheme. */
function relativeLinks(markdown: string): string[] {
  return [...markdown.matchAll(/\]\(([^)\s]+)\)/g)]
    .map((m) => m[1])
    .filter((target) => !/^[a-z][a-z0-9+.-]*:/i.test(target));
}

/** Heading anchors as GitHub writes them, for headings without markup beyond code spans. */
function anchorsOf(markdown: string): string[] {
  return [...markdown.matchAll(/^#{1,6} +(.+)$/gm)].map((m) =>
    m[1].trim().toLowerCase().replace(/[^a-z0-9 _-]/g, '').replace(/ /g, '-'),
  );
}

describe('docs/getting-started.md', () => {
  const page = fs.readFileSync(PAGE, 'utf-8');
  const steps = stepsOf(page);

  /** The one capture the page links, with its sidecar. */
  const captureLinks = relativeLinks(page).filter((target) => target.startsWith('captures/'));
  const captureText = fs.readFileSync(path.join(DOCS_DIR, captureLinks[0]), 'utf-8');
  const captureLines = captureText.split('\n');
  const sidecar = JSON.parse(
    fs.readFileSync(path.join(DOCS_DIR, captureLinks[0].replace(/\.txt$/, '.json')), 'utf-8'),
  ) as Record<string, unknown>;

  it('every step has a command and a Confirm line, and every quoted line is in its capture', () => {
    expect(steps).toHaveLength(3);
    expect(captureLinks).toHaveLength(1);

    let quoted = 0;
    for (const { title, fences, prose } of steps) {
      const commands = fences.filter((f) => f.info === 'bash').flatMap((f) => f.lines).filter(Boolean);
      expect(commands.length, `${title}: no command block`).toBeGreaterThan(0);

      const confirm = prose.filter((line) => line.startsWith(CONFIRM));
      expect(confirm, `${title}: one Confirm line`).toHaveLength(1);
      expect(confirm[0].length, `${title}: the Confirm line says nothing`).toBeGreaterThan(CONFIRM.length);

      // An output block is one unbroken run of the capture's lines.
      for (const { lines } of fences.filter((f) => f.info !== 'bash')) {
        expect(lines.length, `${title}: an empty output block`).toBeGreaterThan(0);
        expect(captureText, `${title}: not in the capture as quoted`).toContain(`\n${lines.join('\n')}\n`);
        quoted += lines.length;
      }

      // What a Confirm line shows in backticks is output too, unless it is a
      // version, an exit code or the bare name of a command.
      for (const span of codeSpans(confirm[0])) {
        if (/^v?\d+(\.\d+)*$/.test(span) || isKnownCommand(span)) continue;
        expect(
          captureLines.some((line) => line.includes(span)),
          `${title}: \`${span}\` is not in the capture`,
        ).toBe(true);
      }
    }
    expect(quoted, 'the page quotes no output').toBeGreaterThan(0);
  });

  it('the capture is the recorded run of the command the page shows', () => {
    expect(sidecar.capture).toBe(path.basename(captureLinks[0]));
    expect(sidecar.doc).toBe('docs/getting-started.md');
    expect(sidecar.outputSha256).toBe(createHash('sha256').update(captureText, 'utf8').digest('hex'));

    const step = steps.find((s) => s.title === sidecar.section);
    expect(step, `no step titled ${String(sidecar.section)}`).toBeDefined();
    expect(step?.fences[0].lines).toContain(sidecar.command);
    expect(page).toContain(`${String(sidecar.capturedAt).slice(0, 10)} from opena2a-cli v${String(sidecar.version)}`);
    expect(/exit code `(\d+)`/.exec(page)?.[1]).toBe(String(sidecar.exitCode));
  });

  it('the capture comes from the current CLI release or the one before it', () => {
    // The page states the sidecar's version (above), so holding the sidecar to
    // the range holds the page to it. The range, and why the release before
    // is in it, is in scripts/capture-versions.ts.
    expect(sidecar.package).toBe('opena2a-cli');
    const range = cliVersionRange(REPO_ROOT);
    const sidecarPath = `docs/${captureLinks[0].replace(/\.txt$/, '.json')}`;
    expect(
      isAdmitted(String(sidecar.version), range),
      `${sidecarPath}: opena2a-cli ${String(sidecar.version)} is outside ${describeRange(range)}`,
    ).toBe(true);
  });

  it('the Node.js version to look for is the floor the CLI declares', () => {
    const manifest = JSON.parse(
      fs.readFileSync(path.join(REPO_ROOT, 'packages', 'cli', 'package.json'), 'utf-8'),
    ) as { engines: { node: string } };
    const floor = manifest.engines.node.replace(/^>=/, '');
    expect(page).toContain(`\`v${floor}\` or higher`);
    expect(page).toContain(`Node.js ${floor.replace(/\.0$/, '')} or later`);
  });

  it('each relative link resolves, and docs/USE-CASES.md links the page', () => {
    const links = relativeLinks(page);
    const files = links.map((target) => target.split('#')[0]);
    expect(files).toContain('commands.md');
    expect(files).toContain('USE-CASES.md');
    for (const target of links) {
      const [file, anchor] = target.split('#');
      const resolved = path.join(DOCS_DIR, file);
      expect(fs.existsSync(resolved), `${target}: no such file`).toBe(true);
      if (anchor !== undefined) {
        expect(anchorsOf(fs.readFileSync(resolved, 'utf-8')), `${target}: no such heading`).toContain(anchor);
      }
    }
    const useCases = fs.readFileSync(path.join(DOCS_DIR, 'USE-CASES.md'), 'utf-8');
    expect(relativeLinks(useCases).filter((target) => target === 'getting-started.md')).toHaveLength(1);
  });

  it('each opena2a command shown is a registered command', () => {
    const shown = [
      ...steps.flatMap((s) => s.fences.flatMap((f) => f.lines)),
      ...steps.flatMap((s) => s.prose.flatMap(codeSpans)),
    ].flatMap((text) => [...text.matchAll(/(?:^|\s)(?:npx (?:-y )?opena2a-cli|opena2a) +(\S+)/g)].map((m) => m[1]));
    expect([...new Set(shown)].sort()).toEqual(['init', 'protect', 'review']);
    expect(shown.filter((name) => !isKnownCommand(name))).toEqual([]);
  });
});
