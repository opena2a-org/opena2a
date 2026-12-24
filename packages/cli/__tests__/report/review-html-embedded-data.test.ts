// Regression: text in the report cannot stop the report's script.
//
// The review page carries its report as JSON in one script element and renders
// it from a second. Only `</` was escaped in that JSON. Inside a script element
// the HTML tokenizer also keys on `<!--` and `<script`: after `<!--<script>` it
// reads the element's own closing tag as script text, the second script
// element is swallowed into the first, and the page stays blank. An advisory
// summary supplied by the Registry is enough to carry that text.
//
// These tests split the page into script elements the way the tokenizer does,
// then run the page's script against a minimal DOM.

import { runInNewContext } from 'node:vm';
import { describe, it, expect } from 'vitest';
import { generateReviewHtml } from '../../src/report/review-html.js';
import type { ReviewReport } from '../../src/commands/review.js';

const TAG_END = '[\\t\\n\\f\\r />]';
const OPENS = new RegExp(`^script${TAG_END}`, 'i');
const CLOSES = new RegExp(`^/script${TAG_END}`, 'i');

/**
 * Where the script element whose text starts at `from` ends, by the HTML
 * tokenizer's script data states (WHATWG HTML 13.2.5.4 and 13.2.5.15-31):
 * `<!--` escapes, `<script` inside an escape double-escapes, `-->` leaves
 * both, and `</script` closes the element everywhere but in a double escape,
 * where it only ends the double escape. -1 when the element never closes.
 */
function scriptTextEnd(html: string, from: number): number {
  let state: 'data' | 'escaped' | 'double' = 'data';
  let dashes = 0;
  for (let i = from; i < html.length; i++) {
    const c = html[i];
    if (c === '<') {
      const rest = html.slice(i + 1, i + 9);
      dashes = 0;
      if (state !== 'double' && CLOSES.test(rest)) return i;
      if (state === 'data' && rest.startsWith('!--')) { state = 'escaped'; dashes = 2; i += 3; }
      else if (state === 'escaped' && OPENS.test(rest)) { state = 'double'; i += 7; }
      else if (state === 'double' && CLOSES.test(rest)) { state = 'escaped'; i += 8; }
    } else if (c === '-') {
      if (state !== 'data') dashes++;
    } else {
      if (c === '>' && dashes >= 2) state = 'data';
      dashes = 0;
    }
  }
  return -1;
}

/** The text of each script element of a page; `closed` is false for one that runs to the end of the page. */
function scriptElements(html: string): { text: string; closed: boolean }[] {
  const out: { text: string; closed: boolean }[] = [];
  const start = /<script[\t\n\f\r />]/gi;
  for (let m = start.exec(html); m; m = start.exec(html)) {
    const from = html.indexOf('>', m.index) + 1;
    const end = scriptTextEnd(html, from);
    out.push({ text: html.slice(from, end < 0 ? html.length : end), closed: end >= 0 });
    if (end < 0) break;
    start.lastIndex = end;
  }
  return out;
}

/** Load the page as a browser would: its data element, then its script. */
function loadPage(html: string): { report: unknown; overview: string } {
  const scripts = scriptElements(html);
  expect(scripts.map(s => s.closed), 'the page has its data element and its script, both closed').toEqual([true, true]);
  const [data, script] = scripts;

  const pages: Record<string, { innerHTML: string; querySelectorAll: () => never[] }> = {};
  const document = {
    getElementById(id: string) {
      if (id === 'report-data') return { textContent: data.text };
      if (id === 'main-nav') return { addEventListener: () => {} };
      return (pages[id] ??= { innerHTML: '', querySelectorAll: () => [] });
    },
    querySelectorAll: () => [],
    querySelector: () => null,
  };
  // The script keeps the report to itself, so its JSON.parse is the place to
  // see what it read.
  let read: unknown;
  const json = { ...JSON, parse: (text: string) => (read = JSON.parse(text)), stringify: JSON.stringify };
  runInNewContext(script.text, { document, window: { addEventListener: () => {} }, navigator: {}, setTimeout, JSON: json });
  return { report: read, overview: pages['page-overview']?.innerHTML ?? '' };
}

function report(text: string): ReviewReport {
  return {
    timestamp: '2026-12-24T00:00:00Z',
    directory: '/tmp/x',
    projectName: text,
    projectType: 'node',
    phases: [],
    compositeScore: 50,
    provisional: false,
    grade: 'C',
    recoverySummary: { totalRecoverable: 0, opportunities: [], potentialScore: 100 },
    findings: [],
    actionItems: [],
    initData: {
      trustScore: 80, postureScore: 75, riskLevel: 'LOW', activeTools: 1, totalTools: 5,
      hygieneChecks: [], advisoriesChecked: true, advisoryCount: 1, projectName: text, projectType: 'node',
      projectVersion: '1.0', matchedPackages: ['left-pad'],
      advisories: [{ id: 'ADV-1', summary: text, severity: 'high', packages: ['left-pad'], fixed: [] }],
    } as never,
    credentialData: { totalFindings: 0, bySeverity: {}, matches: [], driftFindings: [] } as never,
    guardData: { filesMonitored: 0, tamperedFiles: [], signatureStatus: 'unsigned' } as never,
    shieldData: null,
    hmaData: null,
    detectData: {
      governanceScore: 50, agents: [], mcpServers: [], aiConfigs: [],
      identity: { aimIdentities: 0, mcpIdentities: 0, soulFiles: 0, capabilityPolicies: 0 },
      findings: [],
      recoverablePoints: 0,
    },
  } as unknown as ReviewReport;
}

describe('review HTML embedded report data', () => {
  const texts: Record<string, string> = {
    'a comment opening and a script tag': '<!--<script></script>',
    'a comment opening and an unclosed script tag': '<!--<script>',
    'a script tag in capitals inside a comment': 'a <!-- b <SCRIPT type="x"> c',
    'a closing script tag': '</script><script>window.injected=1</script>',
    'a comment opening alone': '<!--',
    'a line and a paragraph separator': 'one\u2028two\u2029three',
  };

  for (const [name, text] of Object.entries(texts)) {
    it(`the page's script runs when an advisory summary holds ${name}`, () => {
      const r = report(text);
      const page = loadPage(generateReviewHtml(r));
      expect(page.report, 'the script read the report it was given').toEqual(r);
      expect(page.overview, 'the Overview page was rendered').not.toBe('');
    });
  }

  it('writes no "<" and no raw line separator into the data element', () => {
    const r = report('<!--<script></script>\u2028\u2029');
    const [data] = scriptElements(generateReviewHtml(r));
    expect(data.text).not.toMatch(/[<\u2028\u2029]/);
    expect(JSON.parse(data.text)).toEqual(r);
  });

  it('the splitter reads a script element as the tokenizer does', () => {
    const page = (data: string) => `<script type="application/json">${data}</script>\n<script>\nrun()\n</script>`;
    expect(scriptElements(page('"plain"')).map(s => s.closed)).toEqual([true, true]);
    // The double escape consumes the data element's closing tag and the next
    // start tag opens it again: one element, never closed.
    expect(scriptElements(page('"<!--<script>"'))).toEqual([
      { text: '"<!--<script>"</script>\n<script>\nrun()\n</script>', closed: false },
    ]);
    // A comment that is closed leaves the escape.
    expect(scriptElements(page('"<!--<script>-->"')).map(s => s.closed)).toEqual([true, true]);
    // An escape without a script tag still closes on the first closing tag.
    expect(scriptElements(page('"<!--"')).map(s => s.closed)).toEqual([true, true]);
  });
});
