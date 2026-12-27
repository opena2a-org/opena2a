// What the built CLI sends with usage events on and the sharing flag given.
//
// Each command runs as its own process (`node dist/index.js ...`) in a copy
// of the fixture project, with a fresh home, the Registry and the usage
// endpoint pointed at a capture server on 127.0.0.1, and a preload that
// refuses every host that is not loopback (see harness.ts and preload.cjs).
//
// Two setups:
//   - the flag alone: `detect --contribute` and `review --contribute`, with
//     no sharing choice saved. Neither command reads the flag, so the usage
//     event is the only body sent.
//   - sharing saved as on (what `opena2a config contribute on` writes) and
//     `detect --registry --auto-scan --contribute`: the run in which `detect`
//     sends the scan of the installed MCP server package.
//
// Every key path of every recorded body, at every depth, is compared with
// the list written here for its route, and every query key with the route's
// query list. A request to a route with no list here is outside the lists,
// with every key path of its body. The lists stay in this file until one
// list in the source replaces them.
//
// What today's CLI sends outside the lists is written down entry by entry
// (KNOWN_OUTSIDE_THE_LISTS, NPM_REGISTRY_REQUEST_OF_REVIEW). Each has one
// assertion marked expected to fail, and beside it an assertion that fails on
// any entry that is not in that list as written.

import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { existsSync } from 'node:fs';
import {
  CLI_PATH,
  NPM_REGISTRY_REQUEST_OF_REVIEW,
  createHarness,
  keyPaths,
  notKnown,
  outsideHosts,
  plantedValuesSent,
  routeOf,
  type EgressLine,
  type Harness,
  type RecordedRequest,
  type RunResult,
} from './harness.js';

interface Recording {
  result: RunResult;
  requests: RecordedRequest[];
  egress: EgressLine[];
}

const USAGE_EVENT_ROUTE = 'POST /api/v1/telemetry/v1/event';
const PUBLISH_ROUTE = 'POST /api/v1/trust/publish';
// Where the same body goes when the publish route answers 404.
const LEGACY_REPORT_ROUTE = 'POST /api/v1/trust/scan-report';
// The advisory read, which `review` makes (src/util/advisories.ts).
const ADVISORY_ROUTE = 'GET /api/v1/trust/advisories';
// Not in the lists: see KNOWN_OUTSIDE_THE_LISTS.
const BATCH_ROUTE = 'POST /api/v1/trust/batch';

// The keys of a usage event, as packages/telemetry/README.md lists them
// under "What's collected".
const USAGE_EVENT_KEYS = [
  'tool',
  'version',
  'install_id',
  'event',
  'platform',
  'node_major',
  'name',
  'success',
  'duration_ms',
  'reason',
];

// The keys of a sent scan report: each field of ScanReport and ScanFinding
// (src/util/report-submission.ts) that is sent, under the key it is sent as,
// and the values submitScanReport sets itself.
const REPORT_KEYS = [
  'name', // ScanReport.packageName
  'version', // ScanReport.packageVersion
  'projectType', // ScanReport.packageType, when it names a Registry package type
  'ecosystem', // ScanReport.ecosystem, or ScanReport.packageType when it names an ecosystem
  'score', // ScanReport.overallScore
  'maxScore', // always 100
  'tool', // ScanReport.scannerName
  'toolVersion', // ScanReport.scannerVersion
  'verdict', // ScanReport.verdict
  'scanTimestamp', // the time the report is sent
  'findings', // ScanReport.findings
  'findings[].checkId', // ScanFinding.checkId, or ScanFinding.findingId
  'findings[].name', // the same value again
  'findings[].severity', // ScanFinding.severity
  'findings[].passed', // ScanFinding.passed
  'findings[].message', // always empty
  'findings[].category', // ScanFinding.category
  'findings[].attackClass', // ScanFinding.attackClass
];

/** What a route may carry: its query keys, and the key paths of its body. */
const LISTS: Record<string, { query: string[]; body: string[] }> = {
  [USAGE_EVENT_ROUTE]: { query: [], body: USAGE_EVENT_KEYS },
  [PUBLISH_ROUTE]: { query: [], body: REPORT_KEYS },
  [LEGACY_REPORT_ROUTE]: { query: [], body: REPORT_KEYS },
  [ADVISORY_ROUTE]: { query: ['since', 'limit'], body: [] },
};

// What `detect --registry` sends outside the lists today, entry by entry as
// `outsideTheLists` writes it: it asks the Registry about the MCP server
// package with POST /api/v1/trust/batch. A further key path of that body, or
// any other route with no list, is not in this list and fails.
const KNOWN_OUTSIDE_THE_LISTS = [
  `${BATCH_ROUTE}: a route with no list`,
  `${BATCH_ROUTE}: packages`,
  `${BATCH_ROUTE}: packages[].name`,
  `${BATCH_ROUTE}: packages[].type`,
];

function withBody(requests: RecordedRequest[]): RecordedRequest[] {
  return requests.filter((request) => request.body !== '');
}

/**
 * Everything in a recording that the lists do not hold, each as
 * `<route>: <what>`: a route with no list, a query key, a key path of a body,
 * a body that is not a JSON object. A route with no list has an empty list:
 * each query key and each key path sent to it is outside.
 */
function outsideTheLists(requests: RecordedRequest[]): string[] {
  const outside = new Set<string>();
  for (const request of requests) {
    const route = routeOf(request);
    const listed = Object.hasOwn(LISTS, route) ? LISTS[route] : { query: [], body: [] };
    if (!Object.hasOwn(LISTS, route)) outside.add(`${route}: a route with no list`);
    for (const key of Object.keys(request.query)) {
      if (!listed.query.includes(key)) outside.add(`${route}: query key ${key}`);
    }
    if (request.body === '') continue;
    let parsed: unknown;
    try {
      parsed = JSON.parse(request.body);
    } catch {
      outside.add(`${route}: a body that is not JSON`);
      continue;
    }
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) outside.add(`${route}: a body that is not a JSON object`);
    for (const keyPath of keyPaths(parsed)) {
      if (!listed.body.includes(keyPath)) outside.add(`${route}: ${keyPath}`);
    }
  }
  return [...outside];
}

/** A request as the capture server records it, made up for the checks of the checks below. */
function madeUp(method: string, path: string, body?: unknown, query: Record<string, string[]> = {}): RecordedRequest {
  return { method, path, url: path, query, headers: {}, body: body === undefined ? '' : JSON.stringify(body) };
}

// The checks themselves, on made-up recordings: each case is a fault the
// tests of the built CLI below must not let through.
describe('what the lists let through, on made-up recordings', () => {
  const batch = madeUp('POST', '/api/v1/trust/batch', { packages: [{ name: 'a-package', type: 'mcp_server' }] });
  const usageEvent = madeUp('POST', '/api/v1/telemetry/v1/event', { tool: 'opena2a-cli', event: 'command', name: 'detect' });

  it('a body on a route with no list: the route and every key path of the body are outside the lists', () => {
    expect(outsideTheLists([batch])).toEqual(KNOWN_OUTSIDE_THE_LISTS);
  });

  it('a body on a second route with no list, beside the batch body: not among the known entries', () => {
    const other = madeUp('POST', '/api/v1/trust/other', { project: { path: 'a-path' } });
    expect(notKnown(outsideTheLists([batch, usageEvent, other]), KNOWN_OUTSIDE_THE_LISTS)).toEqual([
      'POST /api/v1/trust/other: a route with no list',
      'POST /api/v1/trust/other: project',
      'POST /api/v1/trust/other: project.path',
    ]);
  });

  it('a further key path in the batch body: not among the known entries', () => {
    const wider = madeUp('POST', '/api/v1/trust/batch', { packages: [{ name: 'a-package', type: 'mcp_server', path: 'a-path' }], host: 'a-host' });
    expect(notKnown(outsideTheLists([wider]), KNOWN_OUTSIDE_THE_LISTS)).toEqual([`${BATCH_ROUTE}: packages[].path`, `${BATCH_ROUTE}: host`]);
  });

  it('the batch body in a run with no known entry: outside the lists', () => {
    expect(notKnown(outsideTheLists([batch]), [])).toEqual(KNOWN_OUTSIDE_THE_LISTS);
  });

  it('a request with no body to a route with no list, and its query keys: outside the lists', () => {
    const read = madeUp('GET', '/api/v1/trust/other', undefined, { path: ['a-path'] });
    expect(outsideTheLists([read])).toEqual(['GET /api/v1/trust/other: a route with no list', 'GET /api/v1/trust/other: query key path']);
  });

  it('a key path or a query key that the list of its route does not hold: outside the lists', () => {
    const event = madeUp('POST', '/api/v1/telemetry/v1/event', { tool: 'opena2a-cli', cwd: 'a-path', context: { host: 'a-host' } }, { user: ['a-user'] });
    expect(outsideTheLists([event])).toEqual([
      `${USAGE_EVENT_ROUTE}: query key user`,
      `${USAGE_EVENT_ROUTE}: cwd`,
      `${USAGE_EVENT_ROUTE}: context`,
      `${USAGE_EVENT_ROUTE}: context.host`,
    ]);
  });

  it('a body that is not a JSON object: outside the lists', () => {
    const text = { ...usageEvent, body: 'a-path' };
    const list = madeUp('POST', '/api/v1/telemetry/v1/event', ['a-path']);
    expect(outsideTheLists([text, list])).toEqual([`${USAGE_EVENT_ROUTE}: a body that is not JSON`, `${USAGE_EVENT_ROUTE}: a body that is not a JSON object`]);
  });

  it('the bodies and the advisory read the lists hold: nothing is outside', () => {
    const read = madeUp('GET', '/api/v1/trust/advisories', undefined, { since: ['a-date'], limit: ['50'] });
    const report = madeUp('POST', '/api/v1/trust/publish', { name: 'a-package', findings: [{ checkId: 'a-check', passed: true }] });
    expect(outsideTheLists([read, report, usageEvent])).toEqual([]);
  });

  it('an outside host beside the npm registry request of review: not among the known hosts', () => {
    const line = (kind: string, host: string, port: number | null): EgressLine => ({ kind, host, port, allowed: false, pid: 1 });
    const found = outsideHosts([line('connect', 'registry.npmjs.org', 443), line('connect', 'other.example', 443), line('lookup', 'other.example', null), line('connect', 'registry.npmjs.org', 80)]);
    expect(notKnown(found, NPM_REGISTRY_REQUEST_OF_REVIEW)).toEqual(['connect other.example:443', 'lookup other.example', 'connect registry.npmjs.org:80']);
  });
});

describe('the built CLI with usage events on and the sharing flag', () => {
  let flagOnly: Harness;
  let sharingSaved: Harness;
  const detectFlag = {} as Recording;
  const reviewFlag = {} as Recording;
  const detectShared = {} as Recording;

  async function record(harness: Harness, args: string[], into: Recording): Promise<void> {
    harness.reset();
    const result = await harness.run(args, { OPENA2A_TELEMETRY: 'on' });
    Object.assign(into, { result, requests: [...harness.requests], egress: harness.egress() });
  }

  beforeAll(async () => {
    expect(existsSync(CLI_PATH), 'dist/index.js is built').toBe(true);
    flagOnly = await createHarness({ contribute: false });
    sharingSaved = await createHarness({ contribute: true });
    // Every command gets --ci, and the child has no terminal and a closed
    // stdin. `--no-open` keeps `review` from starting a browser.
    await record(flagOnly, ['detect', '--contribute', '--ci'], detectFlag);
    await record(flagOnly, ['review', '--contribute', '--ci', '--no-open'], reviewFlag);
    await record(sharingSaved, ['detect', '--registry', '--auto-scan', '--contribute', '--ci'], detectShared);
  }, 300_000);

  afterAll(async () => {
    await flagOnly?.close();
    await sharingSaved?.close();
  });

  // A cell: its name, its recording, its harness, and what it sends outside
  // the lists and which outside hosts it asks today (none, but where listed).
  const cells: [string, Recording, () => Harness, readonly string[], readonly string[]][] = [
    ['detect --contribute', detectFlag, () => flagOnly, [], []],
    ['review --contribute', reviewFlag, () => flagOnly, [], NPM_REGISTRY_REQUEST_OF_REVIEW],
    ['detect --registry --auto-scan --contribute, sharing saved as on', detectShared, () => sharingSaved, KNOWN_OUTSIDE_THE_LISTS, []],
  ];

  it.each(cells)('%s ran: it ended with 0 or 1', (_name, recording) => {
    expect([0, 1], recording.result.stderr).toContain(recording.result.status);
  });

  // Control: a run that sent no body would pass every check below.
  it.each(cells)('%s: at least one POST with a body is recorded', (_name, recording) => {
    expect(withBody(recording.requests).filter((request) => request.method === 'POST').length).toBeGreaterThan(0);
  });

  it.each(cells)('%s: a usage event is recorded', (_name, recording) => {
    expect(withBody(recording.requests).map(routeOf)).toContain(USAGE_EVENT_ROUTE);
  });

  // Control: the report is the body the report list is there for.
  it('detect with sharing saved as on: the scan report of the MCP server package is recorded', () => {
    expect(withBody(detectShared.requests).map(routeOf)).toContain(PUBLISH_ROUTE);
  });

  it.each(cells)('%s: every route, query key and key path of a body is in the lists, but for the entries written down as known', (_name, recording, _harness, known) => {
    expect(notKnown(outsideTheLists(recording.requests), known)).toEqual([]);
  });

  it.fails('detect --registry --auto-scan --contribute, sharing saved as on: every route, query key and key path of a body is in the lists', () => expect(outsideTheLists(detectShared.requests)).toEqual([])); // expected to fail today: --registry asks the Registry about the MCP server package with POST /api/v1/trust/batch, whose body holds packages[].name and packages[].type, and no list here covers that route

  it.each(cells)('%s: the preload file names no host that is not loopback, but for the hosts written down as known', (_name, recording, _harness, _known, knownHosts) => {
    expect(notKnown(outsideHosts(recording.egress), knownHosts)).toEqual([]);
  });

  it.fails('review --contribute: the preload file names no host that is not loopback', () => expect(outsideHosts(reviewFlag.egress)).toEqual([])); // expected to fail today: review starts `npx hackmyagent --version` in the project, and where hackmyagent is installed neither in the project nor globally, npx asks registry.npmjs.org for it

  it.each(cells)('%s: no request holds a planted value, the fixture path, the home path, the host name or the user name', (_name, recording, harness) => {
    expect(plantedValuesSent(recording.requests, harness().planted)).toEqual([]);
  });
});
