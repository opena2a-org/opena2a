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
// the list written here for its route. The lists stay in this file until one
// list in the source replaces them.

import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { existsSync } from 'node:fs';
import {
  CLI_PATH,
  createHarness,
  keyPaths,
  plantedValuesSent,
  routeOf,
  type Harness,
  type RecordedRequest,
  type RunResult,
} from './harness.js';

interface Recording {
  result: RunResult;
  requests: RecordedRequest[];
}

const USAGE_EVENT_ROUTE = 'POST /api/v1/telemetry/v1/event';
const PUBLISH_ROUTE = 'POST /api/v1/trust/publish';
// Where the same body goes when the publish route answers 404.
const LEGACY_REPORT_ROUTE = 'POST /api/v1/trust/scan-report';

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

const EXPECTED_KEYS: Record<string, string[]> = {
  [USAGE_EVENT_ROUTE]: USAGE_EVENT_KEYS,
  [PUBLISH_ROUTE]: REPORT_KEYS,
  [LEGACY_REPORT_ROUTE]: REPORT_KEYS,
};

function withBody(requests: RecordedRequest[]): RecordedRequest[] {
  return requests.filter((request) => request.body !== '');
}

/** Each key path, of each body sent to a route this file lists, that is not in the route's list: `<route>: <key path>`. */
function keyPathsOutsideTheLists(requests: RecordedRequest[]): string[] {
  const outside = new Set<string>();
  for (const request of withBody(requests)) {
    const expected = EXPECTED_KEYS[routeOf(request)];
    if (!expected) continue;
    // A body that is not JSON fails here, by name.
    let parsed: unknown;
    try {
      parsed = JSON.parse(request.body);
    } catch {
      outside.add(`${routeOf(request)}: a body that is not JSON`);
      continue;
    }
    for (const keyPath of keyPaths(parsed)) {
      if (!expected.includes(keyPath)) outside.add(`${routeOf(request)}: ${keyPath}`);
    }
  }
  return [...outside];
}

/** The routes that got a body and have no list in this file. */
function routesWithoutAList(requests: RecordedRequest[]): string[] {
  return [...new Set(withBody(requests).map(routeOf).filter((route) => !(route in EXPECTED_KEYS)))];
}

describe('the built CLI with usage events on and the sharing flag', () => {
  let flagOnly: Harness;
  let sharingSaved: Harness;
  const detectFlag = {} as Recording;
  const reviewFlag = {} as Recording;
  const detectShared = {} as Recording;

  async function record(harness: Harness, args: string[], into: Recording): Promise<void> {
    harness.reset();
    const result = await harness.run(args, { OPENA2A_TELEMETRY: 'on' });
    Object.assign(into, { result, requests: [...harness.requests] });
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

  const cells: [string, Recording, () => Harness][] = [
    ['detect --contribute', detectFlag, () => flagOnly],
    ['review --contribute', reviewFlag, () => flagOnly],
    ['detect --registry --auto-scan --contribute, sharing saved as on', detectShared, () => sharingSaved],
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

  it.each(cells)('%s: every key path of every body is in the list of its route', (_name, recording) => {
    expect(keyPathsOutsideTheLists(recording.requests)).toEqual([]);
  });

  describe('every body goes to a route with a list in this file', () => {
    it('detect --contribute', () => expect(routesWithoutAList(detectFlag.requests)).toEqual([]));
    it('review --contribute', () => expect(routesWithoutAList(reviewFlag.requests)).toEqual([]));
    it.fails('detect --registry --auto-scan --contribute, sharing saved as on', () => expect(routesWithoutAList(detectShared.requests)).toEqual([])); // expected to fail today: --registry asks the Registry about the MCP server package with POST /api/v1/trust/batch, whose body holds packages[].name and packages[].type, and no list here covers that route
  });

  it.each(cells)('%s: no request holds a planted value, the fixture path, the home path, the host name or the user name', (_name, recording, harness) => {
    expect(plantedValuesSent(recording.requests, harness().planted)).toEqual([]);
  });
});
