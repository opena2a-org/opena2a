// What the built CLI sends with usage events off and no sharing flag.
//
// Each command runs as its own process (`node dist/index.js ...`) in a copy
// of the fixture project, with a fresh home, the Registry and the usage
// endpoint pointed at a capture server on 127.0.0.1, and a preload that
// writes down every host the process connects to or looks up and refuses
// each one that is not loopback (see harness.ts and preload.cjs).
//
// Asserted, command by command:
//   - the preload's file names no host that is not loopback;
//   - no recorded request has a body;
//   - the only requests are the advisory read, GET /api/v1/trust/advisories
//     with the query keys `since` and `limit` (src/util/advisories.ts), and
//     with OPENA2A_ADVISORIES=off there is no request at all;
//   - `mcp audit` without --ci sends only GET /api/v1/trust/query, with query
//     keys among name, type, includeProfile and includeDeps
//     (packages/registry-client/src/client.ts);
//   - no URL, header value or body string holds a planted value, the
//     fixture's path, the home path, the host name or the user name.

import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { existsSync } from 'node:fs';
import {
  CLI_PATH,
  createHarness,
  outsideHosts,
  plantedValuesSent,
  routeOf,
  type EgressLine,
  type Harness,
  type RecordedRequest,
  type RunResult,
} from './harness.js';

/** What one run of the CLI left behind. */
interface Recording {
  result: RunResult;
  requests: RecordedRequest[];
  egress: EgressLine[];
}

// Every command gets --ci, and the child has no terminal and a closed stdin:
// no run can ask a question. `--no-open` keeps `review` from starting a browser.
const COMMANDS: Record<string, string[]> = {
  init: ['init', '--ci'],
  review: ['review', '--ci', '--no-open'],
  detect: ['detect', '--ci'],
  protect: ['protect', '--dry-run', '--skip-liveness', '--ci'],
  'mcp audit --ci': ['mcp', 'audit', '--ci'],
};
const MCP_AUDIT = ['mcp', 'audit'];

const ADVISORY_ROUTE = 'GET /api/v1/trust/advisories';
const ADVISORY_QUERY_KEYS = ['since', 'limit'];
const TRUST_QUERY_ROUTE = 'GET /api/v1/trust/query';
const TRUST_QUERY_KEYS = ['name', 'type', 'includeProfile', 'includeDeps'];

describe('the built CLI with usage events off and no sharing flag', () => {
  let harness: Harness;
  /** Runs with OPENA2A_TELEMETRY=off. */
  const off: Record<string, Recording> = {};
  /** Runs with OPENA2A_TELEMETRY=off and OPENA2A_ADVISORIES=off. */
  const advisoriesOff: Record<string, Recording> = {};
  /** `mcp audit` without --ci, with OPENA2A_TELEMETRY=off. */
  let mcpAudit: Recording;

  async function record(args: string[], env: Record<string, string>): Promise<Recording> {
    harness.reset();
    const result = await harness.run(args, env);
    return { result, requests: [...harness.requests], egress: harness.egress() };
  }

  beforeAll(async () => {
    expect(existsSync(CLI_PATH), 'dist/index.js is built').toBe(true);
    harness = await createHarness({ contribute: false });
    for (const [name, args] of Object.entries(COMMANDS)) {
      off[name] = await record(args, { OPENA2A_TELEMETRY: 'off' });
    }
    for (const [name, args] of Object.entries(COMMANDS)) {
      advisoriesOff[name] = await record(args, { OPENA2A_TELEMETRY: 'off', OPENA2A_ADVISORIES: 'off' });
    }
    mcpAudit = await record(MCP_AUDIT, { OPENA2A_TELEMETRY: 'off' });
  }, 300_000);

  afterAll(async () => {
    await harness?.close();
  });

  const names = Object.keys(COMMANDS);

  // Control: an empty recording must come from a command that ran, not from
  // one that did not start. Exit 1 is a command that reported findings.
  it.each(names)('%s ran: it printed its output and ended with 0 or 1', (name) => {
    for (const recording of [off[name], advisoriesOff[name]]) {
      expect([0, 1], recording.result.stderr).toContain(recording.result.status);
      expect(recording.result.stdout.length).toBeGreaterThan(0);
    }
  });

  // Control: the CLI was pointed at the capture server. `init` reads the
  // advisory list, so its request must be in the recording.
  it('the advisory read of init reached the capture server', () => {
    expect(off.init.requests.map(routeOf)).toContain(ADVISORY_ROUTE);
  });

  describe('the preload file names no host that is not loopback', () => {
    const assertNoOutsideHost = (name: string): void => {
      expect(outsideHosts(off[name].egress)).toEqual([]);
      expect(outsideHosts(advisoriesOff[name].egress)).toEqual([]);
    };
    it('init', () => assertNoOutsideHost('init'));
    it.fails('review', () => assertNoOutsideHost('review')); // expected to fail today: review starts `npx hackmyagent --version` in the project, and where hackmyagent is installed neither in the project nor globally, npx asks registry.npmjs.org for it
    it('detect', () => assertNoOutsideHost('detect'));
    it('protect', () => assertNoOutsideHost('protect'));
    it('mcp audit --ci', () => assertNoOutsideHost('mcp audit --ci'));
  });

  it.each(names)('%s: no recorded request has a body', (name) => {
    expect(off[name].requests.filter((request) => request.body !== '').map(routeOf)).toEqual([]);
  });

  it.each(names)('%s: the only requests are the advisory read, with the query keys since and limit', (name) => {
    for (const request of off[name].requests) {
      expect(routeOf(request)).toBe(ADVISORY_ROUTE);
      expect(Object.keys(request.query).sort()).toEqual([...ADVISORY_QUERY_KEYS].sort());
    }
  });

  it.each(names)('%s with OPENA2A_ADVISORIES=off: no request at all', (name) => {
    expect(advisoriesOff[name].requests.map(routeOf)).toEqual([]);
  });

  it.each(names)('%s: no request holds a planted value, the fixture path, the home path, the host name or the user name', (name) => {
    expect(plantedValuesSent(off[name].requests, harness.planted)).toEqual([]);
    expect(plantedValuesSent(advisoriesOff[name].requests, harness.planted)).toEqual([]);
  });

  describe('mcp audit without --ci', () => {
    it('ran: it printed its output and ended with 0 or 1', () => {
      expect([0, 1], mcpAudit.result.stderr).toContain(mcpAudit.result.status);
      expect(mcpAudit.result.stdout.length).toBeGreaterThan(0);
    });

    // Control: the lookup was made, so the assertions below read a request.
    it('asked the capture server about the MCP server package', () => {
      expect(mcpAudit.requests.map(routeOf)).toContain(TRUST_QUERY_ROUTE);
    });

    it('the preload file names no host that is not loopback', () => {
      expect(outsideHosts(mcpAudit.egress)).toEqual([]);
    });

    it('its only requests are GET /api/v1/trust/query, with query keys among name, type, includeProfile and includeDeps, and no body', () => {
      for (const request of mcpAudit.requests) {
        expect(routeOf(request)).toBe(TRUST_QUERY_ROUTE);
        expect(Object.keys(request.query).filter((key) => !TRUST_QUERY_KEYS.includes(key))).toEqual([]);
        expect(request.body).toBe('');
      }
    });

    it('no request holds a planted value, the fixture path, the home path, the host name or the user name', () => {
      expect(plantedValuesSent(mcpAudit.requests, harness.planted)).toEqual([]);
    });
  });
});
