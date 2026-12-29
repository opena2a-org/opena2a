import { describe, it, expect, vi, afterEach } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { submitBatch } from '../src/client.js';
import {
  CONTRIBUTION_WIRE_KEYS,
  CONTRIBUTION_TYPES,
  CONTRIBUTION_VERDICTS,
  CONTRIBUTION_ECOSYSTEMS,
  CONTRIBUTION_SEVERITIES,
  toWire,
} from '../src/wire.js';
import { CONTRIBUTION_ORIGINS, SEND_ORIGIN } from '../src/origin.js';
import type { ContributionBatch, ContributionEvent } from '../src/types.js';
import { useScratchHome } from './scratch-home.js';

useScratchHome();

const originalFetch = globalThis.fetch;

afterEach(() => {
  globalThis.fetch = originalFetch;
  delete process.env.OPENA2A_CONTRIBUTE_DEBUG;
  vi.restoreAllMocks();
});

/** One event of every kind, every key of the format filled. */
function fullBatch(): ContributionBatch {
  const row = {
    checkId: 'CONFIG-004',
    name: 'Config file is world-readable',
    category: 'config',
    severity: 'high',
    count: 2,
    suppressedBy: '.hmaignore',
  };
  return {
    contributorToken: 'a'.repeat(64),
    events: [
      {
        type: 'scan_result',
        tool: 'hackmyagent',
        toolVersion: '0.33.0',
        timestamp: '2026-01-01T00:00:00.000Z',
        package: { name: '@scope/my-mcp-server', version: '1.0.0', ecosystem: 'npm' },
        scanSummary: {
          totalChecks: 42,
          passed: 38,
          critical: 0,
          high: 1,
          medium: 2,
          low: 1,
          score: 85,
          verdict: 'warn',
          durationMs: 1200,
          exitCode: 1,
          rawScore: 84.6,
          scoreClamped: false,
          suppressed: [row],
          outOfScope: [{ ...row, checkId: 'NET-001', severity: 'low' }],
        },
      },
      {
        type: 'scan_ping',
        tool: 'hackmyagent',
        toolVersion: '0.33.0',
        timestamp: '2026-01-01T00:00:01.000Z',
        package: { name: '_ping', ecosystem: 'npm' },
        scanSummary: { totalChecks: 0, passed: 0, critical: 0, high: 0, medium: 0, low: 0, score: 0, verdict: 'pass', durationMs: 0 },
      },
      {
        type: 'scan_result',
        tool: 'HackMyAgent',
        toolVersion: '1.0.0',
        timestamp: '2026-01-01T00:00:02.000Z',
        package: { name: 'docs/SOUL.md', version: undefined, ecosystem: 'governance' },
        scanSummary: { passed: 0, critical: 1, high: 0, medium: 0, low: 0, score: 30, verdict: 'fail', durationMs: 0 },
      },
      {
        type: 'detection',
        tool: 'opena2a-cli',
        toolVersion: '0.8.21',
        timestamp: '2026-01-01T00:00:03.000Z',
        detectionSummary: { agentsFound: 3, mcpServersFound: 5, frameworkTypes: ['mcp', 'a2a'] },
      },
      {
        type: 'behavior',
        tool: 'arp',
        toolVersion: '0.2.0',
        timestamp: '2026-01-01T00:00:04.000Z',
        behaviorSummary: { interactions: 10, successRate: 0.9, anomalies: 1, protocols: ['mcp', 'a2a'] },
      },
      {
        type: 'adoption',
        tool: 'secretless',
        toolVersion: '0.5.0',
        timestamp: '2026-01-01T00:00:05.000Z',
        adoptionSummary: { backendType: 'keychain' },
      },
    ],
    submittedAt: '2026-01-01T00:01:00.000Z',
  };
}

function scanEvent(overrides: Record<string, unknown> = {}): ContributionEvent {
  return {
    type: 'scan_result',
    tool: 'test-tool',
    toolVersion: '1.0.0',
    timestamp: '2026-01-01T00:00:00.000Z',
    package: { name: 'my-package', version: '1.0.0', ecosystem: 'npm' },
    scanSummary: { totalChecks: 10, passed: 9, critical: 0, high: 1, medium: 0, low: 0, score: 90, verdict: 'pass', durationMs: 500 },
    ...overrides,
  } as ContributionEvent;
}

function batchOf(...events: ContributionEvent[]): ContributionBatch {
  return { contributorToken: 'a'.repeat(64), events, submittedAt: '2026-01-01T00:01:00.000Z' };
}

/** Run `submitBatch` against a fetch that accepts, and return the body it was given. */
async function sentBody(batch: ContributionBatch): Promise<string> {
  const fetchMock = vi.fn().mockResolvedValue({ ok: true, status: 200 });
  globalThis.fetch = fetchMock;
  expect(await submitBatch(batch)).toBe(true);
  expect(fetchMock).toHaveBeenCalledOnce();
  return fetchMock.mock.calls[0][1].body as string;
}

/** Every key path present in a JSON value, written the way CONTRIBUTION_WIRE_KEYS writes them. */
function keyPaths(value: unknown, prefix = '', found = new Set<string>()): Set<string> {
  if (Array.isArray(value)) {
    for (const item of value) keyPaths(item, prefix, found);
  } else if (typeof value === 'object' && value !== null) {
    for (const [key, child] of Object.entries(value)) {
      found.add(prefix + key);
      keyPaths(child, `${prefix}${key}${Array.isArray(child) ? '[].' : '.'}`, found);
    }
  }
  return found;
}

describe('submitBatch sends only the keys of the contribution format', () => {
  it('leaves filePath, message and description out of an event and of its summary', async () => {
    const extras = {
      filePath: '/home/someone/project/src/server.ts',
      message: 'Hardcoded credential in server.ts line 12',
      description: 'The file holds a token in plain text',
    };
    const event = scanEvent();
    const batch = batchOf({
      ...event,
      ...extras,
      scanSummary: { ...event.scanSummary!, ...extras },
    } as ContributionEvent);

    const body = await sentBody(batch);
    const sent = JSON.parse(body);

    expect(sent.events).toHaveLength(1);
    for (const key of Object.keys(extras)) {
      expect(sent.events[0]).not.toHaveProperty(key);
      expect(sent.events[0].scanSummary).not.toHaveProperty(key);
    }
    expect(body).not.toContain('filePath');
    expect(body).not.toContain('message');
    expect(body).not.toContain('description');
    expect(body).not.toContain('server.ts');
    expect(body).not.toContain('plain text');
    // What is left is the batch without the three keys.
    expect(sent).toEqual(batchOf(event));
  });

  it('leaves unknown keys out of the batch, the package, a suppression row and the other summaries', async () => {
    const batch = fullBatch() as any;
    batch.hostname = 'build-machine';
    batch.events[0].package.path = '/srv/app';
    batch.events[0].scanSummary.suppressed[0].file = 'config/app.yml';
    batch.events[0].scanSummary.findings = [{ title: 'x' }];
    batch.events[3].detectionSummary.paths = ['/srv/agents'];
    batch.events[4].behaviorSummary.prompt = 'hello';
    batch.events[5].adoptionSummary.secretNames = ['API_KEY'];

    const sent = JSON.parse(await sentBody(batch));

    expect(sent).toEqual(JSON.parse(JSON.stringify(fullBatch())));
  });

  it('sends a batch that holds only format keys byte for byte as before', async () => {
    const batch = fullBatch();
    expect(await sentBody(batch)).toBe(JSON.stringify(batch));
    expect(toWire(batch).dropped).toEqual([]);
  });

  it('does not copy a value of another type than the format gives its key', () => {
    const event = scanEvent() as any;
    event.toolVersion = { nested: '/home/someone' };
    event.scanSummary.passed = '/home/someone/project';
    event.detectionSummary = { agentsFound: 1, mcpServersFound: 0, frameworkTypes: ['mcp', { path: '/x' }, 7] };

    const { batch, dropped } = toWire(batchOf(event));

    expect(dropped).toEqual([]);
    expect(JSON.stringify(batch)).not.toContain('/home/someone');
    expect(batch.events[0]).not.toHaveProperty('toolVersion');
    expect(batch.events[0].scanSummary).not.toHaveProperty('passed');
    expect(batch.events[0].detectionSummary!.frameworkTypes).toEqual(['mcp']);
  });

  it('every key a full batch sends is in CONTRIBUTION_WIRE_KEYS, and every listed key is sent', async () => {
    // `origin` is listed and is sent only while `SEND_ORIGIN` is on;
    // origin.test.ts covers the switch in both positions.
    const sent = JSON.parse(await sentBody({ ...fullBatch(), origin: 'user' }));
    const listed = CONTRIBUTION_WIRE_KEYS.filter((key) => SEND_ORIGIN || key !== 'origin');
    expect([...keyPaths(sent)].sort()).toEqual([...listed].sort());
  });
});

describe('toWire drops an event the format does not allow', () => {
  const cases: Array<[string, ContributionEvent, string]> = [
    ['an unknown type', scanEvent({ type: 'finding' }), 'type'],
    ['an unknown verdict', scanEvent({ scanSummary: { ...scanEvent().scanSummary!, verdict: 'see /tmp/report.txt' } }), 'scanSummary.verdict'],
    ['an unknown ecosystem', scanEvent({ package: { name: 'my-package', ecosystem: 'my laptop' } }), 'package.ecosystem'],
    [
      'an unknown severity in a suppression row',
      scanEvent({
        scanSummary: {
          ...scanEvent().scanSummary!,
          suppressed: [{ checkId: 'CONFIG-004', name: 'x', category: 'config', severity: 'urgent', count: 1, suppressedBy: '.hmaignore' }],
        },
      }),
      'scanSummary.suppressed[].severity',
    ],
    ['a tool name with a space', scanEvent({ tool: 'my tool' }), 'tool'],
    ['a package name with a space', scanEvent({ package: { name: 'My Documents/project', ecosystem: 'npm' } }), 'package.name'],
    ['a package name with a backslash and a colon', scanEvent({ package: { name: 'C:\\work\\project' } }), 'package.name'],
    [
      'a checkId with characters outside the allowed set',
      scanEvent({
        scanSummary: {
          ...scanEvent().scanSummary!,
          outOfScope: [{ checkId: 'CONFIG 004 (src/a.ts)', name: 'x', category: 'config', severity: 'high', count: 1, suppressedBy: '.hmaignore' }],
        },
      }),
      'scanSummary.outOfScope[].checkId',
    ],
  ];

  for (const [what, bad, key] of cases) {
    it(`drops an event with ${what} and reports it`, async () => {
      const good = scanEvent();
      const batch = batchOf(good, bad, good);

      const { batch: wire, dropped } = toWire(batch);
      expect(wire.events).toEqual([good, good]);
      expect(dropped).toHaveLength(1);
      expect(dropped[0].index).toBe(1);
      expect(dropped[0].reason.startsWith(`${key} `)).toBe(true);

      const sent = JSON.parse(await sentBody(batch));
      expect(sent.events).toEqual([good, good]);
    });
  }

  it('keeps the package names the tools send today', () => {
    const names = ['express', '@scope/pkg', 'my_folder', '_ping', 'docs/SOUL.md', 'agent-trust'];
    const batch = batchOf(...names.map((name) => scanEvent({ package: { name } })));
    const { batch: wire, dropped } = toWire(batch);
    expect(dropped).toEqual([]);
    expect(wire.events.map((e) => e.package!.name)).toEqual(names);
  });

  it('keeps every value of the closed lists', () => {
    const row = { checkId: 'A-1', name: 'x', category: 'c', count: 1, suppressedBy: 'flag' };
    const events = [
      ...CONTRIBUTION_TYPES.map((type) => scanEvent({ type })),
      ...CONTRIBUTION_VERDICTS.map((verdict) => scanEvent({ scanSummary: { ...scanEvent().scanSummary!, verdict } })),
      ...CONTRIBUTION_ECOSYSTEMS.map((ecosystem) => scanEvent({ package: { name: 'p', ecosystem } })),
      ...CONTRIBUTION_SEVERITIES.map((severity) =>
        scanEvent({ scanSummary: { ...scanEvent().scanSummary!, suppressed: [{ ...row, severity }] } }),
      ),
    ];
    const { batch: wire, dropped } = toWire(batchOf(...events));
    expect(dropped).toEqual([]);
    expect(wire.events).toEqual(events);
  });

  it('makes no request when every event is dropped', async () => {
    const fetchMock = vi.fn().mockResolvedValue({ ok: true, status: 200 });
    globalThis.fetch = fetchMock;
    expect(await submitBatch(batchOf(scanEvent({ tool: 'my tool' })))).toBe(false);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('the lists are frozen', () => {
    for (const list of [CONTRIBUTION_WIRE_KEYS, CONTRIBUTION_TYPES, CONTRIBUTION_VERDICTS, CONTRIBUTION_ECOSYSTEMS, CONTRIBUTION_SEVERITIES]) {
      expect(Object.isFrozen(list)).toBe(true);
    }
  });
});

describe('the README table and CONTRIBUTION_WIRE_KEYS are one list', () => {
  /** The rows of the table under "## Contribution format", as their cells. */
  function formatTable(): string[][] {
    const readme = readFileSync(join(__dirname, '..', 'README.md'), 'utf-8');
    const start = readme.indexOf('## Contribution format');
    expect(start).toBeGreaterThan(-1);
    const rest = readme.slice(start + 2);
    const next = rest.indexOf('\n## ');
    const section = next === -1 ? rest : rest.slice(0, next);
    return section
      .split('\n')
      .filter((line) => line.startsWith('|'))
      .map((line) => line.split('|').slice(1, -1).map((cell) => cell.trim()));
  }

  it('the table has the four columns: key, type, meaning, who fills it', () => {
    expect(formatTable()[0]).toEqual(['Key', 'Type', 'Meaning', 'Who fills it']);
  });

  it('the table lists exactly the keys in CONTRIBUTION_WIRE_KEYS, each once', () => {
    const rows = formatTable().slice(2);
    const keys = rows.map((cells) => cells[0].replace(/^`|`$/g, ''));
    expect(keys).toEqual([...CONTRIBUTION_WIRE_KEYS]);
  });

  it('every row gives a type, a meaning and who fills the key', () => {
    for (const cells of formatTable().slice(2)) {
      expect(cells).toHaveLength(4);
      for (const cell of cells) expect(cell).not.toBe('');
    }
  });

  it('the README names every value of the closed lists', () => {
    const readme = readFileSync(join(__dirname, '..', 'README.md'), 'utf-8');
    for (const value of [...CONTRIBUTION_TYPES, ...CONTRIBUTION_VERDICTS, ...CONTRIBUTION_ECOSYSTEMS, ...CONTRIBUTION_SEVERITIES]) {
      expect(readme).toContain(`\`${value}\``);
    }
  });

  it('the origin row names the four values and says whether the key is sent', () => {
    const row = formatTable().find((cells) => cells[0] === '`origin`');
    expect(row).toBeDefined();
    for (const value of CONTRIBUTION_ORIGINS) {
      expect(row![2]).toContain(`\`${value}\``);
    }
    expect(row![2]).toContain(SEND_ORIGIN ? 'Sent in every batch' : 'Not sent yet');
    expect(row![2]).toContain(`\`SEND_ORIGIN\` is \`${SEND_ORIGIN}\``);
  });
});

describe('OPENA2A_CONTRIBUTE_DEBUG=print', () => {
  function captureStderr(): () => string {
    const chunks: string[] = [];
    vi.spyOn(process.stderr, 'write').mockImplementation((chunk: any) => {
      chunks.push(String(chunk));
      return true;
    });
    return () => chunks.join('');
  }

  it('writes the exact request body to stderr before the request is made', async () => {
    process.env.OPENA2A_CONTRIBUTE_DEBUG = 'print';
    const stderr = captureStderr();
    let printedBeforeSend = '';
    const fetchMock = vi.fn().mockImplementation(async () => {
      printedBeforeSend = stderr();
      return { ok: true, status: 200 };
    });
    globalThis.fetch = fetchMock;

    const batch = fullBatch() as any;
    batch.events[0].filePath = '/home/someone/project/src/server.ts';
    expect(await submitBatch(batch)).toBe(true);

    const body = fetchMock.mock.calls[0][1].body as string;
    expect(printedBeforeSend).toBe(`[opena2a:contribute] ${body}\n`);
    expect(stderr()).toBe(`[opena2a:contribute] ${body}\n`);
    expect(stderr()).not.toContain('filePath');
  });

  it('writes nothing to stderr without the variable, or with another value', async () => {
    for (const value of [undefined, '', '1', 'true']) {
      if (value === undefined) delete process.env.OPENA2A_CONTRIBUTE_DEBUG;
      else process.env.OPENA2A_CONTRIBUTE_DEBUG = value;
      const stderr = captureStderr();
      globalThis.fetch = vi.fn().mockResolvedValue({ ok: true, status: 200 });

      expect(await submitBatch(fullBatch())).toBe(true);
      expect(stderr()).toBe('');
      vi.restoreAllMocks();
    }
  });
});
