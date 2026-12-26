#!/usr/bin/env node
/**
 * npm run share-count
 *
 * Counts, per kind of event, what one run of the two sharing clients queues,
 * sends and drops: the contribute client (packages/contribute) and the usage
 * events SDK (packages/telemetry). It runs the same sequence twice, with
 * sharing switched on and with it switched off, and prints one table.
 *
 * Nothing leaves the machine. A stand-in for the receiving endpoint listens
 * on loopback, both clients are pointed at it, and a request to any other
 * address is refused before it is made and fails the run. HOME and the
 * config directory are a fresh temporary folder, so the user's own queue,
 * salt and settings are neither read nor written.
 *
 * The run fails (exit 1) when:
 *   - sharing is off and one request is seen;
 *   - sharing is on and an event the driver handed over was not queued;
 *   - sharing is on and a queued event was neither accepted nor dropped for
 *     a reason the run checked;
 *   - a request is made to an address other than the stand-in's.
 *
 * Every number is observed, not assumed: the queue is read before and after
 * each call, the request bodies are read as they leave the process, and the
 * stand-in records what it answered. Each driven event carries its own
 * version string, which is how one event is followed through all three.
 *
 * No reason is given to an event because it is missing. An event that is not
 * in a request, or is no longer in the queue, gets a reason only when the
 * thing that reason names was checked for that event: `left out` when the
 * client's own `toWire` names it, `queue full` when it is the one event the
 * size limit cuts and the rest of the queue is still there, `refused` and
 * `timed out` when that is how its last request ended and the client kept
 * it queued afterwards. An event that left the queue any other way is lost,
 * and the run fails on it whatever happened to it before.
 *
 *   node scripts/share-count.mjs            print the table
 *   node scripts/share-count.mjs --write    also write it into the README
 *
 * `--contribute-module` and `--telemetry-module` replace a client with
 * another module of the same shape. The test uses them to prove that a
 * client that sends while off, loses an event or calls another address
 * fails the run.
 *
 * Needs the packages built (`npm run build`): it drives the built clients.
 */
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { fileURLToPath, pathToFileURL } from 'node:url';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const README = path.join(REPO_ROOT, 'packages', 'contribute', 'README.md');
const TELEMETRY_TYPES = path.join(REPO_ROOT, 'packages', 'telemetry', 'src', 'types.ts');

export const README_START = '<!-- share-count:start -->';
export const README_END = '<!-- share-count:end -->';

const CONTRIBUTE_PATH = '/api/v1/contribute';
const TELEMETRY_PATH = '/api/v1/telemetry/v1/event';

/** packages/contribute/src/queue.ts keeps at most this many events (MAX_QUEUE_SIZE). */
const QUEUE_LIMIT = 100;
/** packages/telemetry/src/sender.ts drops an event made sooner than this after the last one sent (DEBOUNCE_MS). */
const DEBOUNCE_MS = 200;
/** packages/telemetry/src/sender.ts drops an event while this many requests are pending (MAX_IN_FLIGHT). */
const IN_FLIGHT_LIMIT = 4;

/** The reasons an event can be dropped for, per client, in column order. */
const CONTRIBUTE_REASONS = ['queue full', 'refused', 'timed out', 'left out'];
const TELEMETRY_REASONS = ['refused', 'timed out', 'debounced', 'in-flight cap'];
const REASON_COLUMNS = ['queue full', 'refused', 'timed out', 'left out', 'debounced', 'in-flight cap'];

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// ---------------------------------------------------------------------------
// The stand-in for the receiving endpoint
// ---------------------------------------------------------------------------

/**
 * A server on loopback that answers as it is told, per path: `accept` (2xx),
 * `refuse` (503) or `hold` (no answer; the client's own timeout ends it).
 * It keeps a record of every request it got and what it answered.
 */
async function startStandIn() {
  const answers = new Map();
  const received = [];
  const held = new Set();

  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (chunk) => chunks.push(chunk));
    req.on('end', () => {
      let body = null;
      try {
        body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      } catch {
        body = null;
      }
      const answer = answers.get(req.url) ?? 'accept';
      const record = { path: req.url, method: req.method, body, answer };
      received.push(record);
      if (answer === 'hold') {
        held.add(res);
        res.on('close', () => held.delete(res));
        return;
      }
      if (answer === 'refuse') {
        res.writeHead(503, { 'Content-Type': 'application/json' });
        res.end('{"error":"refused by the stand-in"}');
        return;
      }
      if (req.url === TELEMETRY_PATH) {
        res.writeHead(204);
        res.end();
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{"accepted":true}');
    });
  });

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  const { port } = server.address();

  return {
    host: '127.0.0.1',
    port,
    origin: `http://127.0.0.1:${port}`,
    received,
    answer(pathname, how) {
      answers.set(pathname, how);
    },
    async close() {
      for (const res of held) res.destroy();
      server.closeAllConnections();
      await new Promise((resolve) => server.close(resolve));
    },
  };
}

// ---------------------------------------------------------------------------
// The watch on what leaves the process
// ---------------------------------------------------------------------------

/**
 * Wraps `fetch` so that every request the clients make is recorded with its
 * body and its end (the status answered, `timed out`, or the failure), and a
 * request to an address other than the stand-in's is refused without being
 * made. A second watch on `net.Socket.connect` refuses a TCP connection to
 * any other address, whatever opened it.
 */
function watchRequests(standIn) {
  const requests = [];
  const foreign = [];
  const realFetch = globalThis.fetch;
  const realConnect = net.Socket.prototype.connect;
  let beforeRequest = () => {};

  globalThis.fetch = async function watchedFetch(input, init) {
    const url = new URL(typeof input === 'string' || input instanceof URL ? String(input) : input.url);
    if (url.origin !== standIn.origin) {
      foreign.push(`fetch ${url.origin}${url.pathname}`);
      throw new Error(`share-count: a request to ${url.origin} was refused; only ${standIn.origin} may be called`);
    }
    let body = null;
    try {
      body = JSON.parse(String(init?.body ?? ''));
    } catch {
      body = null;
    }
    const record = { path: url.pathname, body, startedAt: Date.now(), end: 'pending' };
    beforeRequest(record);
    requests.push(record);
    try {
      const response = await realFetch(input, init);
      record.end = response.ok ? 'accepted' : 'refused';
      record.status = response.status;
      return response;
    } catch (err) {
      record.end = init?.signal?.aborted ? 'timed out' : `failed (${err instanceof Error ? err.message : String(err)})`;
      throw err;
    }
  };

  net.Socket.prototype.connect = function watchedConnect(...args) {
    const first = Array.isArray(args[0]) ? args[0][0] : args[0];
    let host = null;
    let port = null;
    if (first !== null && typeof first === 'object' && first.port !== undefined) {
      host = first.host ?? 'localhost';
      port = Number(first.port);
    } else if (typeof first === 'number') {
      host = typeof args[1] === 'string' ? args[1] : 'localhost';
      port = first;
    }
    if (port !== null && !(port === standIn.port && host === standIn.host)) {
      foreign.push(`connect ${host}:${port}`);
      throw new Error(`share-count: a connection to ${host}:${port} was refused; only ${standIn.origin} may be called`);
    }
    return realConnect.apply(this, args);
  };

  return {
    requests,
    foreign,
    /** `fn(record)` runs for each request before it leaves. */
    onRequest(fn) {
      beforeRequest = fn;
    },
    pending(pathname) {
      return requests.filter((r) => r.path === pathname && r.end === 'pending').length;
    },
    lastStart(pathname) {
      const mine = requests.filter((r) => r.path === pathname);
      return mine.length === 0 ? null : mine[mine.length - 1].startedAt;
    },
    restore() {
      globalThis.fetch = realFetch;
      net.Socket.prototype.connect = realConnect;
    },
  };
}

// ---------------------------------------------------------------------------
// The ledger: one entry per event the driver hands to a client
// ---------------------------------------------------------------------------

function newLedger(run) {
  const entries = new Map();
  let next = 0;
  return {
    entries,
    /** A new entry, and the version string that marks its event; no two events of the command share one. */
    open(client, kind) {
      next += 1;
      const mark = `${run}.0.${next}`;
      entries.set(mark, { client, kind, mark, queued: false, requests: [], reason: null, lost: false });
      return mark;
    },
    get(mark) {
      return entries.get(mark);
    },
  };
}

// ---------------------------------------------------------------------------
// The contribute client, one kind at a time
// ---------------------------------------------------------------------------

/** What a tool puts in an event of each kind beside the four keys every event has. */
const CONTRIBUTE_SHAPES = {
  scan_result: null, // made by contribute.scanResult()
  detection: null, // made by contribute.detection()
  scan_ping: () => ({ package: { name: '_ping' } }),
  behavior: () => ({ behaviorSummary: { interactions: 12, successRate: 0.75, anomalies: 1, protocols: ['mcp'] } }),
  interaction: () => ({ behaviorSummary: { interactions: 1, successRate: 1, anomalies: 0 } }),
  adoption: () => ({ adoptionSummary: { backendType: 'keychain' } }),
};

/**
 * Hand one event of `kind` to the client. `scan_result` and `detection` go
 * through their helper, which checks the switch, queues, and flushes at the
 * threshold. The other kinds have no helper: a tool checks
 * `isContributeEnabled()` and calls `queueEvent()`, and so does this.
 */
async function handOver(api, kind, tool, mark, registry) {
  if (kind === 'scan_result') {
    await api.contribute.scanResult({
      tool,
      toolVersion: mark,
      packageName: 'share-count-fixture',
      packageVersion: '1.0.0',
      ecosystem: 'npm',
      totalChecks: 10,
      passed: 9,
      critical: 0,
      high: 0,
      medium: 1,
      low: 0,
      score: 90,
      verdict: 'warn',
      durationMs: 5,
      registryUrl: registry,
    });
    return;
  }
  if (kind === 'detection') {
    await api.contribute.detection({
      tool,
      toolVersion: mark,
      agentsFound: 1,
      mcpServersFound: 2,
      frameworkTypes: ['claude'],
      registryUrl: registry,
    });
    return;
  }
  if (!api.isContributeEnabled()) return;
  api.queueEvent(
    { type: kind, tool, toolVersion: mark, timestamp: new Date().toISOString(), ...CONTRIBUTE_SHAPES[kind]() },
    registry,
  );
}

/** The marks of `events`, in the order the events are in. */
function markList(events) {
  return (Array.isArray(events) ? events : []).map((e) => e?.toolVersion).filter((m) => typeof m === 'string');
}

function marksOf(events) {
  return new Set(markList(events));
}

const wasAccepted = (request) => request.end === 'accepted';

/**
 * Drive every kind the client can send through five steps, each on its own
 * Registry address under the stand-in (`<stand-in>/<kind>`), so a request
 * names the kind it carries:
 *
 *   accepted    3 events, one flush the stand-in accepts
 *   refused     2 events, one flush the stand-in answers 503
 *   queue full  103 events while the stand-in refuses, then one accepted flush
 *   left out    1 event with a tool name outside the format beside 1 good one
 *   timed out   1 event, one flush the stand-in never answers
 *
 * Returns `{ lastStep }`, the promise of the last step, which waits for the
 * client's own timeout; the caller awaits it after the usage events have run.
 */
async function driveContribute({ api, standIn, watch, ledger }) {
  const kinds = [...api.CONTRIBUTION_TYPES];
  const undriven = kinds.filter((kind) => !(kind in CONTRIBUTE_SHAPES));
  if (undriven.length > 0) {
    throw new Error(`share-count has no driver for the contribute kind(s) ${undriven.join(', ')}: add them to CONTRIBUTE_SHAPES`);
  }

  const registryOf = (kind) => `${standIn.origin}/${kind}`;
  const pathOf = (kind) => `/${kind}${CONTRIBUTE_PATH}`;

  /** The driven events the run last saw in the queue, whichever Registry they are for. */
  let inQueue = new Set();

  /**
   * Ask the client's own `toWire` which of the events queued for `registry`
   * it rules out of a batch. An event it names, and that `request` (when
   * there is one) does not carry, is `left out`. An event that is merely
   * missing from a request gets no reason here.
   */
  function askWire(registry, request) {
    const events = api.getQueuedEvents(registry);
    const wire = api.toWire({ contributorToken: 'share-count', events, submittedAt: new Date().toISOString() });
    const carried = request ? marksOf(request.body?.events) : new Set();
    for (const { index } of wire.dropped) {
      const entry = ledger.get(events[index]?.toolVersion);
      if (entry && !carried.has(entry.mark) && entry.reason === null) entry.reason = 'left out';
    }
  }

  /**
   * Read the whole queue and compare it with what the run last saw in it.
   * An event that has left the queue went one of three ways the run checked:
   * a request that carried it was accepted, `toWire` named it and no request
   * ever carried it, or the size limit cut it (`cut`, worked out by give()).
   * An event that is gone any other way is lost.
   */
  function reconcile(cut = new Set()) {
    const now = marksOf(api.getQueuedEvents());
    for (const mark of inQueue) {
      if (now.has(mark)) continue;
      const entry = ledger.get(mark);
      if (cut.has(mark)) entry.reason = 'queue full';
      else if (entry.requests.some(wasAccepted)) continue;
      else if (entry.reason === 'left out' && entry.requests.length === 0) continue;
      else entry.lost = true;
    }
    inQueue = new Set([...now].filter((mark) => ledger.get(mark)));
    for (const mark of inQueue) ledger.get(mark).queued = true;
  }

  // At the moment a request leaves: which queued events it carries, and which
  // of the others `toWire` ruled out.
  watch.onRequest((record) => {
    if (!record.path.endsWith(CONTRIBUTE_PATH)) return;
    const registry = standIn.origin + record.path.slice(0, -CONTRIBUTE_PATH.length);
    for (const mark of marksOf(record.body?.events)) {
      const entry = ledger.get(mark);
      if (entry) {
        entry.queued = true;
        entry.requests.push(record);
      }
    }
    askWire(registry, record);
  });

  /** Hand over one event and read the queue on both sides of the call. */
  async function give(kind, tool = 'share-count') {
    const mark = ledger.open('contribute', kind);
    reconcile();
    const before = api.getQueuedEvents();
    await handOver(api, kind, tool, mark, registryOf(kind));
    const after = marksOf(api.getQueuedEvents());
    const carriedOff = (m) => ledger.get(m)?.requests.some(wasAccepted) === true;
    // The size limit keeps the newest QUEUE_LIMIT events: one more than that
    // cuts the oldest, and nothing else. An event counts as cut only when
    // it is one of those oldest, the new event did go in, and every other
    // event is still queued or was carried off by an accepted request.
    let cut = new Set();
    const over = before.length + 1 - QUEUE_LIMIT;
    if (over > 0 && (after.has(mark) || carriedOff(mark))) {
      const oldest = markList(before.slice(0, over));
      const rest = markList(before.slice(over));
      const restIsThere = rest.every((m) => after.has(m) || carriedOff(m));
      if (restIsThere && oldest.every((m) => !after.has(m))) cut = new Set(oldest);
    }
    reconcile(cut);
    return mark;
  }

  /** Flush one kind's Registry, and read the queue again when the client is done. */
  async function flush(kind) {
    askWire(registryOf(kind), null);
    await api.contribute.flush(registryOf(kind));
    reconcile();
  }

  /**
   * End a step: nothing of this kind stays queued for the next one. What is
   * still queued here is removed by the run, not by the client, so it is
   * taken out of what reconcile() looks for.
   */
  function settle(kind) {
    reconcile();
    for (const mark of marksOf(api.getQueuedEvents(registryOf(kind)))) inQueue.delete(mark);
    api.clearQueue(registryOf(kind));
  }

  for (const kind of kinds) {
    const at = pathOf(kind);
    settle(kind);

    standIn.answer(at, 'accept');
    for (let i = 0; i < 3; i += 1) await give(kind);
    await flush(kind);
    settle(kind);

    standIn.answer(at, 'refuse');
    for (let i = 0; i < 2; i += 1) await give(kind);
    await flush(kind);
    settle(kind);

    for (let i = 0; i < QUEUE_LIMIT + 3; i += 1) await give(kind);
    standIn.answer(at, 'accept');
    await flush(kind);
    settle(kind);

    await give(kind, 'share count');
    await give(kind);
    await flush(kind);
    settle(kind);
  }

  const lastStep = kinds.map(async (kind) => {
    standIn.answer(pathOf(kind), 'hold');
    await give(kind);
    await flush(kind);
    settle(kind);
  });
  return { lastStep: Promise.all(lastStep) };
}

// ---------------------------------------------------------------------------
// The usage events SDK, one kind at a time
// ---------------------------------------------------------------------------

/** The kinds a usage event can be, read from the `event:` line of `UsageEvent`. */
function telemetryKinds() {
  const source = readFileSync(TELEMETRY_TYPES, 'utf8');
  const line = source.split('\n').find((l) => l.trim().startsWith('event:'));
  const kinds = line ? [...line.matchAll(/"([a-z]+)"/g)].map((m) => m[1]) : [];
  if (kinds.length === 0) throw new Error(`no event kinds found in ${path.relative(REPO_ROOT, TELEMETRY_TYPES)}`);
  return kinds;
}

/** The SDK call that sends each kind. `install` is in the type; no call makes it. */
const TELEMETRY_CALLS = {
  install: null,
  start: (api) => api.start(),
  command: (api) => {
    void api.track('scan', { success: true, durationMs: 5 });
  },
  error: (api) => api.error('scan', 'E_FIXTURE'),
};

/**
 * Drive every kind the SDK has a call for through four steps:
 *
 *   accepted       1 event the stand-in accepts
 *   debounced      2 events back to back: the second is inside the debounce
 *   refused        1 event the stand-in answers 503
 *   in-flight cap  5 events the stand-in never answers: 4 time out, and the
 *                  fifth finds 4 requests pending
 *
 * The SDK has no queue: an event is built and handed to the sender in one
 * call. "Queued" here is a call made while the SDK reports telemetry on.
 */
async function driveTelemetry({ api, standIn, watch, ledger }) {
  const kinds = telemetryKinds();
  const undriven = kinds.filter((kind) => !(kind in TELEMETRY_CALLS));
  if (undriven.length > 0) {
    throw new Error(`share-count has no driver for the usage event kind(s) ${undriven.join(', ')}: add them to TELEMETRY_CALLS`);
  }
  /** Wait until the last request that left is further back than the debounce. Nothing sent, nothing to wait for. */
  async function clearOfDebounce() {
    const last = watch.lastStart(TELEMETRY_PATH);
    if (last !== null) await sleep(Math.max(0, last + DEBOUNCE_MS + 20 - Date.now()));
  }

  async function give(kind) {
    const mark = ledger.open('telemetry', kind);
    const entry = ledger.get(mark);
    await api.init({ tool: 'share-count', version: mark });
    const status = api.status();
    entry.queued = status.enabled === true && status.installId !== null;
    const last = watch.lastStart(TELEMETRY_PATH);
    const pending = watch.pending(TELEMETRY_PATH);
    const seen = watch.requests.length;
    TELEMETRY_CALLS[kind](api);
    const mine = watch.requests.slice(seen).filter((r) => r.path === TELEMETRY_PATH && r.body?.version === mark);
    entry.requests.push(...mine);
    if (entry.queued && mine.length === 0) {
      // No request left. Say why only when what was measured explains it.
      if (last !== null && Date.now() - last < DEBOUNCE_MS) entry.reason = 'debounced';
      else if (pending >= IN_FLIGHT_LIMIT) entry.reason = 'in-flight cap';
    }
  }

  for (const kind of kinds) {
    if (TELEMETRY_CALLS[kind] === null) continue;

    standIn.answer(TELEMETRY_PATH, 'accept');
    await clearOfDebounce();
    await give(kind);
    await api.flush();

    await clearOfDebounce();
    await give(kind);
    await give(kind);
    await api.flush();

    standIn.answer(TELEMETRY_PATH, 'refuse');
    await clearOfDebounce();
    await give(kind);
    await api.flush();

    standIn.answer(TELEMETRY_PATH, 'hold');
    for (let i = 0; i < IN_FLIGHT_LIMIT + 1; i += 1) {
      await clearOfDebounce();
      await give(kind);
    }
    await api.flush();
  }
  standIn.answer(TELEMETRY_PATH, 'accept');
  return kinds;
}

// ---------------------------------------------------------------------------
// One run of the whole sequence, with sharing on or off
// ---------------------------------------------------------------------------

function writeJson(file, value) {
  mkdirSync(path.dirname(file), { recursive: true });
  writeFileSync(file, JSON.stringify(value));
}

/** Set the two switches the way the tools' own commands write them. */
function setSharing(home, on) {
  writeJson(path.join(home, '.opena2a', 'config.json'), { contribute: { enabled: on } });
  writeJson(
    path.join(home, 'config', 'opena2a', 'telemetry.json'),
    on ? { enabled: true, installId: '00000000-0000-4000-8000-000000000000' } : { enabled: false },
  );
}

/**
 * Where an event ended, or null when the run cannot say. The stand-in's own
 * record comes first. An event that left the queue with nothing to account
 * for it has no outcome, whatever its requests ended as. The size limit ends
 * an event whatever went before. An event that was in a request ended as its
 * last request did; one that never was has the reason the run checked, if any.
 */
function outcomeOf(entry, standIn) {
  const acceptedByStandIn = standIn.received.some((r) => {
    if (r.answer !== 'accept') return false;
    if (entry.client === 'telemetry') return r.path === TELEMETRY_PATH && r.body?.version === entry.mark;
    return r.path.endsWith(CONTRIBUTE_PATH) && marksOf(r.body?.events).has(entry.mark);
  });
  if (acceptedByStandIn) return 'accepted';
  if (entry.lost) return null;
  if (entry.reason === 'queue full') return entry.reason;
  const last = entry.requests[entry.requests.length - 1];
  if (last) return last.end === 'refused' || last.end === 'timed out' ? last.end : null;
  return entry.reason;
}

async function runSequence({ sharing, home, standIn, watch, contribute, telemetry }) {
  setSharing(home, sharing === 'on');
  contribute.clearQueue();
  const ledger = newLedger(sharing === 'on' ? 1 : 2);
  const firstRequest = watch.requests.length;
  const firstReceived = standIn.received.length;

  const { lastStep } = await driveContribute({ api: contribute, standIn, watch, ledger });
  const telemetryKindList = await driveTelemetry({ api: telemetry, standIn, watch, ledger });
  await lastStep;
  watch.onRequest(() => {});
  contribute.clearQueue();

  const requests = watch.requests.slice(firstRequest);
  const received = standIn.received.slice(firstReceived);
  const rows = [];
  const problems = [];

  const sections = [
    ['contribute', [...contribute.CONTRIBUTION_TYPES], CONTRIBUTE_REASONS],
    ['telemetry', telemetryKindList, TELEMETRY_REASONS],
  ];
  for (const [client, kinds, reasons] of sections) {
    for (const kind of kinds) {
      const entries = [...ledger.entries.values()].filter((e) => e.client === client && e.kind === kind);
      const queued = entries.filter((e) => e.queued);
      const outcomes = queued.map((e) => outcomeOf(e, standIn));
      const requestPath = client === 'contribute' ? `/${kind}${CONTRIBUTE_PATH}` : TELEMETRY_PATH;
      const ofKind = (r) =>
        r.path === requestPath && (client === 'contribute' || r.body?.event === kind);
      const row = {
        sharing,
        client,
        kind,
        driven: entries.length,
        queued: queued.length,
        requests: requests.filter(ofKind).length,
        requestsReceived: received.filter(ofKind).length,
        requestsAccepted: received.filter((r) => ofKind(r) && r.answer === 'accept').length,
        sent: queued.filter((e) => e.requests.length > 0).length,
        accepted: outcomes.filter((o) => o === 'accepted').length,
        dropped: Object.fromEntries(reasons.map((reason) => [reason, outcomes.filter((o) => o === reason).length])),
        noOutcome: outcomes.filter((o) => o === null || (o !== 'accepted' && !reasons.includes(o))).length,
        lost: queued.filter((e, i) => e.lost && outcomes[i] === null).length,
      };
      rows.push(row);

      const label = `sharing ${sharing}, ${client} ${kind}`;
      if (sharing === 'on') {
        if (row.queued !== row.driven) {
          problems.push(`${label}: ${row.driven} event(s) handed over, ${row.queued} queued`);
        }
        if (row.requests !== row.requestsReceived) {
          problems.push(`${label}: ${row.requests} request(s) left the process, the stand-in received ${row.requestsReceived}`);
        }
        if (row.noOutcome > 0) {
          const lost = row.lost > 0 ? ` (${row.lost} left the queue with no accepted request and no reason to account for it)` : '';
          problems.push(`${label}: ${row.noOutcome} queued event(s) neither accepted nor dropped for a reason the run checked${lost}`);
        }
      }
    }
  }

  if (sharing === 'off') {
    if (requests.length > 0) {
      const paths = [...new Set(requests.map((r) => r.path))].join(', ');
      problems.push(`sharing off: ${requests.length} request(s) left the process (${paths})`);
    }
    if (received.length > 0) {
      problems.push(`sharing off: the stand-in received ${received.length} request(s)`);
    }
  }
  return { rows, problems };
}

// ---------------------------------------------------------------------------
// The table
// ---------------------------------------------------------------------------

const CLIENT_NAMES = { contribute: 'contribute', telemetry: 'usage events' };

/** The table as Markdown: one row per kind of event, for sharing on and then off. */
export function renderTable(rows) {
  const head = [
    'Sharing',
    'Client',
    'Kind',
    'Events queued',
    'Requests made',
    'Requests accepted',
    'Events sent',
    'Events accepted',
    ...REASON_COLUMNS.map((reason) => `Dropped: ${reason}`),
  ];
  const lines = [`| ${head.join(' | ')} |`, `|${head.map(() => '---').join('|')}|`];
  for (const row of rows) {
    const cells = [
      row.sharing,
      CLIENT_NAMES[row.client],
      `\`${row.kind}\``,
      row.queued,
      row.requests,
      row.requestsAccepted,
      row.sent,
      row.accepted,
      ...REASON_COLUMNS.map((reason) => (reason in row.dropped ? row.dropped[reason] : '-')),
    ];
    lines.push(`| ${cells.join(' | ')} |`);
  }
  return lines.join('\n');
}

/** The text between the two markers of the README, or null when a marker is missing. */
export function readmeTable(readme) {
  const start = readme.indexOf(README_START);
  const end = readme.indexOf(README_END);
  if (start === -1 || end === -1 || end < start) return null;
  return readme.slice(start + README_START.length, end).trim();
}

function writeReadme(table) {
  const readme = readFileSync(README, 'utf8');
  if (readmeTable(readme) === null) {
    throw new Error(`${path.relative(REPO_ROOT, README)} has no ${README_START} ... ${README_END} markers`);
  }
  const start = readme.indexOf(README_START) + README_START.length;
  const end = readme.indexOf(README_END);
  writeFileSync(README, `${readme.slice(0, start)}\n${table}\n${readme.slice(end)}`);
}

// ---------------------------------------------------------------------------
// The command
// ---------------------------------------------------------------------------

function parseArgs(argv) {
  const options = { write: false, contributeModule: null, telemetryModule: null };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--write') options.write = true;
    else if (arg === '--contribute-module') options.contributeModule = argv[(i += 1)];
    else if (arg === '--telemetry-module') options.telemetryModule = argv[(i += 1)];
    else throw new Error(`unknown argument ${arg}`);
  }
  return options;
}

async function load(given, built) {
  const file = given ? path.resolve(given) : path.join(REPO_ROOT, built);
  if (!existsSync(file)) {
    throw new Error(`${path.relative(REPO_ROOT, file)} is missing; run \`npm run build\` first`);
  }
  const mod = await import(pathToFileURL(file).href);
  return mod.default ?? mod;
}

async function main() {
  const options = parseArgs(process.argv.slice(2));
  const home = mkdtempSync(path.join(os.tmpdir(), 'share-count-'));
  const standIn = await startStandIn();
  const watch = watchRequests(standIn);

  // The clients read these as they load, so they are set first. Telemetry
  // holds itself off in CI, under a test runner, in a temporary home and
  // under DO_NOT_TRACK; the first three give way to an explicit "on", and
  // DO_NOT_TRACK is taken out of this process only, whose one endpoint is the
  // stand-in. The on and off runs then differ in the switches alone.
  process.env.HOME = home;
  process.env.USERPROFILE = home;
  process.env.XDG_CONFIG_HOME = path.join(home, 'config');
  process.env.OPENA2A_TELEMETRY = 'on';
  process.env.OPENA2A_TELEMETRY_URL = standIn.origin + TELEMETRY_PATH;
  delete process.env.DO_NOT_TRACK;
  delete process.env.OPENA2A_TELEMETRY_DEBUG;
  delete process.env.OPENA2A_CONTRIBUTE_DEBUG;

  const rows = [];
  const problems = [];
  try {
    const contribute = await load(options.contributeModule, 'packages/contribute/dist/index.js');
    const telemetry = await load(options.telemetryModule, 'packages/telemetry/dist/index.js');
    for (const sharing of ['on', 'off']) {
      const result = await runSequence({ sharing, home, standIn, watch, contribute, telemetry });
      rows.push(...result.rows);
      problems.push(...result.problems);
    }
  } finally {
    watch.restore();
    await standIn.close();
    rmSync(home, { recursive: true, force: true });
  }

  for (const call of new Set(watch.foreign)) {
    const times = watch.foreign.filter((c) => c === call).length;
    problems.push(`a request to an address other than the stand-in's was refused, ${times} time(s): ${call}`);
  }

  const table = renderTable(rows);
  process.stdout.write(`${table}\n`);
  if (problems.length > 0) {
    for (const problem of problems) process.stderr.write(`share-count: ${problem}\n`);
    process.stderr.write(`share-count: FAILED (${problems.length} problem(s))\n`);
    return 1;
  }
  if (options.write) {
    writeReadme(table);
    process.stderr.write(`share-count: wrote the table into ${path.relative(REPO_ROOT, README)}\n`);
  }
  return 0;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().then(
    (code) => {
      process.exitCode = code;
    },
    (err) => {
      process.stderr.write(`share-count: ${err instanceof Error ? err.message : String(err)}\n`);
      process.exitCode = 1;
    },
  );
}
