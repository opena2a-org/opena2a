/**
 * One run of `npm run share-count`: sharing switched on, or switched off.
 *
 * Started by scripts/share-count.mjs, which gives it an empty HOME and an
 * environment with nothing in it that turns sharing on or off. This file:
 *
 *   1. starts the stand-in for the sharing endpoint on 127.0.0.1;
 *   2. counts every request that leaves the process, and refuses one that is
 *      not for the stand-in before it connects;
 *   3. switches sharing on or off the way a user does;
 *   4. hands the two clients the same events in both modes;
 *   5. writes what it counted, as JSON, to the file it was given.
 *
 * It decides nothing: scripts/share-count.mjs reads the counts and fails
 * the command.
 */
import http from 'node:http';
import net from 'node:net';
import { createRequire } from 'node:module';
import { mkdirSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const job = JSON.parse(process.argv[2]);
const ON = job.mode === 'on';
const { limits } = job;
const failures = [];

const CONTRIBUTE_PATH = '/api/v1/contribute';
const TELEMETRY_PATH = '/api/v1/telemetry/v1/event';
const sectionOf = (pathname) =>
  pathname === CONTRIBUTE_PATH ? 'contribute' : pathname === TELEMETRY_PATH ? 'telemetry' : null;

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function parse(body) {
  try {
    const value = JSON.parse(body);
    return typeof value === 'object' && value !== null ? value : {};
  } catch {
    return {};
  }
}

/** The kind of each event a request body carries, and the serial of each contribution event. */
function carried(section, body) {
  const value = parse(body);
  if (section === 'contribute') {
    const events = Array.isArray(value.events) ? value.events : [];
    return { kinds: events.map((e) => String(e?.type)), serials: events.map((e) => String(e?.toolVersion)) };
  }
  return { kinds: [String(value.event)], serials: [] };
}

// ---------------------------------------------------------------------------
// The stand-in: answers as it is told to, per endpoint, and keeps what arrived.
// ---------------------------------------------------------------------------

/** How the stand-in answers each endpoint: 'accept' (200), 'refuse' (503) or 'stall' (no answer). */
const answer = { contribute: 'accept', telemetry: 'accept' };
const arrivals = [];

const server = http.createServer((req, res) => {
  const chunks = [];
  req.on('data', (chunk) => chunks.push(chunk));
  req.on('end', () => {
    const section = req.method === 'POST' ? sectionOf(req.url) : null;
    const arrival = { section, answer: section ? answer[section] : 'unknown' };
    Object.assign(arrival, carried(section, Buffer.concat(chunks).toString('utf8')));
    arrivals.push(arrival);
    if (!section) {
      res.writeHead(404).end();
    } else if (arrival.answer === 'accept') {
      res.writeHead(200, { 'Content-Type': 'application/json' }).end('{"ok":true}');
    } else if (arrival.answer === 'refuse') {
      res.writeHead(503, { 'Content-Type': 'application/json' }).end('{"error":"unavailable"}');
    }
    // 'stall': no answer. The client gives up at its own timeout.
  });
});
await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
const PORT = server.address().port;
const ORIGIN = `http://127.0.0.1:${PORT}`;

// ---------------------------------------------------------------------------
// What leaves the process. Both guards are in place before a client is loaded.
// ---------------------------------------------------------------------------

/** Every request a client made, in order. */
const left = [];
/** Every address other than the stand-in's that something tried to reach. */
const elsewhere = [];

const realFetch = globalThis.fetch;
globalThis.fetch = (input, init) => {
  const url = new URL(typeof input === 'string' || input instanceof URL ? input : input.url);
  const record = { at: Date.now(), section: sectionOf(url.pathname), result: 'pending' };
  Object.assign(record, carried(record.section, typeof init?.body === 'string' ? init.body : ''));
  if (url.origin !== ORIGIN) {
    // Never connects: the request ends here.
    record.result = 'elsewhere';
    elsewhere.push(url.origin);
    return Promise.reject(new TypeError('share-count: a request for an address other than the stand-in'));
  }
  left.push(record);
  return realFetch(input, init).then(
    (response) => {
      record.result = response.ok ? 'accepted' : 'refused';
      return response;
    },
    (error) => {
      record.result = init?.signal?.aborted ? 'timed out' : `failed (${error?.cause?.code ?? error?.name})`;
      throw error;
    },
  );
};

// A request made without fetch (http.request, a raw socket) is caught where
// every TCP connection starts.
const realConnect = net.Socket.prototype.connect;
net.Socket.prototype.connect = function connect(...args) {
  const first = Array.isArray(args[0]) ? args[0][0] : args[0];
  const target = typeof first === 'object' && first !== null ? first : { port: first, host: args[1] };
  const pipe = target.path ?? null;
  if (pipe === null && Number(target.port) === PORT && target.host === '127.0.0.1') {
    return realConnect.apply(this, args);
  }
  elsewhere.push(pipe !== null ? `socket ${pipe}` : `${target.host ?? 'localhost'}:${target.port}`);
  process.nextTick(() => this.destroy(new Error('share-count: a connection to an address other than the stand-in')));
  return this;
};

// ---------------------------------------------------------------------------
// The switch, as a user sets it.
// ---------------------------------------------------------------------------

mkdirSync(path.join(os.homedir(), '.opena2a'), { recursive: true });
writeFileSync(
  path.join(os.homedir(), '.opena2a', 'config.json'),
  JSON.stringify({ contribute: { enabled: ON } }),
);
process.env.OPENA2A_TELEMETRY_URL = ORIGIN + TELEMETRY_PATH;

const client = createRequire(import.meta.url)(job.contribute);
const tele = await import(pathToFileURL(job.telemetry).href);

// Usage events are on unless the user turns them off: `<tool> telemetry off`
// calls setOptOut(false).
if (!ON) tele.setOptOut(false);
await tele.init({ tool: 'share-count', version: '0.0.0' });

if (client.isContributeEnabled() !== ON) {
  failures.push(`sharing ${job.mode}: the contribute client reports sharing ${ON ? 'off' : 'on'}`);
}
if (tele.status().enabled !== ON) {
  const why = tele.status().suppressedBy;
  failures.push(`sharing ${job.mode}: the telemetry client reports sharing ${ON ? 'off' : 'on'}${why ? ` (${why})` : ''}`);
}

// ---------------------------------------------------------------------------
// Contribution events.
// ---------------------------------------------------------------------------

const KINDS = [...client.CONTRIBUTION_TYPES];
/** The kinds `contribute` has a helper for. A tool queues the others itself. */
const HELPERS = ['scan_result', 'detection'].filter((kind) => KINDS.includes(kind));
const NO_HELPER = KINDS.filter((kind) => !HELPERS.includes(kind));

const handed = [];
const bySerial = new Map();
const queuedEvents = new Map();
let queuedWhileOff = 0;

const fromContribute = () => left.filter((r) => r.section === 'contribute');

function queueNow() {
  const events = client.getQueuedEvents(ORIGIN);
  for (const event of events) queuedEvents.set(event.toolVersion, event);
  return events.map((event) => event.toolVersion);
}

/** One event of `kind`, as a tool builds it. The serial in `toolVersion` tells the events apart. */
function eventOf(kind, serial) {
  const event = { type: kind, tool: 'share-count', toolVersion: serial, timestamp: new Date().toISOString() };
  if (kind === 'scan_ping') event.package = { name: '_ping', ecosystem: 'npm' };
  if (kind === 'behavior' || kind === 'interaction') {
    event.behaviorSummary = { interactions: 3, successRate: 1, anomalies: 0, protocols: ['mcp'] };
  }
  if (kind === 'adoption') event.adoptionSummary = { backendType: 'keychain' };
  return event;
}

async function send(kind, serial, verdict) {
  if (kind === 'scan_result') {
    await client.contribute.scanResult({
      tool: 'share-count', toolVersion: serial, registryUrl: ORIGIN,
      packageName: 'share-count-fixture', packageVersion: '1.0.0', ecosystem: 'npm',
      totalChecks: 4, passed: 3, critical: 0, high: 0, medium: 1, low: 0,
      score: 90, verdict, durationMs: 1,
    });
  } else if (kind === 'detection') {
    await client.contribute.detection({
      tool: 'share-count', toolVersion: serial, registryUrl: ORIGIN,
      agentsFound: 1, mcpServersFound: 2, frameworkTypes: ['claude'],
    });
  } else if (client.isContributeEnabled()) {
    // No helper for this kind: a tool asks for consent, then queues the event.
    client.queueEvent(eventOf(kind, serial), ORIGIN);
  }
}

/**
 * Run one call into the client, then settle every event that left the queue
 * during it: sent and accepted, left out of the request, or pushed out of a
 * full queue. An event that left for none of these keeps no outcome.
 */
async function step(call, added) {
  const before = queueNow();
  const from = fromContribute().length;
  await call();
  const after = new Set(queueNow());
  const requests = fromContribute().slice(from);
  const accepted = requests.filter((r) => r.result === 'accepted');

  for (const serial of added ? [...before, added.serial] : before) {
    const entry = bySerial.get(serial);
    if (!entry) continue;
    for (const request of requests) {
      if (request.serials.includes(serial)) entry.last = request.result;
    }
    if (after.has(serial) || entry.outcome) continue;
    const event = queuedEvents.get(serial);
    if (accepted.some((r) => r.serials.includes(serial))) {
      entry.outcome = 'accepted';
    } else if (accepted.length > 0 && event && client.toWire({ events: [event] }).dropped.length > 0) {
      entry.outcome = 'not in the format';
    } else if (requests.length === 0 && added && after.has(added.serial) && after.size === before.length) {
      // One event went in, the queue did not grow, and no request was made.
      entry.outcome = 'queue full';
    }
  }
}

async function hand(kind, verdict = 'pass') {
  const entry = {
    serial: `0.0.${handed.length + 1}`,
    kind,
    queued: client.isContributeEnabled(),
    outcome: null,
    last: null,
  };
  handed.push(entry);
  bySerial.set(entry.serial, entry);
  await step(() => send(kind, entry.serial, verdict), entry);
}

const flush = () => step(() => client.contribute.flush(ORIGIN), null);

/**
 * The end of one tool run. What is still queued was not accepted: it is
 * counted under what happened to the last request that carried it, and the
 * queue is emptied so the next run starts as a new one.
 */
function endOfRun() {
  const still = queueNow();
  if (!ON) queuedWhileOff += still.length;
  for (const serial of still) {
    const entry = bySerial.get(serial);
    if (entry && !entry.outcome && (entry.last === 'refused' || entry.last === 'timed out')) {
      entry.outcome = entry.last;
    }
  }
  client.clearQueue(ORIGIN);
}

async function driveContribute() {
  // Run 1: the stand-in accepts. Two events of each kind; the tenth event
  // goes in through a helper, which sends the batch itself.
  answer.contribute = 'accept';
  for (const kind of NO_HELPER) {
    await hand(kind);
    await hand(kind);
  }
  await hand('detection');
  await hand('scan_result');
  await hand('scan_result');
  await hand('detection');
  // One event the contribution format does not allow (a verdict outside its list).
  await hand('scan_result', 'not-a-verdict');
  await flush();
  endOfRun();

  // Run 2: more events than the queue holds, one of each kind first, so
  // the events pushed out are one of each kind.
  for (const kind of [...HELPERS, ...NO_HELPER]) await hand(kind);
  for (let i = 0; i < limits.maxQueue; i++) await hand(NO_HELPER[i % NO_HELPER.length]);
  await flush();
  endOfRun();

  // Run 3: the stand-in refuses the batch.
  answer.contribute = 'refuse';
  for (const kind of [...HELPERS, ...NO_HELPER]) await hand(kind);
  await flush();
  endOfRun();

  // Run 4: the stand-in does not answer; the client gives up at its timeout.
  answer.contribute = 'stall';
  for (const kind of [...HELPERS, ...NO_HELPER]) await hand(kind);
  await flush();
  endOfRun();
}

// ---------------------------------------------------------------------------
// Usage events.
// ---------------------------------------------------------------------------

/** The kinds the telemetry SDK has a function for. */
const USAGE = {
  start: () => tele.start(),
  command: () => tele.track('share-count', { success: true, durationMs: 1 }),
  error: () => tele.error('share-count', 'E_SHARE_COUNT'),
};
const calls = [];
const fromTelemetry = () => left.filter((r) => r.section === 'telemetry');

/**
 * One call into the SDK. The SDK calls fetch before the call returns, so a
 * call that made no request dropped its event: within the debounce of the
 * last send, or with every in-flight slot taken. Anything else has no reason.
 */
function usage(kind) {
  const sent = fromTelemetry();
  const last = sent[sent.length - 1];
  const sinceLast = last ? Date.now() - last.at : Infinity;
  const inFlight = sent.filter((r) => r.result === 'pending').length;
  const entry = { kind, queued: tele.status().enabled, request: null, reason: null };
  calls.push(entry);
  const done = USAGE[kind]();
  entry.request = fromTelemetry()[sent.length] ?? null;
  if (!entry.request && entry.queued) {
    if (sinceLast < limits.debounceMs) entry.reason = 'too soon';
    else if (inFlight >= limits.maxInFlight) entry.reason = 'queue full';
  }
  return done;
}

async function driveTelemetry() {
  const gap = limits.debounceMs + 20;
  for (const kind of Object.keys(USAGE)) {
    answer.telemetry = 'accept';
    await sleep(gap);
    usage(kind);
    usage(kind); // at once: inside the debounce
    await tele.flush();

    answer.telemetry = 'refuse';
    await sleep(gap);
    usage(kind);
    await tele.flush();
  }

  // The stand-in does not answer. Requests wait until every in-flight slot
  // is taken, then one more event of each kind has nowhere to go.
  answer.telemetry = 'stall';
  const stalled = [...Object.keys(USAGE), 'command'].slice(0, limits.maxInFlight);
  let firstStalledAt = 0;
  for (const kind of stalled) {
    await sleep(gap);
    firstStalledAt ||= Date.now();
    usage(kind);
  }
  await sleep(gap);
  // The slots stay taken only until the first request times out. A machine
  // too slow to get here in time would print other counts; say why instead.
  const took = Date.now() - firstStalledAt;
  if (ON && took > limits.telemetryTimeoutMs - 100) {
    failures.push(
      `sharing on: the run took ${took} ms to put ${stalled.length} usage requests in flight, ` +
        `and the first is given up after ${limits.telemetryTimeoutMs} ms; run it again on a quieter machine`,
    );
  }
  for (const kind of Object.keys(USAGE)) usage(kind);
  await tele.flush();
}

// ---------------------------------------------------------------------------
// Drive both, then count.
// ---------------------------------------------------------------------------

await Promise.all([driveContribute(), driveTelemetry()]);
server.closeAllConnections();
server.close();

const REASONS = ['queue full', 'refused', 'timed out', 'not in the format', 'too soon'];
const count = (list, test) => list.filter(test).length;
const acceptedByStandIn = (section, kind) =>
  arrivals
    .filter((a) => a.section === section && a.answer === 'accept')
    .reduce((sum, a) => sum + count(a.kinds, (k) => k === kind), 0);

function row(section, kind, entries, requests, outcomeOf) {
  const mine = entries.filter((e) => e.kind === kind && e.queued);
  const dropped = {};
  for (const reason of REASONS) dropped[reason] = count(mine, (e) => outcomeOf(e) === reason);
  return {
    kind,
    queued: mine.length,
    requests: count(requests, (r) => r.kinds.includes(kind)),
    accepted: acceptedByStandIn(section, kind),
    acceptedAsSeenByClient: count(mine, (e) => outcomeOf(e) === 'accepted'),
    dropped,
    noOutcome: count(mine, (e) => outcomeOf(e) === null),
  };
}

const usageOutcome = (e) =>
  e.request ? (['accepted', 'refused', 'timed out'].includes(e.request.result) ? e.request.result : null) : e.reason;

const sections = [
  {
    id: 'contribute',
    handed: handed.length,
    requests: fromContribute().length,
    arrived: count(arrivals, (a) => a.section === 'contribute'),
    rows: KINDS.map((kind) => row('contribute', kind, handed, fromContribute(), (e) => e.outcome)),
  },
  {
    id: 'telemetry',
    handed: calls.length,
    requests: fromTelemetry().length,
    arrived: count(arrivals, (a) => a.section === 'telemetry'),
    rows: Object.keys(USAGE).map((kind) => row('telemetry', kind, calls, fromTelemetry(), usageOutcome)),
  },
];

for (const origin of new Set(elsewhere)) {
  const times = count(elsewhere, (o) => o === origin);
  failures.push(`sharing ${job.mode}: ${times} request(s) for ${origin}, which is not the stand-in`);
}
const unknown = count(arrivals, (a) => a.section === null) + count(left, (r) => r.section === null);
if (unknown > 0) {
  failures.push(`sharing ${job.mode}: ${unknown} request(s) to the stand-in at a path neither client sends to`);
}
const failed = left.filter((r) => r.result.startsWith('failed') || r.result === 'pending');
if (failed.length > 0) {
  failures.push(`sharing ${job.mode}: ${failed.length} request(s) ended as "${failed[0].result}"`);
}
if (queuedWhileOff > 0) {
  failures.push(`sharing off: ${queuedWhileOff} event(s) were written to the queue file`);
}

writeFileSync(job.out, JSON.stringify({ mode: job.mode, sections, failures }));
process.exit(0);
