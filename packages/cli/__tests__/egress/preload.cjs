// Loaded into the CLI's own process with `NODE_OPTIONS=--require <this file>`.
//
// It writes one JSON line to the file named by OPENA2A_EGRESS_LOG for every
// connection the process opens and every name it looks up, and refuses each
// one whose host is not loopback: the socket gets an error instead of a
// connection, the lookup an error instead of an address. So a run under this
// file reaches no outside host, and the log says which hosts it tried.
//
// What it covers: the process it is loaded into, and any Node.js process
// started from it that inherits NODE_OPTIONS. The CLI starts its bundled
// tools with an environment built from a list (src/util/child-env.ts) that
// leaves NODE_OPTIONS out, so a tool started that way is not covered here.
'use strict';

const fs = require('node:fs');
const net = require('node:net');
const dns = require('node:dns');
const dgram = require('node:dgram');

const LOG_FILE = process.env.OPENA2A_EGRESS_LOG;

/** localhost, 127.0.0.0/8 and ::1, with or without brackets or the IPv4-mapped prefix. */
function isLoopback(host) {
  if (typeof host !== 'string' || host === '') return false;
  let h = host.toLowerCase();
  if (h.startsWith('[') && h.endsWith(']')) h = h.slice(1, -1);
  if (h.startsWith('::ffff:')) h = h.slice('::ffff:'.length);
  if (h === 'localhost' || h === '::1') return true;
  return /^127(\.\d{1,3}){3}$/.test(h);
}

function record(kind, host, port, allowed) {
  if (!LOG_FILE) return;
  const line = JSON.stringify({ kind, host: host === undefined ? null : String(host), port: port ?? null, allowed, pid: process.pid });
  try {
    fs.appendFileSync(LOG_FILE, line + '\n');
  } catch {
    // The log cannot be written: the refusal below still applies.
  }
}

function refusal(kind, host) {
  const err = new Error(`egress preload: ${kind} to ${host} refused, only loopback is allowed`);
  err.code = 'EEGRESSREFUSED';
  return err;
}

// --- Connections: every TCP and TLS client socket goes through this method.

/** The host, port and pipe path of a `socket.connect(...)` call, in any of its argument forms. */
function connectTarget(args) {
  let first = args[0];
  if (Array.isArray(first)) first = first[0];
  if (first !== null && typeof first === 'object') {
    return { host: first.host, port: first.port, path: first.path };
  }
  if (typeof first === 'string' && !/^\d+$/.test(first)) return { path: first };
  return { host: typeof args[1] === 'string' ? args[1] : undefined, port: first };
}

const realConnect = net.Socket.prototype.connect;
net.Socket.prototype.connect = function connect(...args) {
  const target = connectTarget(args);
  // A pipe on this machine has no host; it is written down and let through.
  if (typeof target.path === 'string' && target.path !== '') {
    record('pipe', 'local-pipe', null, true);
    return realConnect.apply(this, args);
  }
  // No host given means localhost.
  const host = target.host === undefined || target.host === null || target.host === '' ? 'localhost' : String(target.host);
  const port = Number(target.port);
  const allowed = isLoopback(host);
  record('connect', host, Number.isFinite(port) ? port : null, allowed);
  if (allowed) return realConnect.apply(this, args);
  process.nextTick(() => this.destroy(refusal('connection', host)));
  return this;
};

// --- Name lookups.

function refuseLookup(kind, host, args) {
  const err = refusal(kind, host);
  err.hostname = host;
  const callback = args[args.length - 1];
  if (typeof callback === 'function') {
    process.nextTick(callback, err);
    return {};
  }
  throw err;
}

const realLookup = dns.lookup;
dns.lookup = function lookup(hostname, ...rest) {
  const allowed = isLoopback(hostname);
  record('lookup', hostname, null, allowed);
  if (allowed) return realLookup.call(dns, hostname, ...rest);
  return refuseLookup('lookup', hostname, rest);
};

const realPromisesLookup = dns.promises.lookup;
dns.promises.lookup = function lookup(hostname, ...rest) {
  const allowed = isLoopback(hostname);
  record('lookup', hostname, null, allowed);
  if (allowed) return realPromisesLookup.call(dns.promises, hostname, ...rest);
  return Promise.reject(refusal('lookup', hostname));
};

// The resolver methods ask a name server directly, without the connect above.
const RESOLVE_METHODS = [
  'resolve', 'resolve4', 'resolve6', 'resolveAny', 'resolveCaa', 'resolveCname', 'resolveMx', 'resolveNaptr',
  'resolveNs', 'resolvePtr', 'resolveSoa', 'resolveSrv', 'resolveTxt', 'reverse',
];
for (const method of RESOLVE_METHODS) {
  for (const [owner, viaPromise] of [[dns, false], [dns.Resolver.prototype, false], [dns.promises, true], [dns.promises.Resolver.prototype, true]]) {
    const real = owner[method];
    if (typeof real !== 'function') continue;
    owner[method] = function resolve(hostname, ...rest) {
      const allowed = isLoopback(hostname);
      record('lookup', hostname, null, allowed);
      if (allowed) return real.call(this, hostname, ...rest);
      if (viaPromise) return Promise.reject(refusal('lookup', hostname));
      return refuseLookup('lookup', hostname, rest);
    };
  }
}

// --- Datagrams: a UDP socket names its target when it sends or connects.

const realSend = dgram.Socket.prototype.send;
dgram.Socket.prototype.send = function send(...args) {
  // send(msg, [offset, length,] [port,] [address,] [callback]); on a connected socket no port is given.
  const tail = args.slice(1).filter((a) => typeof a !== 'function');
  const host = [...tail].reverse().find((a) => typeof a === 'string');
  const port = tail.length >= 3 ? tail[2] : tail[0];
  if (host === undefined && typeof port !== 'number') return realSend.apply(this, args);
  const target = host ?? 'localhost';
  const allowed = isLoopback(target);
  record('datagram', target, typeof port === 'number' ? port : null, allowed);
  if (allowed) return realSend.apply(this, args);
  const callback = args[args.length - 1];
  if (typeof callback === 'function') process.nextTick(callback, refusal('datagram', target));
};

const realDatagramConnect = dgram.Socket.prototype.connect;
dgram.Socket.prototype.connect = function connect(port, address, callback) {
  const target = typeof address === 'string' ? address : 'localhost';
  const allowed = isLoopback(target);
  record('datagram', target, typeof port === 'number' ? port : null, allowed);
  if (allowed) return realDatagramConnect.call(this, port, address, callback);
  throw refusal('datagram', target);
};
