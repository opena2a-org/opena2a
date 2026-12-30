/**
 * Child process of init-config-shape.test.ts: reports every outside call the
 * ARP engine attempts for one critical event.
 *
 *   node --import tsx model-call-probe-child.ts <mode> <arp.yaml>
 *
 *   path    build the engine from the file's path alone
 *   config  build it from what runtimeEngineConfig returns for the file
 *   start   run `opena2a runtime start` on the file and use its engine
 *
 * Before hackmyagent/arp loads, each function that opens a socket or resolves
 * a name, and fetch, is replaced by a stand-in that records the call and
 * throws, so no request leaves this process. The last line of stdout is
 * `PROBE <json>`: the recorded calls, and what the CLI printed.
 */
import dgram from 'node:dgram';
import dns from 'node:dns';
import http from 'node:http';
import http2 from 'node:http2';
import https from 'node:https';
import { syncBuiltinESMExports } from 'node:module';
import net from 'node:net';
import tls from 'node:tls';

interface Engine {
  start(): Promise<void>;
  stop(): Promise<void>;
  getEngine(): { emit(event: Record<string, unknown>): Promise<unknown> };
}
type EngineClass = { new (configOrPath: unknown): Engine; prototype: Engine };

const calls: string[] = [];

function destination(arg: unknown): string {
  if (typeof arg !== 'object' || arg === null || arg instanceof URL) return String(arg);
  const o = arg as { url?: unknown; hostname?: unknown; host?: unknown; port?: unknown; path?: unknown };
  if (typeof o.url === 'string') return o.url;
  return `${o.hostname ?? o.host ?? o.path ?? '?'}${o.port === undefined ? '' : `:${o.port}`}`;
}

function refuse(owner: object, label: string, names: string[]): void {
  for (const name of names) {
    if (typeof Reflect.get(owner, name) !== 'function') continue;
    Object.defineProperty(owner, name, {
      configurable: true,
      writable: true,
      value: (...args: unknown[]) => {
        calls.push(`${label}.${name} ${destination(args[0])}`);
        throw new Error(`refused by the probe: ${label}.${name}`);
      },
    });
  }
}

const lookups = (owner: object) =>
  Object.getOwnPropertyNames(owner).filter((n) => /^(lookup|resolve|reverse)/.test(n));

refuse(http, 'http', ['request', 'get']);
refuse(https, 'https', ['request', 'get']);
refuse(http2, 'http2', ['connect']);
refuse(tls, 'tls', ['connect']);
refuse(net, 'net', ['connect', 'createConnection']);
refuse(net.Socket.prototype, 'net.Socket', ['connect']);
refuse(dgram, 'dgram', ['createSocket']);
refuse(dgram.Socket.prototype, 'dgram.Socket', ['bind', 'connect', 'send']);
refuse(dns.promises, 'dns.promises', lookups(dns.promises));
refuse(dns, 'dns', lookups(dns));
for (const [label, proto] of [
  ['dns.Resolver', dns.Resolver.prototype],
  ['dns.promises.Resolver', dns.promises.Resolver.prototype],
] as const) {
  for (let p: object = proto; p !== Object.prototype; p = Object.getPrototypeOf(p)) refuse(p, label, lookups(p));
}
refuse(globalThis, 'globalThis', ['fetch', 'WebSocket', 'EventSource']);
syncBuiltinESMExports();

async function sendCriticalEvent(engine: Engine): Promise<void> {
  await engine.getEngine().emit({
    source: 'process',
    category: 'threat',
    severity: 'critical',
    description: 'probe event',
    data: {},
  });
}

async function main(mode: string, configPath: string): Promise<string> {
  const arp = (await import('hackmyagent/arp')) as unknown as { AgentRuntimeProtection: EngineClass };
  const { AgentRuntimeProtection } = arp;

  if (mode === 'start') {
    // The engine `runtime start` builds, taken when the command starts it.
    const { runtime } = await import('../../src/commands/runtime.js');
    let running!: (engine: Engine) => void;
    const started = new Promise<Engine>((resolve) => { running = resolve; });
    const start = AgentRuntimeProtection.prototype.start;
    AgentRuntimeProtection.prototype.start = async function (this: Engine) {
      await start.call(this);
      running(this);
    };

    let printed = '';
    const write = process.stdout.write;
    process.stdout.write = ((chunk: unknown) => {
      printed += String(chunk);
      return true;
    }) as typeof process.stdout.write;
    try {
      const command = runtime({ subcommand: 'start', configPath });
      const engine = await Promise.race([
        started,
        command.then((code) => { throw new Error(`runtime start ended with ${code}`); }),
      ]);
      await sendCriticalEvent(engine);
      // The command listens for the signal once its start text is out.
      while (process.listenerCount('SIGTERM') === 0) await new Promise((r) => setTimeout(r, 10));
      process.emit('SIGTERM');
      await command;
    } finally {
      process.stdout.write = write;
    }
    return printed;
  }

  let source: unknown = configPath;
  if (mode === 'config') {
    const { runtimeEngineConfig } = await import('../../src/commands/runtime.js');
    source = runtimeEngineConfig(arp, configPath).config;
  }
  const engine = new AgentRuntimeProtection(source);
  await engine.start();
  await sendCriticalEvent(engine);
  await engine.stop();
  return '';
}

main(process.argv[2], process.argv[3]).then(
  (printed) => process.stdout.write(`PROBE ${JSON.stringify({ calls, printed })}\n`),
  (err) => {
    console.error(err);
    process.exitCode = 1;
  },
);
