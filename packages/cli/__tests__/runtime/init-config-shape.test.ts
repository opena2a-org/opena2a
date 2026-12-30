/**
 * `opena2a runtime init` must emit an arp.yaml whose keys the ARP engine
 * actually honors.
 *
 * The regression this pins: init used to write `interceptors: { process: true }`
 * and `aiLayer: { prompt: true, mcp-protocol: true }`. The engine reads
 * `ic?.process?.enabled` and `al?.mcp?.enabled`, so a bare boolean and the
 * hyphenated key both evaluate to undefined. The YAML parsed, the file said the
 * detectors were on, and no interceptor was ever constructed — while
 * `runtime status` reported them as configured.
 *
 * The assertions run against the real engine (hackmyagent/arp), not against a
 * copy of the CLI's own predicates, so a future template edit that stops
 * matching the engine fails here.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import { createRequire } from 'node:module';
import * as os from 'node:os';
import * as path from 'node:path';
import { pathToFileURL } from 'node:url';
import { runtimeInitSilent } from '../../src/commands/runtime.js';
import { earlierInitConfig } from './earlier-init-config.js';

type ARPClass = new (configOrPath: string) => {
  getStatus(): { monitors: Array<{ type: string; running: boolean }> };
};

let AgentRuntimeProtection: ARPClass;

/** Detector types the engine actually constructed for this config file. */
function builtDetectors(configPath: string): string[] {
  const instance = new AgentRuntimeProtection(configPath);
  return instance.getStatus().monitors.map((m) => m.type).sort();
}

function initInto(dir: string): string {
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(
    path.join(dir, 'package.json'),
    JSON.stringify({ name: 'fixture-agent', version: '1.0.0' }),
  );
  return path.join(dir, 'arp.yaml');
}

describe('runtime init emits a config the ARP engine honors', () => {
  let tmp: string;
  let configPath: string;

  beforeAll(async () => {
    const mod = await import('hackmyagent/arp');
    AgentRuntimeProtection = (mod as unknown as { AgentRuntimeProtection: ARPClass })
      .AgentRuntimeProtection;

    tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'arp-init-'));
    configPath = initInto(tmp);
    const result = await runtimeInitSilent(tmp);
    expect(result.created).toBe(true);
    expect(fs.existsSync(configPath)).toBe(true);
  });

  it('builds the three polling monitors', () => {
    const built = builtDetectors(configPath);
    expect(built).toContain('process');
    expect(built).toContain('network');
    expect(built).toContain('filesystem');
  });

  it('uses object blocks with an enabled field, never bare booleans', () => {
    const raw = fs.readFileSync(configPath, 'utf-8');
    const active = raw
      .split('\n')
      .filter((l) => !l.trimStart().startsWith('#'))
      .join('\n');
    // A bare `key: true` under interceptors/aiLayer parses but builds nothing.
    expect(active).not.toMatch(/^\s+(process|network|filesystem|prompt|mcp|a2a):\s*(true|false)\s*$/m);
    // The engine's AILayerConfig keys are prompt/mcp/a2a, not the hyphenated
    // MonitorType spellings that the event `source` field uses.
    expect(active).not.toContain('mcp-protocol:');
    expect(active).not.toContain('a2a-protocol:');
  });

  it('constructs every interceptor and AI-layer scanner once turned on', () => {
    const raw = fs.readFileSync(configPath, 'utf-8');
    const enabledPath = path.join(tmp, 'arp-enabled.yaml');
    fs.writeFileSync(enabledPath, raw.replace(/enabled: false/g, 'enabled: true'));

    const built = builtDetectors(enabledPath);

    // Flipping the emitted flags must actually reach the engine. Under the old
    // template these three stayed absent no matter what the file said.
    expect(built).toContain('prompt');
    expect(built).toContain('mcp-protocol');
    expect(built).toContain('a2a-protocol');
    // Interceptors register alongside the polling monitors of the same name.
    expect(built.filter((t) => t === 'process').length).toBe(2);
    expect(built.filter((t) => t === 'network').length).toBe(2);
    expect(built.filter((t) => t === 'filesystem').length).toBe(2);
  });
});

/**
 * Which outside calls the model layer (L2) attempts for one critical event,
 * with a model key exported. Each cell runs in a child process whose network
 * functions are stand-ins that record a call and refuse it; see
 * model-call-probe-child.ts.
 */
describe('the model layer is allowed no call unless an adapter is named', { timeout: 60_000 }, () => {
  const child = path.join(__dirname, 'model-call-probe-child.ts');
  const tsx = pathToFileURL(createRequire(import.meta.url).resolve('tsx')).href;
  const capLine = (configPath: string) =>
    `Model-assisted analysis (L2): no call allowed, no adapter is named in ${configPath}.\n`;
  let scratch: string;

  beforeAll(() => {
    scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'arp-model-calls-'));
  });

  afterAll(() => {
    fs.rmSync(scratch, { recursive: true, force: true });
  });

  /** Writes `content` with the three polling monitors off into a new project. */
  function configFile(content: string): string {
    const quiet = content.replace(
      /^( {2}(?:process|network|filesystem): \{ enabled: )true/gm,
      '$1false',
    );
    expect(quiet.match(/^ {2}(?:process|network|filesystem): \{ enabled: true/gm)).toBeNull();
    const file = path.join(fs.mkdtempSync(path.join(scratch, 'project-')), 'arp.yaml');
    fs.writeFileSync(file, quiet);
    return file;
  }

  async function newInitConfig(): Promise<string> {
    const dir = fs.mkdtempSync(path.join(scratch, 'init-'));
    const file = initInto(dir);
    expect((await runtimeInitSilent(dir)).created).toBe(true);
    return fs.readFileSync(file, 'utf-8');
  }

  function probe(mode: 'path' | 'config' | 'start', configPath: string): { calls: string[]; printed: string } {
    const home = fs.mkdtempSync(path.join(scratch, 'home-'));
    const r = spawnSync(process.execPath, ['--import', tsx, child, mode, configPath], {
      cwd: path.dirname(configPath),
      encoding: 'utf8',
      timeout: 50_000,
      env: {
        PATH: process.env.PATH,
        HOME: home,
        USERPROFILE: home,
        TMPDIR: home,
        NO_COLOR: '1',
        ANTHROPIC_API_KEY: 'placeholder-not-a-key',
      },
    });
    const line = /^PROBE (.*)$/m.exec(r.stdout ?? '')?.[1];
    if (r.status !== 0 || line === undefined) {
      throw new Error(`the probe ended with ${r.status ?? r.signal}:\n${r.stdout}${r.stderr}`);
    }
    return JSON.parse(line);
  }

  it('a file the earlier template wrote: no call', () => {
    const file = configFile(earlierInitConfig('fixture-agent'));
    expect(probe('config', file).calls).toEqual([]);
  });

  it('a file init writes now, built from its path alone: no call', async () => {
    const file = configFile(await newInitConfig());
    expect(probe('path', file).calls).toEqual([]);
  });

  it('a file that names an adapter: the call is made, and the stand-in refuses it', () => {
    const file = configFile(
      `${earlierInitConfig('fixture-agent')}\nintelligence:\n  adapter: ollama\n  maxCallsPerHour: 20\n`,
    );
    expect(probe('path', file).calls).toEqual(['http.request localhost:11434']);

    const start = probe('start', file);
    expect(start.calls).toEqual(['http.request localhost:11434']);
    expect(start.printed).not.toContain('Model-assisted analysis (L2)');
  });

  it('runtime start on a file the earlier template wrote: no call, and one line says so', () => {
    const file = configFile(earlierInitConfig('fixture-agent'));
    const start = probe('start', file);
    expect(start.calls).toEqual([]);
    expect(start.printed.split(capLine(file))).toHaveLength(2);
  });
});
