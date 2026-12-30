import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import * as os from 'node:os';
import * as yaml from 'js-yaml';
import { isGeneratedInitConfig, runtime, runtimeEngineConfig } from '../../src/commands/runtime.js';
import { earlierInitConfig } from '../runtime/earlier-init-config.js';

function captureStdout(fn: () => Promise<number>): Promise<{ exitCode: number; output: string }> {
  const chunks: string[] = [];
  const origWrite = process.stdout.write;
  process.stdout.write = ((chunk: any) => {
    chunks.push(String(chunk));
    return true;
  }) as any;

  return fn().then(exitCode => {
    process.stdout.write = origWrite;
    return { exitCode, output: chunks.join('') };
  }).catch(err => {
    process.stdout.write = origWrite;
    throw err;
  });
}

function captureStderr(fn: () => Promise<number>): Promise<{ exitCode: number; output: string }> {
  const chunks: string[] = [];
  const origWrite = process.stderr.write;
  process.stderr.write = ((chunk: any) => {
    chunks.push(String(chunk));
    return true;
  }) as any;

  return fn().then(exitCode => {
    process.stderr.write = origWrite;
    return { exitCode, output: chunks.join('') };
  }).catch(err => {
    process.stderr.write = origWrite;
    throw err;
  });
}

describe('runtime', () => {
  let tempDir: string;

  beforeEach(() => {
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-runtime-test-'));
  });

  afterEach(() => {
    fs.rmSync(tempDir, { recursive: true, force: true });
  });

  it('init generates valid config file', async () => {
    fs.writeFileSync(path.join(tempDir, 'package.json'), JSON.stringify({ name: 'my-agent' }));

    const { exitCode, output } = await captureStdout(() => runtime({
      subcommand: 'init',
      targetDir: tempDir,
      format: 'json',
    }));

    expect(exitCode).toBe(0);
    const result = JSON.parse(output);
    expect(result.created).toBe(true);
    expect(result.agentName).toBe('my-agent');

    // Verify config file was created
    const configPath = path.join(tempDir, 'arp.yaml');
    expect(fs.existsSync(configPath)).toBe(true);

    const configContent = fs.readFileSync(configPath, 'utf-8');
    expect(configContent).toContain('agentName: my-agent');
    expect(configContent).toContain('monitors:');
    expect(configContent).toContain('interceptors:');
  });

  it('init notes MCP detection using the key the engine reads', async () => {
    fs.writeFileSync(path.join(tempDir, 'package.json'), JSON.stringify({ name: 'mcp-server' }));
    fs.writeFileSync(path.join(tempDir, 'mcp.json'), '{}');

    const { exitCode } = await captureStdout(() => runtime({
      subcommand: 'init',
      targetDir: tempDir,
      format: 'json',
    }));

    expect(exitCode).toBe(0);
    const configContent = fs.readFileSync(path.join(tempDir, 'arp.yaml'), 'utf-8');
    // The engine reads aiLayer.mcp.enabled. This assertion used to require
    // `mcp-protocol: true`, a key AILayerConfig does not have — so it passed
    // while the generated config built no MCP scanner at all. See
    // __tests__/runtime/init-config-shape.test.ts for the engine-level pin.
    expect(configContent).toContain('mcp: { enabled:');
    expect(configContent).not.toContain('mcp-protocol:');
    expect(configContent).toContain('MCP detected in this project');
  });

  it('init ends the file with a cap of 0 model calls an hour and names no adapter', async () => {
    fs.writeFileSync(path.join(tempDir, 'package.json'), JSON.stringify({ name: 'my-agent' }));
    await captureStdout(() => runtime({ subcommand: 'init', targetDir: tempDir, format: 'json' }));

    const content = fs.readFileSync(path.join(tempDir, 'arp.yaml'), 'utf-8');
    expect(content).toBe(`${earlierInitConfig('my-agent')}
# Model-assisted analysis (L2). No adapter is named, so it is allowed no call.
# To use it, name intelligence.adapter and raise maxCallsPerHour.
intelligence:
  maxCallsPerHour: 0
`);
    expect(yaml.load(content)).toMatchObject({ intelligence: { maxCallsPerHour: 0 } });
  });

  it('isGeneratedInitConfig knows the file of this template and of the earlier one, unedited', async () => {
    for (const hasMcp of [false, true]) {
      const dir = path.join(tempDir, hasMcp ? 'mcp' : 'plain');
      fs.mkdirSync(dir);
      fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'my-agent' }));
      if (hasMcp) fs.writeFileSync(path.join(dir, 'mcp.json'), '{}');
      await captureStdout(() => runtime({ subcommand: 'init', targetDir: dir, format: 'json' }));

      const written = fs.readFileSync(path.join(dir, 'arp.yaml'), 'utf-8');
      for (const content of [written, earlierInitConfig('my-agent', hasMcp)]) {
        expect(content.includes('MCP detected in this project')).toBe(hasMcp);
        expect(isGeneratedInitConfig(content)).toBe(true);
        expect(isGeneratedInitConfig(`${content}rules: []\n`)).toBe(false);
      }
      expect(isGeneratedInitConfig(written.replace('maxCallsPerHour: 0', 'maxCallsPerHour: 5'))).toBe(false);
    }
  });

  describe('runtimeEngineConfig', () => {
    const load = async (intelligence: string) => {
      const arp = await import('hackmyagent/arp') as unknown as { loadConfig(file: string): Record<string, unknown> };
      const file = path.join(tempDir, 'arp.yaml');
      fs.writeFileSync(file, `agentName: my-agent\n${intelligence}`);
      return { loaded: arp.loadConfig(file), result: runtimeEngineConfig(arp, file) };
    };

    it.each([
      ['no intelligence block', ''],
      ['a block without an adapter', 'intelligence:\n  maxCallsPerHour: 20\n  budgetUsd: 2\n'],
      ['an empty adapter', 'intelligence:\n  adapter:\n  maxCallsPerHour: 20\n'],
      ['adapter agent-proxy', 'intelligence:\n  adapter: agent-proxy\n  maxCallsPerHour: 20\n'],
    ])('%s: sets the cap to 0 and changes nothing else', async (_name, block) => {
      const { loaded, result } = await load(block);
      expect(result.capped).toBe(true);
      expect(result.config).toEqual({
        ...loaded,
        intelligence: { ...(loaded.intelligence as object), maxCallsPerHour: 0 },
      });
    });

    it('a named adapter: passes the config on as loaded', async () => {
      const { loaded, result } = await load('intelligence:\n  adapter: ollama\n  maxCallsPerHour: 20\n');
      expect(result).toEqual({ config: loaded, capped: false });
      expect(result.config.intelligence).toMatchObject({ adapter: 'ollama', maxCallsPerHour: 20 });
    });

    it('a module without loadConfig is refused, not started uncapped', () => {
      expect(() => runtimeEngineConfig({}, path.join(tempDir, 'arp.yaml'))).toThrow('loadConfig');
    });
  });

  it('status returns JSON with expected fields', async () => {
    const { exitCode, output } = await captureStdout(() => runtime({
      subcommand: 'status',
      targetDir: tempDir,
      format: 'json',
    }));

    expect(exitCode).toBe(0);
    const status = JSON.parse(output);
    expect(status).toHaveProperty('running');
    expect(status).toHaveProperty('monitors');
    expect(status).toHaveProperty('interceptors');
    expect(status).toHaveProperty('eventCount');
    expect(status).toHaveProperty('configFile');
  });

  it('tail with no events returns empty', async () => {
    const { exitCode, output } = await captureStdout(() => runtime({
      subcommand: 'tail',
      targetDir: tempDir,
      format: 'json',
    }));

    expect(exitCode).toBe(0);
    const result = JSON.parse(output);
    expect(result.events).toHaveLength(0);
  });

  it('tail reads events from file', async () => {
    // Create events file
    const eventsDir = path.join(tempDir, '.opena2a/arp');
    fs.mkdirSync(eventsDir, { recursive: true });
    const events = [
      { timestamp: '2026-03-01T10:00:00Z', severity: 'info', message: 'Monitor started' },
      { timestamp: '2026-03-01T10:01:00Z', severity: 'high', message: 'Suspicious network request' },
    ];
    fs.writeFileSync(
      path.join(eventsDir, 'events.jsonl'),
      events.map(e => JSON.stringify(e)).join('\n') + '\n',
    );

    const { exitCode, output } = await captureStdout(() => runtime({
      subcommand: 'tail',
      targetDir: tempDir,
      count: 5,
      format: 'json',
    }));

    expect(exitCode).toBe(0);
    const result = JSON.parse(output);
    expect(result.events).toHaveLength(2);
    expect(result.total).toBe(2);
  });

  it('start returns 1 when hackmyagent is not installed', async () => {
    const { exitCode, output } = await captureStdout(() => runtime({
      subcommand: 'start',
      targetDir: tempDir,
      format: 'json',
    }));

    expect(exitCode).toBe(1);
    const result = JSON.parse(output);
    expect(result.error).toBeTruthy();
  });
});
