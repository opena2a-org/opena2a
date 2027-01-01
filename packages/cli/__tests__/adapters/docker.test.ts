import { describe, it, expect, vi, beforeEach } from 'vitest';
import { DockerAdapter } from '../../src/adapters/docker.js';
import type { AdapterConfig } from '../../src/adapters/types.js';
import { ADAPTER_REGISTRY } from '../../src/adapters/registry.js';

// Mock child_process.spawn to capture docker args without running docker
vi.mock('node:child_process', () => ({
  spawn: vi.fn(() => {
    const handlers: Record<string, Function> = {};
    const mockStream = {
      on: vi.fn(),
    };
    const child = {
      stdout: mockStream,
      stderr: mockStream,
      on: vi.fn((event: string, handler: Function) => {
        handlers[event] = handler;
        // Auto-resolve with exit code 0 on 'close'
        if (event === 'close') {
          setTimeout(() => handler(0), 0);
        }
      }),
    };
    return child;
  }),
}));

describe('DockerAdapter', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  /** The values run() passes after each -p, and the whole argument list. */
  async function dockerArgsFor(ports?: string[]): Promise<{ published: string[]; args: string[] }> {
    const { spawn } = await import('node:child_process');
    const config: AdapterConfig = {
      name: 'test',
      method: 'docker',
      image: 'test/image',
      description: 'Test adapter',
      ...(ports ? { ports } : {}),
    };

    await new DockerAdapter(config).run({ args: [], quiet: true });

    expect(spawn).toHaveBeenCalledTimes(1);
    const [command, args] = vi.mocked(spawn).mock.calls[0] as unknown as [string, string[]];
    expect(command).toBe('docker');
    return { published: args.filter((_, i) => args[i - 1] === '-p'), args };
  }

  it('puts 127.0.0.1 in front of a configured mapping without an address', async () => {
    const { published, args } = await dockerArgsFor(['3001-3008:3001-3008', '9000:9000']);

    expect(published).toEqual(['127.0.0.1:3001-3008:3001-3008', '127.0.0.1:9000:9000']);
    expect(args).not.toContain('3001-3008:3001-3008');
    expect(args).not.toContain('9000:9000');
    expect(args.at(-1)).toBe('test/image');
  });

  it.each([
    ['an empty address', ':8080:80', '127.0.0.1:8080:80'],
    ['only a container port', '80', '127.0.0.1::80'],
    ['a protocol', '53:53/udp', '127.0.0.1:53:53/udp'],
  ])('publishes a mapping with %s on 127.0.0.1', async (_form, mapping, expected) => {
    expect((await dockerArgsFor([mapping])).published).toEqual([expected]);
  });

  it('passes a mapping that carries an address as written', async () => {
    const ports = ['127.0.0.1:9000:9000', '192.0.2.10:8080:80', '[::1]:7001-7023:7001-7023'];
    expect((await dockerArgsFor(ports)).published).toEqual(ports);
  });

  it('falls back to port 3000 on 127.0.0.1 when no ports configured', async () => {
    expect((await dockerArgsFor()).published).toEqual(['127.0.0.1:3000:3000']);
  });

  it('train adapter has DVAA port mappings', () => {
    const ports = ADAPTER_REGISTRY['train'].ports ?? [];
    expect(ports).toEqual(['127.0.0.1:9000:9000', '127.0.0.1:7001-7023:7001-7023']);
    for (const mapping of ports) {
      expect(mapping.startsWith('127.0.0.1:'), mapping).toBe(true);
      expect(mapping).not.toMatch(/\b30[012]\d\b/);
    }
  });

  it('train adapter names the lab image at a three-part version', () => {
    expect(ADAPTER_REGISTRY['train'].image).toMatch(/^opena2a\/dvaa:\d+\.\d+\.\d+$/);
  });

  it('every docker entry names an image version and a host address per port', () => {
    const entries = Object.values(ADAPTER_REGISTRY).filter(e => e.method === 'docker');
    expect(entries.length).toBeGreaterThan(0);
    for (const entry of entries) {
      expect(entry.image, entry.name).toMatch(/:v?\d+(\.\d+)+$/);
      for (const mapping of entry.ports ?? []) {
        expect(mapping, entry.name).toMatch(/^(\d{1,3}(\.\d{1,3}){3}|\[[0-9a-f:.]+\]):/i);
      }
    }
  });

  it('passes additional args after image name', async () => {
    const { spawn } = await import('node:child_process');

    const config: AdapterConfig = {
      name: 'test',
      method: 'docker',
      image: 'test/image',
      ports: ['8080:8080'],
      description: 'Test adapter',
    };

    const adapter = new DockerAdapter(config);
    await adapter.run({ args: ['--verbose', 'start'], quiet: true });

    expect(spawn).toHaveBeenCalledWith(
      'docker',
      expect.arrayContaining(['test/image', '--verbose', 'start']),
      expect.any(Object),
    );
  });

  it('returns error when no image configured', async () => {
    const config: AdapterConfig = {
      name: 'test',
      method: 'docker',
      description: 'Test adapter',
    };

    const adapter = new DockerAdapter(config);
    const result = await adapter.run({ args: [], quiet: true });

    expect(result.exitCode).toBe(1);
    expect(result.stderr).toContain('No image configured');
  });
});
