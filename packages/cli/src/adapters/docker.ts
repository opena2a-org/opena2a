import { spawn } from 'node:child_process';
import type { Adapter, AdapterConfig, RunOptions, RunResult } from './types.js';
import { buildChildEnv, probeEnv } from '../util/child-env.js';
import { inheritEnv } from './registry.js';

/**
 * Build the child environment for a delegated tool from its registry entry.
 *
 * `envInherit` tools get the parent environment through `inheritEnv()` —
 * verbatim minus the `OPENA2A_CHILD_ENV_ALLOW` hatch; see the justification
 * at their ADAPTER_REGISTRY declaration. Everything else gets the allowlist.
 */
function toolEnv(config: AdapterConfig): NodeJS.ProcessEnv {
  if (config.envInherit) return inheritEnv();
  return buildChildEnv(
    { allow: config.envAllow, allowPrefixes: config.envAllowPrefixes },
    process.env,
    msg => process.stderr.write(`${msg}\n`),
  );
}

/** An IPv4 address, or an IPv6 address in brackets, in front of a port mapping. */
const HOST_ADDRESS = /^(?:\d{1,3}(?:\.\d{1,3}){3}|\[[0-9a-f:.]+\]):/i;

/**
 * Give a port mapping without a host address the loopback one. Docker would
 * otherwise publish it on its default address, which is every interface.
 */
function withHostAddress(mapping: string): string {
  if (HOST_ADDRESS.test(mapping)) return mapping;
  // ':8080:80' has an empty address, and '80' names only the container port,
  // which docker takes after an address as '127.0.0.1::80'.
  if (mapping.startsWith(':')) return `127.0.0.1${mapping}`;
  return mapping.includes(':') ? `127.0.0.1:${mapping}` : `127.0.0.1::${mapping}`;
}

export class DockerAdapter implements Adapter {
  readonly config: AdapterConfig;

  constructor(config: AdapterConfig) {
    this.config = config;
  }

  async run(options: RunOptions): Promise<RunResult> {
    const image = this.config.image;
    if (!image) {
      return { exitCode: 1, stdout: '', stderr: `No image configured for ${this.config.name}` };
    }

    const dockerArgs = ['run', '--rm'];

    if (options.args.includes('--interactive') || options.args.includes('-it')) {
      dockerArgs.push('-it');
    }

    // Map port ranges from adapter config, or fall back to a default
    const ports = this.config.ports ?? ['127.0.0.1:3000:3000'];
    for (const mapping of ports) {
      dockerArgs.push('-p', withHostAddress(mapping));
    }
    dockerArgs.push(image);
    dockerArgs.push(...options.args.filter(a => a !== '--interactive' && a !== '-it'));

    return new Promise<RunResult>((resolve) => {
      const child = spawn('docker', dockerArgs, {
        cwd: options.cwd ?? process.cwd(),
        stdio: ['inherit', 'pipe', 'pipe'],
        // Least privilege (#228): the docker client gets the environment its
        // registry entry declares, not the operator's cloud keys and tokens.
        env: toolEnv(this.config),
      });

      let stdout = '';
      let stderr = '';

      child.stdout?.on('data', (data: Buffer) => {
        const chunk = data.toString();
        stdout += chunk;
        if (!options.quiet) process.stdout.write(chunk);
      });

      child.stderr?.on('data', (data: Buffer) => {
        const chunk = data.toString();
        stderr += chunk;
        if (!options.quiet) process.stderr.write(chunk);
      });

      child.on('error', (err) => {
        resolve({ exitCode: 1, stdout, stderr: stderr + err.message });
      });

      child.on('close', (code) => {
        resolve({ exitCode: code ?? 1, stdout, stderr });
      });
    });
  }

  async isAvailable(): Promise<boolean> {
    return new Promise((resolve) => {
      const child = spawn('docker', ['info'], { stdio: 'ignore', env: probeEnv(this.config.envAllowPrefixes) });
      child.on('close', (code) => resolve(code === 0));
      child.on('error', () => resolve(false));
    });
  }
}
