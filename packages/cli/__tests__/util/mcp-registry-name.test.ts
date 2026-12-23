/**
 * registryPackageFor: the package an MCP server's launch command runs and the
 * ecosystem it is published in, or null. detect looks a server up, and sends
 * a scan of it, only under what this answers, so a wrong answer is a lookup
 * or a contribution under another package's name.
 */
import { describe, it, expect } from 'vitest';
import { registryPackageFor } from '../../src/util/mcp-registry-name.js';

const stdio = (command: string, args: string[]) => ({ transport: 'stdio', command, args });

describe('registryPackageFor', () => {
  it('answers the npm package of an npx, npm exec, pnpm dlx, pnpx or bunx launch, with its scope and without its version', () => {
    expect(registryPackageFor(stdio('npx', ['-y', '@modelcontextprotocol/server-filesystem', '/'])))
      .toEqual({ name: '@modelcontextprotocol/server-filesystem', ecosystem: 'npm' });
    expect(registryPackageFor(stdio('npm', ['exec', '--yes', '--', '@scope/pkg@2.0.0', '.']))).toEqual({ name: '@scope/pkg', ecosystem: 'npm' });
    expect(registryPackageFor(stdio('pnpm', ['dlx', 'pkg@1']))).toEqual({ name: 'pkg', ecosystem: 'npm' });
    expect(registryPackageFor(stdio('pnpx', ['pkg']))).toEqual({ name: 'pkg', ecosystem: 'npm' });
    expect(registryPackageFor(stdio('bunx', ['pkg', '--port', '3000']))).toEqual({ name: 'pkg', ecosystem: 'npm' });
  });

  it('answers the PyPI package of a uvx or uv tool run launch, without its version and extras', () => {
    expect(registryPackageFor(stdio('uvx', ['mcp-server-fetch']))).toEqual({ name: 'mcp-server-fetch', ecosystem: 'pypi' });
    expect(registryPackageFor(stdio('uvx', ['mcp-server-git', '--repository', '.']))).toEqual({ name: 'mcp-server-git', ecosystem: 'pypi' });
    expect(registryPackageFor(stdio('uvx', ['mcp-server-fetch@latest']))).toEqual({ name: 'mcp-server-fetch', ecosystem: 'pypi' });
    expect(registryPackageFor(stdio('uvx', ['mcp-server-fetch@2025.1.17']))).toEqual({ name: 'mcp-server-fetch', ecosystem: 'pypi' });
    expect(registryPackageFor(stdio('uvx', ['mcp-server-fetch==0.6.2']))).toEqual({ name: 'mcp-server-fetch', ecosystem: 'pypi' });
    expect(registryPackageFor(stdio('uvx', ['mcp[cli]>=1.2,<2']))).toEqual({ name: 'mcp', ecosystem: 'pypi' });
    expect(registryPackageFor(stdio('uv', ['tool', 'run', 'mcp-server-time']))).toEqual({ name: 'mcp-server-time', ecosystem: 'pypi' });
    expect(registryPackageFor(stdio('/Users/dev/.local/bin/uvx', ['mcp-server-fetch']))).toEqual({ name: 'mcp-server-fetch', ecosystem: 'pypi' });
    expect(registryPackageFor(stdio('uvx.exe', ['mcp-server-fetch']))).toEqual({ name: 'mcp-server-fetch', ecosystem: 'pypi' });
  });

  it('answers a PyPI name in the form PyPI compares names in', () => {
    expect(registryPackageFor(stdio('uvx', ['MCP_Server.Fetch']))).toEqual({ name: 'mcp-server-fetch', ecosystem: 'pypi' });
  });

  it('reads --from as the package and the argument after the options as a command in it', () => {
    expect(registryPackageFor(stdio('uvx', ['--from', 'awslabs.core-mcp-server', 'core-server']))).toEqual({ name: 'awslabs-core-mcp-server', ecosystem: 'pypi' });
    expect(registryPackageFor(stdio('uvx', ['--from=mcp-server-fetch==0.6.2', 'mcp-server-fetch']))).toEqual({ name: 'mcp-server-fetch', ecosystem: 'pypi' });
    expect(registryPackageFor(stdio('uvx', ['--from', 'git+https://github.com/user/repo', 'serve']))).toBeNull();
    expect(registryPackageFor(stdio('uvx', ['--from', 'mcp-server-fetch']))).toBeNull();
  });

  it('skips the uvx options that say nothing about which package runs', () => {
    expect(registryPackageFor(stdio('uvx', ['--quiet', '--python', '3.12', 'mcp-server-fetch']))).toEqual({ name: 'mcp-server-fetch', ecosystem: 'pypi' });
    expect(registryPackageFor(stdio('uvx', ['-p', '3.12', '--with', 'httpx', 'mcp-server-fetch']))).toEqual({ name: 'mcp-server-fetch', ecosystem: 'pypi' });
    expect(registryPackageFor(stdio('uvx', ['--python=3.12', '--with=httpx', 'mcp-server-fetch']))).toEqual({ name: 'mcp-server-fetch', ecosystem: 'pypi' });
  });

  // An option that is not known may take a value, which would be read as the
  // package; one that names another index means the package is not PyPI's.
  it('answers null for a uvx launch with an option it does not know, before or after --from', () => {
    expect(registryPackageFor(stdio('uvx', ['--index-url', 'https://pypi.internal.example/simple', 'mcp-server-fetch']))).toBeNull();
    expect(registryPackageFor(stdio('uvx', ['--index=https://pypi.internal.example/simple', 'mcp-server-fetch']))).toBeNull();
    expect(registryPackageFor(stdio('uvx', ['--from', 'mcp-server-fetch', '--find-links', './wheels', 'mcp-server-fetch']))).toBeNull();
    expect(registryPackageFor(stdio('uvx', ['--with-editable', '.', 'mcp-server-fetch']))).toBeNull();
    expect(registryPackageFor(stdio('uvx', ['--withx', 'mcp-server-fetch']))).toBeNull();
  });

  it('answers null for a uvx requirement that is not a package on the index', () => {
    expect(registryPackageFor(stdio('uvx', ['git+https://github.com/user/repo']))).toBeNull();
    expect(registryPackageFor(stdio('uvx', ['mcp-server-fetch@git+https://github.com/user/repo']))).toBeNull();
    expect(registryPackageFor(stdio('uvx', ['mcp-server-fetch @ https://example.com/fetch.whl']))).toBeNull();
    expect(registryPackageFor(stdio('uvx', ['./server']))).toBeNull();
    expect(registryPackageFor(stdio('uvx', ['/opt/servers/fetch']))).toBeNull();
    expect(registryPackageFor(stdio('uvx', ['..']))).toBeNull();
    expect(registryPackageFor(stdio('uvx', ['pkg\nname']))).toBeNull();
    expect(registryPackageFor(stdio('uvx', [`${'a'.repeat(600)}`]))).toBeNull();
    expect(registryPackageFor(stdio('uvx', []))).toBeNull();
  });

  it('answers null for a launch that runs no package: node, python, another binary, uv run, a URL server', () => {
    expect(registryPackageFor(stdio('node', ['server.js']))).toBeNull();
    expect(registryPackageFor(stdio('python', ['-m', 'mcp_server_fetch']))).toBeNull();
    expect(registryPackageFor(stdio('mcp-server-git', ['--repository', '.']))).toBeNull();
    expect(registryPackageFor(stdio('uv', ['run', 'server.py']))).toBeNull();
    expect(registryPackageFor(stdio('uv', ['tool', 'install', 'mcp-server-fetch']))).toBeNull();
    expect(registryPackageFor(stdio('npm', ['run', 'serve']))).toBeNull();
    expect(registryPackageFor({ transport: 'sse', url: 'http://localhost:5000/sse' })).toBeNull();
    expect(registryPackageFor({ transport: 'stdio', command: 'uvx', args: ['mcp-server-fetch'], url: 'https://api.example.com/mcp' })).toBeNull();
    expect(registryPackageFor({ transport: 'stdio', command: ['uvx'], args: ['mcp-server-fetch'] })).toBeNull();
  });

  it('answers quickly for a long run of specifiers that ends in no match', () => {
    const requirement = `a${'==1 '.repeat(120)}!`;
    const started = Date.now();
    expect(registryPackageFor(stdio('uvx', [requirement]))).toBeNull();
    expect(Date.now() - started).toBeLessThan(500);
  });
});
