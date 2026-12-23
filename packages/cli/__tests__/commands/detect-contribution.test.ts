// Regression: what `opena2a detect` sends to the Registry when contribution
// is on, and what directory the scan it sends describes.
//
// Every run outside --ci published a summary of the scanned tree as a scan of
// a package named `shadow-ai-audit`, typed `detect`, which the Registry
// recorded as a community scan of an npm package of that name. A scan of the
// servers the Registry did not know (--auto-scan, or the prompt) sent each
// server under the key of its config entry, such as `filesystem-root`, which
// names no package, and looked that key up under node_modules, so the
// directory it scanned was the project directory. detect now sends only the
// scan of such a server whose npm package is installed, under the project's
// node_modules or the global npm prefix, and the directory scanned is that
// package's; it is sent under the package name, as an `mcp_server` package in
// the `npm` ecosystem. A server whose package is not installed, or that runs
// no npm package, is scanned in the project directory and not sent, and the
// tree's summary is not sent. A package directory counts as installed only
// when its name has the form of an npm package name, each part of the name is
// spelled as the directory entry is, letter case included, and its real path,
// symbolic links followed, lies under the node_modules directory it was
// looked up in; that real path is what is scanned. The global npm prefix is
// read by starting, by its absolute path and not through a shell, the first
// npm found in a PATH directory, never when PATH holds an empty or relative
// entry, and is used only when it answers one absolute path in normalized
// form.

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import * as os from 'node:os';

const submission = vi.hoisted(() => ({
  isContributeEnabled: vi.fn(async () => true),
  submitScanReport: vi.fn(async () => true),
  recordScanAndMaybePrompt: vi.fn(async () => undefined),
}));

vi.mock('../../src/util/report-submission.js', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../src/util/report-submission.js')>()),
  recordScanAndMaybePrompt: submission.recordScanAndMaybePrompt,
  isContributeEnabled: submission.isContributeEnabled,
  getRegistryUrl: async () => 'https://api.oa2a.org',
  submitScanReport: submission.submitScanReport,
}));

// The Registry knows none of the servers, so every one is scanned.
vi.mock('../../src/util/registry-enrichment.js', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../src/util/registry-enrichment.js')>()),
  enrichFromRegistry: async () => new Map(),
}));

// One scan result for every server; what the scanner finds is not what this
// file tests. Which directory it is given is.
const scanner = vi.hoisted(() => ({
  scan: vi.fn(async () => ({
    overallScore: 90,
    maxScore: 100,
    findings: [],
    criticalCount: 0,
    highCount: 0,
    mediumCount: 0,
    lowCount: 0,
    infoCount: 0,
    scanDurationMs: 5,
    scannerVersion: '0.30.0',
  })),
}));

vi.mock('hackmyagent', () => ({
  HardeningScanner: class {
    scan = scanner.scan;
  },
}));

// No host process is an agent, and the global npm prefix holds only what a
// case installs there. The prefix is answered to a start of npm, by name or
// by a path ending in `npm`, as a program with its arguments; every such
// start, and every shell command, is recorded, so a case can check which npm
// was started, that it was started that way, and never through a shell.
const host = vi.hoisted(() => ({
  npmPrefix: '',
  npmStarts: [] as Array<{ file: string; args: string[] }>,
  shellCommands: [] as string[],
}));

vi.mock('node:child_process', async (importOriginal) => {
  const actual = await importOriginal<typeof import('node:child_process')>();
  return {
    ...actual,
    execSync: ((command: string, options?: Parameters<typeof actual.execSync>[1]) => {
      host.shellCommands.push(command);
      if (command === 'ps aux') return 'USER PID %CPU %MEM VSZ RSS TT STAT STARTED TIME COMMAND\n';
      return actual.execSync(command, options);
    }) as typeof actual.execSync,
    execFileSync: ((file: string, args?: readonly string[], options?: Parameters<typeof actual.execFileSync>[2]) => {
      if (/(?:^|[\\/])npm$/.test(file) && args?.join(' ') === 'prefix -g') {
        host.npmStarts.push({ file, args: [...args] });
        return host.npmPrefix;
      }
      return actual.execFileSync(file, args, options);
    }) as typeof actual.execFileSync,
  };
});

import { detect, installedPackageDir, installedPackageRecord } from '../../src/commands/detect.js';

async function runDetect(options: Parameters<typeof detect>[0]): Promise<{ exitCode: number; stdout: string; stderr: string }> {
  const chunks: string[] = [];
  const errChunks: string[] = [];
  const origOut = process.stdout.write;
  const origErr = process.stderr.write;
  process.stdout.write = ((chunk: unknown) => {
    chunks.push(String(chunk));
    return true;
  }) as typeof process.stdout.write;
  process.stderr.write = ((chunk: unknown) => {
    errChunks.push(String(chunk));
    return true;
  }) as typeof process.stderr.write;
  try {
    const exitCode = await detect(options);
    return { exitCode, stdout: chunks.join(''), stderr: errChunks.join('') };
  } finally {
    process.stdout.write = origOut;
    process.stderr.write = origErr;
  }
}

function writeMcpConfig(dir: string, mcpServers: Record<string, unknown>): void {
  fs.writeFileSync(path.join(dir, 'mcp.json'), JSON.stringify({ mcpServers }));
}

/**
 * Lay a package out as npm does, `<root>/node_modules/<name>/package.json`,
 * and return its real path: the directory the lookup answers and the scan
 * reads, which under a linked temporary directory differs from the path
 * given.
 */
function installPackage(root: string, name: string): string {
  const dir = path.join(root, 'node_modules', name);
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name, version: '0.0.0' }));
  return fs.realpathSync(dir);
}

/** The directory each scan was given, in scan order. */
function scannedDirs(): string[] {
  return scanner.scan.mock.calls.map((call) => (call as unknown as [{ targetDir: string }])[0].targetDir);
}

describe('detect contribution', () => {
  let tempDir: string;
  let tempHome: string;
  /** The directory the global prefix answer names; a case may answer with something else. */
  let prefixDir: string;
  /** The one PATH directory of a run, holding an executable file named `npm` that the mock answers for. */
  let binDir: string;
  let savedHome: string | undefined;
  let savedPath: string | undefined;

  beforeEach(() => {
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-detect-contrib-'));
    tempHome = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-detect-contrib-home-'));
    prefixDir = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-detect-contrib-prefix-'));
    binDir = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-detect-contrib-bin-'));
    fs.writeFileSync(path.join(binDir, 'npm'), '', { mode: 0o755 });
    host.npmPrefix = prefixDir;
    host.npmStarts.length = 0;
    host.shellCommands.length = 0;
    // detect reads MCP configs under the home directory too; none of the
    // host's may reach these runs.
    savedHome = process.env.HOME;
    process.env.HOME = tempHome;
    // npm is looked up on PATH; the host's PATH may not reach these runs.
    savedPath = process.env.PATH;
    process.env.PATH = binDir;
    submission.isContributeEnabled.mockClear();
    submission.submitScanReport.mockClear();
    submission.recordScanAndMaybePrompt.mockClear();
    scanner.scan.mockClear();
  });

  afterEach(() => {
    if (savedHome === undefined) delete process.env.HOME;
    else process.env.HOME = savedHome;
    if (savedPath === undefined) delete process.env.PATH;
    else process.env.PATH = savedPath;
    fs.rmSync(tempDir, { recursive: true, force: true });
    fs.rmSync(tempHome, { recursive: true, force: true });
    fs.rmSync(prefixDir, { recursive: true, force: true });
    fs.rmSync(binDir, { recursive: true, force: true });
  });

  // The config key is a label; the package is found under node_modules by the
  // name the server runs.
  it('a server whose npm package is installed under node_modules is scanned there and sent under that package, as an mcp_server package in the npm ecosystem', async () => {
    const packageDir = installPackage(tempDir, '@modelcontextprotocol/server-filesystem');
    writeMcpConfig(tempDir, {
      'filesystem-root': { command: 'npx', args: ['-y', '@modelcontextprotocol/server-filesystem', '/'] },
    });

    const { exitCode, stdout } = await runDetect({ targetDir: tempDir, format: 'json', ci: true, registry: true, autoScan: true });

    expect(exitCode).toBe(0);
    expect(scannedDirs()).toEqual([packageDir]);
    expect(submission.submitScanReport).toHaveBeenCalledTimes(1);
    const [registryUrl, report] = submission.submitScanReport.mock.calls[0] as unknown as [string, Record<string, unknown>];
    expect(registryUrl).toBe('https://api.oa2a.org');
    expect(report.packageName).toBe('@modelcontextprotocol/server-filesystem');
    expect(report.packageType).toBe('mcp_server');
    expect(report.ecosystem).toBe('npm');
    expect(report.scannerName).toBe('HackMyAgent');
    const server = JSON.parse(stdout).mcpServers.find((s: { name: string }) => s.name === 'filesystem-root');
    expect(server.scanResult.contributed).toBe(true);
  });

  // Before, the config key was looked up under node_modules, found nothing,
  // and the project directory's scan went out under the package name.
  it('a server whose npm package is not installed is scanned in the project directory and not sent', async () => {
    writeMcpConfig(tempDir, {
      'filesystem-root': { command: 'npx', args: ['-y', '@modelcontextprotocol/server-filesystem', '/'] },
    });

    const { exitCode, stdout } = await runDetect({ targetDir: tempDir, format: 'json', ci: true, registry: true, autoScan: true });

    expect(exitCode).toBe(0);
    expect(scannedDirs()).toEqual([tempDir]);
    expect(submission.submitScanReport).not.toHaveBeenCalled();
    const server = JSON.parse(stdout).mcpServers.find((s: { name: string }) => s.name === 'filesystem-root');
    expect(server.scanResult.contributed).toBe(false);
  });

  it('a server whose npm package is installed under the global npm prefix is scanned there and sent', async () => {
    const packageDir = installPackage(path.join(host.npmPrefix, 'lib'), '@modelcontextprotocol/server-filesystem');
    writeMcpConfig(tempDir, {
      'filesystem-root': { command: 'npx', args: ['-y', '@modelcontextprotocol/server-filesystem', '/'] },
    });

    const { exitCode, stdout } = await runDetect({ targetDir: tempDir, format: 'json', ci: true, registry: true, autoScan: true });

    expect(exitCode).toBe(0);
    expect(scannedDirs()).toEqual([packageDir]);
    expect(submission.submitScanReport).toHaveBeenCalledTimes(1);
    const [, report] = submission.submitScanReport.mock.calls[0] as unknown as [string, Record<string, unknown>];
    expect(report.packageName).toBe('@modelcontextprotocol/server-filesystem');
    const server = JSON.parse(stdout).mcpServers.find((s: { name: string }) => s.name === 'filesystem-root');
    expect(server.scanResult.contributed).toBe(true);
  });

  it('a scanned server that runs no npm package is scanned in the project directory and not sent: its config key names no package', async () => {
    writeMcpConfig(tempDir, {
      local: { command: 'node', args: ['server.js'] },
    });

    const { exitCode, stdout } = await runDetect({ targetDir: tempDir, format: 'json', ci: true, registry: true, autoScan: true });

    expect(exitCode).toBe(0);
    expect(scannedDirs()).toEqual([tempDir]);
    expect(submission.submitScanReport).not.toHaveBeenCalled();
    const server = JSON.parse(stdout).mcpServers.find((s: { name: string }) => s.name === 'local');
    expect(server.scanResult.contributed).toBe(false);
  });

  // The line is for a server whose launch names an npm package that was not
  // found: it says which package, and what was scanned instead. A server that
  // runs no npm package names nothing to look for, so it gets no such line.
  it('with --verbose, a line names the npm package that is not installed, and a server that runs no npm package gets no such line', async () => {
    writeMcpConfig(tempDir, {
      'filesystem-root': { command: 'npx', args: ['-y', '@modelcontextprotocol/server-filesystem', '/'] },
      local: { command: 'node', args: ['server.js'] },
    });

    const { exitCode, stderr } = await runDetect({ targetDir: tempDir, format: 'json', ci: true, registry: true, autoScan: true, verbose: true });

    expect(exitCode).toBe(0);
    expect(scannedDirs()).toEqual([tempDir, tempDir]);
    expect(submission.submitScanReport).not.toHaveBeenCalled();
    const notInstalled = stderr.split('\n').filter((line) => line.includes('is not installed under node_modules or the global npm prefix'));
    expect(notInstalled).toHaveLength(1);
    expect(notInstalled[0]).toContain('@modelcontextprotocol/server-filesystem is not installed under node_modules or the global npm prefix; the project directory is scanned and the result is not sent.');
    expect(stderr).toContain('Scanning local...');
    expect(stderr).not.toMatch(/local is not installed/);
  });

  // A PyPI package is not under node_modules. An npm package of the same
  // name that is installed there is another package: scanning it, or sending
  // its scan, would describe something the server does not run.
  it('a uvx server is scanned in the project directory and not sent, even with an npm package of the same name installed', async () => {
    installPackage(tempDir, 'mcp-server-fetch');
    installPackage(path.join(host.npmPrefix, 'lib'), 'mcp-server-fetch');
    writeMcpConfig(tempDir, {
      fetch: { command: 'uvx', args: ['mcp-server-fetch'] },
    });

    const { exitCode, stdout, stderr } = await runDetect({ targetDir: tempDir, format: 'json', ci: true, registry: true, autoScan: true, verbose: true });

    expect(exitCode).toBe(0);
    expect(scannedDirs()).toEqual([tempDir]);
    expect(host.npmStarts).toEqual([]);
    expect(submission.submitScanReport).not.toHaveBeenCalled();
    expect(stderr).toContain('mcp-server-fetch is a PyPI package, which is not scanned where it is installed; the project directory is scanned and the result is not sent.');
    expect(stderr).not.toContain('is not installed under node_modules');
    const server = JSON.parse(stdout).mcpServers.find((s: { name: string }) => s.name === 'fetch');
    expect(server).toMatchObject({ registryName: 'mcp-server-fetch', registryEcosystem: 'pypi' });
    expect(server.scanResult.contributed).toBe(false);
  });

  it('of two scanned servers, only the one whose npm package is installed is sent, with the scan of its package directory', async () => {
    const packageDir = installPackage(tempDir, '@modelcontextprotocol/server-postgres');
    writeMcpConfig(tempDir, {
      local: { command: 'node', args: ['server.js'] },
      'database-admin': { command: 'npx', args: ['-y', '@modelcontextprotocol/server-postgres@latest'] },
    });

    await runDetect({ targetDir: tempDir, format: 'json', ci: true, registry: true, autoScan: true });

    expect([...scannedDirs()].sort()).toEqual([packageDir, tempDir].sort());
    expect(submission.submitScanReport).toHaveBeenCalledTimes(1);
    const [, report] = submission.submitScanReport.mock.calls[0] as unknown as [string, Record<string, unknown>];
    expect(report.packageName).toBe('@modelcontextprotocol/server-postgres');
    expect(report.packageType).toBe('mcp_server');
    expect(report.ecosystem).toBe('npm');
  });

  // Text mode outside --ci is where the tree's summary used to be sent. The
  // run still counts toward the contribute prompt, which shows the step ran.
  it('the summary of the scanned tree is not sent', async () => {
    writeMcpConfig(tempDir, {
      'filesystem-root': { command: 'npx', args: ['-y', '@modelcontextprotocol/server-filesystem', '/'] },
    });

    const { exitCode } = await runDetect({ targetDir: tempDir, format: 'text', ci: false });

    expect(exitCode).toBe(0);
    expect(submission.recordScanAndMaybePrompt).toHaveBeenCalledTimes(1);
    expect(submission.submitScanReport).not.toHaveBeenCalled();
  });

  it('with contribution off, a scanned server whose package is installed is not sent', async () => {
    submission.isContributeEnabled.mockResolvedValue(false);
    installPackage(tempDir, '@modelcontextprotocol/server-filesystem');
    writeMcpConfig(tempDir, {
      'filesystem-root': { command: 'npx', args: ['-y', '@modelcontextprotocol/server-filesystem', '/'] },
    });

    await runDetect({ targetDir: tempDir, format: 'json', ci: true, registry: true, autoScan: true });

    expect(scanner.scan).toHaveBeenCalledTimes(1);
    expect(submission.submitScanReport).not.toHaveBeenCalled();
    submission.isContributeEnabled.mockResolvedValue(true);
  });

  // The record is named from the scanned directory's own package.json, and
  // carries the version it declares and the version the scanner reports.
  it('the report carries the name and version the scanned package.json declares and the scanner version the scan reports', async () => {
    installPackage(tempDir, '@modelcontextprotocol/server-filesystem');
    writeMcpConfig(tempDir, {
      'filesystem-root': { command: 'npx', args: ['-y', '@modelcontextprotocol/server-filesystem', '/'] },
    });

    await runDetect({ targetDir: tempDir, format: 'json', ci: true, registry: true, autoScan: true });

    expect(submission.submitScanReport).toHaveBeenCalledTimes(1);
    const [, report] = submission.submitScanReport.mock.calls[0] as unknown as [string, Record<string, unknown>];
    expect(report.packageName).toBe('@modelcontextprotocol/server-filesystem');
    expect(report.packageVersion).toBe('0.0.0');
    expect(report.scannerVersion).toBe('0.30.0');
    expect(JSON.stringify(report)).not.toContain('filesystem-root');
  });

  // A directory under the package's name whose package.json declares another
  // package, or none, is not the installed copy of the package the launch
  // runs: its findings are not sent under that name.
  it('a package directory whose package.json declares another name, or no readable package.json, is not sent', async () => {
    const mismatched = path.join(tempDir, 'node_modules', '@modelcontextprotocol', 'server-filesystem');
    fs.mkdirSync(mismatched, { recursive: true });
    fs.writeFileSync(path.join(mismatched, 'package.json'), JSON.stringify({ name: 'some-other-package', version: '1.2.3' }));
    fs.mkdirSync(path.join(tempDir, 'node_modules', 'server-without-manifest'), { recursive: true });
    writeMcpConfig(tempDir, {
      'filesystem-root': { command: 'npx', args: ['-y', '@modelcontextprotocol/server-filesystem', '/'] },
      bare: { command: 'npx', args: ['-y', 'server-without-manifest'] },
    });

    const { exitCode, stdout } = await runDetect({ targetDir: tempDir, format: 'json', ci: true, registry: true, autoScan: true });

    expect(exitCode).toBe(0);
    expect(scanner.scan).toHaveBeenCalledTimes(2);
    expect(submission.submitScanReport).not.toHaveBeenCalled();
    const servers = JSON.parse(stdout).mcpServers as Array<{ name: string; scanResult: { contributed: boolean } }>;
    for (const server of servers) expect(server.scanResult.contributed).toBe(false);
  });

  // The scanner version is the one the scan or the hackmyagent module states;
  // with neither, the report is not sent rather than sent under a made-up
  // version.
  it('a scan that reports no scanner version, from a module that exports none, is not sent', async () => {
    scanner.scan.mockResolvedValueOnce({
      overallScore: 90, maxScore: 100, findings: [], criticalCount: 0, highCount: 0,
      mediumCount: 0, lowCount: 0, infoCount: 0, scanDurationMs: 5,
    } as unknown as Awaited<ReturnType<typeof scanner.scan>>);
    installPackage(tempDir, '@modelcontextprotocol/server-filesystem');
    writeMcpConfig(tempDir, {
      'filesystem-root': { command: 'npx', args: ['-y', '@modelcontextprotocol/server-filesystem', '/'] },
    });

    const { exitCode, stdout } = await runDetect({ targetDir: tempDir, format: 'json', ci: true, registry: true, autoScan: true });

    expect(exitCode).toBe(0);
    expect(scanner.scan).toHaveBeenCalledTimes(1);
    expect(submission.submitScanReport).not.toHaveBeenCalled();
    const server = JSON.parse(stdout).mcpServers.find((s: { name: string }) => s.name === 'filesystem-root');
    expect(server.scanResult.contributed).toBe(false);
  });

  it('installedPackageRecord answers the declared name and a well-formed version only', () => {
    const dir = path.join(tempDir, 'pkg');
    fs.mkdirSync(dir);
    expect(installedPackageRecord(dir, 'pkg')).toBeNull();
    fs.writeFileSync(path.join(dir, 'package.json'), 'not json');
    expect(installedPackageRecord(dir, 'pkg')).toBeNull();
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'other', version: '1.0.0' }));
    expect(installedPackageRecord(dir, 'pkg')).toBeNull();
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: '../pkg' }));
    expect(installedPackageRecord(dir, '../pkg')).toBeNull();
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'pkg', version: 'bad\nversion' }));
    expect(installedPackageRecord(dir, 'pkg')).toEqual({ name: 'pkg' });
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'pkg', version: '2.3.4' }));
    expect(installedPackageRecord(dir, 'pkg')).toEqual({ name: 'pkg', version: '2.3.4' });
  });

  // The package looked for is the one the launch names. A launch whose package
  // argument is a path, a Windows drive path, a name longer than npm allows,
  // or a name no npm package can have, names no package: the lookup never
  // leaves node_modules, the project directory is scanned, and nothing is
  // sent.
  it('a server whose launch names a path, a drive path, an over-long name or a malformed package name is scanned in the project directory and not sent', async () => {
    writeMcpConfig(tempDir, {
      traversal: { command: 'npx', args: ['-y', '../../../outside/server'] },
      absolute: { command: 'npx', args: ['-y', '/opt/outside/server'] },
      drive: { command: 'npx', args: ['-y', 'C:\\outside\\server'] },
      long: { command: 'npx', args: ['-y', 'a'.repeat(215)] },
      control: { command: 'npx', args: ['-y', 'server\u0000name'] },
    });

    const { exitCode, stdout } = await runDetect({ targetDir: tempDir, format: 'json', ci: true, registry: true, autoScan: true });

    expect(exitCode).toBe(0);
    expect(scannedDirs()).toEqual([tempDir, tempDir, tempDir, tempDir, tempDir]);
    expect(submission.submitScanReport).not.toHaveBeenCalled();
    const servers = JSON.parse(stdout).mcpServers as Array<{ name: string; scanResult: { contributed: boolean } }>;
    expect(servers.map((s) => s.name).sort()).toEqual(['absolute', 'control', 'drive', 'long', 'traversal']);
    for (const server of servers) expect(server.scanResult.contributed).toBe(false);
  });

  // The prefix is read by starting npm as a program with its two arguments,
  // by the absolute path of the npm found in a PATH directory. No shell is
  // started for it, so nothing is parsed on the way to npm.
  it('reads the global npm prefix by starting the npm found on PATH, by its absolute path, with its arguments, not through a shell', async () => {
    writeMcpConfig(tempDir, {
      'filesystem-root': { command: 'npx', args: ['-y', '@modelcontextprotocol/server-filesystem', '/'] },
    });

    await runDetect({ targetDir: tempDir, format: 'json', ci: true, registry: true, autoScan: true });

    expect(host.npmStarts).toEqual([{ file: path.join(binDir, 'npm'), args: ['prefix', '-g'] }]);
    expect(host.shellCommands.filter((command) => command.includes('npm'))).toEqual([]);
  });

  // An empty or relative PATH entry is looked up in the directory the CLI was
  // started in, which can be the project being scanned: a program named npm
  // there, or a `node` that npm's launcher finds on the same PATH, would run.
  // With such an entry npm is not started, even with an npm in another entry.
  it('with an empty or relative entry in PATH, npm is not started, so the global prefix is not searched and the server is not sent', async () => {
    installPackage(path.join(host.npmPrefix, 'lib'), '@modelcontextprotocol/server-filesystem');
    writeMcpConfig(tempDir, {
      'filesystem-root': { command: 'npx', args: ['-y', '@modelcontextprotocol/server-filesystem', '/'] },
    });

    for (const searchPath of [
      ['.', binDir].join(path.delimiter),
      ['bin', binDir].join(path.delimiter),
      ['', binDir].join(path.delimiter),
      [binDir, ''].join(path.delimiter),
      [binDir, '', binDir].join(path.delimiter),
      '',
    ]) {
      process.env.PATH = searchPath;
      host.npmStarts.length = 0;
      scanner.scan.mockClear();
      submission.submitScanReport.mockClear();

      const { exitCode } = await runDetect({ targetDir: tempDir, format: 'json', ci: true, registry: true, autoScan: true });

      expect(exitCode, JSON.stringify(searchPath)).toBe(0);
      expect(host.npmStarts, JSON.stringify(searchPath)).toEqual([]);
      expect(scannedDirs(), JSON.stringify(searchPath)).toEqual([tempDir]);
      expect(submission.submitScanReport, JSON.stringify(searchPath)).not.toHaveBeenCalled();
    }
  });

  // The npm started is the first PATH entry's file named npm that may be
  // executed; a file that may not, or a directory of that name, is passed by.
  it.skipIf(process.platform === 'win32')('starts the first executable file named npm in PATH order, and none when no PATH directory holds one', async () => {
    const notExecutable = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-detect-contrib-noexec-'));
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-detect-contrib-dir-'));
    try {
      fs.writeFileSync(path.join(notExecutable, 'npm'), '', { mode: 0o644 });
      fs.mkdirSync(path.join(directory, 'npm'));
      writeMcpConfig(tempDir, {
        'filesystem-root': { command: 'npx', args: ['-y', '@modelcontextprotocol/server-filesystem', '/'] },
      });

      process.env.PATH = [notExecutable, directory, binDir].join(path.delimiter);
      await runDetect({ targetDir: tempDir, format: 'json', ci: true, registry: true, autoScan: true });
      expect(host.npmStarts).toEqual([{ file: path.join(binDir, 'npm'), args: ['prefix', '-g'] }]);

      host.npmStarts.length = 0;
      process.env.PATH = [notExecutable, directory].join(path.delimiter);
      await runDetect({ targetDir: tempDir, format: 'json', ci: true, registry: true, autoScan: true });
      expect(host.npmStarts).toEqual([]);
    } finally {
      fs.rmSync(notExecutable, { recursive: true, force: true });
      fs.rmSync(directory, { recursive: true, force: true });
    }
  });

  // `npm prefix -g` prints one absolute path. An answer in any other form is
  // not a place to look for the package. Before, a relative answer was joined
  // as it came and resolved against the working directory.
  it('a global npm prefix answered as a relative path is not searched, so the server is scanned in the project directory and not sent', async () => {
    installPackage(path.join(host.npmPrefix, 'lib'), '@modelcontextprotocol/server-filesystem');
    host.npmPrefix = path.relative(process.cwd(), host.npmPrefix);
    expect(path.isAbsolute(host.npmPrefix)).toBe(false);
    expect(fs.existsSync(path.join(host.npmPrefix, 'lib', 'node_modules', '@modelcontextprotocol/server-filesystem'))).toBe(true);
    writeMcpConfig(tempDir, {
      'filesystem-root': { command: 'npx', args: ['-y', '@modelcontextprotocol/server-filesystem', '/'] },
    });

    const { exitCode, stdout } = await runDetect({ targetDir: tempDir, format: 'json', ci: true, registry: true, autoScan: true });

    expect(exitCode).toBe(0);
    expect(scannedDirs()).toEqual([tempDir]);
    expect(submission.submitScanReport).not.toHaveBeenCalled();
    const server = JSON.parse(stdout).mcpServers.find((s: { name: string }) => s.name === 'filesystem-root');
    expect(server.scanResult.contributed).toBe(false);
  });

  it('a global npm prefix answered as more than one line is not searched', async () => {
    installPackage(path.join(host.npmPrefix, 'lib'), '@modelcontextprotocol/server-filesystem');
    host.npmPrefix = `${host.npmPrefix}\n${host.npmPrefix}`;
    writeMcpConfig(tempDir, {
      'filesystem-root': { command: 'npx', args: ['-y', '@modelcontextprotocol/server-filesystem', '/'] },
    });

    await runDetect({ targetDir: tempDir, format: 'json', ci: true, registry: true, autoScan: true });

    expect(scannedDirs()).toEqual([tempDir]);
    expect(submission.submitScanReport).not.toHaveBeenCalled();
  });

  // `npm prefix -g` prints the prefix in normalized form. An answer that
  // reaches the same directory through a `..` segment is not that form and
  // is not a place to look. Before, the join normalized the segment away, and
  // the package under the directory it reached was found and sent.
  it('a global npm prefix answered with a `..` segment is not searched, so the server is scanned in the project directory and not sent', async () => {
    installPackage(path.join(prefixDir, 'lib'), '@modelcontextprotocol/server-filesystem');
    host.npmPrefix = `${prefixDir}${path.sep}lib${path.sep}..`;
    expect(path.isAbsolute(host.npmPrefix)).toBe(true);
    expect(path.normalize(host.npmPrefix)).toBe(prefixDir);
    expect(fs.existsSync(path.join(host.npmPrefix, 'lib', 'node_modules', '@modelcontextprotocol/server-filesystem'))).toBe(true);
    writeMcpConfig(tempDir, {
      'filesystem-root': { command: 'npx', args: ['-y', '@modelcontextprotocol/server-filesystem', '/'] },
    });

    const { exitCode, stdout } = await runDetect({ targetDir: tempDir, format: 'json', ci: true, registry: true, autoScan: true });

    expect(exitCode).toBe(0);
    expect(scannedDirs()).toEqual([tempDir]);
    expect(submission.submitScanReport).not.toHaveBeenCalled();
    const server = JSON.parse(stdout).mcpServers.find((s: { name: string }) => s.name === 'filesystem-root');
    expect(server.scanResult.contributed).toBe(false);
  });

  it('a global npm prefix answered with a control character is not searched', async () => {
    installPackage(path.join(prefixDir, 'lib'), '@modelcontextprotocol/server-filesystem');
    host.npmPrefix = `${prefixDir}\u0000`;
    writeMcpConfig(tempDir, {
      'filesystem-root': { command: 'npx', args: ['-y', '@modelcontextprotocol/server-filesystem', '/'] },
    });

    await runDetect({ targetDir: tempDir, format: 'json', ci: true, registry: true, autoScan: true });

    expect(scannedDirs()).toEqual([tempDir]);
    expect(submission.submitScanReport).not.toHaveBeenCalled();
  });

  // A link under node_modules to a directory outside it, as `npm link` lays
  // out a development copy, is not an installed copy of the package. Before,
  // the link was followed, and the scan of the directory it pointed to was
  // sent under the package name.
  it.skipIf(process.platform === 'win32')('a server whose package under node_modules is a link to a directory outside node_modules is scanned in the project directory and not sent', async () => {
    const outside = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-detect-contrib-outside-'));
    try {
      fs.writeFileSync(path.join(outside, 'package.json'), JSON.stringify({ name: '@modelcontextprotocol/server-filesystem', version: '0.0.0' }));
      const link = path.join(tempDir, 'node_modules', '@modelcontextprotocol', 'server-filesystem');
      fs.mkdirSync(path.dirname(link), { recursive: true });
      fs.symlinkSync(outside, link, 'dir');
      expect(fs.existsSync(path.join(link, 'package.json'))).toBe(true);
      writeMcpConfig(tempDir, {
        'filesystem-root': { command: 'npx', args: ['-y', '@modelcontextprotocol/server-filesystem', '/'] },
      });

      const { exitCode, stdout } = await runDetect({ targetDir: tempDir, format: 'json', ci: true, registry: true, autoScan: true });

      expect(exitCode).toBe(0);
      expect(scannedDirs()).toEqual([tempDir]);
      expect(submission.submitScanReport).not.toHaveBeenCalled();
      const server = JSON.parse(stdout).mcpServers.find((s: { name: string }) => s.name === 'filesystem-root');
      expect(server.scanResult.contributed).toBe(false);
    } finally {
      fs.rmSync(outside, { recursive: true, force: true });
    }
  });

  // pnpm lays a package out under node_modules/.pnpm and links it from
  // node_modules/<name>: the link stays under node_modules and is followed,
  // and the directory scanned is the one it points to, so a link re-pointed
  // after the lookup changes nothing.
  it.skipIf(process.platform === 'win32')('a server whose package under node_modules is a link to a directory under node_modules is scanned in that directory and sent', async () => {
    const store = path.join(tempDir, 'node_modules', '.pnpm', '@modelcontextprotocol+server-filesystem@0.0.0');
    const real = installPackage(store, '@modelcontextprotocol/server-filesystem');
    const link = path.join(tempDir, 'node_modules', '@modelcontextprotocol', 'server-filesystem');
    fs.mkdirSync(path.dirname(link), { recursive: true });
    fs.symlinkSync(path.relative(fs.realpathSync(path.dirname(link)), real), link, 'dir');
    expect(fs.realpathSync(link)).toBe(real);
    writeMcpConfig(tempDir, {
      'filesystem-root': { command: 'npx', args: ['-y', '@modelcontextprotocol/server-filesystem', '/'] },
    });

    const { exitCode, stdout } = await runDetect({ targetDir: tempDir, format: 'json', ci: true, registry: true, autoScan: true });

    expect(exitCode).toBe(0);
    expect(scannedDirs()).toEqual([real]);
    expect(submission.submitScanReport).toHaveBeenCalledTimes(1);
    const [, report] = submission.submitScanReport.mock.calls[0] as unknown as [string, Record<string, unknown>];
    expect(report.packageName).toBe('@modelcontextprotocol/server-filesystem');
    const server = JSON.parse(stdout).mcpServers.find((s: { name: string }) => s.name === 'filesystem-root');
    expect(server.scanResult.contributed).toBe(true);
  });
});

// The lookup itself, with names registryNameFor never produces: the
// directory it answers must lie under the node_modules directory it was
// given, whatever the name, and a name that is not of the npm form is
// refused whether or not a directory of that name exists.
describe('installedPackageDir', () => {
  let root: string;
  let nodeModules: string;
  let pkg: string;
  let scopedPkg: string;

  beforeEach(() => {
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-detect-lookup-'));
    nodeModules = path.join(root, 'node_modules');
    pkg = installPackage(root, 'pkg');
    scopedPkg = installPackage(root, '@scope/pkg');
    fs.mkdirSync(path.join(root, 'outside'), { recursive: true });
  });

  afterEach(() => {
    fs.rmSync(root, { recursive: true, force: true });
  });

  it('answers the real path of an installed unscoped or scoped package, and null for one that is not installed', () => {
    expect(installedPackageDir(nodeModules, 'pkg')).toBe(pkg);
    expect(installedPackageDir(nodeModules, '@scope/pkg')).toBe(scopedPkg);
    expect(installedPackageDir(nodeModules, 'other')).toBeNull();
    expect(installedPackageDir(nodeModules, '@scope/other')).toBeNull();
    expect(installedPackageDir(path.join(root, 'no-such-dir'), 'pkg')).toBeNull();
  });

  // On a case-insensitive filesystem `PKG` opens the directory of `pkg`, a
  // different package, whose scan would then be sent under the other name.
  // Each part of the name must be spelled as the directory entry is.
  it('refuses a name that differs from the installed directory only in letter case', () => {
    for (const name of ['PKG', 'Pkg', '@SCOPE/pkg', '@Scope/pkg', '@scope/PKG', '@SCOPE/PKG']) {
      expect(installedPackageDir(nodeModules, name), name).toBeNull();
    }
    expect(installedPackageDir(nodeModules, 'pkg')).toBe(pkg);
    expect(installedPackageDir(nodeModules, '@scope/pkg')).toBe(scopedPkg);
  });

  // Windows path forms are refused on every platform, before anything is
  // resolved: on a POSIX filesystem `C:\pkg` is a legal directory name, and a
  // directory of that name under node_modules is still not a package.
  it('refuses a name that is not of the npm form, whether or not a directory of that name exists: a Windows path form, a path of more than two levels, a character outside ASCII', () => {
    for (const existing of ['pkg name', 'пакет', 'C:\\pkg']) {
      fs.mkdirSync(path.join(nodeModules, existing), { recursive: true });
      expect(fs.existsSync(path.join(nodeModules, existing))).toBe(true);
    }
    for (const name of [
      'C:\\pkg',
      'C:pkg',
      '\\\\server\\share\\pkg',
      '\\\\?\\C:\\pkg',
      'pkg\\sub',
      'pkg/sub',
      'a/b/c',
      '@scope/pkg/sub',
      '@scope',
      '@/pkg',
      '.pkg',
      '_pkg',
      'pkg name',
      'pkg:1',
      'pkg@1.0.0',
      'пакет',
      'pkg\u202e',
      'pk\u0301g',
      'pkg\u00a0',
      'pkg\uff0fother',
      'pkg\u2215other',
    ]) {
      expect(installedPackageDir(nodeModules, name), JSON.stringify(name)).toBeNull();
    }
  });

  // npm publishes no name longer than 214 characters. The bound is the
  // lookup's own: both directories exist.
  it.skipIf(process.platform === 'win32')('answers a name of the longest length npm allows and refuses one a character longer, both installed', () => {
    const longest = 'a'.repeat(214);
    const longer = 'a'.repeat(215);
    const longestDir = installPackage(root, longest);
    installPackage(root, longer);

    expect(installedPackageDir(nodeModules, longest)).toBe(longestDir);
    expect(installedPackageDir(nodeModules, longer)).toBeNull();
  });

  it('refuses a name that would resolve outside node_modules, or inside it under another name', () => {
    const outsideFromRoot = path.relative(nodeModules, path.join(root, 'outside'));
    expect(fs.existsSync(path.resolve(nodeModules, outsideFromRoot))).toBe(true);
    for (const name of [
      '',
      '.',
      '..',
      outsideFromRoot,
      path.join(root, 'outside'),
      path.join(nodeModules, 'pkg'),
      'pkg/..',
      'pkg/../pkg',
      '@scope/../pkg',
      './pkg',
      'pkg/',
      '/pkg',
      'pkg//',
      '@scope\\..\\pkg',
      'pkg\u0000',
      'pkg\n',
      '@scope/pkg\u001b',
    ]) {
      expect(installedPackageDir(nodeModules, name), JSON.stringify(name)).toBeNull();
    }
  });

  it.skipIf(process.platform === 'win32')('follows a link that stays under node_modules, answering the directory it points to, and refuses one that leaves it', () => {
    const inside = path.join(nodeModules, '.store', 'linked');
    fs.mkdirSync(inside, { recursive: true });
    fs.symlinkSync(inside, path.join(nodeModules, 'linked-inside'), 'dir');
    fs.symlinkSync(path.join(root, 'outside'), path.join(nodeModules, 'linked-outside'), 'dir');
    fs.symlinkSync(os.homedir(), path.join(nodeModules, 'linked-home'), 'dir');

    expect(installedPackageDir(nodeModules, 'linked-inside')).toBe(fs.realpathSync(inside));
    expect(installedPackageDir(nodeModules, 'linked-outside')).toBeNull();
    expect(installedPackageDir(nodeModules, 'linked-home')).toBeNull();
  });
});
