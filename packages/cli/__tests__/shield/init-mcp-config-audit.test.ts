/**
 * The credential audit of `shield init` (Step 2) reads the MCP configs.
 *
 * The source walk skips a dot-named MCP config (`.mcp.json`,
 * `.cursor/mcp.json`, ...), and the audit read none of them, so a credential
 * in a server's env was not counted. The audit now adds the matches of the
 * MCP scan, by value, and the configs that scan alone read, the way
 * `opena2a init` does. A scan that throws is said where the step reports and
 * does not read as a clean result.
 *
 * shieldInit runs in this process with the heavy steps replaced, as in
 * init-orchestration.test.ts; the credential walk and the MCP scan are the
 * real ones unless a case makes the MCP scan throw. Every value is put
 * together from parts: no whole value stands in this file.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { tmpdir } from 'node:os';

// ---------------------------------------------------------------------------
// Mock node:os so that homedir() returns our temp directory.
// ---------------------------------------------------------------------------

let _mockHomeDir = '';

vi.mock('node:os', async (importOriginal) => {
  const actual = await importOriginal<typeof import('node:os')>();
  return {
    ...actual,
    homedir: () => _mockHomeDir,
  };
});

// Mock external optional dependencies to test graceful degradation
vi.mock('secretless-ai', () => {
  throw new Error('Cannot find module secretless-ai');
});

vi.mock('@opena2a/aim-core', () => {
  throw new Error('Cannot find module @opena2a/aim-core');
});

// Mock the heavy internal modules to isolate init orchestration
vi.mock('../../src/shield/detect.js', () => ({
  detectEnvironment: vi.fn(() => ({
    timestamp: new Date().toISOString(),
    hostname: 'test-host',
    platform: 'darwin',
    shell: '/bin/zsh',
    clis: [],
    assistants: [
      { name: 'Claude Code', detected: true, method: 'env', detail: 'test', configPaths: [] },
    ],
    mcpServers: [],
    oauthSessions: [],
    projectType: 'node',
    projectName: 'test-project',
  })),
}));

vi.mock('../../src/shield/policy.js', () => ({
  generatePolicyFromScan: vi.fn(() => ({
    version: 1,
    mode: 'adaptive',
    default: {
      credentials: { allow: [], deny: [] },
      processes: { allow: ['git', 'npm'], deny: ['aws'] },
      network: { allow: [], deny: [] },
      filesystem: { allow: [], deny: [] },
      mcpServers: { allow: [], deny: [] },
      supplyChain: { requireTrustScore: 0, blockAdvisories: false },
    },
    agents: {},
  })),
  savePolicy: vi.fn(),
}));

vi.mock('../../src/shield/events.js', () => ({
  writeEvent: vi.fn(),
  getShieldDir: vi.fn(() => path.join(_mockHomeDir, '.opena2a', 'shield')),
}));

vi.mock('../../src/shield/integrity.js', () => ({
  recordPolicyHash: vi.fn(),
  getExpectedHookContent: vi.fn(() => '# shield hook\n'),
}));

vi.mock('../../src/shield/signing.js', () => ({
  signAllArtifacts: vi.fn(),
}));

// The credential audit runs the real scanner unless a test overrides it, so
// the files-read count it reports is the walker's own.
vi.mock('../../src/util/credential-patterns.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../src/util/credential-patterns.js')>();
  return {
    ...actual,
    quickCredentialScan: vi.fn(() => []),
    scanCredentialsWithCoverage: vi.fn(actual.scanCredentialsWithCoverage),
  };
});

vi.mock('../../src/commands/guard.js', () => ({
  guard: vi.fn(),
}));

// ARP init runs for real so a second init finds the arp.yaml the first wrote.
vi.mock('../../src/commands/runtime.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../src/commands/runtime.js')>();
  return { ...actual, runtime: vi.fn() };
});

vi.mock('../../src/util/colors.js', () => ({
  bold: (s: string) => s,
  dim: (s: string) => s,
  green: (s: string) => s,
  yellow: (s: string) => s,
  red: (s: string) => s,
  cyan: (s: string) => s,
}));

vi.mock('../../src/util/spinner.js', () => ({
  Spinner: class {
    start = vi.fn();
    stop = vi.fn();
  },
}));

// The MCP scan is the real one until a case sets `mcpScan.fail`: it then
// throws an error with that message, as a scan that could not run does.
const mcpScan = vi.hoisted(() => ({ fail: null as string | null, calls: 0 }));
vi.mock('../../src/util/ai-config.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../src/util/ai-config.js')>();
  return {
    ...actual,
    scanMcpCredentialsWithCoverage: (...args: Parameters<typeof actual.scanMcpCredentialsWithCoverage>) => {
      mcpScan.calls += 1;
      if (mcpScan.fail !== null) throw new Error(mcpScan.fail);
      return actual.scanMcpCredentialsWithCoverage(...args);
    },
  };
});

const { shieldInit } = await import('../../src/shield/init.js');

/** Payment category, which the catalog rates critical. */
const PAYMENT = ['sk_', 'live_', 'aBcdEfGhIjKlMnOpQrStUvWx'].join('');
/** The access key id of the AWS documentation, which the source walk drops as a published example. */
const AWS_DOCS_KEY_ID = ['AKIA', 'IOSFODNN7', 'EXAMPLE'].join('');
/** The same local pattern, with a body that is no published example. */
const AWS_REAL_SHAPED = ['AKIA', 'Q7ZM2XK9', 'RT4WN8PB'].join('');

interface InitJson {
  credentialFindings: number;
  credentialFilesScanned: number | null;
  steps: { name: string; status: string; mcpConfigsScanned?: boolean }[];
}

let tempDir: string;
let project: string;

beforeEach(() => {
  tempDir = fs.mkdtempSync(path.join(tmpdir(), 'shield-init-mcp-audit-'));
  _mockHomeDir = tempDir;
  fs.mkdirSync(path.join(tempDir, '.opena2a', 'shield'), { recursive: true });
  project = path.join(tempDir, 'project');
  fs.mkdirSync(project);
  mcpScan.fail = null;
  mcpScan.calls = 0;
  vi.spyOn(process.stdout, 'write').mockImplementation(() => true);
});

afterEach(() => {
  fs.rmSync(tempDir, { recursive: true, force: true });
  vi.restoreAllMocks();
});

function output(): string {
  return vi.mocked(process.stdout.write).mock.calls.map(c => String(c[0])).join('');
}

function auditSection(out: string): string {
  return out.slice(out.indexOf('Step 2: Credential Audit'), out.indexOf('Step 3:'));
}

/** Writes a config with one server, `pay`, whose env holds `value`. */
function writeConfig(relPath: string, value: string): void {
  const full = path.join(project, relPath);
  fs.mkdirSync(path.dirname(full), { recursive: true });
  fs.writeFileSync(full, JSON.stringify({
    mcpServers: { pay: { command: 'node', args: ['server.js'], env: { SERVICE_KEY: value } } },
  }, null, 2));
}

/** shield init --ci --format json: the exit code and the JSON it printed. */
async function ciJson(): Promise<{ exitCode: number; json: InitJson }> {
  const { exitCode } = await shieldInit({ targetDir: project, ci: true, format: 'json' });
  const out = output();
  return { exitCode, json: JSON.parse(out.slice(out.indexOf('{'))) as InitJson };
}

function auditStep(json: InitJson): InitJson['steps'][number] | undefined {
  return json.steps.find(s => s.name === 'Credential audit');
}

describe('shield init credential audit reads the MCP configs', () => {
  it('counts a payment-category value in .mcp.json and the config it read', async () => {
    writeConfig('.mcp.json', PAYMENT);

    const { exitCode, json } = await ciJson();

    expect(json.credentialFindings).toBeGreaterThanOrEqual(1);
    expect(json.credentialFindings).toBe(1);
    expect(json.credentialFilesScanned).toBe(1);
    expect(auditStep(json)).toEqual({ name: 'Credential audit', status: 'warn' });
    expect(exitCode).toBe(1);
  });

  it('prints the finding in text, with the config and the line it is on', async () => {
    writeConfig('.mcp.json', PAYMENT);

    await shieldInit({ targetDir: project, format: 'text' });

    const audit = auditSection(output());
    expect(audit).toContain('1 credential found');
    expect(audit).toContain(`CRITICAL: Stripe Live Key (in MCP config) in ${path.join(project, '.mcp.json')}:9`);
    expect(audit).not.toContain('No hardcoded credentials found');
    expect(audit).not.toContain('MCP configs could not be scanned');
  });

  for (const relPath of ['.cursor/mcp.json', '.claude/settings.json']) {
    it(`counts the value under ${relPath}`, async () => {
      writeConfig(relPath, PAYMENT);

      const { json } = await ciJson();
      expect(json.credentialFindings).toBe(1);
      expect(json.credentialFilesScanned).toBe(1);
    });
  }

  it('counts a value once when mcp.json, which the source walk reads, and .mcp.json both hold it', async () => {
    writeConfig('mcp.json', PAYMENT);
    writeConfig('.mcp.json', PAYMENT);

    const { json } = await ciJson();
    expect(json.credentialFindings).toBe(1);
    // mcp.json by the walk, .mcp.json by the MCP scan: each file once.
    expect(json.credentialFilesScanned).toBe(2);
  });

  for (const notAnObject of ['null', '[]']) {
    it(`counts the value of .mcp.json when mcp.json holds ${notAnObject}`, async () => {
      fs.writeFileSync(path.join(project, 'mcp.json'), notAnObject);
      writeConfig('.mcp.json', PAYMENT);

      const { exitCode, json } = await ciJson();

      expect(json.credentialFindings).toBe(1);
      const step = auditStep(json);
      expect(step?.status).toBe('warn');
      expect(step).not.toHaveProperty('mcpConfigsScanned');
      expect(exitCode).toBe(1);
    });
  }

  it('reports nothing for the key id of the AWS documentation', async () => {
    writeConfig('.mcp.json', AWS_DOCS_KEY_ID);

    const { exitCode, json } = await ciJson();

    expect(json.credentialFindings).toBe(0);
    expect(json.credentialFilesScanned).toBe(1);
    expect(auditStep(json)).toEqual({ name: 'Credential audit', status: 'done' });
    expect(exitCode).toBe(0);
  });

  it('still reports a real-shaped value of the same local pattern', async () => {
    writeConfig('.mcp.json', AWS_REAL_SHAPED);

    const { exitCode, json } = await ciJson();

    expect(json.credentialFindings).toBe(1);
    expect(auditStep(json)?.status).toBe('warn');
    expect(exitCode).toBe(1);
  });

  it('calls a project with a clean config clean', async () => {
    writeConfig('.mcp.json', '$SERVICE_KEY');

    await shieldInit({ targetDir: project, format: 'text' });

    expect(mcpScan.calls).toBe(1);
    expect(auditSection(output())).toContain('No hardcoded credentials found');
  });
});

describe('shield init credential audit and the settings file Secretless writes', () => {
  /** The shape Secretless gives .claude/settings.json in step 3: hooks and permissions, no server. */
  const SECRETLESS_SETTINGS = {
    hooks: {
      PreToolUse: [{ matcher: 'Read', hooks: [{ type: 'command', command: '"$CLAUDE_PROJECT_DIR"/.claude/hooks/secretless-guard.sh' }] }],
    },
    permissions: { deny: ['Read(.env)'] },
  };

  function writeSettings(settings: Record<string, unknown>): void {
    fs.mkdirSync(path.join(project, '.claude'), { recursive: true });
    fs.writeFileSync(path.join(project, '.claude', 'settings.json'), JSON.stringify(settings, null, 2));
  }

  it('does not count it, so a directory of skipped files is not called clean on a second run', async () => {
    fs.writeFileSync(path.join(project, 'logo.png'), Buffer.from([0x89, 0x50, 0x4e, 0x47]));
    writeSettings(SECRETLESS_SETTINGS);

    const { result } = await shieldInit({ targetDir: project, format: 'text' });

    const audit = auditSection(output());
    expect(audit).not.toContain('No hardcoded credentials found');
    expect(audit).toContain('No files were scanned for credentials, so this is not a clean result.');
    expect(audit).toContain('The only files read were ones shield init wrote (.claude/settings.json), so they are not counted.');
    expect(result.credentialFilesScanned).toBe(0);
  });

  it('counts it once the user has added a server to it, and reports the value in its env', async () => {
    writeSettings({
      ...SECRETLESS_SETTINGS,
      mcpServers: { pay: { command: 'node', env: { SERVICE_KEY: PAYMENT } } },
    });

    const { json } = await ciJson();

    expect(json.credentialFilesScanned).toBe(1);
    expect(json.credentialFindings).toBe(1);
  });

  it('counts settings that name no Secretless hook', async () => {
    writeSettings({ permissions: { deny: ['Read(.env)'] } });

    const { json } = await ciJson();

    expect(json.credentialFilesScanned).toBe(1);
    expect(json.credentialFindings).toBe(0);
  });
});

describe('shield init credential audit when the MCP scan throws', () => {
  it('says so in text and does not print the clean line', async () => {
    fs.writeFileSync(path.join(project, 'index.js'), 'module.exports = 1;\n');
    writeConfig('.mcp.json', PAYMENT);
    mcpScan.fail = 'stand-in failure of the MCP scan';

    const { result } = await shieldInit({ targetDir: project, format: 'text' });

    const audit = auditSection(output());
    expect(audit.split('\n')).toContain('  MCP configs could not be scanned: stand-in failure of the MCP scan');
    expect(audit).not.toContain('No hardcoded credentials found');
    expect(result.steps.find(s => s.name === 'Credential audit'))
      .toEqual({ name: 'Credential audit', status: 'warn', mcpConfigsScanned: false });
    // The source audit stands: the file the walk read is counted.
    expect(result.credentialFilesScanned).toBe(1);
  });

  it('says so in the step of the JSON form', async () => {
    fs.writeFileSync(path.join(project, 'index.js'), 'module.exports = 1;\n');
    mcpScan.fail = 'stand-in failure of the MCP scan';

    const { json } = await ciJson();

    expect(auditStep(json)).toEqual({ name: 'Credential audit', status: 'warn', mcpConfigsScanned: false });
    expect(json.credentialFindings).toBe(0);
    expect(json.credentialFilesScanned).toBe(1);
  });

  it('keeps the findings of the source audit', async () => {
    fs.writeFileSync(path.join(project, 'config.js'), `module.exports = { key: "${PAYMENT}" };\n`);
    mcpScan.fail = 'stand-in failure of the MCP scan';

    const { exitCode, result } = await shieldInit({ targetDir: project, format: 'text' });

    const audit = auditSection(output());
    expect(audit).toContain('1 credential found');
    expect(audit).toContain('MCP configs could not be scanned: stand-in failure of the MCP scan');
    expect(result.credentialFindings).toBe(1);
    expect(exitCode).toBe(1);
  });

  it('prints one line for an error whose message holds several', async () => {
    fs.writeFileSync(path.join(project, 'index.js'), 'module.exports = 1;\n');
    mcpScan.fail = 'first line\nsecond line';

    await shieldInit({ targetDir: project, format: 'text' });

    const audit = auditSection(output());
    expect(audit.split('\n')).toContain('  MCP configs could not be scanned: first line');
    expect(audit).not.toContain('second line');
  });
});
