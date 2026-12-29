import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import * as fs from 'fs';
import * as path from 'path';
import * as os from 'os';
import * as crypto from 'crypto';
import { spawn, spawnSync } from 'child_process';
import * as ts from 'typescript';
import { logEvent, readAuditLog, verifyAuditLog } from './audit';
import { createIdentity } from './identity';
import { AIMCore } from './index';
import type { AuditEvent } from './types';

const sha256 = (text: string): string => crypto.createHash('sha256').update(text, 'utf-8').digest('hex');
const event = (target: string) => ({ plugin: 'test', action: 'act', target, result: 'allowed' as const });

let dataDir: string;
let logPath: string;

beforeEach(() => {
  dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aim-core-audit-verify-'));
  logPath = path.join(dataDir, 'audit.jsonl');
});

afterEach(() => {
  fs.rmSync(dataDir, { recursive: true, force: true });
});

/** The lines of the log as written, without the final newline. */
function linesOnDisk(file = logPath): string[] {
  return fs.readFileSync(file, 'utf-8').split('\n').filter(Boolean);
}

function writeLines(lines: string[], file = logPath): void {
  fs.writeFileSync(file, lines.map((l) => l + '\n').join(''), 'utf-8');
}

/**
 * Give the agent a key and leave the log as it was. createIdentity appends
 * an `identity_created` line of its own; it is removed here, so that the
 * lines a test logs are numbered from the end of what the log held before.
 * The tests that keep that line call createIdentity or AIMCore themselves.
 */
function createKey(): void {
  const before = fs.existsSync(logPath) ? fs.readFileSync(logPath) : null;
  createIdentity(dataDir, 'agent');
  if (before) fs.writeFileSync(logPath, before);
  else fs.rmSync(logPath);
}

/** Log `count` events t1..tN, after creating the agent key unless `signed` is false. */
function logEvents(count: number, signed = true): void {
  if (signed) createKey();
  for (let i = 1; i <= count; i++) logEvent(dataDir, event(`t${i}`));
}

/**
 * A scratch directory that holds this package's audit source compiled to
 * plain JavaScript, for tests that run it in a process of their own.
 */
function compileAuditSource(): string {
  const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'aim-core-audit-writer-'));
  for (const name of ['audit', 'crypto', 'identity']) {
    const source = fs.readFileSync(path.join(__dirname, `${name}.ts`), 'utf-8');
    const js = ts.transpileModule(source, {
      compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2020, esModuleInterop: true },
    }).outputText;
    fs.writeFileSync(path.join(scratch, `${name}.js`), js);
  }
  return scratch;
}

/** The environment of such a process: the compiled copy finds tweetnacl where this package does. */
function childEnv(): NodeJS.ProcessEnv {
  const modulesDir = path.dirname(path.dirname(require.resolve('tweetnacl/package.json')));
  return { ...process.env, NODE_PATH: modulesDir };
}

/** Run `lines` as a script in `scratch`, beside the compiled source; it is stopped after `timeout` ms. */
function runScriptIn(scratch: string, name: string, lines: string[], args: string[], timeout = 20_000) {
  fs.writeFileSync(path.join(scratch, name), lines.join('\n'));
  return spawnSync(process.execPath, [path.join(scratch, name), ...args], {
    env: childEnv(),
    encoding: 'utf-8',
    timeout,
  });
}

// Where chmod takes no permission away (the superuser, Windows) a file or a
// directory cannot be made unreadable or read-only, so those tests are skipped.
const cannotTakePermissionAway = process.platform === 'win32' || process.getuid?.() === 0;

/**
 * The lines of a script that makes `fs.openSync` fail with `code` for the
 * files whose name starts with `prefix`, when they are opened with `flag`.
 */
function failOpen(prefix: string, flag: string, code: string): string[] {
  return [
    "const fs = require('fs');",
    "const path = require('path');",
    'const open = fs.openSync;',
    'fs.openSync = (p, flags, mode) => {',
    `  if (path.basename(String(p)).startsWith(${JSON.stringify(prefix)}) && flags === ${JSON.stringify(flag)}) {`,
    `    throw Object.assign(new Error(${JSON.stringify(`${code}: open`)}), { code: ${JSON.stringify(code)} });`,
    '  }',
    '  return open(p, flags, mode);',
    '};',
  ];
}

/** The lock files now in the data directory. */
function lockFilesOnDisk(): string[] {
  return fs.readdirSync(dataDir).filter((name) => name.startsWith('audit.lock'));
}

/** Leave a lock file in the data directory, dated as if its writer stopped a minute ago. */
function leaveOldLock(name = 'audit.lock'): string {
  const lockPath = path.join(dataDir, name);
  fs.writeFileSync(lockPath, '');
  const longAgo = new Date(Date.now() - 60_000);
  fs.utimesSync(lockPath, longAgo, longAgo);
  return lockPath;
}

describe('the chained and signed audit line', () => {
  it('carries seq, prevHash and sig after the six event fields, and nothing else', () => {
    createKey();
    logEvent(dataDir, { ...event('t1'), metadata: { k: 'v' } });

    const record = JSON.parse(linesOnDisk()[0]) as Record<string, unknown>;
    expect(Object.keys(record)).toEqual([
      'timestamp', 'plugin', 'action', 'target', 'result', 'metadata', 'seq', 'prevHash', 'sig',
    ]);
    expect(record.seq).toBe(1);
    expect(record.prevHash).toBe('0'.repeat(64));
    expect(Buffer.from(record.sig as string, 'base64')).toHaveLength(64);
  });

  it('links each line to the SHA-256 of the bytes of the line before it', () => {
    logEvents(3);

    const lines = linesOnDisk();
    const records = lines.map((l) => JSON.parse(l) as AuditEvent);
    expect(records.map((r) => r.seq)).toEqual([1, 2, 3]);
    expect(records[1].prevHash).toBe(sha256(lines[0]));
    expect(records[2].prevHash).toBe(sha256(lines[1]));
  });

  it('returns the chain fields it wrote, and readAuditLog still reads the event fields', () => {
    createKey();
    const logged = logEvent(dataDir, event('t1'));

    expect(logged.seq).toBe(1);
    expect(logged.sig).toBeTruthy();
    const [read] = readAuditLog(dataDir);
    expect(read).toMatchObject({ plugin: 'test', action: 'act', target: 't1', result: 'allowed' });
    expect(read.timestamp).toBe(logged.timestamp);
  });

  it('sets the chain fields itself, whatever the caller passes under those names', () => {
    createKey();
    const passed = { ...event('t1'), seq: 99, prevHash: 'ff', sig: 'made-up' };
    logEvent(dataDir, passed);

    const record = JSON.parse(linesOnDisk()[0]) as AuditEvent;
    expect(record.seq).toBe(1);
    expect(record.prevHash).toBe('0'.repeat(64));
    expect(record.sig).not.toBe('made-up');
    expect(verifyAuditLog(dataDir).ok).toBe(true);
  });

  it('removes its lock file after each write, and takes over one left by a stopped writer', () => {
    logEvent(dataDir, event('t1'));
    expect(lockFilesOnDisk()).toEqual([]);

    leaveOldLock('audit.lock.4242.0123456789abcdef');

    logEvent(dataDir, event('t2'));
    expect(linesOnDisk()).toHaveLength(2);
    expect(lockFilesOnDisk()).toEqual([]);
  });
});

describe('verifyAuditLog', () => {
  it('verifies three logged events', () => {
    logEvents(3);

    const result = verifyAuditLog(dataDir);
    expect(result).toEqual({
      ok: true,
      lines: 3,
      signed: 3,
      unsigned: 0,
      beforeChain: 0,
      predecessorMissing: false,
      notes: [],
    });
  });

  it('fails at line 2 when the target of line 2 is edited on disk', () => {
    logEvents(3);
    const lines = linesOnDisk();
    expect(lines[1]).toContain('"target":"t2"');
    lines[1] = lines[1].replace('"target":"t2"', '"target":"somewhere-else"');
    writeLines(lines);

    const result = verifyAuditLog(dataDir);
    expect(result.ok).toBe(false);
    expect(result.failure).toMatchObject({ file: 'audit.jsonl', line: 2, seq: 2 });
    expect(result.failure!.reason).toMatch(/signature/);
  });

  it('fails at line 3 when line 2 is removed from a fresh log', () => {
    logEvents(3);
    const lines = linesOnDisk();
    writeLines([lines[0], lines[2]]);

    const result = verifyAuditLog(dataDir);
    expect(result.ok).toBe(false);
    // The line written third, which now sits second in the file
    expect(result.failure).toMatchObject({ file: 'audit.jsonl', seq: 3, line: 2 });
    expect(result.failure!.reason).toMatch(/prevHash/);
  });

  it('fails at the line that follows a removed line in a longer log, too', () => {
    logEvents(5);
    const lines = linesOnDisk();
    writeLines([lines[0], lines[2], lines[3], lines[4]]);

    expect(verifyAuditLog(dataDir).failure).toMatchObject({ seq: 3, line: 2 });
  });

  it('fails where two lines change places', () => {
    logEvents(3);
    const lines = linesOnDisk();
    writeLines([lines[0], lines[2], lines[1]]);

    expect(verifyAuditLog(dataDir).failure).toMatchObject({ seq: 3, line: 2 });
  });

  it('fails at a line that is not JSON', () => {
    logEvents(2);
    fs.appendFileSync(logPath, 'not json\n');

    expect(verifyAuditLog(dataDir).failure).toMatchObject({ file: 'audit.jsonl', line: 3 });
  });

  it('reports an empty or missing log as verified with no lines', () => {
    expect(verifyAuditLog(dataDir)).toMatchObject({ ok: true, lines: 0 });
    expect(verifyAuditLog(path.join(dataDir, 'nope'))).toMatchObject({ ok: true, lines: 0 });
    expect(fs.existsSync(path.join(dataDir, 'nope'))).toBe(false);
  });

  it('is offered by AIMCore for its own data directory', () => {
    const aim = new AIMCore({ agentName: 'agent', dataDir });
    aim.getIdentity();
    for (let i = 1; i <= 3; i++) aim.logEvent(event(`t${i}`));

    // The identity_created line of the new identity, then the three events
    expect(readAuditLog(dataDir).map((e) => e.action)).toEqual(['identity_created', 'act', 'act', 'act']);
    expect(aim.verifyAuditLog()).toMatchObject({ ok: true, lines: 4, signed: 4 });
  });
});

describe('lines written before the agent has a key', () => {
  it('are chained and unsigned, and the result counts them', () => {
    logEvents(3, false);

    const records = linesOnDisk().map((l) => JSON.parse(l) as AuditEvent);
    expect(records.map((r) => r.seq)).toEqual([1, 2, 3]);
    expect(records.every((r) => r.sig === undefined)).toBe(true);

    const result = verifyAuditLog(dataDir);
    expect(result).toMatchObject({ ok: true, lines: 3, signed: 0, unsigned: 3 });
    expect(result.notes).toHaveLength(1);
    expect(result.notes[0]).toMatch(/^3 chained line\(s\) without sig/);
  });

  it('are followed by signed lines once the key exists', () => {
    logEvents(2, false);
    createIdentity(dataDir, 'agent');
    logEvent(dataDir, event('t3'));
    logEvent(dataDir, event('t4'));

    // The identity_created line that createIdentity appends is the first signed line
    const records = linesOnDisk().map((l) => JSON.parse(l) as AuditEvent);
    expect(records.map((r) => r.action)).toEqual(['act', 'act', 'identity_created', 'act', 'act']);
    expect(records.map((r) => r.seq)).toEqual([1, 2, 3, 4, 5]);
    expect(records.map((r) => r.sig !== undefined)).toEqual([false, false, true, true, true]);
    expect(verifyAuditLog(dataDir)).toMatchObject({ ok: true, lines: 5, signed: 3, unsigned: 2 });
  });

  it('show an edit at the line after the edited one, since only the chain covers them', () => {
    logEvents(3, false);
    const lines = linesOnDisk();
    lines[1] = lines[1].replace('"target":"t2"', '"target":"somewhere-else"');
    writeLines(lines);

    expect(verifyAuditLog(dataDir).failure).toMatchObject({ line: 3, seq: 3 });
  });
});

describe('a line without sig where the agent had a key', () => {
  /** Remove `sig` from a line as written by logEvent. */
  const withoutSig = (line: string): string => line.replace(/,"sig":"[^"]+"\}$/, '}');

  it('fails when the last signed line is edited and its sig deleted', () => {
    logEvents(3);
    const lines = linesOnDisk();
    lines[2] = withoutSig(lines[2].replace('"target":"t3"', '"target":"somewhere-else"'));
    expect(JSON.parse(lines[2])).not.toHaveProperty('sig');
    writeLines(lines);

    const result = verifyAuditLog(dataDir);
    expect(result.ok).toBe(false);
    expect(result.failure).toMatchObject({ file: 'audit.jsonl', line: 3, seq: 3 });
    expect(result.failure!.reason).toMatch(/no sig, but follows a signed line/);
    // The line is not counted as one written before the agent had a key
    expect(result.unsigned).toBe(0);
    expect(result.signed).toBe(2);
    expect(result.notes.join(' ')).not.toMatch(/without sig/);
  });

  it('fails when only the sig of the last line is deleted', () => {
    logEvents(3);
    const lines = linesOnDisk();
    lines[2] = withoutSig(lines[2]);
    writeLines(lines);

    expect(verifyAuditLog(dataDir).failure).toMatchObject({ line: 3, seq: 3 });
  });

  it('fails when a middle line loses its sig and the line after it is linked again', () => {
    logEvents(3);
    const lines = linesOnDisk();
    lines[1] = withoutSig(lines[1].replace('"target":"t2"', '"target":"somewhere-else"'));
    writeLines(lines);

    expect(verifyAuditLog(dataDir).failure).toMatchObject({ line: 2, seq: 2 });
  });

  it('fails when every sig is deleted and the chain is linked again', async () => {
    createKey();
    // The lines are dated after the key, as lines written with a key are
    await new Promise((r) => setTimeout(r, 5));
    for (let i = 1; i <= 3; i++) logEvent(dataDir, event(`t${i}`));

    const relinked: string[] = [];
    for (const line of linesOnDisk()) {
      const record = JSON.parse(withoutSig(line)) as AuditEvent;
      if (relinked.length > 0) record.prevHash = sha256(relinked[relinked.length - 1]);
      relinked.push(JSON.stringify(record));
    }
    writeLines(relinked);

    const result = verifyAuditLog(dataDir);
    expect(result.ok).toBe(false);
    expect(result.failure).toMatchObject({ line: 1, seq: 1 });
    expect(result.failure!.reason).toMatch(/dated after the agent key was created/);
    expect(result.unsigned).toBe(0);
  });

  it('fails a signed line when the directory holds no key to check it with', () => {
    logEvents(2);
    fs.rmSync(path.join(dataDir, 'identity.json'));

    const result = verifyAuditLog(dataDir);
    expect(result.failure).toMatchObject({ line: 1, seq: 1 });
    expect(result.failure!.reason).toMatch(/no agent key/);
  });

  it('fails a line signed by another key', () => {
    logEvents(2);
    createIdentity(dataDir, 'agent'); // replaces the key the lines were signed with

    expect(verifyAuditLog(dataDir).failure).toMatchObject({ line: 1, seq: 1 });
  });
});

describe('lines written before the chain began', () => {
  const oldLine = (target: string): string =>
    JSON.stringify({ timestamp: '2025-01-01T00:00:00.000Z', plugin: 'old', action: 'act', target, result: 'allowed' });

  it('stay readable, are reported as such, and the first chained line links to the last of them', () => {
    writeLines([oldLine('o1'), oldLine('o2')]);
    logEvents(2);

    const lines = linesOnDisk();
    const first = JSON.parse(lines[2]) as AuditEvent;
    expect(first.seq).toBe(1);
    expect(first.prevHash).toBe(sha256(lines[1]));

    expect(readAuditLog(dataDir).map((e) => e.target)).toEqual(['o1', 'o2', 't1', 't2']);
    const result = verifyAuditLog(dataDir);
    expect(result).toMatchObject({ ok: true, lines: 4, beforeChain: 2, signed: 2, unsigned: 0 });
    expect(result.notes).toEqual(['2 line(s) written before the chain began: no seq, prevHash or sig to check']);
  });

  it('verify on their own in a log that has no chained line yet', () => {
    writeLines([oldLine('o1'), oldLine('o2')]);

    expect(verifyAuditLog(dataDir)).toMatchObject({ ok: true, lines: 2, beforeChain: 2, signed: 0 });
  });

  it('fail when one appears after a chained line', () => {
    logEvents(2);
    fs.appendFileSync(logPath, oldLine('o1') + '\n');

    const result = verifyAuditLog(dataDir);
    expect(result.failure).toMatchObject({ file: 'audit.jsonl', line: 3 });
    expect(result.failure!.seq).toBeUndefined();
  });

  it('fail at the first chained line when the last of them is edited', () => {
    writeLines([oldLine('o1'), oldLine('o2')]);
    logEvents(1);
    const lines = linesOnDisk();
    lines[1] = oldLine('edited');
    writeLines(lines);

    expect(verifyAuditLog(dataDir).failure).toMatchObject({ line: 3, seq: 1 });
  });
});

describe('rotated files', () => {
  const rotatedName = 'audit.jsonl.1700000000000.123.0a1b2c3d';

  it('the first line of a new file carries the hash of the last line of the old one', () => {
    logEvents(2);
    const oldLines = linesOnDisk();
    fs.renameSync(logPath, path.join(dataDir, rotatedName));

    logEvent(dataDir, event('t3'));
    logEvent(dataDir, event('t4'));

    const first = JSON.parse(linesOnDisk()[0]) as AuditEvent;
    expect(first.seq).toBe(3);
    expect(first.prevHash).toBe(sha256(oldLines[1]));

    expect(verifyAuditLog(dataDir)).toMatchObject({ ok: true, lines: 4, signed: 4, predecessorMissing: false });
  });

  it('a file whose predecessor is gone verifies from its own first line and says so', () => {
    logEvents(2);
    fs.renameSync(logPath, path.join(dataDir, rotatedName));
    logEvent(dataDir, event('t3'));
    logEvent(dataDir, event('t4'));
    fs.rmSync(path.join(dataDir, rotatedName));

    const result = verifyAuditLog(dataDir);
    expect(result).toMatchObject({ ok: true, lines: 2, signed: 2, predecessorMissing: true });
    expect(result.notes).toEqual(['audit.jsonl: the file before it is gone; checked from its own first line (seq 3)']);
  });

  it('fails at the first line of the new file when the last line of the old one is edited', () => {
    logEvents(2, false);
    const rotatedPath = path.join(dataDir, rotatedName);
    fs.renameSync(logPath, rotatedPath);
    logEvent(dataDir, event('t3'));

    const oldLines = linesOnDisk(rotatedPath);
    oldLines[1] = oldLines[1].replace('"target":"t2"', '"target":"somewhere-else"');
    writeLines(oldLines, rotatedPath);

    const result = verifyAuditLog(dataDir);
    expect(result.failure).toMatchObject({ file: 'audit.jsonl', line: 1, seq: 3 });
    expect(result.failure!.reason).toMatch(/last line of the file before it/);
  });

  it('a log over 50 MB is rotated and the chain continues in the new file', () => {
    createKey();
    logEvent(dataDir, event('t1'));
    // One more line, large enough to take the file past the rotation size
    logEvent(dataDir, { ...event('t2'), metadata: { pad: 'x'.repeat(1000 * 1000) } });
    const big = linesOnDisk()[1];
    const fd = fs.openSync(logPath, 'a');
    try {
      // Blank lines are skipped by every reader, so they add size and no events
      const blank = Buffer.alloc(1024 * 1024, '\n');
      for (let i = 0; i < 50; i++) fs.writeSync(fd, blank);
    } finally {
      fs.closeSync(fd);
    }

    logEvent(dataDir, event('t3'));

    const rotated = fs.readdirSync(dataDir).filter((f) => f.startsWith('audit.jsonl.'));
    expect(rotated).toHaveLength(1);
    const first = JSON.parse(linesOnDisk()[0]) as AuditEvent;
    expect(linesOnDisk()).toHaveLength(1);
    expect(first.seq).toBe(3);
    expect(first.prevHash).toBe(sha256(big));
    expect(verifyAuditLog(dataDir)).toMatchObject({ ok: true, lines: 3, signed: 3, predecessorMissing: false });
  }, 60_000);
});

describe('two writers on one log', () => {
  it('that append in turn leave a log that verifies', () => {
    const one = new AIMCore({ agentName: 'agent', dataDir });
    const two = new AIMCore({ agentName: 'agent', dataDir });
    one.getIdentity();
    for (let i = 1; i <= 6; i++) (i % 2 ? one : two).logEvent(event(`t${i}`));

    // The identity_created line of the new identity, then the six events in turn
    const records = linesOnDisk().map((l) => JSON.parse(l) as AuditEvent);
    expect(records.map((r) => r.seq)).toEqual([1, 2, 3, 4, 5, 6, 7]);
    expect(records.map((r) => r.target).slice(1)).toEqual(['t1', 't2', 't3', 't4', 't5', 't6']);
    expect(verifyAuditLog(dataDir)).toMatchObject({ ok: true, lines: 7, signed: 7 });
  });

  it('in two processes that append at the same time leave a log that verifies', async () => {
    createKey();

    // The writer processes run this package's source, compiled to a scratch directory
    const scratch = compileAuditSource();
    try {
      fs.writeFileSync(
        path.join(scratch, 'writer.js'),
        [
          "const { logEvent } = require('./audit.js');",
          'const [dataDir, name, count] = process.argv.slice(2);',
          'for (let i = 0; i < Number(count); i++) {',
          "  logEvent(dataDir, { plugin: name, action: 'act', target: 't' + i, result: 'allowed' });",
          '}',
        ].join('\n'),
      );

      const PER_WRITER = 40;
      const runWriter = (name: string) =>
        new Promise<void>((resolve, reject) => {
          const child = spawn(process.execPath, [path.join(scratch, 'writer.js'), dataDir, name, String(PER_WRITER)], {
            env: childEnv(),
            stdio: ['ignore', 'ignore', 'pipe'],
          });
          let stderr = '';
          child.stderr.on('data', (chunk: Buffer) => { stderr += chunk.toString(); });
          child.on('error', reject);
          child.on('exit', (code) => (code === 0 ? resolve() : reject(new Error(`writer ${name} exited ${code}: ${stderr}`))));
        });
      await Promise.all([runWriter('one'), runWriter('two')]);
    } finally {
      fs.rmSync(scratch, { recursive: true, force: true });
    }

    const records = linesOnDisk().map((l) => JSON.parse(l) as AuditEvent);
    expect(records.map((r) => r.seq)).toEqual(Array.from({ length: 80 }, (_, i) => i + 1));
    expect(records.filter((r) => r.plugin === 'one')).toHaveLength(40);
    expect(records.filter((r) => r.plugin === 'two')).toHaveLength(40);
    expect(verifyAuditLog(dataDir)).toMatchObject({ ok: true, lines: 80, signed: 80, unsigned: 0 });
  }, 120_000);
});

describe('the audit lock', () => {
  let scratch: string;

  beforeEach(() => {
    scratch = compileAuditSource();
  });

  afterEach(() => {
    fs.rmSync(scratch, { recursive: true, force: true });
  });

  /** Run `lines` as a script beside the compiled source; it is stopped after `timeout` ms. */
  function runScript(name: string, lines: string[], args: string[], timeout = 20_000) {
    return runScriptIn(scratch, name, lines, args, timeout);
  }

  it.skipIf(cannotTakePermissionAway)('verifyAuditLog returns in a read-only directory that holds a lock left by a stopped writer', () => {
    logEvents(2);
    leaveOldLock();
    fs.chmodSync(dataDir, 0o555);
    try {
      const run = runScript(
        'verify.js',
        [
          "const { verifyAuditLog } = require('./audit.js');",
          'process.stdout.write(JSON.stringify(verifyAuditLog(process.argv[2])));',
        ],
        [dataDir],
      );
      expect(run.signal).toBeNull();
      expect(run.status).toBe(0);
      const result = JSON.parse(run.stdout) as { notes: string[] };
      expect(result).toMatchObject({ ok: true, lines: 2, signed: 2 });
      // No lock file can be made there, and the result says the log was read without one
      expect(result.notes).toHaveLength(1);
      expect(result.notes[0]).toMatch(/without the writers' lock \(EACCES\)/);
    } finally {
      fs.chmodSync(dataDir, 0o700);
    }
  }, 60_000);

  it('verifyAuditLog throws when the lock cannot be taken for a reason other than a directory that takes no file', () => {
    logEvents(2);
    const run = runScript(
      'nolock.js',
      [
        ...failOpen('audit.lock', 'wx', 'EMFILE'),
        "const { verifyAuditLog } = require('./audit.js');",
        'process.stdout.write(JSON.stringify(verifyAuditLog(process.argv[2])));',
      ],
      [dataDir],
    );
    expect(run.signal).toBeNull();
    expect(run.status).not.toBe(0);
    expect(run.stdout).toBe('');
    expect(run.stderr).toMatch(/EMFILE/);
  }, 60_000);

  it('logEvent returns when the lock left by a stopped writer cannot be removed', () => {
    logEvents(1);
    leaveOldLock();
    const run = runScript(
      'stuck.js',
      [
        "const fs = require('fs');",
        "const path = require('path');",
        'const unlink = fs.unlinkSync;',
        '// No lock file can be removed in this process',
        'fs.unlinkSync = (p) => {',
        "  if (path.basename(String(p)).startsWith('audit.lock')) {",
        "    throw Object.assign(new Error('EACCES: permission denied, unlink'), { code: 'EACCES' });",
        '  }',
        '  return unlink(p);',
        '};',
        "const { logEvent } = require('./audit.js');",
        "logEvent(process.argv[2], { plugin: 'test', action: 'act', target: 't2', result: 'allowed' });",
      ],
      [dataDir],
    );
    expect(run.signal).toBeNull();
    expect(run.status).toBe(0);
    expect(linesOnDisk()).toHaveLength(2);

    for (const name of lockFilesOnDisk()) fs.unlinkSync(path.join(dataDir, name));
    expect(verifyAuditLog(dataDir)).toMatchObject({ ok: true, lines: 2, signed: 2 });
  }, 60_000);

  it('two writers that find the same lock left by a stopped writer do not hold the lock together', async () => {
    logEvents(1);
    leaveOldLock();
    const signals = fs.mkdtempSync(path.join(os.tmpdir(), 'aim-core-audit-signals-'));

    // Writer b stops after it has judged the old lock stale, just before its
    // next step with a lock file, until writer a is inside the lock. Writer a
    // stays inside the lock for two seconds, or until b is inside it too.
    fs.writeFileSync(
      path.join(scratch, 'racer.js'),
      [
        "const fs = require('fs');",
        "const path = require('path');",
        'const [dataDir, role, signals] = process.argv.slice(2);',
        'const open = fs.openSync;',
        'const unlink = fs.unlinkSync;',
        "const note = (name) => fs.appendFileSync(path.join(signals, 'order'), name + '\\n');",
        "const raise = (name) => fs.writeFileSync(path.join(signals, name), '');",
        'const waitFor = (name, ms) => {',
        '  const end = Date.now() + ms;',
        '  while (!fs.existsSync(path.join(signals, name)) && Date.now() < end) {',
        '    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5);',
        '  }',
        '};',
        'const base = (p) => path.basename(String(p));',
        'let stopped = false;',
        'let inside = false;',
        'const beforeLockStep = () => {',
        "  if (role !== 'b' || stopped) return;",
        '  stopped = true;',
        "  raise('b-ready');",
        "  waitFor('a-in', 15000);",
        '};',
        'fs.unlinkSync = (p) => {',
        "  if (base(p).startsWith('audit.lock')) beforeLockStep();",
        '  return unlink(p);',
        '};',
        'fs.openSync = (p, flags, mode) => {',
        "  if (flags === 'wx' && base(p).startsWith('audit.lock.')) beforeLockStep();",
        "  if (flags === 'a' && base(p) === 'audit.jsonl' && !inside) {",
        '    inside = true;',
        "    note(role + '-in');",
        "    raise(role + '-in');",
        "    if (role === 'a') waitFor('b-in', 2000);",
        '  }',
        '  return open(p, flags, mode);',
        '};',
        "if (role === 'a') waitFor('b-ready', 15000);",
        "require('./audit.js').logEvent(dataDir, { plugin: role, action: 'act', target: 't', result: 'allowed' });",
        "note(role + '-out');",
      ].join('\n'),
    );

    const runRacer = (role: string) =>
      new Promise<void>((resolve, reject) => {
        const child = spawn(process.execPath, [path.join(scratch, 'racer.js'), dataDir, role, signals], {
          env: childEnv(),
          stdio: ['ignore', 'ignore', 'pipe'],
        });
        let stderr = '';
        child.stderr.on('data', (chunk: Buffer) => { stderr += chunk.toString(); });
        const timer = setTimeout(() => child.kill(), 50_000);
        child.on('error', reject);
        child.on('exit', (code) => {
          clearTimeout(timer);
          if (code === 0) resolve();
          else reject(new Error(`writer ${role} exited ${code}: ${stderr}`));
        });
      });

    try {
      await Promise.all([runRacer('a'), runRacer('b')]);
      const order = fs.readFileSync(path.join(signals, 'order'), 'utf-8').split('\n').filter(Boolean);
      expect(order).toEqual(['a-in', 'a-out', 'b-in', 'b-out']);
    } finally {
      fs.rmSync(signals, { recursive: true, force: true });
    }

    expect(linesOnDisk().map((l) => (JSON.parse(l) as AuditEvent).seq)).toEqual([1, 2, 3]);
    expect(lockFilesOnDisk()).toEqual([]);
    expect(verifyAuditLog(dataDir)).toMatchObject({ ok: true, lines: 3, signed: 3 });
  }, 120_000);
});

describe('a log that cannot be read', () => {
  const rotatedName = 'audit.jsonl.1700000000000.123.0a1b2c3d';
  let scratch: string;

  beforeEach(() => {
    scratch = compileAuditSource();
  });

  afterEach(() => {
    fs.rmSync(scratch, { recursive: true, force: true });
  });

  /** Two lines in a rotated file and two in audit.jsonl, in one chain. */
  function logAcrossTwoFiles(): void {
    logEvents(2);
    fs.renameSync(logPath, path.join(dataDir, rotatedName));
    logEvent(dataDir, event('t3'));
    logEvent(dataDir, event('t4'));
  }

  /** Run verifyAuditLog in a process where opening the files named `prefix`* with `flag` fails with `code`. */
  function verifyWhereOpenFails(prefix: string, flag: string, code: string) {
    return runScriptIn(
      scratch,
      'verify-open-fails.js',
      [
        ...failOpen(prefix, flag, code),
        "const { verifyAuditLog } = require('./audit.js');",
        'process.stdout.write(JSON.stringify(verifyAuditLog(process.argv[2])));',
      ],
      [dataDir],
    );
  }

  it.skipIf(cannotTakePermissionAway)('throws for an audit.jsonl that is there and cannot be opened', () => {
    logEvents(2);
    fs.chmodSync(logPath, 0o000);
    try {
      expect(() => verifyAuditLog(dataDir)).toThrow(/audit\.jsonl.*EACCES/);
    } finally {
      fs.chmodSync(logPath, 0o600);
    }
    expect(verifyAuditLog(dataDir)).toMatchObject({ ok: true, lines: 2, signed: 2 });
  });

  it.skipIf(cannotTakePermissionAway)('throws for a rotated file that is there and cannot be opened, and does not call it gone', () => {
    logAcrossTwoFiles();
    const rotatedPath = path.join(dataDir, rotatedName);
    fs.chmodSync(rotatedPath, 0o000);
    try {
      expect(() => verifyAuditLog(dataDir)).toThrow(/audit\.jsonl\.1700000000000\.123\.0a1b2c3d.*EACCES/);
    } finally {
      fs.chmodSync(rotatedPath, 0o600);
    }
    expect(verifyAuditLog(dataDir)).toMatchObject({ ok: true, lines: 4, signed: 4, predecessorMissing: false, notes: [] });
  });

  it('throws when a log file cannot be opened for any reason other than not being there', () => {
    logAcrossTwoFiles();

    for (const code of ['EMFILE', 'EACCES', 'EIO']) {
      const run = verifyWhereOpenFails('audit.jsonl', 'r', code);
      expect(run.signal).toBeNull();
      expect(run.status).not.toBe(0);
      expect(run.stdout).toBe('');
      expect(run.stderr).toContain(code);
    }
  }, 60_000);

  it('passes over a log file that is not there', () => {
    logAcrossTwoFiles();

    // In this process every log file answers "no such file" when opened to be read
    const run = verifyWhereOpenFails('audit.jsonl', 'r', 'ENOENT');
    expect(run.status).toBe(0);
    expect(JSON.parse(run.stdout)).toMatchObject({ ok: true, lines: 0 });

    // audit.jsonl is gone and the rotated file is still there
    fs.rmSync(logPath);
    expect(verifyAuditLog(dataDir)).toMatchObject({ ok: true, lines: 2, signed: 2 });
  }, 60_000);

  it.skipIf(cannotTakePermissionAway)('throws for a directory whose files cannot be listed', () => {
    logAcrossTwoFiles();
    fs.chmodSync(dataDir, 0o300);
    try {
      expect(() => verifyAuditLog(dataDir)).toThrow(/EACCES/);
    } finally {
      fs.chmodSync(dataDir, 0o700);
    }
  });

  it.skipIf(cannotTakePermissionAway)('throws for a directory that cannot be looked at', () => {
    const outer = path.join(dataDir, 'outer');
    const inner = path.join(outer, 'data');
    logEvent(inner, event('t1'));
    fs.chmodSync(outer, 0o000);
    try {
      expect(() => verifyAuditLog(inner)).toThrow(/EACCES/);
    } finally {
      fs.chmodSync(outer, 0o700);
    }
    expect(verifyAuditLog(inner)).toMatchObject({ ok: true, lines: 1, unsigned: 1 });
  });

  describe('and an agent key that cannot be read', () => {
    const identityPath = (): string => path.join(dataDir, 'identity.json');

    /** Two lines without sig, and a key dated before them. */
    function unsignedLinesUnderAKey(): void {
      logEvents(2, false);
      createKey();
      const identity = JSON.parse(fs.readFileSync(identityPath(), 'utf-8')) as { createdAt: string };
      identity.createdAt = '2020-01-01T00:00:00.000Z';
      fs.writeFileSync(identityPath(), JSON.stringify(identity));
    }

    it('fails the lines without sig while the key can be read', () => {
      unsignedLinesUnderAKey();

      const result = verifyAuditLog(dataDir);
      expect(result.failure).toMatchObject({ line: 1, seq: 1 });
      expect(result.failure!.reason).toMatch(/dated after the agent key was created/);
    });

    it.skipIf(cannotTakePermissionAway)('throws for an identity file that is there and cannot be opened', () => {
      unsignedLinesUnderAKey();
      fs.chmodSync(identityPath(), 0o000);
      try {
        expect(() => verifyAuditLog(dataDir)).toThrow(/identity\.json.*EACCES/);
      } finally {
        fs.chmodSync(identityPath(), 0o600);
      }
    });

    it('throws for an identity file that does not hold a key', () => {
      unsignedLinesUnderAKey();

      fs.writeFileSync(identityPath(), '{"agentId":');
      expect(() => verifyAuditLog(dataDir)).toThrow(/identity\.json/);

      fs.writeFileSync(identityPath(), JSON.stringify({ agentId: 'aim_x', createdAt: '2020-01-01T00:00:00.000Z' }));
      expect(() => verifyAuditLog(dataDir)).toThrow(/identity\.json/);
    });

    it('fails a line without sig when the date the key was created cannot be read', () => {
      unsignedLinesUnderAKey();
      const identity = JSON.parse(fs.readFileSync(identityPath(), 'utf-8')) as { createdAt?: string };
      delete identity.createdAt;
      fs.writeFileSync(identityPath(), JSON.stringify(identity));

      const result = verifyAuditLog(dataDir);
      expect(result.ok).toBe(false);
      expect(result.failure).toMatchObject({ line: 1, seq: 1 });
      expect(result.failure!.reason).toMatch(/no sig.*date/);
      expect(result.unsigned).toBe(0);
    });
  });

  it('logEvent throws and adds no line when the last line cannot be read', () => {
    logEvents(2);
    const run = runScriptIn(
      scratch,
      'log-open-fails.js',
      [
        ...failOpen('audit.jsonl', 'r', 'EMFILE'),
        "const { logEvent } = require('./audit.js');",
        "logEvent(process.argv[2], { plugin: 'test', action: 'act', target: 't3', result: 'allowed' });",
      ],
      [dataDir],
    );
    expect(run.signal).toBeNull();
    expect(run.status).not.toBe(0);
    expect(run.stderr).toMatch(/EMFILE/);

    expect(linesOnDisk()).toHaveLength(2);
    expect(lockFilesOnDisk()).toEqual([]);
    expect(verifyAuditLog(dataDir)).toMatchObject({ ok: true, lines: 2, signed: 2 });
  }, 60_000);
});

describe('the reporter', () => {
  it('receives the event without the chain fields', () => {
    const aim = new AIMCore({ agentName: 'agent', dataDir });
    aim.getIdentity();
    const received: AuditEvent[] = [];
    (aim as unknown as { reporter: { enqueue(e: AuditEvent): void } }).reporter = {
      enqueue: (e) => received.push(e),
    };

    const logged = aim.logEvent({ ...event('t1'), metadata: { k: 'v' } });

    expect(logged.sig).toBeTruthy();
    expect(received).toHaveLength(1);
    expect(Object.keys(received[0])).toEqual(['timestamp', 'plugin', 'action', 'target', 'result', 'metadata']);
    expect(received[0].timestamp).toBe(logged.timestamp);
  });
});
