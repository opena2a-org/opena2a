import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import * as fs from 'fs';
import * as path from 'path';
import * as os from 'os';
import * as crypto from 'crypto';
import { spawn } from 'child_process';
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

/** Log `count` events t1..tN, after creating the agent key unless `signed` is false. */
function logEvents(count: number, signed = true): void {
  if (signed) createIdentity(dataDir, 'agent');
  for (let i = 1; i <= count; i++) logEvent(dataDir, event(`t${i}`));
}

describe('the chained and signed audit line', () => {
  it('carries seq, prevHash and sig after the six event fields, and nothing else', () => {
    createIdentity(dataDir, 'agent');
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
    createIdentity(dataDir, 'agent');
    const logged = logEvent(dataDir, event('t1'));

    expect(logged.seq).toBe(1);
    expect(logged.sig).toBeTruthy();
    const [read] = readAuditLog(dataDir);
    expect(read).toMatchObject({ plugin: 'test', action: 'act', target: 't1', result: 'allowed' });
    expect(read.timestamp).toBe(logged.timestamp);
  });

  it('sets the chain fields itself, whatever the caller passes under those names', () => {
    createIdentity(dataDir, 'agent');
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
    expect(fs.existsSync(path.join(dataDir, 'audit.lock'))).toBe(false);

    const lockPath = path.join(dataDir, 'audit.lock');
    fs.writeFileSync(lockPath, '');
    const longAgo = new Date(Date.now() - 60_000);
    fs.utimesSync(lockPath, longAgo, longAgo);

    logEvent(dataDir, event('t2'));
    expect(linesOnDisk()).toHaveLength(2);
    expect(fs.existsSync(lockPath)).toBe(false);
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

    expect(aim.verifyAuditLog()).toMatchObject({ ok: true, lines: 3, signed: 3 });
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

    expect(verifyAuditLog(dataDir)).toMatchObject({ ok: true, lines: 4, signed: 2, unsigned: 2 });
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
    createIdentity(dataDir, 'agent');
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
    createIdentity(dataDir, 'agent');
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

    expect(linesOnDisk().map((l) => (JSON.parse(l) as AuditEvent).seq)).toEqual([1, 2, 3, 4, 5, 6]);
    expect(verifyAuditLog(dataDir)).toMatchObject({ ok: true, lines: 6, signed: 6 });
  });

  it('in two processes that append at the same time leave a log that verifies', async () => {
    createIdentity(dataDir, 'agent');

    // The writer processes run this package's source, compiled to a scratch directory
    const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'aim-core-audit-writer-'));
    try {
      for (const name of ['audit', 'crypto', 'identity']) {
        const source = fs.readFileSync(path.join(__dirname, `${name}.ts`), 'utf-8');
        const js = ts.transpileModule(source, {
          compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2020, esModuleInterop: true },
        }).outputText;
        fs.writeFileSync(path.join(scratch, `${name}.js`), js);
      }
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
      // The compiled copy finds tweetnacl where this package does
      const modulesDir = path.dirname(path.dirname(require.resolve('tweetnacl/package.json')));

      const PER_WRITER = 40;
      const runWriter = (name: string) =>
        new Promise<void>((resolve, reject) => {
          const child = spawn(process.execPath, [path.join(scratch, 'writer.js'), dataDir, name, String(PER_WRITER)], {
            env: { ...process.env, NODE_PATH: modulesDir },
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
