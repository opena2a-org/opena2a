import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import * as os from 'node:os';
import { guard, verifyConfigIntegrity, _internals } from '../../src/commands/guard.js';
import { _internals as policyInternals } from '../../src/commands/guard-policy.js';
import { execFileSync } from 'node:child_process';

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

describe('guard', () => {
  let tempDir: string;

  beforeEach(() => {
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-guard-test-'));
  });

  afterEach(() => {
    fs.rmSync(tempDir, { recursive: true, force: true });
  });

  it('sign creates signature store', async () => {
    fs.writeFileSync(path.join(tempDir, 'package.json'), '{"name":"test"}');
    fs.writeFileSync(path.join(tempDir, 'tsconfig.json'), '{"compilerOptions":{}}');

    const { exitCode, output } = await captureStdout(() => guard({
      subcommand: 'sign',
      targetDir: tempDir,
      format: 'json',
    }));

    expect(exitCode).toBe(0);
    const result = JSON.parse(output);
    expect(result.signed).toBe(2);

    // Verify store file exists
    const storePath = path.join(tempDir, '.opena2a/guard/signatures.json');
    expect(fs.existsSync(storePath)).toBe(true);
    const store = JSON.parse(fs.readFileSync(storePath, 'utf-8'));
    expect(store.version).toBe(1);
    expect(store.signatures).toHaveLength(2);
  });

  it('verify detects tampering', async () => {
    fs.writeFileSync(path.join(tempDir, 'package.json'), '{"name":"original"}');

    // Sign
    await guard({ subcommand: 'sign', targetDir: tempDir, format: 'json' });

    // Tamper with the file
    fs.writeFileSync(path.join(tempDir, 'package.json'), '{"name":"tampered"}');

    // Verify
    const { exitCode, output } = await captureStdout(() => guard({
      subcommand: 'verify',
      targetDir: tempDir,
      format: 'json',
    }));

    expect(exitCode).toBe(1);
    const report = JSON.parse(output);
    expect(report.tampered).toBe(1);
    const tamperedFile = report.results.find((r: any) => r.status === 'tampered');
    expect(tamperedFile).toBeDefined();
    expect(tamperedFile.filePath).toBe('package.json');
  });

  it('verify passes for clean files', async () => {
    fs.writeFileSync(path.join(tempDir, 'package.json'), '{"name":"clean"}');

    // Sign
    await guard({ subcommand: 'sign', targetDir: tempDir, format: 'json' });

    // Verify without modification
    const { exitCode, output } = await captureStdout(() => guard({
      subcommand: 'verify',
      targetDir: tempDir,
      format: 'json',
    }));

    expect(exitCode).toBe(0);
    const report = JSON.parse(output);
    expect(report.passed).toBe(1);
    expect(report.tampered).toBe(0);
  });

  it('status shows correct counts', async () => {
    fs.writeFileSync(path.join(tempDir, 'package.json'), '{"name":"test"}');
    fs.writeFileSync(path.join(tempDir, 'tsconfig.json'), '{}');
    fs.writeFileSync(path.join(tempDir, 'Dockerfile'), 'FROM node');

    // Sign only package.json
    await guard({ subcommand: 'sign', targetDir: tempDir, files: ['package.json'], format: 'json' });

    const { exitCode, output } = await captureStdout(() => guard({
      subcommand: 'status',
      targetDir: tempDir,
      format: 'json',
    }));

    expect(exitCode).toBe(0);
    const status = JSON.parse(output);
    expect(status.signed).toBe(1);
    expect(status.unsigned).toBe(2); // tsconfig.json and Dockerfile
    expect(status.tampered).toBe(0);
  });

  it('status counts tampered, missing and unsigned as verify does', async () => {
    fs.writeFileSync(path.join(tempDir, 'package.json'), '{"name":"test"}');
    fs.writeFileSync(path.join(tempDir, 'tsconfig.json'), '{}');
    fs.writeFileSync(path.join(tempDir, 'Dockerfile'), 'FROM node');
    fs.writeFileSync(path.join(tempDir, 'mcp.json'), '{}');
    await guard({ subcommand: 'sign', targetDir: tempDir, files: ['package.json', 'tsconfig.json', 'Dockerfile'], format: 'json' });
    fs.writeFileSync(path.join(tempDir, 'package.json'), '{"name":"changed"}');
    fs.rmSync(path.join(tempDir, 'Dockerfile'));

    const verify = await captureStdout(() => guard({ subcommand: 'verify', targetDir: tempDir, format: 'json' }));
    const status = await captureStdout(() => guard({ subcommand: 'status', targetDir: tempDir, format: 'json' }));
    const v = JSON.parse(verify.output);
    const s = JSON.parse(status.output);

    expect(v.tampered).toBe(1);
    expect(v.missing).toBe(1);
    expect(s.tampered).toBe(v.tampered);
    expect(s.missing).toBe(v.missing);
    expect(s.unsigned).toBe(v.unsigned);
    expect(s.passed).toBe(v.passed);
    expect(s.signed).toBe(v.totalSigned);
    expect(status.exitCode).toBe(1);
    expect(verify.exitCode).toBe(1);

    const text = await captureStdout(() => guard({ subcommand: 'status', targetDir: tempDir, format: 'text' }));
    expect(text.output).toMatch(/Tampered:\s+\S*1/);
    expect(text.output).toMatch(/Missing:\s+\S*1/);
  });

  it('every TAMPERED row in verify has a fix line under it', async () => {
    fs.writeFileSync(path.join(tempDir, 'package.json'), '{"name":"test"}');
    fs.writeFileSync(path.join(tempDir, 'tsconfig.json'), 'not json');
    await guard({ subcommand: 'sign', targetDir: tempDir, format: 'json' });
    fs.writeFileSync(path.join(tempDir, 'package.json'), '{"name":"changed"}');
    fs.writeFileSync(path.join(tempDir, 'tsconfig.json'), 'still not json');

    const { exitCode, output } = await captureStdout(() => guard({ subcommand: 'verify', targetDir: tempDir, format: 'text' }));
    expect(exitCode).toBe(1);
    // eslint-disable-next-line no-control-regex
    const lines = output.replace(/\x1b\[[0-9;]*m/g, '').split('\n');
    const tamperedRows = lines.map((line, i) => ({ line, i })).filter(({ line }) => / TAMPERED /.test(line));
    expect(tamperedRows).toHaveLength(2);
    for (const { i } of tamperedRows) {
      let j = i + 1;
      while (j < lines.length && /^\s+(expected|diff):/.test(lines[j])) j++;
      expect(lines[j]).toMatch(/^\s+fix: .*opena2a guard resign/);
    }
  });

  it('sign with custom --files only signs specified files', async () => {
    fs.writeFileSync(path.join(tempDir, 'package.json'), '{}');
    fs.writeFileSync(path.join(tempDir, 'tsconfig.json'), '{}');

    const { exitCode, output } = await captureStdout(() => guard({
      subcommand: 'sign',
      targetDir: tempDir,
      files: ['tsconfig.json'],
      format: 'json',
    }));

    expect(exitCode).toBe(0);
    const result = JSON.parse(output);
    expect(result.signed).toBe(1);
    expect(result.files).toContain('tsconfig.json');
    expect(result.files).not.toContain('package.json');
  });

  it('sign --files updates only the named entries and keeps the others (#499)', async () => {
    fs.writeFileSync(path.join(tempDir, 'package.json'), '{"name":"original"}');
    fs.writeFileSync(path.join(tempDir, 'tsconfig.json'), '{}');
    await captureStdout(() => guard({ subcommand: 'sign', targetDir: tempDir, format: 'json' }));

    fs.writeFileSync(path.join(tempDir, 'package.json'), '{"name":"tampered"}');
    fs.writeFileSync(path.join(tempDir, 'tsconfig.json'), '{"compilerOptions":{}}');
    const signed = await captureStdout(() => guard({
      subcommand: 'sign', targetDir: tempDir, files: ['tsconfig.json'], format: 'json', ci: true,
    }));
    expect(signed.exitCode).toBe(0);
    expect(JSON.parse(signed.output).files).toEqual(['tsconfig.json']);

    const store = JSON.parse(fs.readFileSync(path.join(tempDir, '.opena2a/guard/signatures.json'), 'utf-8'));
    expect(store.signatures.map((s: { filePath: string }) => s.filePath).sort()).toEqual(['package.json', 'tsconfig.json']);

    const { exitCode, output } = await captureStdout(() => guard({ subcommand: 'verify', targetDir: tempDir, format: 'json' }));
    expect(exitCode).toBe(1);
    const report = JSON.parse(output);
    expect(report.results.find((r: { filePath: string }) => r.filePath === 'package.json').status).toBe('tampered');
    expect(report.results.find((r: { filePath: string }) => r.filePath === 'tsconfig.json').status).toBe('pass');
  });

  it('reports unsigned config files', async () => {
    fs.writeFileSync(path.join(tempDir, 'package.json'), '{}');
    // Create an empty store (no signatures)
    const storeDir = path.join(tempDir, '.opena2a/guard');
    fs.mkdirSync(storeDir, { recursive: true });
    fs.writeFileSync(path.join(storeDir, 'signatures.json'), JSON.stringify({
      version: 1, signatures: [], updatedAt: new Date().toISOString(),
    }));

    const { output } = await captureStdout(() => guard({
      subcommand: 'verify',
      targetDir: tempDir,
      format: 'json',
    }));

    const report = JSON.parse(output);
    expect(report.unsigned).toBeGreaterThan(0);
  });

  it('returns 1 when no store exists for verify', async () => {
    const { exitCode } = await captureStdout(() => guard({
      subcommand: 'verify',
      targetDir: tempDir,
      format: 'json',
    }));

    expect(exitCode).toBe(1);
  });

  // #378: hash pins live in the files they cover. Where there is no config
  // file for `guard sign` to store, `verify --skills` answered "No signature
  // store found. Run: opena2a guard sign", sign had nothing to store, and the
  // pin was never checked.
  it('verify --skills checks the hash pin where there is no config file to store (#378)', async () => {
    fs.writeFileSync(path.join(tempDir, 'SKILL.md'), '# Demo skill\n');
    await captureStdout(() => guard({ subcommand: 'sign', targetDir: tempDir, skills: true, format: 'json' }));
    expect(fs.existsSync(path.join(tempDir, '.opena2a', 'guard', 'signatures.json'))).toBe(false);

    const intact = await captureStdout(() => guard({ subcommand: 'verify', targetDir: tempDir, skills: true, format: 'json' }));
    expect(intact.output).not.toContain('No signature store found');
    expect(JSON.parse(intact.output).skills).toEqual([expect.objectContaining({ filePath: 'SKILL.md', status: 'pass' })]);
    expect(intact.exitCode).toBe(0);

    const text = await captureStdout(() => guard({ subcommand: 'verify', targetDir: tempDir, skills: true }));
    expect(text.output).toContain('checked the hash pins only');
    expect(text.output).toContain('Skill Hash Pins');
    expect(text.exitCode).toBe(0);

    const raw = fs.readFileSync(path.join(tempDir, 'SKILL.md'), 'utf-8');
    fs.writeFileSync(path.join(tempDir, 'SKILL.md'), raw.replace('# Demo skill', '# Edited skill'));
    const changed = await captureStdout(() => guard({ subcommand: 'verify', targetDir: tempDir, skills: true, format: 'json' }));
    expect(JSON.parse(changed.output).skills).toEqual([expect.objectContaining({ filePath: 'SKILL.md', status: 'changed' })]);
    expect(changed.exitCode).toBe(1);
  });

  it('verify --skills still needs the store where config files exist (#378)', async () => {
    fs.writeFileSync(path.join(tempDir, 'SKILL.md'), '# Demo skill\n');
    fs.writeFileSync(path.join(tempDir, 'package.json'), '{}');
    await captureStdout(() => guard({ subcommand: 'sign', targetDir: tempDir, skills: true, format: 'json' }));
    // Deleting the store must not turn the verify green.
    fs.rmSync(path.join(tempDir, '.opena2a', 'guard', 'signatures.json'));

    const { exitCode, output } = await captureStdout(() => guard({ subcommand: 'verify', targetDir: tempDir, skills: true, format: 'json' }));
    expect(JSON.parse(output).error).toContain('No signature store found');
    expect(exitCode).toBe(1);
  });

  // A pin written beside a store names it. With none of the default files here,
  // verify used to check the pins alone after the store was deleted and exit 0
  // without reading the files the store covered.
  describe('a hash pin that names the signature store', () => {
    const storePath = () => path.join(tempDir, '.opena2a', 'guard', 'signatures.json');
    const block = (name: string) => fs.readFileSync(path.join(tempDir, name), 'utf-8').match(/<!-- opena2a-guard\n[\s\S]*?-->/)![0];

    async function signWithStore(flags: { skills?: boolean; heartbeats?: boolean }) {
      fs.writeFileSync(path.join(tempDir, 'agent.config'), 'mode=strict\n');
      if (flags.skills) fs.writeFileSync(path.join(tempDir, 'SKILL.md'), '# Demo skill\n');
      if (flags.heartbeats) fs.writeFileSync(path.join(tempDir, 'HEARTBEAT.md'), '# Demo heartbeat\n');
      return captureStdout(() => guard({ subcommand: 'sign', targetDir: tempDir, files: ['agent.config'], ...flags, format: 'json' }));
    }

    it('sign writes a store: line when the run wrote the store', async () => {
      const signed = await signWithStore({ skills: true, heartbeats: true });
      expect(signed.exitCode).toBe(0);
      expect(fs.existsSync(storePath())).toBe(true);
      expect(JSON.parse(signed.output).pinStore).toBe('.opena2a/guard/signatures.json');
      expect(block('SKILL.md')).toContain('\nstore: .opena2a/guard/signatures.json\n');
      expect(block('HEARTBEAT.md')).toContain('\nstore: .opena2a/guard/signatures.json\n');
    });

    it('sign writes a store: line when an earlier run left a store', async () => {
      await signWithStore({});
      fs.writeFileSync(path.join(tempDir, 'SKILL.md'), '# Demo skill\n');
      const pinned = await captureStdout(() => guard({ subcommand: 'sign', targetDir: tempDir, skills: true, format: 'json' }));
      expect(JSON.parse(pinned.output).signed).toBe(0);
      expect(block('SKILL.md')).toContain('\nstore: .opena2a/guard/signatures.json\n');
    });

    it('sign writes no store: line where there is no store, and says nothing of one', async () => {
      fs.writeFileSync(path.join(tempDir, 'SKILL.md'), '# Demo skill\n');
      const pinned = await captureStdout(() => guard({ subcommand: 'sign', targetDir: tempDir, skills: true, format: 'json' }));
      expect(fs.existsSync(storePath())).toBe(false);
      expect(block('SKILL.md')).not.toContain('store:');
      expect(JSON.parse(pinned.output)).not.toHaveProperty('pinStore');
    });

    it('verify passes while the named store is present', async () => {
      await signWithStore({ skills: true });
      const { exitCode, output } = await captureStdout(() => guard({ subcommand: 'verify', targetDir: tempDir, skills: true, format: 'json' }));
      expect(exitCode).toBe(0);
      expect(JSON.parse(output).skills).toEqual([expect.objectContaining({ filePath: 'SKILL.md', status: 'pass', store: '.opena2a/guard/signatures.json' })]);
    });

    it('verify --skills exits 1 once the named store is deleted, and says how to recover', async () => {
      await signWithStore({ skills: true });
      fs.rmSync(storePath());

      const json = await captureStdout(() => guard({ subcommand: 'verify', targetDir: tempDir, skills: true, format: 'json' }));
      expect(json.exitCode).toBe(1);
      const body = JSON.parse(json.output);
      expect(body.error).toContain('No signature store found');
      expect(body.error).toContain('SKILL.md');
      expect(body.error).toContain('.opena2a/guard/signatures.json');
      expect(body.error).toContain('opena2a guard sign --files <files> to recreate it');
      expect(body.error).toContain('opena2a guard sign --skills to re-pin without one');
      expect(body.store).toBe('.opena2a/guard/signatures.json');
      expect(body.pins).toEqual(['SKILL.md']);
      expect(body).not.toHaveProperty('skills');

      const text = await captureStdout(() => guard({ subcommand: 'verify', targetDir: tempDir, skills: true }));
      expect(text.exitCode).toBe(1);
      expect(text.output).toContain('No signature store found: the hash pin in SKILL.md names .opena2a/guard/signatures.json, which is absent');
      expect(text.output).not.toContain('checked the hash pins only');
      expect(text.output).not.toContain('PASS');
    });

    it('verify --heartbeats names --heartbeats as the way to re-pin, and --enforce exits 3', async () => {
      await signWithStore({ skills: true, heartbeats: true });
      fs.rmSync(storePath());

      const one = await captureStdout(() => guard({ subcommand: 'verify', targetDir: tempDir, heartbeats: true, format: 'json' }));
      expect(one.exitCode).toBe(1);
      expect(JSON.parse(one.output).error).toContain('opena2a guard sign --heartbeats to re-pin without one');
      expect(JSON.parse(one.output).pins).toEqual(['HEARTBEAT.md']);

      const both = await captureStdout(() => guard({ subcommand: 'verify', targetDir: tempDir, skills: true, heartbeats: true, enforce: true, format: 'json' }));
      expect(both.exitCode).toBe(3);
      expect(JSON.parse(both.output).error).toContain('the hash pins in SKILL.md, HEARTBEAT.md name .opena2a/guard/signatures.json');
      expect(JSON.parse(both.output).error).toContain('opena2a guard sign --skills --heartbeats to re-pin without one');
    });

    it('each command the error names turns the verify green again', async () => {
      await signWithStore({ skills: true });
      fs.rmSync(storePath());

      // Recreate the store over the file it covered: the pin is left as it is.
      await captureStdout(() => guard({ subcommand: 'sign', targetDir: tempDir, files: ['agent.config'], format: 'json' }));
      expect(block('SKILL.md')).toContain('store:');
      expect((await captureStdout(() => guard({ subcommand: 'verify', targetDir: tempDir, skills: true, format: 'json' }))).exitCode).toBe(0);

      // Or re-pin with no store here: the new pin names none.
      fs.rmSync(storePath());
      await captureStdout(() => guard({ subcommand: 'sign', targetDir: tempDir, skills: true, format: 'json' }));
      expect(block('SKILL.md')).not.toContain('store:');
      const repinned = await captureStdout(() => guard({ subcommand: 'verify', targetDir: tempDir, skills: true, format: 'json' }));
      expect(repinned.exitCode).toBe(0);
      expect(JSON.parse(repinned.output).skills).toEqual([expect.objectContaining({ filePath: 'SKILL.md', status: 'pass' })]);
    });

    it('a pin that was changed as well still reports the absent store first', async () => {
      await signWithStore({ skills: true });
      fs.rmSync(storePath());
      const raw = fs.readFileSync(path.join(tempDir, 'SKILL.md'), 'utf-8');
      fs.writeFileSync(path.join(tempDir, 'SKILL.md'), raw.replace('# Demo skill', '# Edited skill'));

      const { exitCode, output } = await captureStdout(() => guard({ subcommand: 'verify', targetDir: tempDir, skills: true, format: 'json' }));
      expect(exitCode).toBe(1);
      expect(JSON.parse(output).error).toContain('No signature store found');
    });

    // The limit, stated in the help and the changelog: the line is plain text in
    // the file, outside what the pin's hash covers. Removing it by hand along
    // with the store is not detected. If this ever fails, the wording can change.
    it('is not tamper resistance: with the store: line removed by hand the pin is checked alone', async () => {
      await signWithStore({ skills: true });
      fs.rmSync(storePath());
      const raw = fs.readFileSync(path.join(tempDir, 'SKILL.md'), 'utf-8');
      fs.writeFileSync(path.join(tempDir, 'SKILL.md'), raw.replace(/^store: .*\n/m, ''));

      const { exitCode, output } = await captureStdout(() => guard({ subcommand: 'verify', targetDir: tempDir, skills: true, format: 'json' }));
      expect(exitCode).toBe(0);
      expect(JSON.parse(output).skills).toEqual([expect.objectContaining({ filePath: 'SKILL.md', status: 'pass' })]);
    });
  });

  it('verify --skills with no store and no pinned file exits 1: nothing was checked (#378)', async () => {
    const { exitCode, output } = await captureStdout(() => guard({ subcommand: 'verify', targetDir: tempDir, skills: true, heartbeats: true, format: 'json' }));
    expect(JSON.parse(output).error).toBe('Nothing to verify: no signature store and no SKILL.md or HEARTBEAT.md here; nothing was verified.');
    expect(exitCode).toBe(1);
  });

  it('handles missing signed files', async () => {
    fs.writeFileSync(path.join(tempDir, 'package.json'), '{}');
    await guard({ subcommand: 'sign', targetDir: tempDir, format: 'json' });

    // Delete the signed file
    fs.unlinkSync(path.join(tempDir, 'package.json'));

    const { exitCode, output } = await captureStdout(() => guard({
      subcommand: 'verify',
      targetDir: tempDir,
      format: 'json',
    }));

    const report = JSON.parse(output);
    expect(report.missing).toBe(1);
  });

  // --- Enforce mode ---

  it('enforce mode returns exit code 3 on tampering', async () => {
    fs.writeFileSync(path.join(tempDir, 'package.json'), '{"name":"original"}');
    await guard({ subcommand: 'sign', targetDir: tempDir, format: 'json' });
    fs.writeFileSync(path.join(tempDir, 'package.json'), '{"name":"tampered"}');

    const { exitCode } = await captureStdout(() => guard({
      subcommand: 'verify',
      targetDir: tempDir,
      format: 'json',
      enforce: true,
    }));

    expect(exitCode).toBe(3);
  });

  it('enforce mode returns 0 when clean', async () => {
    fs.writeFileSync(path.join(tempDir, 'package.json'), '{"name":"clean"}');
    await guard({ subcommand: 'sign', targetDir: tempDir, format: 'json' });

    const { exitCode } = await captureStdout(() => guard({
      subcommand: 'verify',
      targetDir: tempDir,
      format: 'json',
      enforce: true,
    }));

    expect(exitCode).toBe(0);
  });

  it('enforce mode returns 3 on missing files', async () => {
    fs.writeFileSync(path.join(tempDir, 'package.json'), '{}');
    await guard({ subcommand: 'sign', targetDir: tempDir, format: 'json' });
    fs.unlinkSync(path.join(tempDir, 'package.json'));

    const { exitCode } = await captureStdout(() => guard({
      subcommand: 'verify',
      targetDir: tempDir,
      format: 'json',
      enforce: true,
    }));

    expect(exitCode).toBe(3);
  });

  // --- Diff subcommand ---

  it('diff shows changes for tampered files', async () => {
    fs.writeFileSync(path.join(tempDir, 'package.json'), '{"name":"before"}');
    await guard({ subcommand: 'sign', targetDir: tempDir, format: 'json' });
    fs.writeFileSync(path.join(tempDir, 'package.json'), '{"name":"after","extra":true}');

    const { exitCode, output } = await captureStdout(() => guard({
      subcommand: 'diff',
      targetDir: tempDir,
      format: 'json',
    }));

    expect(exitCode).toBe(1);
    const result = JSON.parse(output);
    expect(result.hasChanges).toBe(true);
    const changed = result.files.find((f: any) => f.status === 'changed');
    expect(changed).toBeDefined();
    expect(changed.filePath).toBe('package.json');
    expect(changed.diff).toBeDefined();
    expect(changed.diff.type).toBe('json');
  });

  it('diff returns 0 when no changes', async () => {
    fs.writeFileSync(path.join(tempDir, 'package.json'), '{"name":"stable"}');
    await guard({ subcommand: 'sign', targetDir: tempDir, format: 'json' });

    const { exitCode, output } = await captureStdout(() => guard({
      subcommand: 'diff',
      targetDir: tempDir,
      format: 'json',
    }));

    expect(exitCode).toBe(0);
    const result = JSON.parse(output);
    expect(result.hasChanges).toBe(false);
    expect(result.files[0].status).toBe('unchanged');
  });

  it('diff reports missing files', async () => {
    fs.writeFileSync(path.join(tempDir, 'package.json'), '{}');
    await guard({ subcommand: 'sign', targetDir: tempDir, format: 'json' });
    fs.unlinkSync(path.join(tempDir, 'package.json'));

    const { exitCode, output } = await captureStdout(() => guard({
      subcommand: 'diff',
      targetDir: tempDir,
      format: 'json',
    }));

    expect(exitCode).toBe(1);
    const result = JSON.parse(output);
    expect(result.files[0].status).toBe('missing');
  });

  it('diff filters by --files', async () => {
    fs.writeFileSync(path.join(tempDir, 'package.json'), '{}');
    fs.writeFileSync(path.join(tempDir, 'tsconfig.json'), '{}');
    await guard({ subcommand: 'sign', targetDir: tempDir, format: 'json' });
    fs.writeFileSync(path.join(tempDir, 'package.json'), '{"changed":true}');
    fs.writeFileSync(path.join(tempDir, 'tsconfig.json'), '{"changed":true}');

    const { output } = await captureStdout(() => guard({
      subcommand: 'diff',
      targetDir: tempDir,
      files: ['package.json'],
      format: 'json',
    }));

    const result = JSON.parse(output);
    expect(result.files).toHaveLength(1);
    expect(result.files[0].filePath).toBe('package.json');
  });

  it('diff returns 1 when no store exists', async () => {
    const { exitCode } = await captureStdout(() => guard({
      subcommand: 'diff',
      targetDir: tempDir,
      format: 'json',
    }));

    expect(exitCode).toBe(1);
  });

  // --- Verify includes diff context ---

  it('verify includes diff info for tampered files', async () => {
    fs.writeFileSync(path.join(tempDir, 'package.json'), '{"name":"original"}');
    await guard({ subcommand: 'sign', targetDir: tempDir, format: 'json' });
    fs.writeFileSync(path.join(tempDir, 'package.json'), '{"name":"modified","new":1}');

    const { output } = await captureStdout(() => guard({
      subcommand: 'verify',
      targetDir: tempDir,
      format: 'json',
    }));

    const report = JSON.parse(output);
    const tampered = report.results.find((r: any) => r.status === 'tampered');
    expect(tampered.diff).toBeDefined();
    expect(tampered.diff.type).toBe('json');
    expect(typeof tampered.diff.sizeChange).toBe('number');
  });

  // --- verifyConfigIntegrity ---

  it('verifyConfigIntegrity returns unsigned when no store', () => {
    const result = verifyConfigIntegrity(tempDir);
    expect(result.signatureStatus).toBe('unsigned');
    expect(result.filesMonitored).toBe(0);
    expect(result.tamperedFiles).toEqual([]);
  });

  it('verifyConfigIntegrity returns valid when clean', async () => {
    fs.writeFileSync(path.join(tempDir, 'package.json'), '{}');
    await guard({ subcommand: 'sign', targetDir: tempDir, format: 'json' });

    const result = verifyConfigIntegrity(tempDir);
    expect(result.signatureStatus).toBe('valid');
    expect(result.filesMonitored).toBe(1);
    expect(result.tamperedFiles).toEqual([]);
  });

  it('verifyConfigIntegrity detects tampering', async () => {
    fs.writeFileSync(path.join(tempDir, 'package.json'), '{}');
    await guard({ subcommand: 'sign', targetDir: tempDir, format: 'json' });
    fs.writeFileSync(path.join(tempDir, 'package.json'), '{"hacked":true}');

    const result = verifyConfigIntegrity(tempDir);
    expect(result.signatureStatus).toBe('tampered');
    expect(result.tamperedFiles).toContain('package.json');
  });

  it('verifyConfigIntegrity detects missing files as tampered', async () => {
    fs.writeFileSync(path.join(tempDir, 'package.json'), '{}');
    await guard({ subcommand: 'sign', targetDir: tempDir, format: 'json' });
    fs.unlinkSync(path.join(tempDir, 'package.json'));

    const result = verifyConfigIntegrity(tempDir);
    expect(result.signatureStatus).toBe('tampered');
    expect(result.tamperedFiles).toContain('package.json');
  });

  // --- Text output ---

  it('sign outputs text format correctly', async () => {
    fs.writeFileSync(path.join(tempDir, 'package.json'), '{}');

    const { exitCode, output } = await captureStdout(() => guard({
      subcommand: 'sign',
      targetDir: tempDir,
      format: 'text',
    }));

    expect(exitCode).toBe(0);
    expect(output).toContain('Signed 1 config file');
    expect(output).toContain('package.json');
  });

  it('verify text format includes QUARANTINE label in enforce mode', async () => {
    fs.writeFileSync(path.join(tempDir, 'package.json'), '{}');
    await guard({ subcommand: 'sign', targetDir: tempDir, format: 'json' });
    fs.writeFileSync(path.join(tempDir, 'package.json'), '{"tampered":true}');

    const { output } = await captureStdout(() => guard({
      subcommand: 'verify',
      targetDir: tempDir,
      format: 'text',
      enforce: true,
    }));

    expect(output).toContain('QUARANTINE');
  });

  it('status text format shows header', async () => {
    fs.writeFileSync(path.join(tempDir, 'package.json'), '{}');
    await guard({ subcommand: 'sign', targetDir: tempDir, format: 'json' });

    const { output } = await captureStdout(() => guard({
      subcommand: 'status',
      targetDir: tempDir,
      format: 'text',
    }));

    expect(output).toContain('ConfigGuard Status');
    expect(output).toContain('Signed');
  });

  // --- Internal helpers ---

  it('resolveFiles returns only existing files', () => {
    fs.writeFileSync(path.join(tempDir, 'package.json'), '{}');
    const files = _internals.resolveFiles(tempDir);
    expect(files).toContain('package.json');
    expect(files).not.toContain('tsconfig.json');
  });

  it('resolveFiles with custom list filters non-existent', () => {
    fs.writeFileSync(path.join(tempDir, 'package.json'), '{}');
    const files = _internals.resolveFiles(tempDir, ['package.json', 'missing.json']);
    expect(files).toEqual(['package.json']);
  });

  it('loadStore returns null when no store', () => {
    expect(_internals.loadStore(tempDir)).toBeNull();
  });

  it('loadStore returns parsed store', async () => {
    fs.writeFileSync(path.join(tempDir, 'package.json'), '{}');
    await guard({ subcommand: 'sign', targetDir: tempDir, format: 'json' });

    const store = _internals.loadStore(tempDir);
    expect(store).not.toBeNull();
    expect(store!.version).toBe(1);
    expect(store!.signatures).toHaveLength(1);
  });

  it('diffJsonKeys detects additions, removals, and modifications', () => {
    const original = { a: 1, b: 2, c: 3 };
    const current = { a: 1, b: 99, d: 4 };
    const diff = _internals.diffJsonKeys(original, current);
    expect(diff.added).toEqual(['d']);
    expect(diff.removed).toEqual(['c']);
    expect(diff.modified).toEqual(['b']);
  });

  it('flattenKeys handles nested objects', () => {
    const keys = _internals.flattenKeys({ a: { b: 1, c: { d: 2 } }, e: 3 });
    expect(keys).toContain('a.b');
    expect(keys).toContain('a.c.d');
    expect(keys).toContain('e');
  });

  it('flattenKeys handles null/primitives', () => {
    expect(_internals.flattenKeys(null)).toEqual(['(root)']);
    expect(_internals.flattenKeys(42)).toEqual(['(root)']);
  });

  // --- Error handling ---

  it('returns 1 for non-existent directory', async () => {
    const { exitCode } = await captureStdout(() => guard({
      subcommand: 'sign',
      targetDir: path.join(tempDir, 'nonexistent'),
      format: 'json',
    }));

    expect(exitCode).toBe(1);
  });

  it('returns 1 for unknown subcommand', async () => {
    const stderrChunks: string[] = [];
    const origStderr = process.stderr.write;
    process.stderr.write = ((chunk: any) => { stderrChunks.push(String(chunk)); return true; }) as any;

    const exitCode = await guard({
      subcommand: 'invalid' as any,
      targetDir: tempDir,
      format: 'json',
    });

    process.stderr.write = origStderr;
    expect(exitCode).toBe(1);
    expect(stderrChunks.join('')).toContain('Unknown guard subcommand: invalid');
  });

  it('sign with no config files returns 0', async () => {
    // tempDir has no recognized config files
    const { exitCode, output } = await captureStdout(() => guard({
      subcommand: 'sign',
      targetDir: tempDir,
      format: 'json',
    }));

    expect(exitCode).toBe(0);
    const result = JSON.parse(output);
    expect(result.signed).toBe(0);
  });

  it('signature store includes correct metadata', async () => {
    fs.writeFileSync(path.join(tempDir, 'package.json'), '{"name":"test"}');
    await guard({ subcommand: 'sign', targetDir: tempDir, format: 'json' });

    const store = _internals.loadStore(tempDir)!;
    const sig = store.signatures[0];
    expect(sig.filePath).toBe('package.json');
    expect(sig.hash).toMatch(/^sha256:[a-f0-9]{64}$/);
    expect(sig.signedBy).toMatch(/^opena2a-cli\/\d+\.\d+\.\d+/);
    expect(sig.fileSize).toBeGreaterThan(0);
    expect(new Date(sig.signedAt).getTime()).not.toBeNaN();
  });
});

// The committed store's only trust root is the repository, so the default signing set excludes
// what git ignores here; explicit --files still wins, tracked files are never dropped, and
// outside a repository the predicate is inert. Hermetic: git's global and system config are
// disabled so a developer's own excludes cannot flip these.
describe('guard sign and git-ignored defaults', () => {
  let repoDir: string;
  const savedEnv: Record<string, string | undefined> = {};

  const git = (...args: string[]) =>
    execFileSync('git', ['-C', repoDir, '-c', 'user.email=test@example.com', '-c', 'user.name=Test', ...args], { stdio: 'pipe' });

  beforeEach(() => {
    repoDir = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-guard-git-'));
    for (const key of ['GIT_CONFIG_GLOBAL', 'GIT_CONFIG_SYSTEM']) {
      savedEnv[key] = process.env[key];
      process.env[key] = '/dev/null';
    }
    // git's default global ignore file ($XDG_CONFIG_HOME/git/ignore) applies even with the
    // config files disabled; point it into the fixture so a developer machine cannot leak rules.
    savedEnv.XDG_CONFIG_HOME = process.env.XDG_CONFIG_HOME;
    process.env.XDG_CONFIG_HOME = path.join(repoDir, '.xdg-empty');
    git('init', '-q');
    fs.mkdirSync(path.join(repoDir, '.claude'), { recursive: true });
    fs.writeFileSync(path.join(repoDir, '.claude/settings.json'), '{"model":"x"}');
    fs.writeFileSync(path.join(repoDir, 'package.json'), '{"name":"test"}');
  });

  afterEach(() => {
    fs.rmSync(repoDir, { recursive: true, force: true });
    for (const [key, value] of Object.entries(savedEnv)) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  });

  it('skips an ignored default and names it with its rule', async () => {
    fs.writeFileSync(path.join(repoDir, '.gitignore'), '.claude/\n');
    const { exitCode, output } = await captureStdout(() => guard({ subcommand: 'sign', targetDir: repoDir, format: 'json' }));
    expect(exitCode).toBe(0);
    const result = JSON.parse(output);
    expect(result.files).toEqual(['package.json']);
    expect(result.skipped).toEqual([
      { filePath: '.claude/settings.json', reason: 'gitIgnored', rule: expect.stringContaining('.gitignore:1:.claude/') },
    ]);
  });

  it('a negation pattern means not ignored: the file stays in the signing set', async () => {
    fs.writeFileSync(path.join(repoDir, '.gitignore'), '*.json\n!package.json\n.claude/\n');
    const { output } = await captureStdout(() => guard({ subcommand: 'sign', targetDir: repoDir, format: 'json' }));
    const result = JSON.parse(output);
    expect(result.files).toContain('package.json');
    expect(result.skipped.map((f: { filePath: string }) => f.filePath)).toEqual(['.claude/settings.json']);
  });

  it('a git failure inside a repository skips nothing and says so on stderr', async () => {
    fs.writeFileSync(path.join(repoDir, '.gitignore'), '.claude/\n');
    // An empty .git directory is a repository marker git itself refuses to operate in.
    fs.rmSync(path.join(repoDir, '.git'), { recursive: true, force: true });
    fs.mkdirSync(path.join(repoDir, '.git'));
    const stderrLines: string[] = [];
    const realWrite = process.stderr.write.bind(process.stderr);
    process.stderr.write = ((chunk: string | Uint8Array) => { stderrLines.push(String(chunk)); return true; }) as typeof process.stderr.write;
    try {
      const { output } = await captureStdout(() => guard({ subcommand: 'sign', targetDir: repoDir, format: 'json' }));
      const result = JSON.parse(output);
      expect(result.files).toEqual(expect.arrayContaining(['.claude/settings.json', 'package.json']));
      expect(result.skipped).toEqual([]);
      expect(stderrLines.join('')).toContain('git ignore rules could not be consulted');
    } finally {
      process.stderr.write = realWrite;
    }
  });

  it('verify does not advise overwriting a store it refused to read', async () => {
    fs.mkdirSync(path.join(repoDir, '.opena2a/guard'), { recursive: true });
    fs.writeFileSync(path.join(repoDir, '.opena2a/guard/signatures.json'), JSON.stringify({ version: 2, signatures: [] }));
    const { exitCode, output } = await captureStdout(() => guard({ subcommand: 'verify', targetDir: repoDir }));
    expect(exitCode).toBe(1);
    expect(output).toContain('exists but could not be read');
    expect(output).not.toContain('Run: opena2a guard sign');
  });

  it('never drops a tracked file, whatever the ignore patterns say', async () => {
    git('add', '.claude/settings.json', 'package.json');
    git('commit', '-q', '-m', 'add configs');
    fs.writeFileSync(path.join(repoDir, '.gitignore'), '.claude/\n');
    const { output } = await captureStdout(() => guard({ subcommand: 'sign', targetDir: repoDir, format: 'json' }));
    const result = JSON.parse(output);
    expect(result.files).toContain('.claude/settings.json');
    expect(result.skipped).toEqual([]);
  });

  it('outside a repository the predicate is inert and skipped is present but empty', async () => {
    const bareDir = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-guard-nogit-'));
    try {
      fs.mkdirSync(path.join(bareDir, '.claude'), { recursive: true });
      fs.writeFileSync(path.join(bareDir, '.claude/settings.json'), '{}');
      fs.writeFileSync(path.join(bareDir, 'package.json'), '{"name":"t"}');
      const { output } = await captureStdout(() => guard({ subcommand: 'sign', targetDir: bareDir, format: 'json' }));
      const result = JSON.parse(output);
      expect(result.files).toEqual(expect.arrayContaining(['.claude/settings.json', 'package.json']));
      expect(result.skipped).toEqual([]);
    } finally {
      fs.rmSync(bareDir, { recursive: true, force: true });
    }
  });

  it('an explicit --files path is signed even when ignored, with a printed note', async () => {
    fs.writeFileSync(path.join(repoDir, '.gitignore'), '.claude/\n');
    const { exitCode, output } = await captureStdout(() => guard({ subcommand: 'sign', targetDir: repoDir, files: ['.claude/settings.json'] }));
    expect(exitCode).toBe(0);
    expect(output).toContain('Note: .claude/settings.json is git-ignored here');
    const store = _internals.loadStore(repoDir);
    expect(store?.signatures.map(s => s.filePath)).toEqual(['.claude/settings.json']);
  });

  it('a generated policy never requires a path the default set skips', async () => {
    fs.writeFileSync(path.join(repoDir, '.gitignore'), '.claude/\n');
    const policy = policyInternals.generateDefaultPolicy(repoDir);
    expect(policy.requiredFiles).toEqual(['package.json']);
  });

  it('verify reports no unsigned row for an ignored file absent from the store', async () => {
    fs.writeFileSync(path.join(repoDir, '.gitignore'), '.claude/\n');
    await captureStdout(() => guard({ subcommand: 'sign', targetDir: repoDir, format: 'json' }));
    const { exitCode, output } = await captureStdout(() => guard({ subcommand: 'verify', targetDir: repoDir, format: 'json' }));
    expect(exitCode).toBe(0);
    const report = JSON.parse(output);
    expect(report.results.map((r: { filePath: string }) => r.filePath)).toEqual(['package.json']);
  });

  it('refuses a store written by a newer CLI instead of misreading it', async () => {
    fs.mkdirSync(path.join(repoDir, '.opena2a/guard'), { recursive: true });
    fs.writeFileSync(path.join(repoDir, '.opena2a/guard/signatures.json'), JSON.stringify({ version: 2, signatures: [] }));
    expect(_internals.loadStore(repoDir)).toBeNull();
  });

  it('a legacy store listing an absent excluded path is repaired by guard sign', async () => {
    fs.writeFileSync(path.join(repoDir, '.gitignore'), '.claude/\n');
    fs.rmSync(path.join(repoDir, '.claude'), { recursive: true, force: true });
    fs.mkdirSync(path.join(repoDir, '.opena2a/guard'), { recursive: true });
    fs.writeFileSync(path.join(repoDir, '.opena2a/guard/signatures.json'), JSON.stringify({
      version: 1,
      signatures: [{ filePath: '.claude/settings.json', hash: 'sha256:0000', signedAt: new Date().toISOString(), signedBy: 'x', fileSize: 2 }],
      updatedAt: new Date().toISOString(),
    }));
    const failing = await captureStdout(() => guard({ subcommand: 'verify', targetDir: repoDir }));
    expect(failing.exitCode).toBe(1);
    expect(failing.output).toContain('fix: restore the file, or run `opena2a guard sign`');
    await captureStdout(() => guard({ subcommand: 'sign', targetDir: repoDir, format: 'json' }));
    const repaired = await captureStdout(() => guard({ subcommand: 'verify', targetDir: repoDir, format: 'json' }));
    expect(repaired.exitCode).toBe(0);
    expect(JSON.parse(repaired.output).missing).toBe(0);
  });
});
