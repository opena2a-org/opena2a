/**
 * `opena2a rollback` undoes the fix and leaves a later edit alone.
 *
 * The fixture is the smallest tree the fault showed in: `scan --fix` adds
 * lines to .gitignore and changes nothing in package.json, the version in
 * package.json is then raised from 1.0.0 to 1.0.1, and `rollback .` runs.
 * Rollback used to put package.json back to 1.0.0 and exit 0.
 *
 * The first block runs the built `dist/index.js` with the bundled scanner, so
 * it is repeated against whichever scanner version the package pins. The
 * second block calls the module on backups written by hand, for the shapes a
 * scanned tree can give a manifest.
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { spawnSync } from 'node:child_process';
import {
  chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync,
  symlinkSync, writeFileSync,
} from 'node:fs';
import { createHash } from 'node:crypto';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

import {
  POST_FIX_KEY, backupDirs, laterEdits, renderRollbackConflict, scopeBackupToFix,
} from '../src/util/rollback-scope.js';

const CLI_PATH = resolve(__dirname, '../dist/index.js');
const STRIP_ANSI = /\x1b\[[0-9;]*m/g;
const FIX_ARGS = ['--fix', '--static-only', '--no-registry', '--no-contribute', '--format', 'json'];
const GITIGNORE = 'node_modules\n';
const V1_0_0 = '{\n  "name": "fixture",\n  "version": "1.0.0"\n}\n';
const V1_0_1 = V1_0_0.replace('1.0.0', '1.0.1');

let root: string;
let project: string;
let env: NodeJS.ProcessEnv;

function runCli(args: string[], cwd: string = project) {
  const res = spawnSync(process.execPath, [CLI_PATH, ...args], { cwd, encoding: 'utf8', timeout: 90_000, env });
  return { status: res.status, out: `${res.stdout ?? ''}\n${res.stderr ?? ''}`.replace(STRIP_ANSI, '') };
}

function read(rel: string): string {
  return readFileSync(join(project, rel), 'utf-8');
}

function manifestOf(backupDir: string): { existingFiles: string[]; [key: string]: unknown } {
  return JSON.parse(readFileSync(join(backupDir, '.manifest.json'), 'utf-8'));
}

function digest(text: string): string {
  return createHash('sha256').update(text).digest('hex');
}

beforeEach(() => {
  // Resolved, so a path the CLI prints equals one built here (macOS: /var -> /private/var).
  root = realpathSync(mkdtempSync(join(tmpdir(), 'opena2a-rollback-scope-')));
  project = join(root, 'project');
  const home = join(root, 'home');
  mkdirSync(project);
  mkdirSync(home);
  writeFileSync(join(project, 'package.json'), V1_0_0);
  writeFileSync(join(project, '.gitignore'), GITIGNORE);
  env = {
    PATH: process.env.PATH,
    HOME: home,
    XDG_CONFIG_HOME: join(home, '.config'),
    OPENA2A_TELEMETRY: 'off',
    ARP_TELEMETRY_DISABLED: '1',
  };
});

afterEach(() => {
  rmSync(root, { recursive: true, force: true });
});

describe('rollback after scan --fix, with the bundled scanner', () => {
  /** Runs the fix and returns the one backup it made, after checking the fix changed .gitignore only. */
  function fix(args: string[], cwd: string = project): string {
    runCli(args, cwd);
    expect(read('.gitignore')).not.toBe(GITIGNORE);
    expect(read('package.json')).toBe(V1_0_0);
    const backups = backupDirs(project);
    expect(backups).toHaveLength(1);
    return backups[0];
  }

  it('keeps package.json at 1.0.1 and still undoes the fix in .gitignore', () => {
    const backup = fix(['scan', ...FIX_ARGS]);
    // The backup still holds its copy of package.json; the list no longer names it.
    expect(readFileSync(join(backup, 'package.json'), 'utf-8')).toBe(V1_0_0);
    const manifest = manifestOf(backup);
    expect(manifest.existingFiles).toEqual(['.gitignore']);
    expect(manifest[POST_FIX_KEY]).toEqual({ '.gitignore': digest(read('.gitignore')) });

    writeFileSync(join(project, 'package.json'), V1_0_1);
    const undo = runCli(['rollback', '.']);

    expect(undo.out).toMatch(/Rollback complete/);
    expect(undo.out).toMatch(/restored\s+\.gitignore/);
    expect(undo.out).not.toMatch(/restored\s+package\.json/);
    expect(undo.status).toBe(0);
    expect(read('package.json')).toBe(V1_0_1);
    expect(read('.gitignore')).toBe(GITIGNORE);
    expect(existsSync(backup)).toBe(false);
  });

  it('does the same for a directory named on both command lines, from another directory', () => {
    fix(['scan', project, ...FIX_ARGS], root);
    // Nothing was written for the directory the command ran in.
    expect(existsSync(join(root, '.hackmyagent-backup'))).toBe(false);

    writeFileSync(join(project, 'package.json'), V1_0_1);
    const undo = runCli(['rollback', project], root);

    expect(undo.status).toBe(0);
    expect(read('package.json')).toBe(V1_0_1);
    expect(read('.gitignore')).toBe(GITIGNORE);
  });

  it('stops with exit 1 and restores nothing where the fixed file itself was edited again', () => {
    const backup = fix(['scan', ...FIX_ARGS]);
    const edited = `${read('.gitignore')}dist\n`;
    writeFileSync(join(project, '.gitignore'), edited);
    writeFileSync(join(project, 'package.json'), V1_0_1);

    const stopped = runCli(['rollback', '.']);

    expect(stopped.status).toBe(1);
    expect(stopped.out).toMatch(/Rollback stopped: 1 file it would restore was edited after the fix/);
    expect(stopped.out).toMatch(/edited after the fix\s+\.gitignore/);
    expect(stopped.out).toContain('Nothing was restored.');
    expect(stopped.out).toContain(backup);
    expect(stopped.out).not.toMatch(/Rollback complete/);
    expect(read('.gitignore')).toBe(edited);
    expect(read('package.json')).toBe(V1_0_1);
    expect(existsSync(backup)).toBe(true);

    // The way out the message gives: copy the file back by hand, run rollback again.
    writeFileSync(join(project, '.gitignore'), readFileSync(join(backup, '.gitignore')));
    const undo = runCli(['rollback', '.']);
    expect(undo.status).toBe(0);
    expect(read('.gitignore')).toBe(GITIGNORE);
    expect(read('package.json')).toBe(V1_0_1);
    expect(existsSync(backup)).toBe(false);
  });

  it('restores the fixed file, as before, where nothing was edited after the fix', () => {
    fix(['scan', ...FIX_ARGS]);
    const undo = runCli(['rollback']);
    expect(undo.status).toBe(0);
    expect(undo.out).toMatch(/Rollback complete/);
    expect(read('.gitignore')).toBe(GITIGNORE);
    expect(read('package.json')).toBe(V1_0_0);
  });

  it('rollback --help still prints the help where a later edit would stop a rollback', () => {
    fix(['scan', ...FIX_ARGS]);
    writeFileSync(join(project, '.gitignore'), 'edited\n');
    const help = runCli(['rollback', '--help']);
    expect(help.status).toBe(0);
    expect(help.out).toMatch(/Usage: opena2a rollback/);
    expect(help.out).not.toMatch(/Rollback stopped/);
  });
});

describe('the scope of a backup written by hand', () => {
  const FIXED = 'node_modules\n.env\n';

  /** A backup of .gitignore and package.json as the scanner lays one out, taken before a fix. */
  function backup(name: string, extra: Record<string, unknown> = {}): string {
    const dir = join(project, '.hackmyagent-backup', name);
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, '.gitignore'), GITIGNORE);
    writeFileSync(join(dir, 'package.json'), V1_0_0);
    writeFileSync(join(dir, '.manifest.json'), JSON.stringify({
      version: 2, existingFiles: ['.gitignore', 'package.json'], absentAtBackup: ['SOUL.md'], createdFiles: [], ...extra,
    }));
    return dir;
  }

  it('drops the file the fix left alone, records the fixed one, and keeps every other key', () => {
    const dir = backup('2026-01-01-000000000-000-aaaaaaaa');
    writeFileSync(join(project, '.gitignore'), FIXED);

    scopeBackupToFix(project, dir);

    expect(manifestOf(dir)).toEqual({
      version: 2,
      existingFiles: ['.gitignore'],
      absentAtBackup: ['SOUL.md'],
      createdFiles: [],
      [POST_FIX_KEY]: { '.gitignore': digest(FIXED) },
    });
    // Nothing but the manifest and the two copies is left in the backup.
    expect(readdirSync(dir).sort()).toEqual(['.gitignore', '.manifest.json', 'package.json']);
    expect(laterEdits(project)).toBeUndefined();
  });

  it('counts a change of mode alone as a change the fix made', () => {
    const dir = backup('2026-01-01-000000000-000-aaaaaaaa');
    chmodSync(join(dir, 'package.json'), 0o644);
    chmodSync(join(project, 'package.json'), 0o600);
    scopeBackupToFix(project, dir);
    expect(manifestOf(dir).existingFiles).toEqual(['package.json']);
  });

  it('leaves the list whole where the fix changed nothing, and a later edit then stops rollback', () => {
    const dir = backup('2026-01-01-000000000-000-aaaaaaaa');
    scopeBackupToFix(project, dir);
    expect(manifestOf(dir).existingFiles).toEqual(['.gitignore', 'package.json']);
    expect(laterEdits(project)).toBeUndefined();

    writeFileSync(join(project, 'package.json'), V1_0_1);
    expect(laterEdits(project)).toEqual({ backupDir: dir, files: ['package.json'] });
  });

  it('lists only created files where the fix created one and changed none', () => {
    const dir = backup('2026-01-01-000000000-000-aaaaaaaa', {
      createdFiles: [{ path: 'SOUL.md', sha256: digest('made up\n') }],
    });
    scopeBackupToFix(project, dir);
    expect(manifestOf(dir).existingFiles).toEqual([]);
    expect(manifestOf(dir).createdFiles).toEqual([{ path: 'SOUL.md', sha256: digest('made up\n') }]);
  });

  it('does not scope a backup twice: the first record stands', () => {
    const dir = backup('2026-01-01-000000000-000-aaaaaaaa');
    writeFileSync(join(project, '.gitignore'), FIXED);
    scopeBackupToFix(project, dir);
    const first = readFileSync(join(dir, '.manifest.json'), 'utf-8');

    writeFileSync(join(project, '.gitignore'), `${FIXED}dist\n`);
    scopeBackupToFix(project, dir);

    expect(readFileSync(join(dir, '.manifest.json'), 'utf-8')).toBe(first);
    expect(laterEdits(project)).toEqual({ backupDir: dir, files: ['.gitignore'] });
  });

  it('checks the newest backup only, and a backup with no record stops nothing', () => {
    const older = backup('2026-01-01-000000000-000-aaaaaaaa');
    writeFileSync(join(project, '.gitignore'), FIXED);
    scopeBackupToFix(project, older);
    writeFileSync(join(project, '.gitignore'), `${FIXED}dist\n`);
    expect(laterEdits(project)).toEqual({ backupDir: older, files: ['.gitignore'] });

    const newer = backup('2026-01-02-000000000-000-bbbbbbbb');
    expect(laterEdits(project)).toBeUndefined();

    // A newer backup that names no file is one the scanner's rollback passes
    // over, so the one behind it is the one checked.
    writeFileSync(join(newer, '.manifest.json'), JSON.stringify({ version: 2, existingFiles: [], createdFiles: [] }));
    expect(laterEdits(project)).toEqual({ backupDir: older, files: ['.gitignore'] });
  });

  it('reads no file outside the tree for an entry that is absolute, climbs out or passes through a link', () => {
    const outside = join(root, 'outside');
    mkdirSync(outside);
    writeFileSync(join(outside, 'secret.txt'), 'made-up value\n');
    symlinkSync(outside, join(project, 'linked'));
    symlinkSync(join(outside, 'secret.txt'), join(project, 'leaf-link.txt'));
    const entries = [join(outside, 'secret.txt'), '../outside/secret.txt', 'linked/secret.txt', 'leaf-link.txt', '', '.'];
    const dir = backup('2026-01-01-000000000-000-aaaaaaaa', {
      existingFiles: ['.gitignore', ...entries, 7, null],
    });
    writeFileSync(join(project, '.gitignore'), FIXED);

    scopeBackupToFix(project, dir);

    // An entry that cannot be read inside the tree stays listed, for the
    // scanner to refuse as it always has, and gets no digest.
    const manifest = manifestOf(dir);
    expect(manifest.existingFiles).toEqual(['.gitignore', ...entries]);
    expect(manifest[POST_FIX_KEY]).toEqual({ '.gitignore': digest(FIXED) });

    // A record that names such an entry with a digest it cannot match is not
    // read either: only .gitignore, inside the tree, can be a later edit.
    const forged = Object.fromEntries(['.gitignore', ...entries].map((entry) => [entry, digest('no such bytes')]));
    writeFileSync(join(dir, '.manifest.json'), JSON.stringify({ ...manifest, [POST_FIX_KEY]: forged }));
    expect(laterEdits(project)).toEqual({ backupDir: dir, files: ['.gitignore'] });
  });

  it('takes no backup from a link: not the backup folder, a backup in it, or its manifest', () => {
    const elsewhere = join(root, 'elsewhere');
    const real = join(elsewhere, '2026-01-01-000000000-000-aaaaaaaa');
    mkdirSync(real, { recursive: true });
    writeFileSync(join(real, '.gitignore'), GITIGNORE);
    const manifest = JSON.stringify({ version: 2, existingFiles: ['.gitignore'], createdFiles: [] });
    writeFileSync(join(real, '.manifest.json'), manifest);
    writeFileSync(join(project, '.gitignore'), FIXED);

    // The backup folder is a link out of the tree.
    symlinkSync(elsewhere, join(project, '.hackmyagent-backup'));
    expect(backupDirs(project)).toEqual([]);
    scopeBackupToFix(project, join(project, '.hackmyagent-backup', '2026-01-01-000000000-000-aaaaaaaa'));
    expect(readFileSync(join(real, '.manifest.json'), 'utf-8')).toBe(manifest);
    rmSync(join(project, '.hackmyagent-backup'));

    // One backup in it is a link, and a dot name is not a backup.
    mkdirSync(join(project, '.hackmyagent-backup', '.hidden'), { recursive: true });
    symlinkSync(real, join(project, '.hackmyagent-backup', '2026-01-02-000000000-000-bbbbbbbb'));
    expect(backupDirs(project)).toEqual([]);
    scopeBackupToFix(project, join(project, '.hackmyagent-backup', '2026-01-02-000000000-000-bbbbbbbb'));
    expect(readFileSync(join(real, '.manifest.json'), 'utf-8')).toBe(manifest);

    // The manifest of a real backup is a link: it is not read, and not replaced.
    const dir = join(project, '.hackmyagent-backup', '2026-01-03-000000000-000-cccccccc');
    mkdirSync(dir);
    symlinkSync(join(real, '.manifest.json'), join(dir, '.manifest.json'));
    scopeBackupToFix(project, dir);
    expect(readFileSync(join(real, '.manifest.json'), 'utf-8')).toBe(manifest);
    expect(readdirSync(dir)).toEqual(['.manifest.json']);
    expect(laterEdits(project)).toBeUndefined();
  });

  it('leaves a manifest that is not a JSON object as it is', () => {
    for (const body of ['null', '[]', '"text"', '{not json']) {
      const dir = backup('2026-01-01-000000000-000-aaaaaaaa');
      writeFileSync(join(dir, '.manifest.json'), body);
      scopeBackupToFix(project, dir);
      expect(readFileSync(join(dir, '.manifest.json'), 'utf-8')).toBe(body);
      expect(readdirSync(dir).sort()).toEqual(['.gitignore', '.manifest.json', 'package.json']);
      expect(laterEdits(project)).toBeUndefined();
    }
  });

  it('prints a file name on one line, with control characters replaced', () => {
    const text = renderRollbackConflict({ backupDir: '/made/up/backup', files: ['a\nb\u001b[2J.txt', 'c.txt'] });
    expect(text).toContain('Rollback stopped: 2 files it would restore were edited after the fix, and restoring would overwrite those edits.');
    expect(text).toContain('  edited after the fix  a?b?[2J.txt\n');
    expect(text).toContain('Nothing was restored.');
    expect(text).toContain('/made/up/backup');
  });
});
