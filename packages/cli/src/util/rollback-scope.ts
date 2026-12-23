/**
 * `opena2a rollback` undoes what the fix changed and nothing else.
 *
 * `scan --fix` (hackmyagent secure --fix) copies every file it might fix into
 * `<dir>/.hackmyagent-backup/<stamp>/` and lists them all in `.manifest.json`,
 * whether or not a fix then touches them. `rollback` copies every listed file
 * back. A file the fix left alone and the user edited afterwards (a version
 * bump in package.json, say) was therefore put back to its copy and the edit
 * was lost, with `Rollback complete` and exit 0.
 *
 * Two steps close that, both in the wrapper, since it is the only bin
 * `opena2a-cli` installs:
 *
 *  1. After a fix run, `scopeBackupToFix` rewrites the manifest of the backup
 *     that run made. A listed file whose bytes and mode equal its backup copy
 *     was not changed by the fix and leaves the list, so rollback never writes
 *     it. Every file that stays gets the SHA-256 of what the fix left on disk,
 *     under the `opena2aPostFix` key (the scanner ignores keys it does not
 *     know).
 *  2. Before rollback runs, `laterEdits` reads that record and names each
 *     listed file whose bytes are neither what the fix left nor what the
 *     backup holds. Rollback would overwrite an edit there, so the router
 *     stops with exit 1 and restores nothing. Copying the named file back
 *     from the backup by hand makes its bytes the backup's, and rollback
 *     then runs.
 *
 * Step 2 only reads. Step 1 writes one file, the manifest, inside a backup
 * directory the scanner created during that same run. What either step reads
 * from a listed file is hashed and compared, and no byte of it is printed,
 * copied or sent anywhere. A read is confined to the tree by resolving the
 * directory that holds the file; a process that can swap a directory of the
 * tree for a link while the command runs can already write the tree, and it
 * gains nothing here but a comparison that comes out wrong.
 *
 * What this does not cover: a backup with no `opena2aPostFix` record (made by
 * `hackmyagent` itself, by `harden-soul`, or by an earlier release) is rolled
 * back as before; a change of mode alone after the fix is not an edit here;
 * and two fix runs in one directory at the same time are not told apart. The
 * scanner limiting its own rollback to the files it changed would cover all
 * of those, and that belongs in the scanner.
 */
import { createHash, randomBytes } from 'node:crypto';
import {
  closeSync, fstatSync, lstatSync, openSync, readFileSync, readdirSync, realpathSync,
  renameSync, rmSync, writeFileSync,
} from 'node:fs';
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';

/** The directory the scanner keeps a tree's backups in. */
const BACKUP_BASE = '.hackmyagent-backup';
const MANIFEST = '.manifest.json';
/** The manifest key holding `{ <listed file>: <sha256 of its bytes after the fix> }`. */
export const POST_FIX_KEY = 'opena2aPostFix';
/** A manifest is a list of paths; one larger than this is not read. */
const MAX_MANIFEST_BYTES = 1024 * 1024;
/**
 * A listed file larger than this is not read, so it is neither scoped nor
 * checked and rollback treats it as before. The files the scanner backs up are
 * configuration and instruction files, far below this.
 */
const MAX_FILE_BYTES = 16 * 1024 * 1024;

interface FileRead {
  bytes: Buffer;
  /** Permission bits only. */
  mode: number;
}

/** A backup the guard found a later edit against. */
export interface RollbackConflict {
  /** The backup directory rollback would have restored from. */
  backupDir: string;
  /** Paths, relative to the rolled-back directory, edited after the fix. */
  files: string[];
}

function sha256(bytes: Buffer): string {
  return createHash('sha256').update(bytes).digest('hex');
}

/** True when `child` is `parent` or lies below it. Both are absolute paths. */
function isWithin(parent: string, child: string): boolean {
  const rel = relative(parent, child);
  return rel === '' || !(rel === '..' || rel.startsWith(`..${sep}`) || isAbsolute(rel));
}

/**
 * The bytes and mode of the regular file at `path`, or undefined.
 *
 * A symbolic link is refused by `lstat`, and the file then opened must be the
 * one `lstat` described (same device and inode), so a link put in its place
 * between the two calls is refused as well. Size is checked on the open file.
 */
function readRegularFile(path: string, maxBytes: number): FileRead | undefined {
  let fd: number | undefined;
  try {
    const seen = lstatSync(path);
    if (!seen.isFile()) return undefined;
    fd = openSync(path, 'r');
    const open = fstatSync(fd);
    if (!open.isFile() || open.dev !== seen.dev || open.ino !== seen.ino || open.size > maxBytes) {
      return undefined;
    }
    return { bytes: readFileSync(fd), mode: open.mode & 0o777 };
  } catch {
    return undefined;
  }
  finally {
    if (fd !== undefined) closeSync(fd);
  }
}

/**
 * Reads the manifest entry `rel` under `root` (a resolved directory), or
 * returns undefined when it cannot be read as a regular file inside `root`.
 *
 * A manifest is data from the tree: an entry may be absolute, climb out with
 * `..`, or pass through a directory that is a link to somewhere else. The
 * entry is resolved, and both the path and the real location of the directory
 * holding it have to lie inside `root`.
 */
function readInside(root: string, rel: string): FileRead | undefined {
  if (rel === '' || isAbsolute(rel)) return undefined;
  const path = resolve(root, rel);
  if (path === root || !isWithin(root, path)) return undefined;
  try {
    if (!isWithin(root, realpathSync(dirname(path)))) return undefined;
  } catch {
    return undefined;
  }
  return readRegularFile(path, MAX_FILE_BYTES);
}

/** The manifest of `backupDir` as a plain object, or undefined when it is not one. */
function readManifest(backupDir: string): Record<string, unknown> | undefined {
  const read = readRegularFile(join(backupDir, MANIFEST), MAX_MANIFEST_BYTES);
  if (!read) return undefined;
  try {
    const parsed: unknown = JSON.parse(read.bytes.toString('utf-8'));
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) return undefined;
    return { ...parsed };
  } catch {
    return undefined;
  }
}

function listedFiles(manifest: Record<string, unknown>): string[] {
  const listed = manifest.existingFiles;
  return Array.isArray(listed) ? listed.filter((f): f is string => typeof f === 'string') : [];
}

/** True when the manifest names a file the fix created, which rollback removes. */
function namesCreatedFiles(manifest: Record<string, unknown>): boolean {
  return Array.isArray(manifest.createdFiles) && manifest.createdFiles.length > 0;
}

/**
 * The backup directories of `targetDir`, newest name first: every real
 * directory under `<targetDir>/.hackmyagent-backup` whose name has no leading
 * dot. That is the set and the order the scanner's rollback chooses from, so
 * the names are not filtered further here; a link is never a member.
 */
export function backupDirs(targetDir: string): string[] {
  try {
    const base = join(realpathSync(targetDir), BACKUP_BASE);
    if (!lstatSync(base).isDirectory()) return [];
    return readdirSync(base)
      .filter((name) => !name.startsWith('.') && lstatSync(join(base, name)).isDirectory())
      .sort()
      .reverse()
      .map((name) => join(base, name));
  } catch {
    return [];
  }
}

/**
 * Limits the backup a fix run just made to the files that run changed, and
 * records what it left in each. `backupDir` is one of `backupDirs(targetDir)`.
 *
 * Any failure leaves the manifest as the scanner wrote it, and rollback then
 * behaves as it did before this record existed. A listed file that cannot be
 * read stays listed without a digest, for the same reason. Where the fix
 * changed no listed file and created none, the list is left whole: a manifest
 * that lists nothing is one the scanner's rollback passes over in favour of an
 * older backup, and every file then carries a digest so a later edit to any of
 * them still stops rollback.
 */
export function scopeBackupToFix(targetDir: string, backupDir: string): void {
  let temporary: string | undefined;
  try {
    const targetReal = realpathSync(targetDir);
    if (!backupDirs(targetReal).includes(backupDir)) return;
    const manifest = readManifest(backupDir);
    if (!manifest || POST_FIX_KEY in manifest) return;

    const listed = listedFiles(manifest);
    const digests = new Map<string, string>();
    const unchanged = new Set<string>();
    for (const rel of listed) {
      const live = readInside(targetReal, rel);
      if (!live) continue;
      digests.set(rel, sha256(live.bytes));
      const copy = readInside(backupDir, rel);
      if (copy && copy.mode === live.mode && copy.bytes.equals(live.bytes)) unchanged.add(rel);
    }
    const changed = listed.filter((rel) => !unchanged.has(rel));
    const kept = changed.length > 0 || namesCreatedFiles(manifest) ? changed : listed;
    const postFix = kept.flatMap((rel): Array<[string, string]> => {
      const digest = digests.get(rel);
      return digest === undefined ? [] : [[rel, digest]];
    });

    // Written beside the manifest under a name no other run picks, then moved
    // over it: the manifest is the old one or the new one, never half of one.
    // `wx` refuses a name that exists, and a rename replaces the entry at the
    // destination itself, so neither write goes through a link.
    temporary = join(backupDir, `${MANIFEST}.${randomBytes(8).toString('hex')}.tmp`);
    writeFileSync(
      temporary,
      JSON.stringify({ ...manifest, existingFiles: kept, [POST_FIX_KEY]: Object.fromEntries(postFix) }, null, 2),
      { flag: 'wx', mode: 0o600 },
    );
    renameSync(temporary, join(backupDir, MANIFEST));
    temporary = undefined;
  } catch {
    // Left as the scanner wrote it.
  } finally {
    if (temporary !== undefined) rmSync(temporary, { force: true });
  }
}

/**
 * The files `rollback` of `targetDir` would overwrite although they were
 * edited after the fix, or undefined when there is none. Reads only.
 *
 * It looks at the newest backup whose manifest can be read and names a file,
 * since the scanner's rollback passes over one it cannot read and one that
 * names nothing. A listed file counts when it has a recorded post-fix digest,
 * is a readable regular file now, and its bytes are neither the recorded ones
 * (the fix's own change, which rollback is there to undo) nor those of the
 * backup copy (restoring it changes nothing). A file that is gone is not an
 * edit that could be lost.
 */
export function laterEdits(targetDir: string): RollbackConflict | undefined {
  let targetReal: string;
  try {
    targetReal = realpathSync(targetDir);
  } catch {
    return undefined;
  }
  for (const backupDir of backupDirs(targetReal)) {
    const manifest = readManifest(backupDir);
    if (!manifest) continue;
    if (listedFiles(manifest).length === 0 && !namesCreatedFiles(manifest)) continue;
    const record = manifest[POST_FIX_KEY];
    if (typeof record !== 'object' || record === null || Array.isArray(record)) return undefined;
    const postFix = new Map<string, unknown>(Object.entries(record));
    const files = listedFiles(manifest).filter((rel) => {
      const expected = postFix.get(rel);
      if (typeof expected !== 'string') return false;
      const live = readInside(targetReal, rel);
      if (!live || sha256(live.bytes) === expected) return false;
      const copy = readInside(backupDir, rel);
      return !(copy && copy.bytes.equals(live.bytes));
    });
    return files.length > 0 ? { backupDir, files } : undefined;
  }
  return undefined;
}

/** A path as one printable line: control characters are shown as `?`. */
function printable(text: string): string {
  return text.replace(/[\u0000-\u001f\u007f-\u009f]/g, '?');
}

/** What the router prints, on standard error, in place of running rollback. */
export function renderRollbackConflict(conflict: RollbackConflict): string {
  const n = conflict.files.length;
  return [
    `Rollback stopped: ${n === 1 ? '1 file it would restore was' : `${n} files it would restore were`} edited after the fix, and restoring would overwrite ${n === 1 ? 'that edit' : 'those edits'}.`,
    ...conflict.files.map((file) => `  edited after the fix  ${printable(file)}`),
    'Nothing was restored.',
    `The copies from before the fix are in ${printable(conflict.backupDir)}`,
    `To undo the fix, copy ${n === 1 ? 'that file' : 'each of those files'} back from there by hand (which discards the later edit), then run rollback again.`,
    '',
  ].join('\n');
}
