/**
 * The repository's own policy file, as a command applies it.
 *
 * `@opena2a/shared` reads and validates the file (`.opena2a.yaml`,
 * `.opena2a.yml`, `.opena2a.json` or `opena2a.config.json`). This module turns
 * its `scan` section into the two questions a scan asks: is this path left
 * out, and does this check run. A command builds one policy per run and hands
 * it to every scan it starts, so the file is applied in one place.
 *
 * Paths in `scan.include` and `scan.exclude` are relative to the directory
 * that holds the file. An entry names a file or a folder: it covers that path
 * and everything under it. `./` is the directory itself.
 */

import * as fs from 'node:fs';
import * as path from 'node:path';

/** The names the shared reader tries, in its order. */
const PROJECT_FILE_NAMES = ['.opena2a.yaml', '.opena2a.yml', '.opena2a.json', 'opena2a.config.json'];

/** True when a scan must leave `fullPath` out. */
export type PathSkip = (fullPath: string, isDirectory: boolean) => boolean;

export interface ProjectPolicy {
  /** Name of the project file that was read and is applied; null when the
   *  directory has none, and nothing below then removes anything. */
  readonly file: string | null;
  /** The path rule for a scan; undefined when the file removes no path. */
  readonly skip: PathSkip | undefined;
  /** Whether the named check runs. */
  runs(check: string): boolean;
  /** Checks of the command the file leaves out, in the command's order. */
  readonly checksRemoved: string[];
  /** Distinct paths the scans left out because of the file, so far. A folder
   *  that was not entered counts once, whatever it holds. */
  pathsRemoved(): number;
}

export type ProjectPolicyLoad =
  | { ok: true; policy: ProjectPolicy }
  | { ok: false; file: string; member: string; message: string };

/** The policy of a directory with no project file: every path, every check. */
function noPolicy(): ProjectPolicy {
  return { file: null, skip: undefined, runs: () => true, checksRemoved: [], pathsRemoved: () => 0 };
}

/**
 * A `scan.include` / `scan.exclude` entry as a POSIX path relative to the
 * project directory, `''` for the directory itself; null when the entry is
 * absolute or leaves the directory.
 */
function normalizeEntry(entry: string): string | null {
  const posix = entry.trim().replace(/\\/g, '/');
  if (posix === '' || path.posix.isAbsolute(posix) || /^[A-Za-z]:/.test(posix)) return null;
  const normal = path.posix.normalize(posix).replace(/\/+$/, '');
  if (normal === '..' || normal.startsWith('../')) return null;
  return normal === '.' ? '' : normal;
}

/** True when `rel` is `entry` or lies under it. */
function covers(entry: string, rel: string): boolean {
  return entry === '' || rel === entry || rel.startsWith(`${entry}/`);
}

/**
 * Reads the project file of `targetDir` and builds the policy a command
 * applies. `checks` are the names of the checks that command runs; a
 * `scan.checks` entry outside them is an error, never passed over.
 */
export async function loadProjectPolicy(
  targetDir: string,
  checks: readonly string[],
): Promise<ProjectPolicyLoad> {
  // No file of any of the names: no reader is needed, and nothing changes.
  const present = PROJECT_FILE_NAMES.find(name => {
    try {
      return !fs.statSync(path.join(targetDir, name)).isDirectory();
    } catch {
      return false;
    }
  });
  if (!present) return { ok: true, policy: noPolicy() };

  let read: unknown;
  try {
    const shared = await import('@opena2a/shared') as { readProjectConfig?: (dir?: string) => unknown };
    if (typeof shared.readProjectConfig !== 'function') {
      return { ok: false, file: present, member: '', message: 'the installed @opena2a/shared cannot read a project file (it has no readProjectConfig)' };
    }
    read = shared.readProjectConfig(targetDir);
  } catch {
    return { ok: false, file: present, member: '', message: '@opena2a/shared, which reads the project file, could not be loaded' };
  }

  const result = read as
    | { status: 'none' }
    | { status: 'loaded'; file: string; config: { scan?: { include: string[]; exclude: string[]; checks?: string[] } } }
    | { status: 'invalid'; file: string; member: string; message: string };
  if (result.status === 'none') return { ok: true, policy: noPolicy() };
  if (result.status === 'invalid') {
    return { ok: false, file: result.file, member: result.member, message: result.message };
  }

  const file = result.file;
  const scan = result.config.scan;

  const includes: string[] = [];
  const excludes: string[] = [];
  for (const [member, entries, into] of [
    ['scan.include', scan?.include ?? [], includes],
    ['scan.exclude', scan?.exclude ?? [], excludes],
  ] as const) {
    for (let i = 0; i < entries.length; i++) {
      const normal = normalizeEntry(entries[i]);
      if (normal === null) {
        return {
          ok: false,
          file,
          member: `${member}[${i}]`,
          message: 'a path must be relative to the directory that holds the file and stay inside it',
        };
      }
      into.push(normal);
    }
  }

  const selected = scan?.checks;
  if (selected) {
    const unknown = selected.findIndex(name => !checks.includes(name));
    if (unknown !== -1) {
      return {
        ok: false,
        file,
        member: `scan.checks[${unknown}]`,
        message: `"${selected[unknown]}" is not a check of this command; the checks are ${checks.join(', ')}`,
      };
    }
  }
  const checksRemoved = selected ? checks.filter(name => !selected.includes(name)) : [];

  // An include list that names the directory itself limits nothing.
  const limits = scan !== undefined && !includes.includes('');
  const removed = new Set<string>();
  const leftOutByFile = (rel: string, isDirectory: boolean): boolean => {
    if (excludes.some(entry => covers(entry, rel))) return true;
    if (!limits) return false;
    const inside = includes.some(entry => covers(entry, rel));
    // A folder above an included path is entered, to reach that path.
    const leadsThere = isDirectory && includes.some(entry => entry.startsWith(`${rel}/`));
    return !inside && !leadsThere;
  };
  const skip: PathSkip = (fullPath, isDirectory) => {
    const rel = path.relative(targetDir, fullPath).split(path.sep).join('/');
    if (rel === '' || rel === '..' || rel.startsWith('../')) return false;
    if (!leftOutByFile(rel, isDirectory)) return false;
    // Counted as the topmost folder the file leaves out, so a check that asks
    // for one file by name (`.claude/settings.json`) and a walk that stops at
    // its folder (`.claude`) count the same path once.
    const segments = rel.split('/');
    let counted = rel;
    for (let i = 1; i < segments.length; i++) {
      const above = segments.slice(0, i).join('/');
      if (leftOutByFile(above, true)) {
        counted = above;
        break;
      }
    }
    removed.add(counted);
    return true;
  };

  return {
    ok: true,
    policy: {
      file,
      skip: scan === undefined ? undefined : skip,
      runs: name => !checksRemoved.includes(name),
      checksRemoved,
      pathsRemoved: () => removed.size,
    },
  };
}

/**
 * `rel` under `dir`, each part spelled as the directory lists it. A check that
 * looks for a file by a fixed name finds it on a file system that ignores
 * case whatever its case on disk; the path rule is asked with the name the
 * repository has, the one a `scan.exclude` entry is written with.
 */
function pathAsListed(dir: string, rel: string): string {
  let current = dir;
  for (const part of rel.split('/')) {
    let name = part;
    try {
      const listed = fs.readdirSync(current);
      if (!listed.includes(part)) {
        name = listed.find(entry => entry.toLowerCase() === part.toLowerCase()) ?? part;
      }
    } catch {
      // Not a directory that can be listed: the name is kept as asked.
    }
    current = path.join(current, name);
  }
  return current;
}

/**
 * Whether the project file leaves out `rel`, a path a check looks for by name
 * under `dir`. False when there is no path rule. Every check that opens a
 * file by a fixed name asks here before it looks at the file.
 */
export function leftOut(skip: PathSkip | undefined, dir: string, rel: string, isDirectory = false): boolean {
  return skip ? skip(pathAsListed(dir, rel), isDirectory) : false;
}

/** `3 paths`, `1 check`. */
function counted(n: number, noun: string): string {
  return `${n} ${noun}${n === 1 ? '' : 's'}`;
}

/** The one line that says a project file was read and what it removed. */
export function projectPolicyNotice(file: string, pathsRemoved: number, checksRemoved: number): string {
  return `${file} read: ${counted(pathsRemoved, 'path')} and ${counted(checksRemoved, 'check')} left out of this scan`;
}
