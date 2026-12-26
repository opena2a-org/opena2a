/**
 * The project file (`.opena2a.yaml` and its other names) as `opena2a init`
 * applies it. init asks one `ProjectPolicy` which paths to read and which
 * checks to run, so the file is read and interpreted here only.
 */

import * as fs from 'node:fs';
import * as path from 'node:path';
import { ProjectConfigError, readProjectConfig, type ProjectConfigProblem } from '@opena2a/shared';

/** The checks `opena2a init` runs, by the names `scan.checks` takes. */
export const INIT_CHECKS = [
  'credentials',
  'key-files',
  'template-env',
  'gitignore',
  'lock-file',
  'llm-server',
  'mcp-config',
  'ai-config',
  'skill-files',
  'soul-file',
  'advisories',
  'shell-environment',
] as const;

export type InitCheck = (typeof INIT_CHECKS)[number];

/** Whether a scan may read a path. Absent, every path may be read. */
export type PathFilter = (filePath: string) => boolean;

export interface ProjectPolicy {
  /** The name of the file that was read. */
  file: string;
  /** False for a path the file keeps out of the scan; each distinct one is counted. */
  accepts: PathFilter;
  runs(check: InitCheck): boolean;
  /** The checks `scan.checks` leaves out, in INIT_CHECKS order. */
  checksNotRun: InitCheck[];
  /** How many distinct paths `accepts` has refused so far. */
  pathsRemoved(): number;
}

/**
 * The policy of the project file in `dir`, or null when there is none. Throws
 * `ProjectConfigError` when the file cannot be applied as written.
 */
export function loadProjectPolicy(dir: string): ProjectPolicy | null {
  const read = readProjectConfig(dir);
  if (!read) return null;

  const { file, config } = read;
  const problems: ProjectConfigProblem[] = [];
  const parseList = (member: string, entries: string[]): string[][] => entries.map((entry, i) => {
    const reason = pathEntryProblem(entry);
    if (reason) problems.push({ member: `${member}[${i}]`, reason });
    return pathSegments(entry);
  });
  const include = parseList('scan.include', config.scan?.include ?? ['./']);
  const exclude = parseList('scan.exclude', config.scan?.exclude ?? []);

  const listed = config.scan?.checks;
  listed?.forEach((name, i) => {
    if (!(INIT_CHECKS as readonly string[]).includes(name)) {
      problems.push({ member: `scan.checks[${i}]`, reason: `unknown check "${name}"; the checks are ${INIT_CHECKS.join(', ')}` });
    }
  });
  if (problems.length > 0) throw new ProjectConfigError(file, problems);

  const checksNotRun = listed ? INIT_CHECKS.filter(check => !listed.includes(check)) : [];
  const removed = new Set<string>();
  const nameOnDisk = diskNames(dir);

  return {
    file,
    accepts(filePath) {
      const segments = nameOnDisk(path.relative(dir, filePath).split(path.sep));
      const kept = include.some(p => matchesPath(p, segments)) && !exclude.some(p => matchesPath(p, segments));
      if (!kept) removed.add(segments.join('/'));
      return kept;
    },
    runs: check => !checksNotRun.includes(check),
    checksNotRun,
    pathsRemoved: () => removed.size,
  };
}

/** Why a `scan.include` or `scan.exclude` entry cannot be applied, or null. */
function pathEntryProblem(entry: string): string | null {
  if (entry.trim() === '') return 'is empty; write ./ for the whole project';
  if (entry.startsWith('!')) return 'starts with "!", which is not supported; list the path without it';
  if (entry.includes('\\')) return 'holds a backslash; write / between folder names';
  if (path.win32.isAbsolute(entry) || entry.split('/').includes('..')) {
    return 'is not a path inside the project; write it relative to the folder that holds this file';
  }
  return null;
}

function pathSegments(entry: string): string[] {
  return entry.normalize('NFC').split('/').filter(segment => segment !== '' && segment !== '.');
}

/** True when `pattern` names the path or a folder above it. */
function matchesPath(pattern: string[], segments: string[]): boolean {
  return matchesWildcard([...pattern, '**'], segments, '**', (p, segment) =>
    matchesWildcard([...p], [...segment], '*', (c, char) => c === '?' || c === char));
}

/**
 * Match `text` against `pattern`, in which `star` stands for any run of items.
 * Only the latest star is ever revisited, so the time is bounded by the
 * product of the two lengths whatever a repository writes in its file; a
 * regular expression built from the entry would not be.
 */
function matchesWildcard(
  pattern: string[],
  text: string[],
  star: string,
  matches: (patternItem: string, textItem: string) => boolean,
): boolean {
  let p = 0;
  let t = 0;
  let starAt = -1;
  let resumeAt = 0;
  while (t < text.length) {
    if (p < pattern.length && pattern[p] === star) {
      starAt = p++;
      resumeAt = t;
    } else if (p < pattern.length && matches(pattern[p], text[t])) {
      p++;
      t++;
    } else if (starAt >= 0) {
      p = starAt + 1;
      t = ++resumeAt;
    } else {
      return false;
    }
  }
  while (p < pattern.length && pattern[p] === star) p++;
  return p === pattern.length;
}

/**
 * Spell a path the way the disk does. Some checks open a fixed name
 * (`soul.md`), which on a case-insensitive file system also opens `SOUL.md`;
 * an entry naming the file as it is spelled has to match there too.
 */
function diskNames(root: string): (segments: string[]) => string[] {
  const listings = new Map<string, Set<string>>();
  const list = (dir: string): Set<string> => {
    let names = listings.get(dir);
    if (!names) {
      try {
        names = new Set(fs.readdirSync(dir));
      } catch {
        names = new Set();
      }
      listings.set(dir, names);
    }
    return names;
  };
  return segments => {
    let dir = root;
    return segments.map(segment => {
      const names = list(dir);
      const name = names.has(segment)
        ? segment
        : [...names].find(n => n.toLowerCase() === segment.toLowerCase()) ?? segment;
      dir = path.join(dir, name);
      return name.normalize('NFC');
    });
  };
}
