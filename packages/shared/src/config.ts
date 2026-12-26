import { z } from 'zod';
import * as yaml from 'js-yaml';
import { lstatSync, readFileSync, statSync } from 'node:fs';
import { resolve, dirname } from 'node:path';

export const projectConfigSchema = z.object({
  version: z.literal(1),
  project: z.object({
    name: z.string().optional(),
    type: z.enum(['mcp-server', 'agent', 'api', 'library', 'unknown']).default('unknown'),
  }).optional(),
  scan: z.object({
    include: z.array(z.string()).default(['./']),
    exclude: z.array(z.string()).default(['node_modules', '.git', 'dist', 'build']),
    checks: z.array(z.string()).optional(),
  }).optional(),
  protect: z.object({
    backend: z.enum(['local', 'keychain', '1password']).default('local'),
    autoFix: z.boolean().default(false),
  }).optional(),
  registry: z.object({
    url: z.string().default(''),
    contribute: z.boolean().default(false),
  }).optional(),
});

export type ProjectConfig = z.infer<typeof projectConfigSchema>;

// Tried in this order; the first file that parses and validates wins.
const CONFIG_FILENAMES = ['.opena2a.yaml', '.opena2a.yml', '.opena2a.json', 'opena2a.config.json'];

function parseConfigText(filename: string, raw: string): unknown {
  // CORE_SCHEMA builds only strings, numbers, booleans, nulls, lists and
  // mappings: a date-like scalar stays a string, and a tag that would build
  // anything else (`!!js/function`, `!!binary`) fails the parse, so nothing
  // in the file runs. An alias is the anchored value itself, not a copy, so
  // a small file stays small in memory.
  return filename.endsWith('.json')
    ? JSON.parse(raw)
    : yaml.load(raw, { schema: yaml.CORE_SCHEMA });
}

/** One thing wrong with a project file. */
export interface ProjectConfigProblem {
  /** The member at fault (`scan.exclude`, `scan.checks[0]`); null when the
   *  file as a whole is, because it cannot be read or does not parse. */
  member: string | null;
  reason: string;
}

/** A project file that exists and cannot be used. */
export class ProjectConfigError extends Error {
  constructor(readonly file: string, readonly problems: ProjectConfigProblem[]) {
    super(`${file}: ${problems.map(p => (p.member === null ? p.reason : `${p.member}: ${p.reason}`)).join('; ')}`);
    this.name = 'ProjectConfigError';
  }
}

/**
 * Read the project file of `dir`: the first of the accepted names that exists.
 * Null when none does. Unlike `loadProjectConfig`, a file that exists and
 * cannot be read, does not parse or breaks the schema throws a
 * `ProjectConfigError`, and no later name is tried in its place.
 */
export function readProjectConfig(dir: string): { file: string; config: ProjectConfig } | null {
  for (const file of CONFIG_FILENAMES) {
    const filepath = resolve(dir, file);
    try {
      lstatSync(filepath);
    } catch {
      continue;
    }

    const refuse = (reason: string) => new ProjectConfigError(file, [{ member: null, reason }]);
    let raw: string;
    try {
      if (!statSync(filepath).isFile()) throw refuse('is not a regular file');
      raw = readFileSync(filepath, 'utf-8');
    } catch (err) {
      if (err instanceof ProjectConfigError) throw err;
      throw refuse(`cannot be read (${(err as NodeJS.ErrnoException).code ?? 'unknown error'})`);
    }

    let parsed: unknown;
    try {
      parsed = parseConfigText(file, raw);
    } catch (err) {
      throw refuse(parseFailure(file, err));
    }

    const result = projectConfigSchema.safeParse(parsed);
    if (!result.success) {
      throw new ProjectConfigError(file, result.error.issues.map(issue => ({
        member: memberName(issue.path),
        reason: issue.message,
      })));
    }
    return { file, config: result.data };
  }

  return null;
}

/** Why a file did not parse, without the parser's own message: both parsers
 *  quote the text around the error, which can hold a secret. */
function parseFailure(file: string, err: unknown): string {
  if (file.endsWith('.json')) return 'is not valid JSON';
  if (err instanceof yaml.YAMLException && err.mark) {
    return `is not valid YAML at line ${err.mark.line + 1}, column ${err.mark.column + 1}`;
  }
  return 'is not valid YAML';
}

function memberName(path: PropertyKey[]): string | null {
  if (path.length === 0) return null;
  return path.map((key, i) => (typeof key === 'number' ? `[${key}]` : `${i > 0 ? '.' : ''}${String(key)}`)).join('');
}

export function loadProjectConfig(startDir?: string): ProjectConfig | null {
  const dir = startDir ?? process.cwd();

  for (const filename of CONFIG_FILENAMES) {
    const filepath = resolve(dir, filename);
    try {
      return projectConfigSchema.parse(parseConfigText(filename, readFileSync(filepath, 'utf-8')));
    } catch {
      // File doesn't exist or failed to parse, try next
    }
  }

  return null;
}

export function findProjectRoot(startDir?: string): string {
  let dir = startDir ?? process.cwd();

  while (dir !== dirname(dir)) {
    for (const filename of CONFIG_FILENAMES) {
      try {
        readFileSync(resolve(dir, filename));
        return dir;
      } catch {
        // Not found, continue
      }
    }

    // Also check for common project markers
    for (const marker of ['package.json', 'go.mod', 'pyproject.toml', '.git']) {
      try {
        readFileSync(resolve(dir, marker));
        return dir;
      } catch {
        // Not found, continue
      }
    }

    dir = dirname(dir);
  }

  return process.cwd();
}
