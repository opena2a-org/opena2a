import { z } from 'zod';
import * as yaml from 'js-yaml';
import { readFileSync } from 'node:fs';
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

/** The file's text as a value: JSON for a `.json` name, YAML otherwise. */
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

export function loadProjectConfig(startDir?: string): ProjectConfig | null {
  const dir = startDir ?? process.cwd();

  for (const filename of CONFIG_FILENAMES) {
    const filepath = resolve(dir, filename);
    try {
      const raw = readFileSync(filepath, 'utf-8');
      return projectConfigSchema.parse(parseConfigText(filename, raw));
    } catch {
      // File doesn't exist or failed to parse, try next
    }
  }

  return null;
}

/**
 * What reading a directory's project file came to. `invalid` names the file
 * and, when the schema refused a value, the member that holds it (`scan.exclude`,
 * `scan.checks[1]`); `member` is empty when the file could not be read or does
 * not parse, and `message` then says where the parse stopped.
 */
export type ProjectConfigRead =
  | { status: 'none' }
  | { status: 'loaded'; file: string; config: ProjectConfig }
  | { status: 'invalid'; file: string; member: string; message: string };

/** A schema path as a member name: `scan.checks[1]`, `version`. */
function memberName(path: ReadonlyArray<PropertyKey>): string {
  let name = '';
  for (const key of path) {
    if (typeof key === 'number') name += `[${key}]`;
    else name += name === '' ? String(key) : `.${String(key)}`;
  }
  return name;
}

/** The first line of an error's message, without the excerpt js-yaml appends. */
function firstLine(err: unknown): string {
  const text = err instanceof Error ? err.message : String(err);
  return text.split('\n')[0].trim();
}

/**
 * Reads the project file of a directory for a command that applies it. Unlike
 * `loadProjectConfig`, a file that is there and cannot be used is reported and
 * never passed over: the first of the four names that exists is the project
 * file, and when it does not parse or breaks the schema the result says which
 * file and which member, and no later name is tried.
 */
export function readProjectConfig(startDir?: string): ProjectConfigRead {
  const dir = startDir ?? process.cwd();

  for (const filename of CONFIG_FILENAMES) {
    let raw: string;
    try {
      raw = readFileSync(resolve(dir, filename), 'utf-8');
    } catch (err) {
      const code = (err as NodeJS.ErrnoException | null)?.code;
      // No file of this name, or a directory of this name: not a project file.
      if (code === 'ENOENT' || code === 'ENOTDIR' || code === 'EISDIR') continue;
      return { status: 'invalid', file: filename, member: '', message: `the file cannot be read (${code ?? 'read error'})` };
    }

    let parsed: unknown;
    try {
      parsed = parseConfigText(filename, raw);
    } catch (err) {
      const kind = filename.endsWith('.json') ? 'JSON' : 'YAML';
      return { status: 'invalid', file: filename, member: '', message: `the file does not parse as ${kind}: ${firstLine(err)}` };
    }

    const result = projectConfigSchema.safeParse(parsed);
    if (result.success) return { status: 'loaded', file: filename, config: result.data };
    const issue = result.error.issues[0];
    return {
      status: 'invalid',
      file: filename,
      member: memberName(issue?.path ?? []) || '(top level)',
      message: firstLine(issue?.message ?? 'the value does not fit the schema'),
    };
  }

  return { status: 'none' };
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
