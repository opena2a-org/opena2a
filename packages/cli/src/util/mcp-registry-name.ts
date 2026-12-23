/**
 * The name the Registry knows an MCP server by: the package a package runner
 * installs and starts, an npm package for `npx`, `npm exec`, `pnpm dlx` and
 * `bunx`, a PyPI package for `uvx` and `uv tool run`. The key of an
 * `mcpServers` entry is a label the user chose, so looking it up answers for
 * a different package or for none.
 */

/** The parts of an MCP config entry that say how the server is started. */
export interface McpServerLaunch {
  transport?: string;
  command?: unknown;
  args?: unknown;
  url?: unknown;
}

// npm package names: an optional @scope/ prefix, then the name. Paths
// (./server, /opt/server), git and tarball specs (github:user/repo,
// git+https://..., file:...) and GitHub shorthand (user/repo) do not match.
const NPM_PACKAGE_NAME = /^(?:@[a-z0-9][\w.~-]*\/)?[a-z0-9][\w.~-]*$/i;

/** The longest name npm publishes, scope and separator included. */
const NPM_PACKAGE_NAME_MAX_LENGTH = 214;

/** A string hasNpmPackageNameForm has checked: it has the form of an npm package name. */
export type NpmPackageName = string & { readonly __brand: 'NpmPackageName' };

/**
 * Whether `name` has the form of an npm package name: `name` or
 * `@scope/name`, at most 214 characters, each part starting with a letter or
 * digit and made of ASCII letters, digits, `.`, `_`, `~` and `-`. A string
 * of that form names one directory one or two levels below a node_modules
 * directory and nothing else: a path of either separator kind, a `.` or `..`
 * segment, a drive letter, a control character and a character outside
 * ASCII are not of that form. Where it answers true, `name` is narrowed to
 * NpmPackageName.
 */
export function hasNpmPackageNameForm(name: string): name is NpmPackageName {
  return name.length <= NPM_PACKAGE_NAME_MAX_LENGTH && NPM_PACKAGE_NAME.test(name);
}

/**
 * The npm package of a stdio server started by a package runner, without a
 * version suffix and with its scope; null for a `node <file>` server, any
 * other binary, and a URL (SSE) server.
 */
export function registryNameFor(server: McpServerLaunch): string | null {
  if (server.transport === 'sse' || typeof server.url === 'string') return null;
  if (typeof server.command !== 'string') return null;
  const args = Array.isArray(server.args) ? server.args.map(String) : [];
  const runnerArgs = packageRunnerArgs(server.command, args);
  if (!runnerArgs) return null;

  for (let i = 0; i < runnerArgs.length; i++) {
    const arg = runnerArgs[i];
    // --package names the package; the argument after it is a binary in it.
    if (arg.startsWith('--package=')) return packageName(arg.slice('--package='.length));
    if (arg === '--package' || arg === '-p') return packageName(runnerArgs[i + 1] ?? '');
    // -c / --call run a shell string, not a package.
    if (arg === '-c' || arg === '--call') return null;
    // -y, --yes, -- and every other runner flag.
    if (arg.startsWith('-')) continue;
    return packageName(arg);
  }
  return null;
}

/** The package a server's launch command runs and the ecosystem it is published in. */
export interface RegistryPackage {
  name: string;
  ecosystem: 'npm' | 'pypi';
}

/**
 * The package of a stdio server started by a package runner: the npm package
 * registryNameFor reads from an `npx`, `npm exec`, `pnpm dlx` or `bunx`
 * launch, or the PyPI package a `uvx` or `uv tool run` launch names. Null
 * when the launch command names no package of either kind, so that the
 * caller neither looks the server up nor sends anything for it.
 */
export function registryPackageFor(server: McpServerLaunch): RegistryPackage | null {
  const npmName = registryNameFor(server);
  if (npmName) return { name: npmName, ecosystem: 'npm' };
  const pypiName = pypiNameFor(server);
  return pypiName ? { name: pypiName, ecosystem: 'pypi' } : null;
}

// `uvx` options that stand alone. Any option not listed here or below ends
// the reading with no package: an option that takes a value would leave its
// value read as the package, and one that names another index or a local
// source (`--index`, `--index-url`, `--find-links`, `--with-editable`) means
// what runs is not the PyPI package of that name.
const UVX_FLAGS = new Set([
  '-q', '--quiet', '-v', '--verbose', '-n', '--no-cache', '-U', '--upgrade', '--refresh', '--isolated',
  '--offline', '--native-tls', '--no-config', '--no-progress', '--managed-python', '--no-managed-python',
]);

// `uvx` options whose value says nothing about which package runs: the
// interpreter, and packages installed beside the one that is started.
const UVX_VALUE_OPTIONS = new Set(['-p', '--python', '-w', '--with']);

// A PyPI requirement that names a package on the index: the project name,
// optional extras, then nothing, `@latest`, `@<version>` or version
// specifiers (`==1.2.3`, `>=1,<2`). A direct reference (`name @ https://...`,
// `name@git+https://...`), a path and a URL do not match: what they run is
// not the PyPI package of that name.
const PYPI_SPECIFIER = String.raw`(?:===|==|~=|!=|<=|>=|<|>)\s*\d[\w.!+*-]*`;
const PYPI_REQUIREMENT = new RegExp(
  String.raw`^([a-z0-9](?:[a-z0-9._-]*[a-z0-9])?)(?:\[[a-z0-9._, -]*\])?`
  + String.raw`(?:@(?:latest|\d[\w.!+-]*)|\s*${PYPI_SPECIFIER}(?:\s*,\s*${PYPI_SPECIFIER})*)?$`,
  'i',
);

/** Longer than any requirement that names one package on the index; past it the argument is not read. */
const PYPI_REQUIREMENT_MAX_LENGTH = 512;

/**
 * The PyPI package of a stdio server started by `uvx <package>`,
 * `uvx --from <package> <command>` or the same after `uv tool run`, in the
 * normalized form PyPI compares names in (lower case, each run of `-`, `_`
 * and `.` one `-`), without extras and version; null for any other command,
 * a URL (SSE) server, an option this does not know, and a requirement that
 * is not a package on the index.
 */
function pypiNameFor(server: McpServerLaunch): string | null {
  if (server.transport === 'sse' || typeof server.url === 'string') return null;
  if (typeof server.command !== 'string') return null;
  const args = Array.isArray(server.args) ? server.args.map(String) : [];
  const bin = binaryName(server.command);
  const runnerArgs = bin === 'uvx' ? args : bin === 'uv' && args[0] === 'tool' && args[1] === 'run' ? args.slice(2) : null;
  if (!runnerArgs) return null;

  // --from names the package; the first argument that is no option is then a
  // command in it, and without --from it is the package itself. Options are
  // read up to that argument, so that one this does not know, before or
  // after --from, leaves the server without a package.
  let from: string | undefined;
  for (let i = 0; i < runnerArgs.length; i++) {
    const arg = runnerArgs[i];
    if (arg.startsWith('--from=')) { from = arg.slice('--from='.length); continue; }
    if (arg === '--from') { from = runnerArgs[++i] ?? ''; continue; }
    if (UVX_FLAGS.has(arg)) continue;
    if (UVX_VALUE_OPTIONS.has(arg)) { i++; continue; }
    if (arg.includes('=') && UVX_VALUE_OPTIONS.has(arg.slice(0, arg.indexOf('=')))) continue;
    if (arg.startsWith('-')) return null;
    return pypiPackageName(from ?? arg);
  }
  return null;
}

/** `pkg==1.2.3` -> `pkg`, `Pkg_Name[extra]@latest` -> `pkg-name`; null when the requirement is not a package on the index. */
function pypiPackageName(requirement: string): string | null {
  if (requirement.length > PYPI_REQUIREMENT_MAX_LENGTH) return null;
  const match = PYPI_REQUIREMENT.exec(requirement.trim());
  return match ? match[1].toLowerCase().replace(/[-_.]+/g, '-') : null;
}

/** The last path segment of a command, lower case, without a Windows `.cmd` or `.exe` suffix. */
function binaryName(command: string): string {
  return (command.split(/[\\/]/).pop() ?? '').replace(/\.(cmd|exe)$/i, '').toLowerCase();
}

/** The arguments after the runner's own command word, or null for a command that is not a package runner. */
function packageRunnerArgs(command: string, args: string[]): string[] | null {
  const bin = binaryName(command);
  if (bin === 'npx' || bin === 'bunx' || bin === 'pnpx') return args;
  if (bin === 'npm' && (args[0] === 'exec' || args[0] === 'x')) return args.slice(1);
  if (bin === 'pnpm' && args[0] === 'dlx') return args.slice(1);
  return null;
}

/** `pkg@1.2.3` -> `pkg`, `@scope/pkg@latest` -> `@scope/pkg`; null when the rest is not a package name. */
function packageName(spec: string): string | null {
  const versionAt = spec.indexOf('@', spec.startsWith('@') ? 1 : 0);
  const name = versionAt === -1 ? spec : spec.slice(0, versionAt);
  return hasNpmPackageNameForm(name) ? name : null;
}
