export type AdapterMethod = 'import' | 'spawn' | 'docker' | 'python';

export interface AdapterConfig {
  name: string;
  method: AdapterMethod;
  /** npm package name for import() adapters */
  packageName?: string;
  /** CLI command for spawn() adapters */
  command?: string;
  /** Docker image for docker() adapters */
  image?: string;
  /** Python module for python() adapters */
  pythonModule?: string;
  /** Subcommand to prepend to args (e.g. broker/dlp share secretless-ai but differ by subcommand) */
  subcommand?: string;
  /**
   * The usage text `opena2a <name> --help` prints itself, in place of the
   * generic `Usage: opena2a <name> [args...]` line, without passing --help to
   * the bundled tool. For a tool that answers `<subcommand> --help` with its
   * own top-level help instead of the subcommand's (secretless-ai prints its
   * whole `secretless-ai ...` usage for `broker --help`).
   */
  ownHelp?: string;
  /** Port mappings for docker() adapters with their host address (e.g. ['127.0.0.1:7001-7023:7001-7023']) */
  ports?: string[];
  /** Description shown in help text */
  description: string;
  /** Commander aliases for this command (e.g. scan exposes `secure` so HMA's prefix-substituted Next Steps text resolves). */
  aliases?: string[];
  /**
   * Whether the bundled tool accepts a `--format <fmt>` flag for structured
   * output. Default (undefined) = true. Set false for tools that reject it so
   * the router does not inject `--format json` and crash the delegated call.
   */
  acceptsFormatFlag?: boolean;
  /**
   * Flag the bundled tool uses to emit JSON when it does NOT take `--format`
   * (e.g. `ai-trust check` emits JSON via a bare `--json`, issue #191). When
   * set, the router injects this flag for `--json`/`format: 'json'` instead of
   * `--format json`, and surfaces a one-line note for unsupported formats
   * (e.g. sarif). Takes precedence over `acceptsFormatFlag` for json output.
   */
  jsonOutputFlag?: string;
  /**
   * Environment contract: the exact variable names this tool reads (#228).
   *
   * Children get an allowlisted environment, not the operator's whole one.
   * The base allowlist in `util/child-env.ts` covers what any process needs;
   * this is where a tool declares what IT needs on top — including
   * credentials it legitimately uses, which is why these are exact names and
   * bypass the credential-name guard.
   *
   * Getting this wrong does not crash. It silently removes capability: a
   * scanner that loses `NANOMIND_URL` returns different findings and still
   * exits 0. Derive the list from the tool, do not guess it.
   */
  envAllow?: readonly string[];
  /** Environment contract: name prefixes this tool reads. Guard applies. */
  envAllowPrefixes?: readonly string[];
  /**
   * Opt out of the allowlist: pass the full parent environment.
   *
   * Only for tools whose input IS the environment, where an allowlist cannot
   * express the contract because the tool reads variable names it discovers
   * at runtime. Requires a written justification at the declaration site —
   * this is a deliberate exemption, not a default.
   */
  envInherit?: boolean;
}

export interface RunOptions {
  args: string[];
  verbose?: boolean;
  quiet?: boolean;
  ci?: boolean;
  format?: 'text' | 'json' | 'sarif';
  contribute?: boolean;
  noContribute?: boolean;
  cwd?: string;
  deep?: boolean;
  analm?: boolean;
  staticOnly?: boolean;
  /**
   * Rewrite bundled-tool command citations in the child's stdout to their
   * `opena2a`-prefixed form (issue #190). Applied line-buffered so streaming is
   * preserved. Callers must leave this off in --json mode.
   */
  rebrand?: boolean;
}

export interface RunResult {
  exitCode: number;
  stdout: string;
  stderr: string;
}

export interface Adapter {
  readonly config: AdapterConfig;
  run(options: RunOptions): Promise<RunResult>;
  isAvailable(): Promise<boolean>;
}
