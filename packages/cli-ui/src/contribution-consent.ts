/**
 * The text that asks whether scan results may be shared with the OpenA2A
 * Registry, and the line that reports the saved choice.
 *
 * The choice is one setting (`contribute.enabled` in `~/.opena2a/config.json`)
 * that opena2a-cli, hackmyagent and ai-trust all read, so the three tools
 * print the same words for it from here.
 *
 * The "what is sent" lines are built from key lists, one phrase per key:
 *
 * - `CONTRIBUTION_KEY_PHRASES` has one entry for every key of the
 *   contribution format, the list `@opena2a/contribute` exports as
 *   `CONTRIBUTION_WIRE_KEYS`. A test holds the two lists equal, so a key
 *   added to the format without a phrase fails it.
 * - `PUBLISHED_SCAN_KEY_PHRASES` has one entry for every key of the scan
 *   that the commands in `PUBLISHING_COMMANDS` publish. A test in
 *   opena2a-cli holds it to the body that is sent, and another holds the
 *   command list to the commands that reach that request.
 *
 * `DIRECTORY_SCAN_COMMANDS` are the commands that read a directory. They
 * publish no scan: the JSON their scanner prints names no package, and a
 * report that names no package is not sent. The scanner they start adds one
 * event to a batch, and that event names the directory. A test in
 * opena2a-cli holds both statements to what the commands print.
 *
 * No line here is coloured or indented for a terminal: the caller does that.
 */

/** One key of a format, by its path, and the phrase the text uses for it. */
export type KeyPhrase = readonly [key: string, phrase: string];

/**
 * The words that end the phrase of `origin` while the contribution format
 * lists the key and no batch carries it. A test holds them to the switch in
 * `@opena2a/contribute` that turns the key on.
 */
const ORIGIN_NOT_SENT = "(this version does not send it)";

/**
 * A phrase for every key of the contribution format, in the order of
 * `CONTRIBUTION_WIRE_KEYS`. The phrase of an object or a list is also the
 * heading of the line that lists its members.
 */
export const CONTRIBUTION_KEY_PHRASES: readonly KeyPhrase[] = Object.freeze([
  ["contributorToken", "a token made on this device"],
  ["events", "the events"],
  ["submittedAt", "the time the batch was built"],
  ["origin", `one word for where the batch was built ${ORIGIN_NOT_SENT}`],

  ["events[].type", "the kind of event"],
  ["events[].tool", "the name of the tool"],
  ["events[].toolVersion", "the version of the tool"],
  ["events[].timestamp", "the time of the event"],

  ["events[].package", "the package scanned"],
  ["events[].package.name", "its name"],
  ["events[].package.version", "its version"],
  ["events[].package.ecosystem", "its ecosystem"],

  ["events[].scanSummary", "the scan summary"],
  ["events[].scanSummary.totalChecks", "the number of checks run"],
  ["events[].scanSummary.passed", "the number of checks passed"],
  ["events[].scanSummary.critical", "the number of critical failures"],
  ["events[].scanSummary.high", "the number of high failures"],
  ["events[].scanSummary.medium", "the number of medium failures"],
  ["events[].scanSummary.low", "the number of low failures"],
  ["events[].scanSummary.score", "the score"],
  ["events[].scanSummary.verdict", "the verdict"],
  ["events[].scanSummary.durationMs", "how long the scan took"],
  ["events[].scanSummary.exitCode", "the exit code of the run"],
  ["events[].scanSummary.rawScore", "the score before it was clamped"],
  ["events[].scanSummary.scoreClamped", "whether the clamp changed the score"],
  ["events[].scanSummary.suppressed", "the suppressed checks"],
  ["events[].scanSummary.suppressed[].checkId", "the id of the check"],
  ["events[].scanSummary.suppressed[].name", "its name"],
  ["events[].scanSummary.suppressed[].category", "its category"],
  ["events[].scanSummary.suppressed[].severity", "its severity"],
  ["events[].scanSummary.suppressed[].count", "how many times it matched"],
  ["events[].scanSummary.suppressed[].suppressedBy", "what set it aside"],
  ["events[].scanSummary.outOfScope", "the out-of-scope checks"],
  ["events[].scanSummary.outOfScope[].checkId", "the id of the check"],
  ["events[].scanSummary.outOfScope[].name", "its name"],
  ["events[].scanSummary.outOfScope[].category", "its category"],
  ["events[].scanSummary.outOfScope[].severity", "its severity"],
  ["events[].scanSummary.outOfScope[].count", "how many times it matched"],
  ["events[].scanSummary.outOfScope[].suppressedBy", "what set it aside"],

  ["events[].detectionSummary", "the detection summary"],
  ["events[].detectionSummary.agentsFound", "the number of agents found"],
  ["events[].detectionSummary.mcpServersFound", "the number of MCP servers found"],
  ["events[].detectionSummary.frameworkTypes", "the names of the frameworks found"],

  ["events[].behaviorSummary", "the behavior summary"],
  ["events[].behaviorSummary.interactions", "the number of interactions seen"],
  ["events[].behaviorSummary.successRate", "the share that succeeded"],
  ["events[].behaviorSummary.anomalies", "the number of anomalies seen"],
  ["events[].behaviorSummary.protocols", "the names of the protocols seen"],

  ["events[].adoptionSummary", "the adoption summary"],
  ["events[].adoptionSummary.backendType", "the kind of secret backend in use"],
] as const);

/**
 * A phrase for every key of the scan that the commands in
 * `PUBLISHING_COMMANDS` publish to the Registry beside the batch. A finding
 * is sent as its check id, twice, with an empty message: its title, its
 * description and where it was found are not keys of the scan.
 */
export const PUBLISHED_SCAN_KEY_PHRASES: readonly KeyPhrase[] = Object.freeze([
  ["name", "the name of the package"],
  ["version", "its version"],
  ["projectType", "its package type"],
  ["ecosystem", "its ecosystem"],
  ["score", "the score"],
  ["maxScore", "the highest possible score"],
  ["tool", "the name of the scanner"],
  ["toolVersion", "the version of the scanner"],
  ["findings", "the findings"],
  ["findings[].checkId", "the id of the check"],
  ["findings[].name", "the same id as its name"],
  ["findings[].severity", "its severity"],
  ["findings[].passed", "whether the check passed"],
  ["findings[].message", "an empty message"],
  ["findings[].category", "its category"],
  ["findings[].attackClass", "its attack class"],
  ["scanTimestamp", "the time of sending"],
  ["verdict", "the verdict"],
] as const);

/**
 * The commands of opena2a-cli that publish a scan beside the batch, as the
 * text names them: `detect`, for an installed MCP server package.
 */
export const PUBLISHING_COMMANDS: readonly string[] = Object.freeze([
  "opena2a detect",
]);

/**
 * The commands of opena2a-cli that scan a directory, as the text names
 * them. `check` with no target reads the current directory. Neither
 * publishes a scan, with `--json` or without: the scanner they start adds
 * one event to a batch, which names the directory by the name in its
 * `package.json` or, where no `package.json` names it, by the name of the
 * directory.
 */
export const DIRECTORY_SCAN_COMMANDS: readonly string[] = Object.freeze([
  "opena2a scan",
  "opena2a check",
]);

/** The tools the one saved choice covers. */
export const CONTRIBUTION_TOOLS: readonly string[] = Object.freeze([
  "opena2a-cli",
  "hackmyagent",
  "ai-trust",
]);

/** The longest line the text holds. */
const LINE_WIDTH = 76;

/** The key that holds `key`: `events` for `events[].tool`, `""` for a key of the batch. */
function parentOf(key: string): string {
  const dot = key.lastIndexOf(".");
  return dot === -1 ? "" : key.slice(0, dot).replace(/\[\]$/, "");
}

/**
 * `text` broken at spaces into lines of at most `LINE_WIDTH`. Every line
 * starts with `indent`; the lines after the first start with `hanging`.
 */
function wrap(text: string, indent = "", hanging = indent): string[] {
  const lines: string[] = [];
  let lead = indent;
  let line = "";
  for (const word of text.split(" ")) {
    if (line !== "" && lead.length + line.length + 1 + word.length > LINE_WIDTH) {
      lines.push(lead + line);
      lead = hanging;
      line = word;
    } else {
      line = line === "" ? word : `${line} ${word}`;
    }
  }
  lines.push(lead + line);
  return lines;
}

/**
 * One line for the format itself and one for each object or list in it:
 * the phrase of the holder, then the phrases of its members in list order.
 * Throws when a key of `keys` has no phrase in `phrases`.
 */
function keyLines(keys: readonly string[], phrases: readonly KeyPhrase[], root: string): string[] {
  const phraseOf = new Map(phrases);
  const members = new Map<string, string[]>([["", []]]);
  for (const key of keys) {
    const phrase = phraseOf.get(key);
    if (phrase === undefined || phrase.trim() === "") {
      throw new Error(`no phrase for the key ${key}`);
    }
    const parent = parentOf(key);
    const list = members.get(parent);
    if (list === undefined) throw new Error(`the key ${key} is listed before the key that holds it`);
    list.push(phrase);
    // A key that other keys sit under gets a line of its own, in list order.
    if (keys.some((other) => parentOf(other) === key)) members.set(key, []);
  }
  const lines: string[] = [];
  for (const [holder, list] of members) {
    const heading = holder === "" ? root : (phraseOf.get(holder) as string);
    lines.push(...wrap(`${heading}: ${list.join(", ")}`, "  ", "    "));
  }
  return lines;
}

export interface ContributionConsentOptions {
  /**
   * The keys of the contribution format, as `@opena2a/contribute` exports
   * them in `CONTRIBUTION_WIRE_KEYS`. The text is built from this list; when
   * it is left out, from the keys of `CONTRIBUTION_KEY_PHRASES`, which a
   * test holds equal to it.
   */
  wireKeys?: readonly string[];
  /** The command the on and off lines name. Default `opena2a`. */
  command?: string;
}

/**
 * The consent text as lines of at most 76 characters: what is sent, key by
 * key; what is not sent; the token; the tools the choice covers; what comes
 * back; how to turn sharing on and off.
 *
 * Throws when a key of `options.wireKeys` has no phrase.
 */
export function contributionConsentLines(options: ContributionConsentOptions = {}): string[] {
  const wireKeys = options.wireKeys ?? CONTRIBUTION_KEY_PHRASES.map(([key]) => key);
  const command = options.command ?? "opena2a";
  const tools = `${CONTRIBUTION_TOOLS.slice(0, -1).join(", ")} and ${CONTRIBUTION_TOOLS[CONTRIBUTION_TOOLS.length - 1]}`;
  const publishing = PUBLISHING_COMMANDS.join(" and ");
  const directoryScans = DIRECTORY_SCAN_COMMANDS.join(" and ");
  const para = (text: string): string[] => wrap(text);

  return [
    ...para("Share scan results with the OpenA2A Registry? Sharing is off until you turn it on."),
    "",
    ...para("Sent in batches while sharing is on. A batch holds these fields:"),
    ...keyLines(wireKeys, CONTRIBUTION_KEY_PHRASES, "the batch"),
    ...para(`${directoryScans} on a directory add one event to a batch. The event names the directory as the package scanned: by the name in its package.json, or by the name of the directory where no package.json names it. The directory can be your own project.`),
    "",
    ...para(`Sent as well by ${publishing}, for an installed MCP server package:`),
    ...keyLines(
      PUBLISHED_SCAN_KEY_PHRASES.map(([key]) => key),
      PUBLISHED_SCAN_KEY_PHRASES,
      "the published scan",
    ),
    ...para("The title, the description, the file path and the line number of a finding are not part of the published scan."),
    ...para("When the Registry answers that request with 404, the same fields are sent once more, to the older address of the Registry."),
    "",
    ...para("Not sent: a batch key that is not listed above; the results of opena2a review, identity and scan-soul; any scan result while sharing is off, unless that scan is run with --contribute."),
    "",
    ...para("The token is made the first time a scan is shared: a SHA-256 hash of the hostname, the user name and a random value kept in ~/.opena2a/contributor-salt. Every batch from this device and user carries the same token, so the Registry can link them to each other."),
    "",
    ...para(`This one choice covers ${tools} on this machine.`),
    "",
    ...para("What you get: the shared scan counts and trust levels that check, detect --registry and mcp audit show come from scans like these."),
    "",
    `Turn on:  ${command} config contribute on`,
    `Turn off: ${command} config contribute off`,
  ];
}

/** The consent text as one string, its lines joined by a line break. */
export function contributionConsentText(options: ContributionConsentOptions = {}): string {
  return contributionConsentLines(options).join("\n");
}

/**
 * The saved contribution choice in words: `true` is on, `false` is off, and
 * `undefined` is no saved choice, which shares nothing.
 */
export function describeContributionChoice(choice: boolean | undefined): string {
  if (choice === true) return "enabled";
  if (choice === false) return "disabled";
  return "not set (scan results are not shared)";
}

export interface ContributionChoiceLineInput {
  /** The saved choice; `undefined` when none is saved. */
  choice: boolean | undefined;
  /** The command the enable and disable steps name. Default `opena2a`. */
  command?: string;
  /** The command that takes `--contribute` and `--no-contribute` for one run, as the line names it. Default `scan --json`. */
  oneScan?: string;
}

/** The line of a help footer that reports the saved contribution choice and the step that changes it. */
export function contributionChoiceLine(input: ContributionChoiceLineInput): string {
  const command = input.command ?? "opena2a";
  const oneScan = input.oneScan ?? "scan --json";
  const state = `Community contribution: ${describeContributionChoice(input.choice)}.`;
  if (input.choice === true) {
    return `${state} Scan results are shared with the OpenA2A Registry. Keep the results of one ${oneScan} run on this machine: --no-contribute. Disable: ${command} config contribute off`;
  }
  if (input.choice === false) {
    return `${state} Saved as off, so scan results are not shared. Enable: ${command} config contribute on`;
  }
  return `${state} Enable: ${command} config contribute on, or pass --contribute to ${oneScan} for one scan`;
}
