import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

// The contribution format's key list, read from the package that owns it.
import { CONTRIBUTION_WIRE_KEYS } from "../../contribute/src/wire.js";
import {
  CONTRIBUTION_KEY_PHRASES,
  CONTRIBUTION_TOOLS,
  PUBLISHED_SCAN_KEY_PHRASES,
  contributionChoiceLine,
  contributionConsentLines,
  contributionConsentText,
  describeContributionChoice,
} from "./index.js";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..", "..");

/** The text on one line, as a reader takes it in: line breaks and indents become single spaces. */
function flat(text: string): string {
  return text.replace(/\s+/g, " ");
}

describe("the phrase table and the contribution format", () => {
  it("has a phrase for every wire key and for no other key, in the format's order", () => {
    expect(CONTRIBUTION_KEY_PHRASES.map(([key]) => key)).toEqual([...CONTRIBUTION_WIRE_KEYS]);
    for (const [key, phrase] of [...CONTRIBUTION_KEY_PHRASES, ...PUBLISHED_SCAN_KEY_PHRASES]) {
      expect(phrase.trim(), key).not.toBe("");
    }
  });

  it("builds the same text from the format's key list as from its own", () => {
    expect(contributionConsentText({ wireKeys: CONTRIBUTION_WIRE_KEYS })).toBe(contributionConsentText());
  });

  it("fails when a wire key has no phrase", () => {
    const withNewKey = [...CONTRIBUTION_WIRE_KEYS, "events[].scanSummary.filesScanned"];
    expect(() => contributionConsentText({ wireKeys: withNewKey })).toThrow(
      "no phrase for the key events[].scanSummary.filesScanned",
    );
  });

  it("leaves out the phrase of a key the format does not hold", () => {
    const withoutToken = CONTRIBUTION_WIRE_KEYS.filter((key) => key !== "contributorToken");
    const lines = contributionConsentLines({ wireKeys: withoutToken });
    expect(lines.find((line) => line.startsWith("  the batch:"))).toBe(
      "  the batch: the events, the time the batch was built",
    );
  });
});

describe("contributionConsentText", () => {
  const text = contributionConsentText();
  const lines = contributionConsentLines();

  it("names every key of both formats by its phrase", () => {
    const read = flat(text);
    for (const [key, phrase] of [...CONTRIBUTION_KEY_PHRASES, ...PUBLISHED_SCAN_KEY_PHRASES]) {
      expect(read, key).toContain(phrase);
    }
  });

  it("lists the members of each object and list under its phrase", () => {
    const read = flat(text);
    expect(read).toContain("the batch: a token made on this device, the events, the time the batch was built");
    expect(read).toContain("the package scanned: its name, its version, its ecosystem");
    expect(read).toContain(
      "the findings: the id of the check, its title, its severity, that it did not pass, its description, its category, its attack class",
    );
  });

  it("says a token links the batches of this device", () => {
    expect(text).toContain("token");
    expect(flat(text)).toContain(
      "Every batch from this device and user carries the same token, so the Registry can link them to each other.",
    );
  });

  it("names the three tools the choice covers", () => {
    expect([...CONTRIBUTION_TOOLS]).toEqual(["opena2a-cli", "hackmyagent", "ai-trust"]);
    const covers = flat(text).match(/This one choice covers [^.]*\./)?.[0] ?? "";
    for (const tool of CONTRIBUTION_TOOLS) expect(covers, tool).toContain(tool);
  });

  it("has a line that says what the user gets", () => {
    const start = lines.findIndex((line) => line.startsWith("What you get: "));
    expect(start).toBeGreaterThan(-1);
    expect(flat(lines.slice(start, start + 2).join("\n"))).toBe(
      "What you get: the shared scan counts and trust levels that check, detect --registry and mcp audit show come from scans like these.",
    );
  });

  it("says sharing is off until it is turned on, and gives both steps", () => {
    expect(flat(text)).toContain("Sharing is off until you turn it on.");
    expect(lines).toContain("Turn on:  opena2a config contribute on");
    expect(lines).toContain("Turn off: opena2a config contribute off");
    expect(contributionConsentLines({ command: "ai-trust" })).toContain("Turn on:  ai-trust config contribute on");
  });

  it("says what is not sent", () => {
    expect(flat(text)).toContain(
      "Not sent: a batch key that is not listed above; the results of opena2a review, identity and scan-soul; any scan result while sharing is off, unless that scan is run with --contribute.",
    );
  });

  it("keeps every line to 76 characters", () => {
    for (const line of lines) expect(line.length, line).toBeLessThanOrEqual(76);
  });

  it("uses none of the words the copy may not use", () => {
    const copy = [
      text,
      contributionChoiceLine({ choice: true }),
      contributionChoiceLine({ choice: false }),
      contributionChoiceLine({ choice: undefined }),
    ].join("\n");
    expect(copy).not.toMatch(/anonym|prevents|guarantees|compliant/i);
  });
});

describe("docs/commands.md", () => {
  it("prints the same text under Sharing scan results", () => {
    const doc = readFileSync(resolve(REPO_ROOT, "docs", "commands.md"), "utf-8");
    const start = doc.indexOf("\n## Sharing scan results\n");
    expect(start, 'docs/commands.md has a "Sharing scan results" section').toBeGreaterThan(-1);
    const next = doc.indexOf("\n## ", start + 1);
    const section = doc.slice(start, next === -1 ? undefined : next);
    expect(section).toContain(`\n\`\`\`text\n${contributionConsentText()}\n\`\`\`\n`);
  });
});

describe("contributionChoiceLine", () => {
  it("says scan results are not shared when no choice is saved", () => {
    expect(describeContributionChoice(undefined)).toBe("not set (scan results are not shared)");
    expect(contributionChoiceLine({ choice: undefined })).toBe(
      "Community contribution: not set (scan results are not shared). Enable: opena2a config contribute on, or pass --contribute to scan --json for one scan",
    );
  });

  it("says scan results are not shared when the saved choice is off", () => {
    expect(contributionChoiceLine({ choice: false })).toBe(
      "Community contribution: disabled. Saved as off, so scan results are not shared. Enable: opena2a config contribute on",
    );
  });

  it("says package scan results are shared when the saved choice is on, and how to stop", () => {
    expect(contributionChoiceLine({ choice: true })).toBe(
      "Community contribution: enabled. Package scan results are shared with the OpenA2A Registry. Keep the results of one scan --json run on this machine: --no-contribute. Disable: opena2a config contribute off",
    );
  });

  it("names the command it is given", () => {
    expect(contributionChoiceLine({ choice: undefined, command: "ai-trust", oneScan: "check or audit" })).toBe(
      "Community contribution: not set (scan results are not shared). Enable: ai-trust config contribute on, or pass --contribute to check or audit for one scan",
    );
  });
});
