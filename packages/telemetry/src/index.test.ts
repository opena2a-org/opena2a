import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { scrubSuppressionEnv, restoreSuppressionEnv, markPersistent, markTemporary, type SavedEnv } from "./test-support.js";

let tmpHome: string;
let fetchMock: ReturnType<typeof vi.fn>;
let savedEnv: SavedEnv;

async function freshSdk() {
  vi.resetModules();
  return await import("./index.js");
}

beforeEach(() => {
  // These suites assert telemetry actually fires; CI suppression would
  // silence every event and fail them on a runner. See test-support.ts.
  savedEnv = scrubSuppressionEnv();
  tmpHome = mkdtempSync(join(tmpdir(), "opena2a-telem-sdk-"));
  markPersistent(tmpHome);
  process.env.XDG_CONFIG_HOME = tmpHome;
  process.env.OPENA2A_TELEMETRY_URL = "http://test.local/event";
  delete process.env.OPENA2A_TELEMETRY;
  delete process.env.OPENA2A_TELEMETRY_DEBUG;
  fetchMock = vi.fn().mockResolvedValue(new Response(null, { status: 204 }));
  vi.stubGlobal("fetch", fetchMock);
});

afterEach(() => {
  restoreSuppressionEnv(savedEnv);
  rmSync(tmpHome, { recursive: true, force: true });
  vi.unstubAllGlobals();
  delete process.env.XDG_CONFIG_HOME;
  delete process.env.OPENA2A_TELEMETRY_URL;
});

describe("CI suppression (end to end)", () => {
  // The bug this guards: CI runners are provisioned fresh per job, so each
  // job derived a new install_id and was counted as a new install / active
  // user. Adoption metrics tracked our own build frequency, not usage.
  it("emits nothing at all when running in CI", async () => {
    process.env.CI = "true";
    const tele = await freshSdk();
    await tele.init({ tool: "dvaa", version: "0.9.3" });
    tele.start();
    await tele.track("scan", { success: true, durationMs: 10 });
    tele.error("scan", "BOOM");
    await tele.flush();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("emits nothing when DO_NOT_TRACK is set", async () => {
    process.env.DO_NOT_TRACK = "1";
    const tele = await freshSdk();
    await tele.init({ tool: "hackmyagent", version: "0.25.0" });
    tele.start();
    await tele.track("scan", { success: true });
    await tele.flush();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("emits nothing under DO_NOT_TRACK even with an explicit opt-in", async () => {
    // The opt-in escape hatch exists for CI only. It must not defeat a
    // user's deliberate privacy signal.
    process.env.DO_NOT_TRACK = "1";
    process.env.OPENA2A_TELEMETRY = "on";
    const tele = await freshSdk();
    await tele.init({ tool: "hackmyagent", version: "0.25.0" });
    tele.start();
    await tele.track("scan", { success: true });
    await tele.flush();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("still emits in CI when explicitly opted in", async () => {
    process.env.CI = "true";
    process.env.OPENA2A_TELEMETRY = "on";
    const tele = await freshSdk();
    await tele.init({ tool: "dvaa", version: "0.9.3" });
    await tele.track("scan", { success: true });
    await tele.flush();
    expect(fetchMock).toHaveBeenCalled();
  });
});

describe("test runners and temporary homes (end to end)", () => {
  // The bug this guards: suites that spawn a CLI from a test runner, and
  // jobs that start it with HOME=$(mktemp -d), sent events that counted as
  // users. Each negative case below runs the full SDK call sequence a CLI
  // makes; the positive control at the end shows the same recorder fires.
  async function runCommand(): Promise<void> {
    const tele = await freshSdk();
    await tele.init({ tool: "opena2a", version: "0.0.0-test" });
    tele.start();
    await tele.track("scan", { success: true, durationMs: 10 });
    tele.error("scan", "BOOM");
    await tele.flush();
  }

  function sentEvents(): Array<{ event: string; install_id: string }> {
    return fetchMock.mock.calls.map(([, req]) => JSON.parse((req as RequestInit).body as string));
  }

  it.each([
    ["VITEST", "true"],
    ["JEST_WORKER_ID", "1"],
    ["NODE_TEST_CONTEXT", "child"],
  ])("emits nothing when %s=%s is set", async (key, val) => {
    process.env[key] = val;
    await runCommand();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("emits nothing when the config dir is inside the temporary directory", async () => {
    markTemporary(tmpHome);
    await runCommand();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("emits nothing when HOME is inside the temporary directory", async () => {
    for (const key of ["HOME", "USERPROFILE"]) {
      savedEnv[key] = process.env[key];
      process.env[key] = join(tmpHome, "home");
    }
    delete process.env.XDG_CONFIG_HOME;
    markTemporary(tmpHome);
    await runCommand();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("still emits under a test runner in a temporary home when explicitly opted in", async () => {
    process.env.VITEST = "true";
    markTemporary(tmpHome);
    process.env.OPENA2A_TELEMETRY = "on";
    await runCommand();
    expect(fetchMock).toHaveBeenCalled();
  });

  it("positive control: a persistent home with no markers sends one start per run, with the same ID", async () => {
    await runCommand();
    await runCommand();
    const events = sentEvents();
    // The 200ms debounce keeps only the first event of each run.
    expect(events.map((e) => e.event)).toEqual(["start", "start"]);
    expect(events[0].install_id).toMatch(/^[0-9a-f-]{36}$/);
    expect(events[1].install_id).toBe(events[0].install_id);
  });

  it("status() names the reason", async () => {
    process.env.VITEST = "true";
    let tele = await freshSdk();
    await tele.init({ tool: "opena2a", version: "0.0.0-test" });
    expect(tele.status()).toMatchObject({ enabled: false, installId: null, suppressedBy: "test-runner" });

    delete process.env.VITEST;
    markTemporary(tmpHome);
    tele = await freshSdk();
    await tele.init({ tool: "opena2a", version: "0.0.0-test" });
    expect(tele.status()).toMatchObject({ enabled: false, installId: null, suppressedBy: "ephemeral-home" });
  });
});

describe("status reports why telemetry is off", () => {
  it("reports suppressedBy=ci in CI", async () => {
    process.env.CI = "true";
    const tele = await freshSdk();
    await tele.init({ tool: "dvaa", version: "0.9.3" });
    const s = tele.status();
    expect(s.enabled).toBe(false);
    expect(s.suppressedBy).toBe("ci");
  });

  it("reports suppressedBy=do-not-track under DO_NOT_TRACK", async () => {
    process.env.DO_NOT_TRACK = "1";
    const tele = await freshSdk();
    await tele.init({ tool: "dvaa", version: "0.9.3" });
    expect(tele.status().suppressedBy).toBe("do-not-track");
  });

  it("omits suppressedBy entirely when nothing suppressed", async () => {
    const tele = await freshSdk();
    await tele.init({ tool: "dvaa", version: "0.9.3" });
    const s = tele.status();
    expect(s.enabled).toBe(true);
    expect(s.suppressedBy).toBeUndefined();
    expect("suppressedBy" in s).toBe(false);
  });

  it("does not blame CI when the user opted out via the env var", async () => {
    process.env.CI = "true";
    process.env.OPENA2A_TELEMETRY = "off";
    const tele = await freshSdk();
    await tele.init({ tool: "dvaa", version: "0.9.3" });
    const s = tele.status();
    expect(s.enabled).toBe(false);
    // The user's own opt-out is the reason, and it outranks CI. Blaming CI
    // here would tell them something untrue about their own choice.
    expect(s.suppressedBy).toBe("env-opt-out");
    expect(s.suppressedBy).not.toBe("ci");
  });

  it("does not blame CI when the user opted out persistently", async () => {
    const tele = await freshSdk();
    await tele.init({ tool: "dvaa", version: "0.9.3" });
    tele.setOptOut(false);
    process.env.CI = "true";
    const s = tele.status();
    expect(s.enabled).toBe(false);
    // A persisted opt-out gets no reason code at all — `telemetry on` is a
    // working remedy there, so the plain toggle hint is the right affordance.
    expect(s.suppressedBy).toBeUndefined();
  });

  it("status() before init() also reports the reason", async () => {
    process.env.CI = "true";
    const tele = await freshSdk();
    expect(tele.status().suppressedBy).toBe("ci");
  });

  it("setOptOut(true) in CI reports the effective state, not the written flag", async () => {
    process.env.CI = "true";
    const tele = await freshSdk();
    await tele.init({ tool: "dvaa", version: "0.9.3" });
    const s = tele.setOptOut(true);
    // Regression guard: returning `enabled: true` here would print "on"
    // and the next `telemetry status` would print "off", with nothing
    // explaining the flip.
    expect(s.enabled).toBe(false);
    expect(s.suppressedBy).toBe("ci");
    expect(tele.status().enabled).toBe(false);
  });

  it("setOptOut(true) outside CI still enables", async () => {
    const tele = await freshSdk();
    await tele.init({ tool: "dvaa", version: "0.9.3" });
    const s = tele.setOptOut(true);
    expect(s.enabled).toBe(true);
    expect(s.suppressedBy).toBeUndefined();
  });
});

describe("init + start", () => {
  it("init() does not emit a banner to stderr", async () => {
    const stderrSpy = vi.spyOn(process.stderr, "write").mockReturnValue(true);
    const tele = await freshSdk();
    await tele.init({ tool: "dvaa", version: "0.8.1" });
    const writes = stderrSpy.mock.calls.map((c) => String(c[0])).join("");
    expect(writes).not.toMatch(/telemetry/i);
    expect(writes).not.toMatch(/anonymous/i);
    stderrSpy.mockRestore();
  });

  it("start() POSTs a start event with platform + node_major", async () => {
    const tele = await freshSdk();
    await tele.init({ tool: "dvaa", version: "0.8.1" });
    tele.start();
    await new Promise((r) => setTimeout(r, 10));
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const body = JSON.parse(fetchMock.mock.calls[0][1].body);
    expect(body).toMatchObject({
      tool: "dvaa",
      version: "0.8.1",
      event: "start",
    });
    expect(body.install_id).toMatch(/^[0-9a-f]{8}-/);
    expect(body.platform).toBeTruthy();
    expect(typeof body.node_major).toBe("number");
  });
});

describe("track", () => {
  it("posts a command event with name + success + duration_ms", async () => {
    const tele = await freshSdk();
    await tele.init({ tool: "hma", version: "0.18.0" });
    await tele.track("scan", { success: true, durationMs: 312 });
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const body = JSON.parse(fetchMock.mock.calls[0][1].body);
    expect(body).toMatchObject({
      tool: "hma",
      version: "0.18.0",
      event: "command",
      name: "scan",
      success: true,
      duration_ms: 312,
    });
  });

  it("posts even with no fields", async () => {
    const tele = await freshSdk();
    await tele.init({ tool: "ai-trust", version: "0.3.0" });
    await tele.track("audit");
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const body = JSON.parse(fetchMock.mock.calls[0][1].body);
    expect(body.event).toBe("command");
    expect(body.name).toBe("audit");
  });

  it("forwards each of the six reason values on the command event", async () => {
    const reasons = [
      "findings",
      "no-verdict",
      "error",
      "unmeasured",
      "incomplete",
      "refused",
    ] as const;
    for (const reason of reasons) {
      // A fresh module per event: the sender drops sends inside its 200ms
      // debounce window.
      const tele = await freshSdk();
      await tele.init({ tool: "hackmyagent", version: "0.25.0" });
      await tele.track("secure", { success: true, reason });
    }
    expect(fetchMock).toHaveBeenCalledTimes(6);
    const sent = fetchMock.mock.calls.map((c) => JSON.parse(c[1].body).reason);
    expect(sent).toEqual([...reasons]);
    const tele = await freshSdk();
    expect(tele.USAGE_REASONS).toEqual([...reasons]);
  });

  it("omits reason from the payload when the caller does not pass one", async () => {
    const tele = await freshSdk();
    await tele.init({ tool: "hackmyagent", version: "0.25.0" });
    await tele.track("secure", { success: true, durationMs: 5 });
    const body = JSON.parse(fetchMock.mock.calls[0][1].body);
    expect("reason" in body).toBe(false);
  });

  it("drops a reason outside the closed set instead of sending it", async () => {
    // The union is compile-time only. A JavaScript caller, or a cast, could
    // pass a string built from user input; it must never reach the wire.
    const tele = await freshSdk();
    await tele.init({ tool: "hackmyagent", version: "0.25.0" });
    const smuggled = "/home/alice/project/.env" as unknown as "findings";
    await tele.track("secure", { success: false, reason: smuggled });
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const body = JSON.parse(fetchMock.mock.calls[0][1].body);
    expect("reason" in body).toBe(false);
    expect(body).toMatchObject({ event: "command", name: "secure", success: false });
  });
});

/** The command names each tool passes to `track()` and `error()` today. */
const NAMES_SENT_TODAY: Record<string, readonly string[]> = {
  "opena2a-cli": [
    "scan", "rollback", "fix-all", "nanomind", "secrets", "registry", "train", "crypto",
    "broker", "init", "protect", "comply", "guard", "runtime", "shield", "review",
    "identity", "config", "self-register", "verify", "baselines", "benchmark", "check",
    "status", "publish", "detect", "mcp", "demo", "setup", "watch", "trust", "claim",
    "create", "login", "logout", "whoami", "admin", "skill", "harden-skill", "harden-soul",
    "scan-soul",
  ],
  "hackmyagent": [
    "attack", "check", "check-metadata", "create-skill", "detect", "eval", "explain",
    "fix-all", "harden-soul", "init-mcp", "mark-stub", "nanomind", "pull-stubs", "red-team",
    "rollback", "scan", "scan-soul", "secure", "secure-nemoclaw", "secure-openclaw",
    "setup", "status", "trust", "wild",
  ],
  "secretless-ai": [
    "init", "scan", "status", "verify", "doctor", "clean", "watch", "rules", "protect-mcp",
    "mcp-status", "mcp-unprotect", "backend", "migrate", "secret", "run", "env", "import",
    "setup", "hook", "scan-staged", "cache", "broker", "vault", "scope", "scan-history",
    "clean-history", "warm", "install", "feedback", "ignore", "diff",
  ],
  "ai-trust": [
    "audit", "batch", "check",
  ],
  "dvaa": [
    "agents", "health", "attack", "logs", "scan", "benchmark", "hma", "demo", "chat",
  ],
};

describe("the form of a command name and an error code", () => {
  /** The one event a fresh SDK sends for `call`. */
  async function sentBy(
    call: (tele: Awaited<ReturnType<typeof freshSdk>>) => unknown,
    tool = "hackmyagent",
  ): Promise<{ event: string; name: string }> {
    fetchMock.mockClear();
    const tele = await freshSdk();
    await tele.init({ tool, version: "0.0.0-test" });
    await call(tele);
    await tele.flush();
    expect(fetchMock).toHaveBeenCalledTimes(1);
    return JSON.parse(fetchMock.mock.calls[0][1].body);
  }

  it.each(Object.entries(NAMES_SENT_TODAY))("sends every command name of %s as it is", async (tool, names) => {
    const sent: string[] = [];
    for (const name of names) sent.push((await sentBy((t) => t.track(name), tool)).name);
    expect(sent).toEqual(names);
  });

  it.each([
    ["a path", "/Users/x/project"],
    ["words with spaces", "a b c"],
    ["an upper-case letter", "Scan"],
    ["a leading digit", "1scan"],
    ["a leading hyphen", "--force"],
    ["an underscore", "scan_soul"],
    ["a dot", "notes.txt"],
    ["a trailing newline", "scan\n"],
    ["a second line", "scan\n/Users/x/project"],
    ["33 characters", "a".repeat(33)],
    ["an empty string", ""],
    ["undefined", undefined],
    ["null", null],
    ["an array", ["scan"]],
  ])("sends unknown for a name that is or has %s, on both events", async (_label, value) => {
    const name = value as string;
    expect((await sentBy((t) => t.track(name))).name).toBe("unknown");
    expect((await sentBy((t) => t.error(name, "ENOENT"))).name).toBe("unknown:ENOENT");
  });

  it.each([
    ["a message with a path", "ENOENT: no such file /a/b"],
    ["a dot", "commander.unknownOption"],
    ["a hyphen", "E-FAIL"],
    ["a leading digit", "2FA"],
    ["a trailing newline", "ENOENT\n"],
    ["33 characters", "E".repeat(33)],
    ["an empty string", ""],
    ["a number", 1],
    ["undefined", undefined],
    ["null", null],
  ])("sends UNKNOWN for a code that is or has %s", async (_label, value) => {
    expect((await sentBy((t) => t.error("scan", value as string))).name).toBe("scan:UNKNOWN");
  });

  it.each([
    ["startup", "INTEGRITY_FAIL"],
    ["scan", "ENOENT"],
    ["scan-soul", "TypeError"],
    ["scan", "ERR_MODULE_NOT_FOUND"],
    ["scan", "unknown"],
  ])("sends error(%s, %s) as it is", async (name, code) => {
    expect((await sentBy((t) => t.error(name, code))).name).toBe(`${name}:${code}`);
  });

  it("sends a name of 32 characters as it is", async () => {
    const name = "a".repeat(32);
    expect((await sentBy((t) => t.track(name))).name).toBe(name);
  });
});

describe("error", () => {
  it("encodes failure code as name suffix and sets success=false", async () => {
    const tele = await freshSdk();
    await tele.init({ tool: "dvaa", version: "0.8.1" });
    tele.error("scan", "HMA_TIMEOUT");
    await new Promise((r) => setTimeout(r, 10));
    const body = JSON.parse(fetchMock.mock.calls[0][1].body);
    expect(body).toMatchObject({
      event: "error",
      name: "scan:HMA_TIMEOUT",
      success: false,
    });
  });

  it("truncates name+code to 64 chars (Registry name_len constraint)", async () => {
    const tele = await freshSdk();
    await tele.init({ tool: "dvaa", version: "0.8.1" });
    // The longest of each that is sent: 32 + ":" + 32 is one over the cap.
    tele.error("a".repeat(32), "B".repeat(32));
    await new Promise((r) => setTimeout(r, 10));
    const body = JSON.parse(fetchMock.mock.calls[0][1].body);
    expect(body.name).toBe(`${"a".repeat(32)}:${"B".repeat(31)}`);
  });
});

describe("opt-out", () => {
  it("OPENA2A_TELEMETRY=off blocks all sends", async () => {
    process.env.OPENA2A_TELEMETRY = "off";
    const tele = await freshSdk();
    await tele.init({ tool: "dvaa", version: "0.8.1" });
    tele.start();
    await tele.track("scan");
    tele.error("scan", "X");
    await new Promise((r) => setTimeout(r, 50));
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("setOptOut(false) blocks subsequent sends", async () => {
    const tele = await freshSdk();
    await tele.init({ tool: "dvaa", version: "0.8.1" });
    tele.setOptOut(false);
    tele.start();
    await tele.track("scan");
    await new Promise((r) => setTimeout(r, 50));
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

describe("status", () => {
  it("returns enabled+policy URL+install id even before init", async () => {
    const tele = await freshSdk();
    const s = tele.status();
    expect(s.enabled).toBe(true);
    expect(s.policyURL).toBe("https://opena2a.org/telemetry");
    expect(s.installId).toBeTruthy();
    expect(s.configPath).toContain("telemetry.json");
  });

  it("reflects setOptOut state", async () => {
    const tele = await freshSdk();
    await tele.init({ tool: "dvaa", version: "0.8.1" });
    expect(tele.status().enabled).toBe(true);
    tele.setOptOut(false);
    expect(tele.status().enabled).toBe(false);
  });
});

describe("debug print", () => {
  it("OPENA2A_TELEMETRY_DEBUG=print echoes payload to stderr", async () => {
    process.env.OPENA2A_TELEMETRY_DEBUG = "print";
    const stderrSpy = vi.spyOn(process.stderr, "write").mockReturnValue(true);
    const tele = await freshSdk();
    await tele.init({ tool: "dvaa", version: "0.8.1" });
    tele.start();
    await new Promise((r) => setTimeout(r, 10));
    const writes = stderrSpy.mock.calls.map((c) => String(c[0])).join("");
    expect(writes).toContain("[opena2a:telemetry]");
    expect(writes).toContain("\"event\":\"start\"");
    stderrSpy.mockRestore();
  });
});

describe("network failure tolerance", () => {
  it("never throws when fetch rejects", async () => {
    fetchMock.mockRejectedValueOnce(new Error("ECONNREFUSED"));
    const tele = await freshSdk();
    await tele.init({ tool: "dvaa", version: "0.8.1" });
    await expect(tele.track("scan")).resolves.toBeUndefined();
  });
});

describe("successFromExitCode", () => {
  it("exit 0 = success (no findings)", async () => {
    const tele = await freshSdk();
    expect(tele.successFromExitCode(0)).toBe(true);
  });
  it("exit 1 = success (findings detected — security-tool convention)", async () => {
    const tele = await freshSdk();
    expect(tele.successFromExitCode(1)).toBe(true);
  });
  it("exit 2 = failure (real crash / config error)", async () => {
    const tele = await freshSdk();
    expect(tele.successFromExitCode(2)).toBe(false);
  });
  it("exit 127 = failure", async () => {
    const tele = await freshSdk();
    expect(tele.successFromExitCode(127)).toBe(false);
  });
  it("undefined treated as 0 (success)", async () => {
    const tele = await freshSdk();
    expect(tele.successFromExitCode(undefined)).toBe(true);
  });
  it("null treated as 0 (success)", async () => {
    const tele = await freshSdk();
    expect(tele.successFromExitCode(null)).toBe(true);
  });
  it("string '0' coerced to success (Node 22 widened exitCode type)", async () => {
    const tele = await freshSdk();
    expect(tele.successFromExitCode("0")).toBe(true);
  });
  it("string '1' coerced to success", async () => {
    const tele = await freshSdk();
    expect(tele.successFromExitCode("1")).toBe(true);
  });
  it("string '2' coerced to failure", async () => {
    const tele = await freshSdk();
    expect(tele.successFromExitCode("2")).toBe(false);
  });
  it("unparseable string = failure", async () => {
    const tele = await freshSdk();
    expect(tele.successFromExitCode("oops")).toBe(false);
  });
  it("negative exit codes return false (out of POSIX 0-255 range)", async () => {
    const tele = await freshSdk();
    expect(tele.successFromExitCode(-1)).toBe(false);
  });
  it("exit codes > 255 return false (out of POSIX 0-255 range)", async () => {
    const tele = await freshSdk();
    expect(tele.successFromExitCode(256)).toBe(false);
    expect(tele.successFromExitCode(999)).toBe(false);
    expect(tele.successFromExitCode(Number.MAX_SAFE_INTEGER)).toBe(false);
  });
  it("Infinity / -Infinity return false", async () => {
    const tele = await freshSdk();
    expect(tele.successFromExitCode(Number.POSITIVE_INFINITY)).toBe(false);
    expect(tele.successFromExitCode(Number.NEGATIVE_INFINITY)).toBe(false);
  });
});

describe("successFromExitCode with semanticSuccessCodes", () => {
  it("exit 2 with semanticSuccessCodes [2] = success (ai-trust not-found is a working outcome)", async () => {
    const tele = await freshSdk();
    expect(tele.successFromExitCode(2, [2])).toBe(true);
  });
  it("exit 3 with semanticSuccessCodes [2] = failure (only listed codes are semantic)", async () => {
    const tele = await freshSdk();
    expect(tele.successFromExitCode(3, [2])).toBe(false);
  });
  it("exit 1 with semanticSuccessCodes [2] = success (POSIX convention still applies)", async () => {
    const tele = await freshSdk();
    expect(tele.successFromExitCode(1, [2])).toBe(true);
  });
  it("exit 0 with semanticSuccessCodes [2] = success", async () => {
    const tele = await freshSdk();
    expect(tele.successFromExitCode(0, [2])).toBe(true);
  });
  it("multiple semantic codes: [2, 3, 4] honored independently", async () => {
    const tele = await freshSdk();
    expect(tele.successFromExitCode(2, [2, 3, 4])).toBe(true);
    expect(tele.successFromExitCode(3, [2, 3, 4])).toBe(true);
    expect(tele.successFromExitCode(4, [2, 3, 4])).toBe(true);
    expect(tele.successFromExitCode(5, [2, 3, 4])).toBe(false);
  });
  it("out-of-range value in semanticSuccessCodes is still rejected (validation wins)", async () => {
    const tele = await freshSdk();
    expect(tele.successFromExitCode(256, [256])).toBe(false);
    expect(tele.successFromExitCode(-1, [-1])).toBe(false);
  });
  it("non-finite value still rejected even if exit is otherwise listed (validation wins)", async () => {
    const tele = await freshSdk();
    expect(tele.successFromExitCode(Number.POSITIVE_INFINITY, [Number.POSITIVE_INFINITY as number])).toBe(false);
    expect(tele.successFromExitCode("oops", [2])).toBe(false);
  });
  it("empty semanticSuccessCodes [] = same as undefined (no override)", async () => {
    const tele = await freshSdk();
    expect(tele.successFromExitCode(2, [])).toBe(false);
    expect(tele.successFromExitCode(0, [])).toBe(true);
    expect(tele.successFromExitCode(1, [])).toBe(true);
  });
  it("undefined exit code with semanticSuccessCodes still treats as 0 = success", async () => {
    const tele = await freshSdk();
    expect(tele.successFromExitCode(undefined, [2])).toBe(true);
    expect(tele.successFromExitCode(null, [2])).toBe(true);
  });
  it("string exit code with semanticSuccessCodes parses then checks", async () => {
    const tele = await freshSdk();
    expect(tele.successFromExitCode("2", [2])).toBe(true);
    expect(tele.successFromExitCode("3", [2])).toBe(false);
  });
  it("backward compatibility: omitting the second arg is identical to passing undefined", async () => {
    const tele = await freshSdk();
    expect(tele.successFromExitCode(2)).toBe(tele.successFromExitCode(2, undefined));
    expect(tele.successFromExitCode(0)).toBe(tele.successFromExitCode(0, undefined));
    expect(tele.successFromExitCode(127)).toBe(tele.successFromExitCode(127, undefined));
  });
});

describe("install_id stability", () => {
  it("status() returns the same install_id across processes for the same machine", async () => {
    const a = await freshSdk();
    const idA = a.status().installId;
    const b = await freshSdk();
    const idB = b.status().installId;
    expect(idA).toBe(idB);
    // shape is a v4-ish UUID
    expect(idA).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-8[0-9a-f]{3}-[0-9a-f]{12}$/);
  });

  it("install_id is non-empty even when no config file existed yet", async () => {
    const tele = await freshSdk();
    const s = tele.status();
    expect(s.installId).toBeTruthy();
    expect(s.installId.length).toBeGreaterThan(0);
  });

  it("install_id does not leak plaintext hostname (hash is irreversible)", async () => {
    const tele = await freshSdk();
    const host = (await import("node:os")).hostname();
    const id = tele.status().installId;
    if (host && host !== "localhost" && host.length >= 4) {
      // hostname substring must not appear in the install_id
      expect(id.toLowerCase()).not.toContain(host.toLowerCase());
    }
    // Always: install_id is a v4-shaped UUID, not a raw identifier
    expect(id).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-8[0-9a-f]{3}-[0-9a-f]{12}$/);
  });
});

describe("flush", () => {
  it("waits for in-flight fetches before resolving", async () => {
    // A 1.5s slow request — process.exit() would kill it without flush().
    let resolveFetch: (v: Response) => void = () => {};
    fetchMock.mockImplementationOnce(
      () =>
        new Promise<Response>((r) => {
          resolveFetch = r;
        }),
    );
    const tele = await freshSdk();
    await tele.init({ tool: "dvaa", version: "0.8.1" });
    tele.start(); // fire-and-forget; doesn't await internally
    let flushDone = false;
    const flushPromise = tele.flush().then(() => {
      flushDone = true;
    });
    expect(flushDone).toBe(false);
    resolveFetch(new Response(null, { status: 204 }));
    await flushPromise;
    expect(flushDone).toBe(true);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("is a no-op with no in-flight events", async () => {
    const tele = await freshSdk();
    await expect(tele.flush()).resolves.toBeUndefined();
  });
});
