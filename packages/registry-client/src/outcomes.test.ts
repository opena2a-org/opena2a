/**
 * Every way a call can end is a typed outcome with a message a person can act
 * on. These tests cover what a caller is told when the registry limits the
 * rate, when the network fails, when a status is not a success, when an option
 * of the constructor is wrong, and what the cache gives back.
 *
 * One test opens a port on 127.0.0.1 and closes it again to get a real
 * refused connection from the runtime's own `fetch`; the others use a fake.
 */
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { RegistryApiError, RegistryClient, type TrustAnswer } from "./index.js";

const UA = "test-cli/0.0.0";
const BASE = "https://api.example.com";

function answer(name: string, extra: Record<string, unknown> = {}): Record<string, unknown> {
  return { packageId: `id-${name}`, name, trustLevel: 3, trustScore: 0.8, verdict: "safe", ...extra };
}

function json(data: unknown, init: ResponseInit = {}): Response {
  return new Response(JSON.stringify(data), init);
}

async function failure(call: () => Promise<unknown>): Promise<RegistryApiError> {
  const outcome = await call().then(
    () => undefined,
    (err: unknown) => err,
  );
  expect(outcome).toBeInstanceOf(RegistryApiError);
  return outcome as RegistryApiError;
}

/** What the runtime's fetch rejects with: "fetch failed", the reason kept in `cause`. */
function fetchFailed(code: string, message: string): TypeError {
  return new TypeError("fetch failed", { cause: Object.assign(new Error(message), { code }) });
}

describe("what a caller is told when a call fails", () => {
  let fetchMock: ReturnType<typeof vi.fn>;
  let client: RegistryClient;

  beforeEach(() => {
    fetchMock = vi.fn();
    client = new RegistryClient({
      baseUrl: BASE,
      userAgent: UA,
      fetch: fetchMock as unknown as typeof fetch,
    });
  });

  describe("429 and Retry-After", () => {
    it("exposes the seconds of a Retry-After header and names them in the message", async () => {
      fetchMock.mockResolvedValue(
        new Response("slow down", { status: 429, headers: { "Retry-After": "30" } }),
      );
      const err = await failure(() => client.checkTrust("p"));
      expect(err.code).toBe("rate_limited");
      expect(err.statusCode).toBe(429);
      expect(err.retryAfterSeconds).toBe(30);
      expect(err.message).toContain("30 seconds");
    });

    it("turns a Retry-After date into seconds from now", async () => {
      const at = new Date(Date.now() + 90_000).toUTCString();
      fetchMock.mockResolvedValue(new Response("", { status: 429, headers: { "Retry-After": at } }));
      const err = await failure(() => client.batchQuery([{ name: "p" }]));
      expect(err.retryAfterSeconds).toBeGreaterThan(85);
      expect(err.retryAfterSeconds).toBeLessThanOrEqual(91);
    });

    it("leaves retryAfterSeconds unset when the header is absent or unusable", async () => {
      fetchMock.mockResolvedValue(new Response("", { status: 429 }));
      expect((await failure(() => client.checkTrust("p"))).retryAfterSeconds).toBeUndefined();
      fetchMock.mockResolvedValue(
        new Response("", { status: 429, headers: { "Retry-After": "soon" } }),
      );
      expect((await failure(() => client.checkTrust("p"))).retryAfterSeconds).toBeUndefined();
      // A hand-built response without headers must not break the call either.
      fetchMock.mockResolvedValue({ ok: false, status: 429, text: async () => "" });
      const bare = await failure(() => client.checkTrust("p"));
      expect(bare.code).toBe("rate_limited");
      expect(bare.retryAfterSeconds).toBeUndefined();
    });

    it("reads Retry-After on a 503 as well, and makes no second request", async () => {
      fetchMock.mockResolvedValue(new Response("", { status: 503, headers: { "Retry-After": "5" } }));
      const err = await failure(() => client.checkTrust("p"));
      expect(err.code).toBe("server_error");
      expect(err.retryAfterSeconds).toBe(5);
      expect(fetchMock).toHaveBeenCalledTimes(1);
    });
  });

  describe("network failures", () => {
    const cases: Array<{ code: string; reason: string; says: RegExp }> = [
      { code: "ECONNREFUSED", reason: "connect ECONNREFUSED 127.0.0.1:9", says: /refused/ },
      { code: "ENOTFOUND", reason: "getaddrinfo ENOTFOUND api.example.com", says: /host name was not found/ },
      { code: "CERT_HAS_EXPIRED", reason: "certificate has expired", says: /certificate/ },
      { code: "DEPTH_ZERO_SELF_SIGNED_CERT", reason: "self-signed certificate", says: /certificate/ },
      { code: "ECONNRESET", reason: "read ECONNRESET", says: /reset/ },
    ];

    for (const c of cases) {
      it(`names ${c.code} in the message and keeps the cause`, async () => {
        const thrown = fetchFailed(c.code, c.reason);
        fetchMock.mockRejectedValue(thrown);
        const err = await failure(() => client.checkTrust("p"));
        expect(err.code).toBe("network");
        expect(err.message).toMatch(c.says);
        expect(err.message).toContain(c.code);
        expect(err.message).toContain("api.example.com");
        expect(err.message).not.toBe("Registry network error: fetch failed");
        expect(err.cause).toBe(thrown);
      });
    }

    it("finds the reason inside an AggregateError (a host with several addresses)", async () => {
      const refused = Object.assign(new Error("connect ECONNREFUSED ::1:9"), { code: "ECONNREFUSED" });
      const thrown = new TypeError("fetch failed", { cause: new AggregateError([refused], "") });
      fetchMock.mockRejectedValue(thrown);
      const err = await failure(() => client.batchQuery([{ name: "p" }]));
      expect(err.message).toMatch(/refused/);
      expect(err.cause).toBe(thrown);
    });

    it("says what the runtime said when the reason has no known code", async () => {
      fetchMock.mockRejectedValue(new TypeError("fetch failed", { cause: new Error("bad port") }));
      const err = await failure(() => client.checkTrust("p"));
      expect(err.code).toBe("network");
      expect(err.message).toContain("fetch failed (bad port)");
    });

    it("names a refused connection that the runtime's own fetch reports", async () => {
      // A port that was open a moment ago and is closed now.
      const server = createServer();
      await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
      const { port } = server.address() as AddressInfo;
      await new Promise<void>((resolve) => server.close(() => resolve()));

      const real = new RegistryClient({ baseUrl: `http://127.0.0.1:${port}`, userAgent: UA });
      const err = await failure(() => real.checkTrust("p"));
      expect(err.code).toBe("network");
      expect(err.message).toMatch(/refused/);
      expect(err.message).toContain("ECONNREFUSED");
      expect(err.message).toContain(`127.0.0.1:${port}`);
      expect(err.cause).toBeInstanceOf(Error);
    }, 10_000);
  });

  describe("statuses that are not a success", () => {
    const statuses: Array<[number, string]> = [
      [408, "request_timeout"],
      [409, "conflict"],
      [413, "payload_too_large"],
      [422, "unprocessable"],
      [418, "client_error"],
      [500, "server_error"],
      [503, "server_error"],
    ];

    for (const [status, code] of statuses) {
      it(`${status} is ${code}`, async () => {
        fetchMock.mockResolvedValue(new Response("why", { status }));
        const err = await failure(() => client.batchQuery([{ name: "p" }]));
        expect(err.code).toBe(code);
        expect(err.statusCode).toBe(status);
        expect(err.body).toBe("why");
        // The status, and after it what to do.
        expect(err.message).toMatch(new RegExp(`^Registry API returned ${status}: \\S`));
      });
    }

    it("no 4xx status is server_error", async () => {
      for (let status = 400; status < 500; status++) {
        fetchMock.mockResolvedValue({ ok: false, status, text: async () => "" });
        const err = await failure(() => client.batchQuery([{ name: `p-${status}` }]));
        expect(err.code, `status ${status}`).not.toBe("server_error");
      }
    });
  });

  describe("no raw error of the runtime leaves the client", () => {
    it("a fetch that resolves to nothing is invalid_response", async () => {
      fetchMock.mockResolvedValue(undefined);
      expect((await failure(() => client.checkTrust("p"))).code).toBe("invalid_response");
    });

    it("a batch that is not an array is refused with the argument's name", async () => {
      await expect(client.batchQuery(null as unknown as [])).rejects.toThrow(
        /RegistryClient: packages must be an array/,
      );
      await expect(client.batchQuery([null] as unknown as [])).rejects.toThrow(
        /RegistryClient: each entry of packages/,
      );
      expect(fetchMock).not.toHaveBeenCalled();
    });

    it("a submission that cannot be written as JSON is refused before any request", async () => {
      const loop: Record<string, unknown> = {};
      loop.self = loop;
      await expect(client.publishScan(loop as never)).rejects.toThrow(
        /RegistryClient: submission cannot be written as JSON/,
      );
      expect(fetchMock).not.toHaveBeenCalled();
    });
  });
});

describe("constructor checks", () => {
  const make = (options: Record<string, unknown>): RegistryClient =>
    new RegistryClient({ baseUrl: BASE, userAgent: UA, ...options } as never);

  it.each([0, -1, Number.NaN, Number.POSITIVE_INFINITY, 2 ** 31, "5000", null])(
    "refuses timeoutMs %s and names the option",
    (value) => {
      expect(() => make({ timeoutMs: value })).toThrow(TypeError);
      expect(() => make({ timeoutMs: value })).toThrow(/RegistryClient: timeoutMs must be/);
    },
  );

  it.each([-1, Number.NaN, Number.POSITIVE_INFINITY, "60000", null])(
    "refuses cacheTtlMs %s and names the option",
    (value) => {
      expect(() => make({ cacheTtlMs: value })).toThrow(TypeError);
      expect(() => make({ cacheTtlMs: value })).toThrow(/RegistryClient: cacheTtlMs must be/);
    },
  );

  it("checks cacheTtlMs even when the cache is off", () => {
    expect(() => make({ cache: false, cacheTtlMs: -5 })).toThrow(/cacheTtlMs/);
  });

  it.each(["my-cli/1.0\r\nX-Other: 1", "my-cli/1.0\n", "my\tcli"])(
    "refuses a userAgent with a line break or control character (%j)",
    (value) => {
      expect(() => make({ userAgent: value })).toThrow(TypeError);
      expect(() => make({ userAgent: value })).toThrow(/RegistryClient: userAgent must not contain/);
    },
  );

  it("refuses a baseUrl with a query string", () => {
    expect(() => make({ baseUrl: `${BASE}/v2?tenant=a` })).toThrow(/RegistryClient: baseUrl .*query/);
    expect(() => make({ baseUrl: `${BASE}/?` })).toThrow(/RegistryClient: baseUrl .*query/);
  });

  it("refuses a baseUrl with a fragment", () => {
    expect(() => make({ baseUrl: `${BASE}/#top` })).toThrow(/RegistryClient: baseUrl .*fragment/);
  });

  it("refuses a baseUrl with credentials and does not repeat them", () => {
    // Built with the URL setters, from a word that is no login, so that this
    // file holds no URL with one.
    const word = "PLACEHOLDER";
    const withLogin = new URL(BASE);
    withLogin.username = "someone";
    withLogin.password = word;
    expect(withLogin.href).toContain(`${word}@`);
    let thrown: unknown;
    try {
      make({ baseUrl: withLogin.href });
    } catch (err) {
      thrown = err;
    }
    expect(thrown).toBeInstanceOf(TypeError);
    expect((thrown as Error).message).toMatch(/RegistryClient: baseUrl .*credentials/);
    expect((thrown as Error).message).not.toContain(word);
    expect((thrown as Error).message).not.toContain("someone");

    const userOnly = new URL(BASE);
    userOnly.username = "someone";
    expect(() => make({ baseUrl: userOnly.href })).toThrow(/credentials/);
  });

  it("refuses a cache or fetch option of the wrong type", () => {
    expect(() => make({ cache: "no" })).toThrow(/RegistryClient: cache must be/);
    expect(() => make({ fetch: "node-fetch" })).toThrow(/RegistryClient: fetch must be/);
  });

  it("accepts the smallest valid values and a baseUrl with a path", () => {
    expect(() => make({ timeoutMs: 1, cacheTtlMs: 0, baseUrl: `${BASE}/registry/` })).not.toThrow();
    expect(() => make({ timeoutMs: 2 ** 31 - 1 })).not.toThrow();
  });
});

describe("the cache", () => {
  let fetchMock: ReturnType<typeof vi.fn>;
  let client: RegistryClient;

  /** Answers a batch request with one result for each package asked, in the order asked. */
  function echoBatch(): void {
    fetchMock.mockImplementation(async (_url: string, init: RequestInit) => {
      const { packages } = JSON.parse(init.body as string) as { packages: Array<{ name: string }> };
      return json({
        results: packages.map((p) => answer(p.name)),
        total: packages.length,
        queriedAt: "2026-01-01T00:00:00Z",
      });
    });
  }

  beforeEach(() => {
    fetchMock = vi.fn();
    client = new RegistryClient({
      baseUrl: BASE,
      userAgent: UA,
      fetch: fetchMock as unknown as typeof fetch,
    });
  });

  it("answers a reordered batch from memory, in the order asked", async () => {
    echoBatch();
    const first = await client.batchQuery([{ name: "c" }, { name: "a" }, { name: "b" }]);
    expect(first.results.map((r) => r.name)).toEqual(["c", "a", "b"]);

    const second = await client.batchQuery([{ name: "b" }, { name: "c" }, { name: "a" }]);
    expect(second.results.map((r) => r.name)).toEqual(["b", "c", "a"]);
    expect(second.meta).toEqual(first.meta);

    const third = await client.batchQuery([{ name: "a" }, { name: "b" }, { name: "c" }]);
    expect(third.results.map((r) => r.name)).toEqual(["a", "b", "c"]);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("keeps a package asked twice in both of its places", async () => {
    echoBatch();
    await client.batchQuery([{ name: "a" }, { name: "b" }, { name: "a" }]);
    const again = await client.batchQuery([{ name: "b" }, { name: "a" }, { name: "a" }]);
    expect(again.results.map((r) => r.name)).toEqual(["b", "a", "a"]);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("does not reorder an answer that lacks a result for each package", async () => {
    // Two asked, one answered: there is no telling which package the result is for.
    fetchMock.mockImplementation(async () =>
      json({ results: [answer("a")], total: 2, queriedAt: "2026-01-01T00:00:00Z" }),
    );
    await client.batchQuery([{ name: "a" }, { name: "b" }]);
    await client.batchQuery([{ name: "a" }, { name: "b" }]);
    expect(fetchMock).toHaveBeenCalledTimes(1); // the same order is a hit
    await client.batchQuery([{ name: "b" }, { name: "a" }]);
    expect(fetchMock).toHaveBeenCalledTimes(2); // another order asks again
  });

  it("a change to a returned batch does not show in the next hit", async () => {
    echoBatch();
    const first = await client.batchQuery([{ name: "a" }, { name: "b" }]);
    first.results[0].trustLevel = 0;
    first.results[0].verdict = "changed by the caller";
    first.results.pop();
    first.meta.found = 99;

    const second = await client.batchQuery([{ name: "a" }, { name: "b" }]);
    expect(second.results.map((r) => r.name)).toEqual(["a", "b"]);
    expect(second.results[0].trustLevel).toBe(3);
    expect(second.results[0].verdict).toBe("safe");
    expect(second.meta).toEqual({ total: 2, found: 2, notFound: 0 });

    second.results[1].verdict = "changed again";
    const third = await client.batchQuery([{ name: "b" }, { name: "a" }]);
    expect(third.results[0].verdict).toBe("safe");
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("a change to a returned checkTrust answer does not show in the next hit", async () => {
    fetchMock.mockImplementation(async () =>
      json(answer("p", { dependencies: { totalDeps: 2, vulnerableDeps: 0 } })),
    );
    const first = await client.checkTrust("p");
    first.trustLevel = 0;
    (first.dependencies as { totalDeps: number }).totalDeps = 500;

    const second: TrustAnswer = await client.checkTrust("p");
    expect(second.trustLevel).toBe(3);
    expect(second.dependencies?.totalDeps).toBe(2);
    expect(second.found).toBe(true);
    expect(second).not.toBe(first);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("holds at most 50 batch answers: the oldest is asked for again", async () => {
    echoBatch();
    for (let i = 0; i < 51; i++) await client.batchQuery([{ name: `pkg-${i}` }]);
    expect(fetchMock).toHaveBeenCalledTimes(51);

    await client.batchQuery([{ name: "pkg-50" }]); // the newest is still held
    expect(fetchMock).toHaveBeenCalledTimes(51);
    await client.batchQuery([{ name: "pkg-0" }]); // the oldest was dropped
    expect(fetchMock).toHaveBeenCalledTimes(52);
  });

  it("holds at most 1000 single-package answers", async () => {
    fetchMock.mockImplementation(async (url: string) =>
      json(answer(new URL(url).searchParams.get("name") ?? "")),
    );
    for (let i = 0; i < 1001; i++) await client.checkTrust(`pkg-${i}`);
    expect(fetchMock).toHaveBeenCalledTimes(1001);

    await client.checkTrust("pkg-1000");
    expect(fetchMock).toHaveBeenCalledTimes(1001);
    await client.checkTrust("pkg-0");
    expect(fetchMock).toHaveBeenCalledTimes(1002);
  });
});
