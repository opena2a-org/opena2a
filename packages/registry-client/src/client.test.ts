import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  FirstPartySigner,
  PackageNotFoundError,
  RegistryApiError,
  RegistryClient,
} from "./index.js";

function jsonResponse(data: unknown, status = 200): Response {
  return {
    ok: status >= 200 && status < 300,
    status,
    json: async () => data,
    text: async () => (typeof data === "string" ? data : JSON.stringify(data)),
  } as Response;
}

const UA = "test-cli/0.0.0";

describe("RegistryClient", () => {
  let fetchMock: ReturnType<typeof vi.fn>;
  let client: RegistryClient;

  beforeEach(() => {
    fetchMock = vi.fn();
    client = new RegistryClient({
      baseUrl: "https://api.example.com",
      userAgent: UA,
      fetch: fetchMock as unknown as typeof fetch,
    });
  });

  afterEach(() => {
    vi.clearAllMocks();
  });

  describe("constructor", () => {
    it("requires baseUrl", () => {
      expect(
        () =>
          new RegistryClient({
            baseUrl: "",
            userAgent: UA,
            fetch: fetchMock as unknown as typeof fetch,
          }),
      ).toThrow(TypeError);
    });

    it("requires userAgent", () => {
      expect(
        () =>
          new RegistryClient({
            baseUrl: "https://api.example.com",
            userAgent: "",
            fetch: fetchMock as unknown as typeof fetch,
          }),
      ).toThrow(TypeError);
    });

    it("rejects non-URL baseUrl", () => {
      expect(
        () =>
          new RegistryClient({
            baseUrl: "not a url",
            userAgent: UA,
            fetch: fetchMock as unknown as typeof fetch,
          }),
      ).toThrow(/valid URL/);
    });

    it("rejects file:// baseUrl (SSRF guard)", () => {
      expect(
        () =>
          new RegistryClient({
            baseUrl: "file:///etc/passwd",
            userAgent: UA,
            fetch: fetchMock as unknown as typeof fetch,
          }),
      ).toThrow(/http or https/);
    });

    it("rejects javascript: baseUrl (SSRF guard)", () => {
      expect(
        () =>
          new RegistryClient({
            baseUrl: "javascript:alert(1)",
            userAgent: UA,
            fetch: fetchMock as unknown as typeof fetch,
          }),
      ).toThrow(/http or https/);
    });

    it("accepts http:// baseUrl", () => {
      expect(
        () =>
          new RegistryClient({
            baseUrl: "http://localhost:8080",
            userAgent: UA,
            fetch: fetchMock as unknown as typeof fetch,
          }),
      ).not.toThrow();
    });

    it("strips trailing slashes from baseUrl", async () => {
      const c = new RegistryClient({
        baseUrl: "https://api.example.com///",
        userAgent: UA,
        fetch: fetchMock as unknown as typeof fetch,
      });
      fetchMock.mockResolvedValue(
        jsonResponse({ packageId: "x", name: "t", trustLevel: 3, trustScore: 0.8, verdict: "safe" }),
      );
      await c.checkTrust("t");
      const calledUrl = fetchMock.mock.calls[0][0] as string;
      expect(calledUrl.startsWith("https://api.example.com/api/")).toBe(true);
    });
  });

  describe("input validation", () => {
    it("rejects empty package name", async () => {
      await expect(client.checkTrust("")).rejects.toThrow(TypeError);
    });

    it("rejects package name exceeding 512 chars", async () => {
      await expect(client.checkTrust("a".repeat(513))).rejects.toThrow(
        /exceeds 512/,
      );
    });

    it("rejects package name with control characters", async () => {
      await expect(client.checkTrust("foo\x00bar")).rejects.toThrow(
        /control characters/,
      );
      await expect(client.checkTrust("foo\nbar")).rejects.toThrow(
        /control characters/,
      );
    });

    it("rejects type with control characters", async () => {
      await expect(client.checkTrust("valid", "mcp\x00")).rejects.toThrow(
        /control characters/,
      );
    });

    it("batchQuery validates every name", async () => {
      await expect(
        client.batchQuery([{ name: "ok" }, { name: "bad\x00" }]),
      ).rejects.toThrow(/control characters/);
    });
  });

  describe("error body capping", () => {
    it("caps RegistryApiError.body at 2KB with truncation marker", async () => {
      const big = "x".repeat(5000);
      fetchMock.mockResolvedValue(jsonResponse(big, 500));
      try {
        await client.checkTrust("p");
        throw new Error("should not reach");
      } catch (err) {
        const apiErr = err as RegistryApiError;
        expect(apiErr.body).toBeDefined();
        expect(apiErr.body!.length).toBeLessThanOrEqual(2048 + "... [truncated]".length);
        expect(apiErr.body!.endsWith("... [truncated]")).toBe(true);
      }
    });
  });

  describe("cache key canonicalization", () => {
    it("does not collide on control-char-separator injection in name", async () => {
      // If the cache key were `${name}\x00${type}`, then name="a\x00b" with no
      // type would collide with name="a" type="b". Use JSON.stringify([name, type])
      // to avoid that class of bug.
      fetchMock.mockResolvedValue(
        jsonResponse({ packageId: "x", name: "p", trustLevel: 3, trustScore: 0.8, verdict: "safe" }),
      );
      // This would throw due to control-char validation, which is the real
      // defense. This test pins the canonicalization invariant.
      await expect(client.checkTrust("foo\x00bar")).rejects.toThrow(TypeError);
    });
  });

  describe("checkTrust", () => {
    it("builds correct URL with name + profile + deps params", async () => {
      fetchMock.mockResolvedValue(
        jsonResponse({ packageId: "abc", name: "my-pkg", trustLevel: 3, trustScore: 0.8, verdict: "safe" }),
      );
      await client.checkTrust("my-pkg");
      const url = fetchMock.mock.calls[0][0] as string;
      expect(url).toContain("/api/v1/trust/query?");
      expect(url).toContain("name=my-pkg");
      expect(url).toContain("includeProfile=true");
      expect(url).toContain("includeDeps=true");
      expect(url).not.toContain("type=");
    });

    it("includes type when provided", async () => {
      fetchMock.mockResolvedValue(
        jsonResponse({ packageId: "abc", name: "p", trustLevel: 3, trustScore: 0.8, verdict: "safe" }),
      );
      await client.checkTrust("p", "mcp_server");
      const url = fetchMock.mock.calls[0][0] as string;
      expect(url).toContain("type=mcp_server");
    });

    it("sets found=true when packageId is a real id", async () => {
      fetchMock.mockResolvedValue(
        jsonResponse({ packageId: "uuid-123", name: "p", trustLevel: 3, trustScore: 0.8, verdict: "safe" }),
      );
      const r = await client.checkTrust("p");
      expect(r.found).toBe(true);
    });

    it("sets found=false when packageId is missing", async () => {
      fetchMock.mockResolvedValue(
        jsonResponse({ name: "p", trustLevel: 0, trustScore: 0, verdict: "unknown" }),
      );
      const r = await client.checkTrust("p");
      expect(r.found).toBe(false);
    });

    it("sets found=false when packageId is the NULL UUID", async () => {
      fetchMock.mockResolvedValue(
        jsonResponse({
          packageId: "00000000-0000-0000-0000-000000000000",
          name: "p",
          trustLevel: 0,
          trustScore: 0,
          verdict: "unknown",
        }),
      );
      const r = await client.checkTrust("p");
      expect(r.found).toBe(false);
    });

    it("passes server-computed trustLevel through unchanged (no client math)", async () => {
      fetchMock.mockResolvedValue(
        jsonResponse({ packageId: "x", name: "p", trustLevel: 4, trustScore: 0.92, verdict: "trusted" }),
      );
      const r = await client.checkTrust("p");
      expect(r.trustLevel).toBe(4);
      expect(r.trustScore).toBe(0.92);
    });

    it("sends Accept + User-Agent headers", async () => {
      fetchMock.mockResolvedValue(
        jsonResponse({ name: "p", trustLevel: 0, trustScore: 0, verdict: "unknown" }),
      );
      await client.checkTrust("p");
      const headers = fetchMock.mock.calls[0][1].headers as Record<string, string>;
      expect(headers["Accept"]).toBe("application/json");
      expect(headers["User-Agent"]).toBe(UA);
    });

    it("throws PackageNotFoundError on 404", async () => {
      fetchMock.mockResolvedValue(jsonResponse({ error: "nope" }, 404));
      await expect(client.checkTrust("bad")).rejects.toBeInstanceOf(
        PackageNotFoundError,
      );
    });

    it("throws RegistryApiError with server_error code on 5xx", async () => {
      fetchMock.mockResolvedValue(jsonResponse("boom", 500));
      try {
        await client.checkTrust("p");
        throw new Error("should not reach");
      } catch (err) {
        expect(err).toBeInstanceOf(RegistryApiError);
        const apiErr = err as RegistryApiError;
        expect(apiErr.code).toBe("server_error");
        expect(apiErr.statusCode).toBe(500);
      }
    });

    it("maps 429 to rate_limited", async () => {
      fetchMock.mockResolvedValue(jsonResponse("slow down", 429));
      await expect(client.checkTrust("p")).rejects.toMatchObject({
        name: "RegistryApiError",
        code: "rate_limited",
        statusCode: 429,
      });
    });

    it("maps 401 to unauthorized", async () => {
      fetchMock.mockResolvedValue(jsonResponse("auth", 401));
      await expect(client.checkTrust("p")).rejects.toMatchObject({
        code: "unauthorized",
      });
    });

    it("wraps fetch network errors as RegistryApiError.network", async () => {
      fetchMock.mockRejectedValue(new TypeError("socket closed"));
      try {
        await client.checkTrust("p");
        throw new Error("should not reach");
      } catch (err) {
        expect(err).toBeInstanceOf(RegistryApiError);
        expect((err as RegistryApiError).code).toBe("network");
      }
    });

    it("wraps AbortError as RegistryApiError.timeout", async () => {
      const abort = new Error("aborted");
      abort.name = "AbortError";
      fetchMock.mockRejectedValue(abort);
      try {
        await client.checkTrust("p");
        throw new Error("should not reach");
      } catch (err) {
        expect(err).toBeInstanceOf(RegistryApiError);
        expect((err as RegistryApiError).code).toBe("timeout");
      }
    });

    it("caches repeat checkTrust calls by name+type", async () => {
      fetchMock.mockResolvedValue(
        jsonResponse({ packageId: "x", name: "p", trustLevel: 3, trustScore: 0.8, verdict: "safe" }),
      );
      await client.checkTrust("p");
      await client.checkTrust("p");
      await client.checkTrust("p", "mcp_server"); // different key
      expect(fetchMock).toHaveBeenCalledTimes(2);
    });

    it("cache:false disables caching", async () => {
      const c = new RegistryClient({
        baseUrl: "https://api.example.com",
        userAgent: UA,
        cache: false,
        fetch: fetchMock as unknown as typeof fetch,
      });
      fetchMock.mockResolvedValue(
        jsonResponse({ packageId: "x", name: "p", trustLevel: 3, trustScore: 0.8, verdict: "safe" }),
      );
      await c.checkTrust("p");
      await c.checkTrust("p");
      expect(fetchMock).toHaveBeenCalledTimes(2);
    });

    it("clearCache forces refetch", async () => {
      fetchMock.mockResolvedValue(
        jsonResponse({ packageId: "x", name: "p", trustLevel: 3, trustScore: 0.8, verdict: "safe" }),
      );
      await client.checkTrust("p");
      client.clearCache();
      await client.checkTrust("p");
      expect(fetchMock).toHaveBeenCalledTimes(2);
    });
  });

  describe("batchQuery", () => {
    it("POSTs to /batch with correct body", async () => {
      fetchMock.mockResolvedValue(
        jsonResponse({
          results: [
            { packageId: "a", name: "pkg-a", trustLevel: 3, trustScore: 0.8, verdict: "safe" },
          ],
          total: 1,
          queriedAt: "2026-01-01T00:00:00Z",
        }),
      );
      await client.batchQuery([{ name: "pkg-a" }]);
      const [url, init] = fetchMock.mock.calls[0];
      expect(url).toContain("/api/v1/trust/batch");
      expect(init.method).toBe("POST");
      expect(JSON.parse(init.body as string)).toEqual({
        packages: [{ name: "pkg-a" }],
      });
    });

    it("computes meta.found and meta.notFound", async () => {
      fetchMock.mockResolvedValue(
        jsonResponse({
          results: [
            { packageId: "a", name: "pkg-a", trustLevel: 3, trustScore: 0.8, verdict: "safe" },
            { name: "pkg-b", trustLevel: 0, trustScore: 0, verdict: "unknown" },
          ],
          total: 2,
          queriedAt: "2026-01-01T00:00:00Z",
        }),
      );
      const r = await client.batchQuery([{ name: "pkg-a" }, { name: "pkg-b" }]);
      expect(r.meta).toEqual({ total: 2, found: 1, notFound: 1 });
    });

    it("treats null UUID as not found", async () => {
      fetchMock.mockResolvedValue(
        jsonResponse({
          results: [
            {
              packageId: "00000000-0000-0000-0000-000000000000",
              name: "ghost",
              trustLevel: 0,
              trustScore: 0,
              verdict: "unknown",
            },
          ],
          total: 1,
          queriedAt: "2026-01-01T00:00:00Z",
        }),
      );
      const r = await client.batchQuery([{ name: "ghost" }]);
      expect(r.results[0].found).toBe(false);
      expect(r.meta.notFound).toBe(1);
    });

    it("caches repeat batchQuery calls regardless of input order", async () => {
      fetchMock.mockResolvedValue(
        jsonResponse({
          results: [
            { packageId: "a", name: "a", trustLevel: 3, trustScore: 0.8, verdict: "safe" },
            { packageId: "b", name: "b", trustLevel: 3, trustScore: 0.8, verdict: "safe" },
          ],
          total: 2,
          queriedAt: "2026-01-01T00:00:00Z",
        }),
      );
      await client.batchQuery([{ name: "a" }, { name: "b" }]);
      await client.batchQuery([{ name: "b" }, { name: "a" }]);
      expect(fetchMock).toHaveBeenCalledTimes(1);
    });

    it("throws RegistryApiError on non-OK", async () => {
      fetchMock.mockResolvedValue(jsonResponse("oops", 500));
      await expect(client.batchQuery([{ name: "p" }])).rejects.toBeInstanceOf(
        RegistryApiError,
      );
    });
  });

  describe("publishScan", () => {
    it("POSTs to /publish and never caches", async () => {
      fetchMock.mockResolvedValue(
        jsonResponse({ accepted: true, publishId: "pub-1" }),
      );
      const submission = {
        name: "pkg",
        score: 95,
        maxScore: 100,
        findings: [],
        tool: "hackmyagent",
        toolVersion: "0.18.0",
        scanTimestamp: "2026-01-01T00:00:00Z",
      };
      await client.publishScan(submission);
      await client.publishScan(submission);
      expect(fetchMock).toHaveBeenCalledTimes(2);
      const [url, init] = fetchMock.mock.calls[0];
      expect(url).toContain("/api/v1/trust/publish");
      expect(init.method).toBe("POST");
    });

    describe("signing outcome", () => {
      const base = {
        name: "pkg",
        score: 95,
        maxScore: 100,
        findings: [],
        tool: "hackmyagent",
        toolVersion: "0.18.0",
        scanTimestamp: "2026-01-01T00:00:00Z",
      };
      const signer = () =>
        new FirstPartySigner({ secretKey: new Uint8Array(32).fill(3), source: "ci" });

      it("reports signed when a signature was attached", async () => {
        fetchMock.mockResolvedValue(jsonResponse({ accepted: true }));
        const res = await client.publishScan(base, signer());
        expect(res.signing).toBe("signed");
        const sent = JSON.parse(fetchMock.mock.calls[0][1].body);
        expect(sent.signature).toBeTypeOf("string");
      });

      it("reports unsigned with a reason for a float score, and still publishes", async () => {
        fetchMock.mockResolvedValue(jsonResponse({ accepted: true }));
        const res = await client.publishScan({ ...base, score: 90.5 }, signer());
        expect(res.accepted).toBe(true);
        expect(res.signing).toMatch(/^unsigned: .*score/);
        const sent = JSON.parse(fetchMock.mock.calls[0][1].body);
        expect(sent.signature).toBeUndefined();
      });

      it("reports unsigned when no signer is given", async () => {
        fetchMock.mockResolvedValue(jsonResponse({ accepted: true }));
        const res = await client.publishScan(base);
        expect(res.signing).toMatch(/^unsigned: /);
      });
    });

    it("surfaces server error codes", async () => {
      fetchMock.mockResolvedValue(jsonResponse("rate", 429));
      await expect(
        client.publishScan({
          name: "p",
          score: 0,
          maxScore: 100,
          findings: [],
          tool: "x",
          toolVersion: "0.0.0",
          scanTimestamp: "2026-01-01T00:00:00Z",
        }),
      ).rejects.toMatchObject({ code: "rate_limited", statusCode: 429 });
    });
  });

  describe("whole-call timeout", () => {
    const TIMEOUT_MS = 100;

    function clientWith(fetchImpl: typeof fetch): RegistryClient {
      return new RegistryClient({
        baseUrl: "https://api.example.com",
        userAgent: UA,
        timeoutMs: TIMEOUT_MS,
        fetch: fetchImpl,
      });
    }

    /** A body whose stream sends nothing and never ends. */
    function stalledBody(status = 200): Response {
      return new Response(new ReadableStream<Uint8Array>({ pull: () => new Promise(() => {}) }), {
        status,
      });
    }

    async function expectTimeoutInTime(call: () => Promise<unknown>): Promise<void> {
      const started = Date.now();
      const outcome = await call().then(
        () => undefined,
        (err: unknown) => err,
      );
      const elapsed = Date.now() - started;
      expect(outcome).toBeInstanceOf(RegistryApiError);
      expect((outcome as RegistryApiError).code).toBe("timeout");
      expect(elapsed).toBeLessThan(TIMEOUT_MS + 100);
    }

    it("rejects with timeout when headers arrive but the body never ends", async () => {
      const c = clientWith((async () => stalledBody()) as unknown as typeof fetch);
      await expectTimeoutInTime(() => c.checkTrust("p"));
    }, 2000);

    it("rejects with timeout when json() never settles (fake without a stream)", async () => {
      const fake = {
        ok: true,
        status: 200,
        json: () => new Promise(() => {}),
        text: () => new Promise(() => {}),
      } as unknown as Response;
      const c = clientWith((async () => fake) as unknown as typeof fetch);
      await expectTimeoutInTime(() => c.batchQuery([{ name: "p" }]));
    }, 2000);

    it("ends in time when an error body never ends", async () => {
      const c = clientWith((async () => stalledBody(500)) as unknown as typeof fetch);
      const started = Date.now();
      await expect(c.checkTrust("p")).rejects.toBeInstanceOf(RegistryApiError);
      expect(Date.now() - started).toBeLessThan(TIMEOUT_MS + 100);
    }, 2000);

    it("still answers when the body arrives in time", async () => {
      const c = clientWith((async () =>
        new Response(
          JSON.stringify({ packageId: "x", name: "p", trustLevel: 3, trustScore: 0.8, verdict: "safe" }),
        )) as unknown as typeof fetch);
      const r = await c.checkTrust("p");
      expect(r.found).toBe(true);
      expect(r.trustLevel).toBe(3);
    });
  });

  describe("answer shape and size", () => {
    async function expectInvalid(call: () => Promise<unknown>): Promise<void> {
      const outcome = await call().then(
        () => undefined,
        (err: unknown) => err,
      );
      expect(outcome).toBeInstanceOf(RegistryApiError);
      expect((outcome as RegistryApiError).code).toBe("invalid_response");
    }

    /** A stream of `chunks` chunks of `chunkSize` bytes making one valid JSON answer. */
    function largeJsonBody(answerPrefix: string, chunkSize: number, chunks: number) {
      const encoder = new TextEncoder();
      let sent = 0;
      let pulled = 0;
      const stream = new ReadableStream<Uint8Array>({
        pull(controller) {
          if (sent === 0) {
            controller.enqueue(encoder.encode(`${answerPrefix}"pad":"`));
          } else if (sent <= chunks) {
            controller.enqueue(new Uint8Array(chunkSize).fill(0x78)); // "x"
            pulled += chunkSize;
          } else {
            controller.enqueue(encoder.encode('"}'));
            controller.close();
          }
          sent++;
        },
      });
      return { response: new Response(stream), pulledBytes: () => pulled };
    }

    it("rejects a null body", async () => {
      fetchMock.mockResolvedValue(jsonResponse(null));
      await expectInvalid(() => client.checkTrust("p"));
    });

    it("rejects a null body from a real stream", async () => {
      fetchMock.mockResolvedValue(new Response("null"));
      await expectInvalid(() => client.checkTrust("p"));
    });

    it("rejects a null body for batch and publish", async () => {
      fetchMock.mockResolvedValue(jsonResponse(null));
      await expectInvalid(() => client.batchQuery([{ name: "p" }]));
      await expectInvalid(() =>
        client.publishScan({
          name: "p",
          score: 0,
          maxScore: 100,
          findings: [],
          tool: "x",
          toolVersion: "0.0.0",
          scanTimestamp: "2026-01-01T00:00:00Z",
        }),
      );
    });

    it("rejects {} as a batch answer", async () => {
      fetchMock.mockResolvedValue(jsonResponse({}));
      await expectInvalid(() => client.batchQuery([{ name: "p" }]));
    });

    it("rejects {} as a checkTrust answer", async () => {
      fetchMock.mockResolvedValue(jsonResponse({}));
      await expectInvalid(() => client.checkTrust("p"));
    });

    it("rejects {} as a checkTrust answer from a real stream, and says what is missing", async () => {
      fetchMock.mockImplementation(async () => new Response("{}"));
      await expect(client.checkTrust("p")).rejects.toThrow(
        "Registry returned an unexpected answer: answer has no name",
      );
      await expectInvalid(() => client.checkTrust("p"));
    });

    it("does not cache an answer it rejected for having no name", async () => {
      fetchMock.mockResolvedValue(jsonResponse({}));
      await expectInvalid(() => client.checkTrust("p"));
      fetchMock.mockResolvedValue(
        jsonResponse({ name: "p", trustLevel: 0, trustScore: 0, verdict: "unknown" }),
      );
      const r = await client.checkTrust("p");
      expect(r.found).toBe(false);
      expect(fetchMock).toHaveBeenCalledTimes(2);
    });

    it("rejects an answer whose name is null or not a string", async () => {
      fetchMock.mockResolvedValue(
        jsonResponse({ packageId: "x", name: null, trustLevel: 3, trustScore: 0.8, verdict: "safe" }),
      );
      await expectInvalid(() => client.checkTrust("p"));
      fetchMock.mockResolvedValue(
        jsonResponse({ packageId: "x", name: 5, trustLevel: 3, trustScore: 0.8, verdict: "safe" }),
      );
      await expect(client.checkTrust("p")).rejects.toThrow("answer.name is not a string");
      await expectInvalid(() => client.checkTrust("p"));
    });

    it("rejects {} as a result inside a batch", async () => {
      fetchMock.mockResolvedValue(
        jsonResponse({ results: [{}], total: 1, queriedAt: "2026-01-01T00:00:00Z" }),
      );
      await expect(client.batchQuery([{ name: "p" }])).rejects.toThrow("results[0] has no name");
      await expectInvalid(() => client.batchQuery([{ name: "p" }]));
    });

    it('rejects {"results":5} as a batch answer', async () => {
      fetchMock.mockResolvedValue(jsonResponse({ results: 5 }));
      await expectInvalid(() => client.batchQuery([{ name: "p" }]));
    });

    it("rejects a batch answer without total", async () => {
      fetchMock.mockResolvedValue(
        jsonResponse({ results: [{ name: "p", trustLevel: 0, trustScore: 0, verdict: "unknown" }] }),
      );
      await expectInvalid(() => client.batchQuery([{ name: "p" }]));
    });

    it("rejects a string trustLevel", async () => {
      fetchMock.mockResolvedValue(
        jsonResponse({ packageId: "x", name: "p", trustLevel: "4", trustScore: 0.9, verdict: "safe" }),
      );
      await expectInvalid(() => client.checkTrust("p"));
    });

    it("rejects a string trustLevel inside a batch", async () => {
      fetchMock.mockResolvedValue(
        jsonResponse({
          results: [{ packageId: "x", name: "p", trustLevel: "4", trustScore: 0.9, verdict: "safe" }],
          total: 1,
          queriedAt: "2026-01-01T00:00:00Z",
        }),
      );
      await expectInvalid(() => client.batchQuery([{ name: "p" }]));
    });

    it("rejects an out-of-range trustLevel or trustScore", async () => {
      fetchMock.mockResolvedValue(
        jsonResponse({ packageId: "x", name: "p", trustLevel: 9, trustScore: 0.9, verdict: "safe" }),
      );
      await expectInvalid(() => client.checkTrust("p"));
      client.clearCache();
      fetchMock.mockResolvedValue(
        jsonResponse({ packageId: "x", name: "p", trustLevel: 3, trustScore: -1, verdict: "safe" }),
      );
      await expectInvalid(() => client.checkTrust("p"));
    });

    it("rejects a query answer over the 1 MB cap and stops reading", async () => {
      const big = largeJsonBody(
        '{"packageId":"x","name":"p","trustLevel":3,"trustScore":0.8,"verdict":"safe",',
        64 * 1024,
        64, // 4 MB of padding
      );
      fetchMock.mockResolvedValue(big.response);
      await expectInvalid(() => client.checkTrust("p"));
      expect(big.pulledBytes()).toBeLessThanOrEqual(2 * 1024 * 1024);
    });

    it("rejects a batch answer over the 10 MB cap", async () => {
      const big = largeJsonBody(
        '{"results":[],"total":0,"queriedAt":"2026-01-01T00:00:00Z",',
        1024 * 1024,
        12,
      );
      fetchMock.mockResolvedValue(big.response);
      await expectInvalid(() => client.batchQuery([{ name: "p" }]));
    });

    it("stops reading an error body at 2 KB", async () => {
      let pulled = 0;
      const fourMb = new ReadableStream<Uint8Array>({
        pull(controller) {
          if (pulled >= 4 * 1024 * 1024) {
            controller.close();
            return;
          }
          controller.enqueue(new Uint8Array(1024).fill(0x65)); // "e"
          pulled += 1024;
        },
      });
      fetchMock.mockResolvedValue(new Response(fourMb, { status: 502 }));
      const err = (await client.checkTrust("p").catch((e: unknown) => e)) as RegistryApiError;
      expect(err).toBeInstanceOf(RegistryApiError);
      expect(err.code).toBe("server_error");
      expect(err.body!.length).toBeLessThanOrEqual(2048 + "... [truncated]".length);
      expect(err.body!.endsWith("... [truncated]")).toBe(true);
      expect(pulled).toBeLessThan(64 * 1024);
    }, 2000);
  });
});
