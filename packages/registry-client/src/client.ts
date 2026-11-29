import {
  PackageNotFoundError,
  RegistryApiError,
  classifyHttpStatus,
} from "./errors.js";
import { TtlCache } from "./cache.js";
import type {
  BatchResponse,
  PackageQuery,
  PublishResponse,
  ScanSubmission,
  TrustAnswer,
} from "./types.js";
import type { FirstPartySigner } from "./signer.js";

const NULL_UUID = "00000000-0000-0000-0000-000000000000";
const MAX_PACKAGE_NAME_LENGTH = 512;
const MAX_ERROR_BODY_BYTES = 2048;
/** Largest successful answer read for a single-package query or a publish. */
const MAX_QUERY_BODY_BYTES = 1024 * 1024;
/** Largest successful answer read for a batch query. */
const MAX_BATCH_BODY_BYTES = 10 * 1024 * 1024;
const MIN_TRUST_LEVEL = 0;
const MAX_TRUST_LEVEL = 4;
/** Trust scores arrive as a 0-1 fraction or on a 0-100 scale; both are accepted. */
const MIN_TRUST_SCORE = 0;
const MAX_TRUST_SCORE = 100;
const CONTROL_CHAR_RE = /[\x00-\x1F\x7F]/;

function validatePackageName(name: string): void {
  if (typeof name !== "string" || name.length === 0) {
    throw new TypeError("RegistryClient: package name must be a non-empty string");
  }
  if (name.length > MAX_PACKAGE_NAME_LENGTH) {
    throw new TypeError(
      `RegistryClient: package name exceeds ${MAX_PACKAGE_NAME_LENGTH} chars (got ${name.length})`,
    );
  }
  if (CONTROL_CHAR_RE.test(name)) {
    throw new TypeError(
      "RegistryClient: package name contains control characters",
    );
  }
}

export interface RegistryClientOptions {
  /** Base URL for the registry, e.g. https://api.oa2a.org */
  baseUrl: string;
  /**
   * User-Agent string. Required so registry telemetry can attribute per-CLI.
   * Format: `<cli-name>/<cli-version>`, e.g. `ai-trust/0.3.1`.
   */
  userAgent: string;
  /**
   * Time limit in ms for a whole call: the wait for headers and the reading of
   * the body together. Default: 10000.
   */
  timeoutMs?: number;
  /** Enable in-memory TTL cache on read methods. Default: true. */
  cache?: boolean;
  /** TTL in ms for cached responses. Default: 60000. */
  cacheTtlMs?: number;
  /** Override fetch implementation (tests). */
  fetch?: typeof fetch;
}

interface RawBatchResponse {
  results: TrustAnswer[];
  total: number;
  queriedAt: string;
}

export class RegistryClient {
  private readonly baseUrl: string;
  private readonly userAgent: string;
  private readonly timeoutMs: number;
  private readonly fetchImpl: typeof fetch;
  private readonly trustCache?: TtlCache<TrustAnswer>;
  private readonly batchCache?: TtlCache<BatchResponse>;

  constructor(options: RegistryClientOptions) {
    if (!options.baseUrl) {
      throw new TypeError("RegistryClient: baseUrl is required");
    }
    if (!options.userAgent) {
      throw new TypeError("RegistryClient: userAgent is required");
    }
    let parsed: URL;
    try {
      parsed = new URL(options.baseUrl);
    } catch {
      throw new TypeError(
        `RegistryClient: baseUrl must be a valid URL (got ${JSON.stringify(options.baseUrl)})`,
      );
    }
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      throw new TypeError(
        `RegistryClient: baseUrl must use http or https (got ${parsed.protocol})`,
      );
    }
    this.baseUrl = options.baseUrl.replace(/\/+$/, "");
    this.userAgent = options.userAgent;
    this.timeoutMs = options.timeoutMs ?? 10000;
    this.fetchImpl = options.fetch ?? fetch;

    const cacheEnabled = options.cache ?? true;
    if (cacheEnabled) {
      const ttl = options.cacheTtlMs ?? 60000;
      this.trustCache = new TtlCache<TrustAnswer>(ttl);
      this.batchCache = new TtlCache<BatchResponse>(ttl);
    }
  }

  /** Clear all cached responses. */
  clearCache(): void {
    this.trustCache?.clear();
    this.batchCache?.clear();
  }

  async checkTrust(name: string, type?: string): Promise<TrustAnswer> {
    validatePackageName(name);
    if (type !== undefined && CONTROL_CHAR_RE.test(type)) {
      throw new TypeError("RegistryClient: type contains control characters");
    }
    const cacheKey = JSON.stringify([name, type ?? ""]);
    const hit = this.trustCache?.get(cacheKey);
    if (hit) return hit;

    const params = new URLSearchParams({
      name,
      includeProfile: "true",
      includeDeps: "true",
    });
    if (type) params.set("type", type);

    const url = `${this.baseUrl}/api/v1/trust/query?${params.toString()}`;
    const data = await this.request(url, { method: "GET" }, {
      maxBytes: MAX_QUERY_BODY_BYTES,
      validate: (value, status) => validateTrustAnswer(value, "answer", status),
      packageNameForNotFound: name,
    });
    data.found = !!data.packageId && data.packageId !== NULL_UUID;

    this.trustCache?.set(cacheKey, data);
    return data;
  }

  async batchQuery(packages: PackageQuery[]): Promise<BatchResponse> {
    for (const p of packages) {
      validatePackageName(p.name);
      if (p.type !== undefined && CONTROL_CHAR_RE.test(p.type)) {
        throw new TypeError("RegistryClient: type contains control characters");
      }
    }
    const cacheKey = canonicalBatchKey(packages);
    const hit = this.batchCache?.get(cacheKey);
    if (hit) return hit;

    const url = `${this.baseUrl}/api/v1/trust/batch`;
    const raw = await this.request(
      url,
      {
        method: "POST",
        body: JSON.stringify({ packages }),
        headers: { "Content-Type": "application/json" },
      },
      { maxBytes: MAX_BATCH_BODY_BYTES, validate: validateRawBatch },
    );

    for (const r of raw.results) {
      r.found = !!r.packageId && r.packageId !== NULL_UUID;
    }
    const found = raw.results.filter((r) => r.found).length;
    if (raw.total < found) {
      throw new RegistryApiError(
        `Registry returned an unexpected answer: batch total ${raw.total} is less than the ${found} packages found`,
        "invalid_response",
        200,
      );
    }
    const response: BatchResponse = {
      results: raw.results,
      meta: {
        total: raw.total,
        found,
        notFound: raw.total - found,
      },
    };

    this.batchCache?.set(cacheKey, response);
    return response;
  }

  /**
   * Publish scan results to the registry. Never cached.
   *
   * Pass a {@link FirstPartySigner} to self-tag privileged provenance: the signer stamps
   * `source`/`nonce`/`signedAt`/`signature`/`publicKey` onto the submission over the
   * server's strong canonical. Without a signer the scan is published as community (the
   * safe default). A signed claim the server can't verify (key not allowlisted, stale,
   * replayed) is silently downgraded to community by the registry — never rejected.
   *
   * The returned `signing` field says whether a signature was attached (`"signed"`) or why
   * not (`"unsigned: <reason>"`).
   */
  async publishScan(
    submission: ScanSubmission,
    signer?: FirstPartySigner,
  ): Promise<PublishResponse> {
    let body: ScanSubmission = submission;
    let signing: NonNullable<PublishResponse["signing"]> = "unsigned: no signer provided";
    if (signer) {
      // Stamping provenance must never crash a publish. If the signer rejects the scan
      // (e.g. a non-integer score), the scan is published unsigned — the registry records
      // it as community, rather than dropping the scan — and the reason is returned in
      // `PublishResponse.signing`.
      try {
        body = { ...submission, ...signer.sign(submission) };
        signing = "signed";
      } catch (err) {
        body = submission;
        const reason = err instanceof Error ? err.message : String(err);
        signing = `unsigned: ${reason}`;
      }
    }
    const url = `${this.baseUrl}/api/v1/trust/publish`;
    const response = await this.request(
      url,
      {
        method: "POST",
        body: JSON.stringify(body),
        headers: { "Content-Type": "application/json" },
      },
      { maxBytes: MAX_QUERY_BODY_BYTES, validate: validatePublish },
    );
    return { ...response, signing };
  }

  private async request<T>(
    url: string,
    init: RequestInit,
    options: RequestOptions<T>,
  ): Promise<T> {
    // One time limit for the whole call: the wait for headers and the reading
    // of the body both race the same deadline, so a server that sends headers
    // and then stalls still ends in a `timeout` error.
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;
    const deadline = new Promise<never>((_, reject) => {
      timer = setTimeout(() => {
        reject(timeoutError(this.timeoutMs));
        controller.abort();
      }, this.timeoutMs);
    });
    deadline.catch(() => {});
    try {
      return await this.send(url, init, options, controller.signal, deadline);
    } finally {
      clearTimeout(timer);
    }
  }

  private async send<T>(
    url: string,
    init: RequestInit,
    options: RequestOptions<T>,
    signal: AbortSignal,
    deadline: Promise<never>,
  ): Promise<T> {
    let response: Response;
    try {
      response = await within(
        this.fetchImpl(url, {
          ...init,
          signal,
          headers: {
            Accept: "application/json",
            "User-Agent": this.userAgent,
            ...(init.headers ?? {}),
          },
        }),
        deadline,
      );
    } catch (err) {
      if (err instanceof RegistryApiError) throw err;
      if (isAbortError(err)) throw timeoutError(this.timeoutMs);
      throw new RegistryApiError(
        `Registry network error: ${err instanceof Error ? err.message : String(err)}`,
        "network",
      );
    }

    if (!response.ok) {
      if (response.status === 404 && options.packageNameForNotFound) {
        discardBody(response);
        throw new PackageNotFoundError(options.packageNameForNotFound);
      }
      const body = await safeText(response, deadline);
      throw new RegistryApiError(
        `Registry API returned ${response.status}`,
        classifyHttpStatus(response.status),
        response.status,
        body,
      );
    }

    let data: unknown;
    const stream = bodyStream(response);
    if (stream) {
      let read: CappedRead;
      try {
        read = await readCapped(stream, options.maxBytes, deadline);
      } catch (err) {
        if (err instanceof RegistryApiError) throw err;
        if (isAbortError(err)) throw timeoutError(this.timeoutMs);
        throw new RegistryApiError(
          `Registry network error while reading the answer: ${err instanceof Error ? err.message : String(err)}`,
          "network",
          response.status,
        );
      }
      if (read.truncated) {
        throw new RegistryApiError(
          `Registry answer exceeds the ${options.maxBytes}-byte limit`,
          "invalid_response",
          response.status,
        );
      }
      try {
        data = JSON.parse(new TextDecoder().decode(read.bytes));
      } catch (err) {
        throw invalidJson(err, response.status);
      }
    } else {
      // Responses without a readable stream (hand-built fakes) fall back to json().
      try {
        data = await within(response.json() as Promise<unknown>, deadline);
      } catch (err) {
        if (err instanceof RegistryApiError) throw err;
        throw invalidJson(err, response.status);
      }
    }

    return options.validate(data, response.status);
  }
}

interface RequestOptions<T> {
  /** Largest body, in bytes, accepted for a successful answer. */
  maxBytes: number;
  /** Checks the parsed answer's shape; throws `invalid_response` on a mismatch. */
  validate: (data: unknown, status: number) => T;
  packageNameForNotFound?: string;
}

interface CappedRead {
  bytes: Uint8Array;
  /** True when the body had more than `maxBytes` bytes; `bytes` holds the first `maxBytes`. */
  truncated: boolean;
}

function within<T>(promise: Promise<T>, deadline: Promise<never>): Promise<T> {
  return Promise.race([promise, deadline]);
}

function timeoutError(timeoutMs: number): RegistryApiError {
  return new RegistryApiError(
    `Registry request timed out after ${timeoutMs}ms`,
    "timeout",
  );
}

function isAbortError(err: unknown): boolean {
  return (
    err instanceof Error &&
    (err.name === "AbortError" || err.name === "TimeoutError")
  );
}

function invalidJson(err: unknown, status: number): RegistryApiError {
  return new RegistryApiError(
    `Registry returned invalid JSON: ${err instanceof Error ? err.message : String(err)}`,
    "invalid_response",
    status,
  );
}

function bodyStream(response: Response): ReadableStream<Uint8Array> | undefined {
  const body = (response as { body?: unknown }).body;
  if (
    body &&
    typeof body === "object" &&
    typeof (body as ReadableStream).getReader === "function"
  ) {
    return body as ReadableStream<Uint8Array>;
  }
  return undefined;
}

function discardBody(response: Response): void {
  const stream = bodyStream(response);
  if (stream && !stream.locked) stream.cancel().catch(() => {});
}

/**
 * Read at most `maxBytes` bytes of a body, stopping (and cancelling the
 * stream) as soon as the limit is passed, so an oversized body is never held
 * in memory whole.
 */
async function readCapped(
  stream: ReadableStream<Uint8Array>,
  maxBytes: number,
  deadline: Promise<never>,
): Promise<CappedRead> {
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  let truncated = false;
  try {
    for (;;) {
      const { done, value } = await within(reader.read(), deadline);
      if (done) break;
      if (!value) continue;
      const chunk: Uint8Array =
        typeof value === "string" ? new TextEncoder().encode(value) : value;
      if (total + chunk.byteLength > maxBytes) {
        chunks.push(chunk.subarray(0, maxBytes - total));
        total = maxBytes;
        truncated = true;
        break;
      }
      chunks.push(chunk);
      total += chunk.byteLength;
    }
  } catch (err) {
    reader.cancel().catch(() => {});
    throw err;
  }
  if (truncated) reader.cancel().catch(() => {});
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    bytes.set(c, offset);
    offset += c.byteLength;
  }
  return { bytes, truncated };
}

async function safeText(
  response: Response,
  deadline: Promise<never>,
): Promise<string | undefined> {
  try {
    const stream = bodyStream(response);
    if (stream) {
      const { bytes, truncated } = await readCapped(
        stream,
        MAX_ERROR_BODY_BYTES,
        deadline,
      );
      const text = new TextDecoder().decode(bytes);
      return truncated ? text + "... [truncated]" : text;
    }
    const raw = await within(response.text(), deadline);
    if (raw.length > MAX_ERROR_BODY_BYTES) {
      return raw.slice(0, MAX_ERROR_BODY_BYTES) + "... [truncated]";
    }
    return raw;
  } catch {
    return undefined;
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function invalidShape(message: string, status: number): RegistryApiError {
  return new RegistryApiError(
    `Registry returned an unexpected answer: ${message}`,
    "invalid_response",
    status,
  );
}

function validateTrustAnswer(
  value: unknown,
  where: string,
  status: number,
): TrustAnswer {
  if (!isRecord(value)) {
    throw invalidShape(`${where} is not an object`, status);
  }
  const { packageId, trustLevel, trustScore } = value;
  if (packageId !== undefined && packageId !== null && typeof packageId !== "string") {
    throw invalidShape(`${where}.packageId is not a string`, status);
  }
  if (trustLevel !== undefined && trustLevel !== null) {
    if (
      typeof trustLevel !== "number" ||
      !Number.isInteger(trustLevel) ||
      trustLevel < MIN_TRUST_LEVEL ||
      trustLevel > MAX_TRUST_LEVEL
    ) {
      throw invalidShape(
        `${where}.trustLevel is not an integer from ${MIN_TRUST_LEVEL} to ${MAX_TRUST_LEVEL}`,
        status,
      );
    }
  }
  if (trustScore !== undefined && trustScore !== null) {
    if (
      typeof trustScore !== "number" ||
      !Number.isFinite(trustScore) ||
      trustScore < MIN_TRUST_SCORE ||
      trustScore > MAX_TRUST_SCORE
    ) {
      throw invalidShape(
        `${where}.trustScore is not a number from ${MIN_TRUST_SCORE} to ${MAX_TRUST_SCORE}`,
        status,
      );
    }
  }
  return value as unknown as TrustAnswer;
}

function validateRawBatch(value: unknown, status: number): RawBatchResponse {
  if (!isRecord(value)) {
    throw invalidShape("batch answer is not an object", status);
  }
  if (!Array.isArray(value.results)) {
    throw invalidShape("batch answer has no results array", status);
  }
  value.results.forEach((r, i) => validateTrustAnswer(r, `results[${i}]`, status));
  const { total } = value;
  if (typeof total !== "number" || !Number.isInteger(total) || total < 0) {
    throw invalidShape("batch answer total is not a non-negative integer", status);
  }
  return value as unknown as RawBatchResponse;
}

function validatePublish(value: unknown, status: number): PublishResponse {
  if (!isRecord(value)) {
    throw invalidShape("publish answer is not an object", status);
  }
  return value as unknown as PublishResponse;
}

function canonicalBatchKey(packages: PackageQuery[]): string {
  const sorted = packages
    .map((p) => ({
      name: p.name,
      type: p.type ?? "",
      ecosystem: p.ecosystem ?? "",
    }))
    .sort((a, b) => {
      if (a.name !== b.name) return a.name < b.name ? -1 : 1;
      if (a.type !== b.type) return a.type < b.type ? -1 : 1;
      return a.ecosystem < b.ecosystem ? -1 : a.ecosystem === b.ecosystem ? 0 : 1;
    });
  return JSON.stringify(sorted);
}
