import {
  PackageNotFoundError,
  RegistryApiError,
  classifyHttpStatus,
  describeNetworkFailure,
  parseRetryAfter,
  type RegistryErrorCode,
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
const DEFAULT_TIMEOUT_MS = 10000;
const DEFAULT_CACHE_TTL_MS = 60000;
/** The longest delay a timer takes; a larger one fires at once. */
const MAX_TIMER_MS = 2_147_483_647;
/** Most single-package answers kept in the cache of one client. */
const MAX_CACHED_ANSWERS = 1000;
/** Most batch answers kept in the cache of one client. */
const MAX_CACHED_BATCHES = 50;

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
  /**
   * TTL in ms for cached responses. Default: 60000. The cache keeps at most
   * 1000 single-package answers and 50 batch answers; the oldest go first.
   */
  cacheTtlMs?: number;
  /** Override fetch implementation (tests). */
  fetch?: typeof fetch;
}

interface RawBatchResponse {
  results: TrustAnswer[];
  total: number;
  queriedAt: string;
}

/**
 * A batch answer as the cache holds it. When the registry sent one result for
 * each package asked, `results` is kept in the canonical (sorted) order of the
 * query, so a later query for the same packages in another order can be
 * answered in the order it asks.
 */
type CachedBatch = BatchResponse;

function describeValue(value: unknown): string {
  if (typeof value === "number" || typeof value === "boolean" || value === null || value === undefined) {
    return String(value);
  }
  if (typeof value === "string") return JSON.stringify(value.length > 40 ? `${value.slice(0, 40)}...` : value);
  return Array.isArray(value) ? "an array" : `a ${typeof value}`;
}

function checkedTimeoutMs(value: unknown): number {
  if (value === undefined) return DEFAULT_TIMEOUT_MS;
  if (typeof value !== "number" || !Number.isFinite(value) || value < 1 || value > MAX_TIMER_MS) {
    throw new TypeError(
      `RegistryClient: timeoutMs must be a number of milliseconds from 1 to ${MAX_TIMER_MS} (got ${describeValue(value)})`,
    );
  }
  return value;
}

function checkedCacheTtlMs(value: unknown): number {
  if (value === undefined) return DEFAULT_CACHE_TTL_MS;
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0) {
    throw new TypeError(
      `RegistryClient: cacheTtlMs must be a number of milliseconds, 0 or more (got ${describeValue(value)}); to turn the cache off, set cache: false`,
    );
  }
  return value;
}

export class RegistryClient {
  private readonly baseUrl: string;
  /** Host and port of `baseUrl`, for messages. */
  private readonly host: string;
  private readonly userAgent: string;
  private readonly timeoutMs: number;
  private readonly fetchImpl: typeof fetch;
  private readonly trustCache?: TtlCache<TrustAnswer>;
  private readonly batchCache?: TtlCache<CachedBatch>;

  constructor(options: RegistryClientOptions) {
    if (typeof options !== "object" || options === null) {
      throw new TypeError("RegistryClient: options must be an object with baseUrl and userAgent");
    }
    if (!options.baseUrl) {
      throw new TypeError("RegistryClient: baseUrl is required");
    }
    if (typeof options.baseUrl !== "string") {
      throw new TypeError(
        `RegistryClient: baseUrl must be a string (got ${describeValue(options.baseUrl)})`,
      );
    }
    if (!options.userAgent) {
      throw new TypeError("RegistryClient: userAgent is required");
    }
    if (typeof options.userAgent !== "string") {
      throw new TypeError(
        `RegistryClient: userAgent must be a string (got ${describeValue(options.userAgent)})`,
      );
    }
    if (CONTROL_CHAR_RE.test(options.userAgent)) {
      throw new TypeError(
        "RegistryClient: userAgent must not contain a line break or another control character",
      );
    }
    if (options.cache !== undefined && typeof options.cache !== "boolean") {
      throw new TypeError(
        `RegistryClient: cache must be true or false (got ${describeValue(options.cache)})`,
      );
    }
    if (options.fetch !== undefined && typeof options.fetch !== "function") {
      throw new TypeError(
        `RegistryClient: fetch must be a function (got ${describeValue(options.fetch)})`,
      );
    }
    const timeoutMs = checkedTimeoutMs(options.timeoutMs);
    const cacheTtlMs = checkedCacheTtlMs(options.cacheTtlMs);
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
    // The messages below do not repeat the URL: it may hold a password.
    if (parsed.username !== "" || parsed.password !== "") {
      throw new TypeError(
        "RegistryClient: baseUrl must not contain credentials (a user name or password before the host); the client sends none",
      );
    }
    if (parsed.search !== "" || options.baseUrl.includes("?")) {
      throw new TypeError(
        "RegistryClient: baseUrl must not contain a query string; the client adds its own to each request",
      );
    }
    if (parsed.hash !== "" || options.baseUrl.includes("#")) {
      throw new TypeError("RegistryClient: baseUrl must not contain a fragment (#...)");
    }
    this.baseUrl = options.baseUrl.replace(/\/+$/, "");
    this.host = parsed.host;
    this.userAgent = options.userAgent;
    this.timeoutMs = timeoutMs;
    this.fetchImpl = options.fetch ?? fetch;

    const cacheEnabled = options.cache ?? true;
    if (cacheEnabled) {
      this.trustCache = new TtlCache<TrustAnswer>(cacheTtlMs, MAX_CACHED_ANSWERS);
      this.batchCache = new TtlCache<CachedBatch>(cacheTtlMs, MAX_CACHED_BATCHES);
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
    // The cache keeps its own copy: what a caller does to an answer it was
    // given never shows in the next answer.
    const hit = this.trustCache?.get(cacheKey);
    if (hit) return structuredClone(hit);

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

    this.trustCache?.set(cacheKey, structuredClone(data));
    return data;
  }

  async batchQuery(packages: PackageQuery[]): Promise<BatchResponse> {
    if (!Array.isArray(packages)) {
      throw new TypeError(
        `RegistryClient: packages must be an array of { name, type?, ecosystem? } (got ${describeValue(packages)})`,
      );
    }
    for (const p of packages) {
      if (typeof p !== "object" || p === null) {
        throw new TypeError(
          `RegistryClient: each entry of packages must be an object with a name (got ${describeValue(p)})`,
        );
      }
      validatePackageName(p.name);
      if (p.type !== undefined && CONTROL_CHAR_RE.test(p.type)) {
        throw new TypeError("RegistryClient: type contains control characters");
      }
    }
    // A cached answer is found whatever the order of the query, and is given
    // back in the order this query asks. An answer that did not have one
    // result for each package cannot be reordered, so it is kept under the
    // exact order it was asked in.
    const query = canonicalBatch(packages);
    const sameSet = this.batchCache?.get(query.key);
    if (sameSet) {
      const results = new Array<TrustAnswer>(sameSet.results.length);
      query.order.forEach((asked, canonical) => {
        results[asked] = structuredClone(sameSet.results[canonical]);
      });
      return { results, meta: { ...sameSet.meta } };
    }
    const sameOrder = this.batchCache?.get(query.orderedKey);
    if (sameOrder) return structuredClone(sameOrder);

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

    if (this.batchCache) {
      if (response.results.length === packages.length) {
        this.batchCache.set(
          query.key,
          structuredClone({
            results: query.order.map((asked) => response.results[asked]),
            meta: response.meta,
          }),
        );
      } else {
        this.batchCache.set(query.orderedKey, structuredClone(response));
      }
    }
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
    let payload: string | undefined;
    try {
      payload = JSON.stringify(body);
    } catch (err) {
      throw new TypeError(
        `RegistryClient: submission cannot be written as JSON: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
    if (typeof payload !== "string") {
      throw new TypeError("RegistryClient: submission must be an object");
    }
    const response = await this.request(
      url,
      {
        method: "POST",
        body: payload,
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
      throw networkError(err, `while connecting to ${this.host}`);
    }

    if (typeof response !== "object" || response === null || typeof response.status !== "number") {
      throw new RegistryApiError(
        "Registry returned an unexpected answer: the fetch implementation gave no response object",
        "invalid_response",
      );
    }

    if (!response.ok) {
      if (response.status === 404 && options.packageNameForNotFound) {
        discardBody(response);
        throw new PackageNotFoundError(options.packageNameForNotFound);
      }
      const code = classifyHttpStatus(response.status);
      const retryAfterSeconds = parseRetryAfter(header(response, "retry-after"));
      const body = await safeText(response, deadline);
      throw new RegistryApiError(
        httpErrorMessage(response.status, code, retryAfterSeconds),
        code,
        response.status,
        body,
        { retryAfterSeconds },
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
        throw networkError(err, `while reading the answer from ${this.host}`, response.status);
      }
      if (read.truncated) {
        throw new RegistryApiError(
          `Registry answer exceeds the ${options.maxBytes}-byte limit; check that baseUrl points at the registry`,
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
    `Registry request timed out after ${timeoutMs}ms: retry, or set a larger timeoutMs`,
    "timeout",
  );
}

/**
 * A `network` error that says what failed and what to do, and keeps the
 * runtime's error as `cause`. The runtime's own message is often only
 * "fetch failed"; the reason is further down its chain of causes.
 */
function networkError(err: unknown, where: string, status?: number): RegistryApiError {
  const failure = describeNetworkFailure(err);
  const code = failure.code ? ` (${failure.code})` : "";
  return new RegistryApiError(
    `Registry network error ${where}: ${failure.what}${code}; ${failure.hint}`,
    "network",
    status,
    undefined,
    { cause: err },
  );
}

/** A response header, or null; hand-built fakes may have no headers at all. */
function header(response: Response, name: string): string | null {
  try {
    const headers = (response as { headers?: unknown }).headers;
    if (headers && typeof (headers as Headers).get === "function") {
      return (headers as Headers).get(name);
    }
  } catch {
    // An unreadable header is treated as absent.
  }
  return null;
}

function seconds(n: number): string {
  return n === 1 ? "1 second" : `${n} seconds`;
}

const HTTP_ERROR_ADVICE: Record<RegistryErrorCode, string> = {
  bad_request: "the registry did not accept the request; its reason is in the error's body",
  unauthorized:
    "a login was asked for, and this client sends none; check that baseUrl is the registry and whether a proxy in between asks for it",
  forbidden: "the request was refused; check that baseUrl is the registry, and read the error's body for the reason",
  not_found: "the endpoint is not at this address; check baseUrl",
  request_timeout: "the registry gave up waiting for the request; retry",
  conflict: "the request conflicts with what the registry already holds; its reason is in the error's body",
  payload_too_large: "the request is larger than the registry accepts; send fewer packages or findings in one call",
  unprocessable: "the registry read the request and refused its content; its reason is in the error's body",
  rate_limited: "too many requests; wait before the next one",
  client_error: "the registry refused the request; its reason is in the error's body",
  server_error: "the registry failed to answer; retry later",
  invalid_response: "this status is not an answer the client can use; check baseUrl and any proxy in between",
  // Not HTTP statuses; listed so that a new code cannot be added without a line here.
  network: "no answer arrived",
  timeout: "no answer arrived in time",
};

function httpErrorMessage(
  status: number,
  code: RegistryErrorCode,
  retryAfterSeconds: number | undefined,
): string {
  let advice = HTTP_ERROR_ADVICE[code];
  if (retryAfterSeconds !== undefined) {
    const wait = seconds(retryAfterSeconds);
    if (code === "rate_limited") advice = `too many requests; wait ${wait} before the next one`;
    else if (code === "server_error") advice = `the registry failed to answer; retry after ${wait}`;
    else advice = `${advice}; the registry asks for a wait of ${wait} before the next request`;
  }
  return `Registry API returned ${status}: ${advice}`;
}

function isAbortError(err: unknown): boolean {
  return (
    err instanceof Error &&
    (err.name === "AbortError" || err.name === "TimeoutError")
  );
}

function invalidJson(err: unknown, status: number): RegistryApiError {
  return new RegistryApiError(
    `Registry returned invalid JSON: ${err instanceof Error ? err.message : String(err)}; check that baseUrl points at the registry and not at a proxy or login page`,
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
  const { name, packageId, trustLevel, trustScore } = value;
  // The registry names the package in every answer, found or not. A body
  // without a name (`{}`, an error object sent with status 200) is not one.
  if (typeof name !== "string") {
    throw invalidShape(
      name === undefined || name === null ? `${where} has no name` : `${where}.name is not a string`,
      status,
    );
  }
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

interface CanonicalBatch {
  /** The same for every order of the same packages. */
  key: string;
  /** Differs for each order. */
  orderedKey: string;
  /** `order[c]` is the position in the query of the package at canonical position `c`. */
  order: number[];
}

function canonicalBatch(packages: PackageQuery[]): CanonicalBatch {
  const entries = packages.map((p, index) => ({
    index,
    name: p.name,
    type: p.type ?? "",
    ecosystem: p.ecosystem ?? "",
  }));
  const fields = (list: typeof entries): string =>
    JSON.stringify(list.map(({ name, type, ecosystem }) => ({ name, type, ecosystem })));
  // The sort is stable, so a package asked twice keeps its two places apart.
  const sorted = [...entries].sort((a, b) => {
    if (a.name !== b.name) return a.name < b.name ? -1 : 1;
    if (a.type !== b.type) return a.type < b.type ? -1 : 1;
    return a.ecosystem < b.ecosystem ? -1 : a.ecosystem === b.ecosystem ? 0 : 1;
  });
  return {
    key: fields(sorted),
    orderedKey: `ordered:${fields(entries)}`,
    order: sorted.map((e) => e.index),
  };
}
