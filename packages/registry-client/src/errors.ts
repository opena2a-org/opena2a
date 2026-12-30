export type RegistryErrorCode =
  | "not_found"
  | "unauthorized"
  | "forbidden"
  | "rate_limited"
  | "bad_request"
  | "request_timeout"
  | "conflict"
  | "payload_too_large"
  | "unprocessable"
  | "client_error"
  | "server_error"
  | "network"
  | "timeout"
  | "invalid_response";

export class PackageNotFoundError extends Error {
  readonly code: "not_found" = "not_found";
  readonly packageName: string;

  constructor(name: string) {
    super(`Package "${name}" not found in the OpenA2A Registry.`);
    this.name = "PackageNotFoundError";
    this.packageName = name;
  }
}

/** What a {@link RegistryApiError} can carry beside its code, status and body. */
export interface RegistryApiErrorDetails {
  /**
   * How long the registry asked the caller to wait before the next request,
   * in whole seconds, read from the `Retry-After` header of the answer.
   */
  retryAfterSeconds?: number;
  /** The error the runtime raised, for a failure that began as one. */
  cause?: unknown;
}

export class RegistryApiError extends Error {
  readonly code: RegistryErrorCode;
  readonly statusCode?: number;
  readonly body?: string;
  /**
   * Seconds the registry asked the caller to wait, from the `Retry-After`
   * header. Set only when the answer had a usable header; the client itself
   * never waits or retries.
   */
  readonly retryAfterSeconds?: number;

  constructor(
    message: string,
    code: RegistryErrorCode,
    statusCode?: number,
    body?: string,
    details?: RegistryApiErrorDetails,
  ) {
    super(message, details && "cause" in details ? { cause: details.cause } : undefined);
    this.name = "RegistryApiError";
    this.code = code;
    this.statusCode = statusCode;
    this.body = body;
    this.retryAfterSeconds = details?.retryAfterSeconds;
  }
}

/**
 * The code for an HTTP status that is not a success. Every 4xx status has a
 * code that says the request was at fault; `server_error` is 500 and above
 * only. A status below 400 that is not a success (an unfollowed redirect) is
 * an answer the client cannot use.
 */
export function classifyHttpStatus(status: number): RegistryErrorCode {
  if (status === 400) return "bad_request";
  if (status === 401) return "unauthorized";
  if (status === 403) return "forbidden";
  if (status === 404) return "not_found";
  if (status === 408) return "request_timeout";
  if (status === 409) return "conflict";
  if (status === 413) return "payload_too_large";
  if (status === 422) return "unprocessable";
  if (status === 429) return "rate_limited";
  if (status >= 500) return "server_error";
  if (status >= 400) return "client_error";
  return "invalid_response";
}

/** Longest wait, in seconds, taken from a `Retry-After` header: one day. */
const MAX_RETRY_AFTER_SECONDS = 86_400;

/**
 * Read a `Retry-After` header: a whole number of seconds, or an HTTP date.
 * Returns the wait in whole seconds, or undefined when the header is absent
 * or says nothing usable. A date in the past is a wait of 0.
 */
export function parseRetryAfter(
  value: string | null | undefined,
  nowMs: number = Date.now(),
): number | undefined {
  if (typeof value !== "string") return undefined;
  const text = value.trim();
  if (text === "") return undefined;
  let seconds: number;
  if (/^\d+$/.test(text)) {
    seconds = Number(text);
  } else {
    const at = Date.parse(text);
    if (Number.isNaN(at)) return undefined;
    seconds = Math.max(0, Math.ceil((at - nowMs) / 1000));
  }
  if (!Number.isFinite(seconds)) return undefined;
  return Math.min(seconds, MAX_RETRY_AFTER_SECONDS);
}

/** The kinds of network failure the client tells apart. */
export type NetworkFailureKind =
  | "refused"
  | "name_not_found"
  | "certificate"
  | "reset"
  | "connect_timeout"
  | "unreachable"
  | "unknown";

export interface NetworkFailure {
  kind: NetworkFailureKind;
  /** The runtime's code for the failure, such as `ECONNREFUSED`, when it gave one. */
  code?: string;
  /** What happened, in words. */
  what: string;
  /** What the caller can do about it. */
  hint: string;
}

const NETWORK_KINDS: Record<Exclude<NetworkFailureKind, "unknown">, { what: string; hint: string }> = {
  refused: {
    what: "the connection was refused",
    hint: "check that the registry is running at that address and that the port in baseUrl is right",
  },
  name_not_found: {
    what: "the host name was not found",
    hint: "check the host name in baseUrl and that this machine can resolve names",
  },
  certificate: {
    what: "the TLS certificate was not accepted",
    hint: "check the certificate of the host in baseUrl, the system clock and any proxy that inspects TLS",
  },
  reset: {
    what: "the connection was reset",
    hint: "the other side closed the connection; retry, and check any proxy in between",
  },
  connect_timeout: {
    what: "the connection attempt timed out",
    hint: "check that the host in baseUrl is reachable from this network, then retry",
  },
  unreachable: {
    what: "the host could not be reached",
    hint: "check this machine's network connection and the host in baseUrl",
  },
};

const NETWORK_CODES: Record<string, Exclude<NetworkFailureKind, "unknown">> = {
  ECONNREFUSED: "refused",
  ENOTFOUND: "name_not_found",
  EAI_AGAIN: "name_not_found",
  EAI_NONAME: "name_not_found",
  EAI_NODATA: "name_not_found",
  ECONNRESET: "reset",
  ECONNABORTED: "reset",
  EPIPE: "reset",
  UND_ERR_SOCKET: "reset",
  ETIMEDOUT: "connect_timeout",
  UND_ERR_CONNECT_TIMEOUT: "connect_timeout",
  EHOSTUNREACH: "unreachable",
  ENETUNREACH: "unreachable",
  EHOSTDOWN: "unreachable",
  ENETDOWN: "unreachable",
};

/** OpenSSL and Node.js report a certificate that failed its check with one of these. */
const CERTIFICATE_CODE_RE =
  /CERT|SELF_SIGNED|UNABLE_TO_VERIFY|UNABLE_TO_GET_ISSUER|ERR_TLS|ERR_SSL|HOSTNAME_MISMATCH/;

const MAX_CAUSE_DEPTH = 6;

/**
 * Find out why a `fetch` failed. The runtime reports "fetch failed" and keeps
 * the reason in a chain of `cause` errors (and, for a host with several
 * addresses, in the `errors` of an AggregateError); this walks that chain to
 * the first error code it knows.
 */
export function describeNetworkFailure(err: unknown): NetworkFailure {
  const seen = new Set<unknown>();
  const queue: Array<{ value: unknown; depth: number }> = [{ value: err, depth: 0 }];
  let firstCode: string | undefined;
  let detail: string | undefined;
  while (queue.length > 0) {
    const { value, depth } = queue.shift()!;
    if (typeof value !== "object" || value === null || seen.has(value)) continue;
    seen.add(value);
    const { code, message, cause, errors } = value as {
      code?: unknown;
      message?: unknown;
      cause?: unknown;
      errors?: unknown;
    };
    if (typeof code === "string" && code !== "") {
      const kind = NETWORK_CODES[code] ?? (CERTIFICATE_CODE_RE.test(code) ? "certificate" : undefined);
      if (kind) return { kind, code, ...NETWORK_KINDS[kind] };
      firstCode ??= code;
    }
    if (typeof message === "string" && message !== "" && depth > 0) detail ??= message;
    if (depth < MAX_CAUSE_DEPTH) {
      queue.push({ value: cause, depth: depth + 1 });
      if (Array.isArray(errors)) {
        for (const inner of errors) queue.push({ value: inner, depth: depth + 1 });
      }
    }
  }
  const top = err instanceof Error ? err.message : String(err);
  const what = detail && detail !== top ? `${top} (${detail})` : top;
  return {
    kind: "unknown",
    code: firstCode,
    what: what === "" ? "the request could not be sent" : what,
    hint: "check the network connection and baseUrl, then retry",
  };
}
