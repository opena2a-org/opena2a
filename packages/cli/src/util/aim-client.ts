/**
 * AIM Server HTTP Client
 *
 * Minimal HTTP client for communicating with the AIM (Agent Identity Management)
 * server. Uses Node's built-in fetch (available in Node 18+).
 *
 * All methods return typed response objects or throw AimServerError on failure.
 * Requests honour HTTPS_PROXY, HTTP_PROXY and NO_PROXY (see env-proxy.ts).
 */

import { routeThroughEnvProxy, describeProxyRoute, fetchWithEnvProxy, type ProxyRoute } from './env-proxy.js';

// ---------------------------------------------------------------------------
// Types — mirror the AIM server API shapes (camelCase)
// ---------------------------------------------------------------------------

export interface ServerAgent {
  id: string;
  name: string;
  displayName: string;
  publicKey: string;
  privateKey?: string;
  apiKey?: string;
  trustScore: number;
  status: string;
  createdAt?: string;
  updatedAt?: string;
}

export interface RegisterRequest {
  name: string;
  displayName?: string;
  description?: string;
  agentType?: string;
}

export interface RegisterResponse {
  agentId: string;
  name: string;
  displayName: string;
  publicKey: string;
  privateKey: string;
  aimUrl: string;
  status: string;
  trustScore: number;
  message: string;
}

/**
 * How one request authenticates: an access token, sent as a bearer token,
 * or an API key, sent in the X-API-Key header the AIM server reads.
 */
export type AimCredential = string | { apiKey: string };

export interface AgentListResponse {
  agents: ServerAgent[];
  total: number;
  page: number;
  pageSize: number;
}

export interface AuditLogEntry {
  id: string;
  agentId: string;
  action: string;
  resource?: string;
  resourceType?: string;
  resourceId?: string;
  details?: string;
  ipAddress?: string;
  createdAt: string;
  timestamp?: string;
  metadata?: Record<string, any>;
}

export interface AuditLogResponse {
  auditLogs: AuditLogEntry[];
  total: number;
  page: number;
  pageSize: number;
}

export interface ServerStatus {
  status: string;
  version?: string;
  uptime?: number;
}

export interface DeviceCodeResponse {
  deviceCode: string;
  userCode: string;
  verificationUri: string;
  verificationUriComplete: string;
  expiresIn: number;
  interval: number;
}

export interface DeviceTokenResponse {
  accessToken: string;
  refreshToken: string;
  tokenType: string;
  expiresIn: number;
}

export interface DeviceTokenError {
  error: string;  // "authorization_pending", "slow_down", "expired_token", "access_denied"
  errorDescription?: string;
}

// ---------------------------------------------------------------------------
// Error
// ---------------------------------------------------------------------------

export class AimServerError extends Error {
  constructor(
    message: string,
    public readonly statusCode: number,
    public readonly serverMessage?: string,
    /** Set when the request failed to connect while a proxy applied to it. */
    public readonly proxyRoute?: ProxyRoute,
  ) {
    super(message);
    this.name = 'AimServerError';
  }
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

/** The body the AIM server takes for a new agent. */
function registrationBody(body: RegisterRequest): Required<RegisterRequest> {
  return {
    name: body.name,
    displayName: body.displayName ?? body.name,
    description: body.description ?? '',
    agentType: body.agentType ?? 'custom',
  };
}

export class AimClient {
  private readonly baseUrl: string;
  private readonly timeoutMs: number;
  private readonly apiKey?: string;
  private readonly accessToken?: string;
  private readonly requestKey?: string;

  /**
   * `requestKey` is an API key every request of this client carries in
   * X-API-Key, the header the AIM server reads an API key from. It is sent
   * beside the bearer token, when there is one, and it replaces the key of a
   * per-call `{ apiKey }` credential, which goes in the same header. Only
   * `register` sends the key it is given instead.
   */
  constructor(
    serverUrl: string,
    options?: { timeoutMs?: number; apiKey?: string; accessToken?: string; requestKey?: string },
  ) {
    // Normalize: strip trailing slash
    this.baseUrl = serverUrl.replace(/\/+$/, '');
    this.timeoutMs = options?.timeoutMs ?? 10_000;
    this.apiKey = options?.apiKey;
    this.accessToken = options?.accessToken;
    this.requestKey = options?.requestKey;
  }

  /** The AIM server URL requests go to, without a trailing slash. */
  get serverUrl(): string {
    return this.baseUrl;
  }

  // ---- Health / Status ---------------------------------------------------

  async health(): Promise<{ status: string }> {
    return this.get('/health');
  }

  async status(): Promise<ServerStatus> {
    return this.get('/api/v1/status');
  }

  // ---- Registration (requires an API key) --------------------------------

  /**
   * Register an agent with an API key. The key goes in X-API-Key, at the
   * route that reads it: /api/v1/public/agents/register takes only a
   * signed-in user's access token. `apiKey` is the key this one request
   * carries, also when the client has a `requestKey`.
   */
  async register(body: RegisterRequest, apiKey: string): Promise<RegisterResponse> {
    const resp = await this.post<any>('/api/v1/agents', registrationBody(body), { 'X-API-Key': apiKey });
    // This route names the new agent's ID `id`.
    return { ...resp, agentId: resp.agentId ?? resp.id ?? resp.agent?.id };
  }

  // ---- Agent CRUD (requires Bearer token) --------------------------------

  async createAgent(body: RegisterRequest): Promise<RegisterResponse> {
    return this.post('/api/v1/agents', registrationBody(body));
  }

  async listAgents(credential: AimCredential, params?: { page?: number; pageSize?: number }): Promise<AgentListResponse> {
    const qs = new URLSearchParams();
    if (params?.page) qs.set('page', String(params.page));
    if (params?.pageSize) qs.set('pageSize', String(params.pageSize));
    const query = qs.toString();
    return this.get(`/api/v1/agents${query ? '?' + query : ''}`, credential);
  }

  async getAgent(credential: AimCredential, agentId: string): Promise<ServerAgent> {
    return this.get(`/api/v1/agents/${encodeURIComponent(agentId)}`, credential);
  }

  async getAuditLogs(
    credential: AimCredential,
    agentId: string,
    params?: { page?: number; pageSize?: number },
  ): Promise<AuditLogResponse> {
    const qs = new URLSearchParams();
    if (params?.page) qs.set('page', String(params.page));
    if (params?.pageSize) qs.set('pageSize', String(params.pageSize));
    const query = qs.toString();
    const result = await this.get<any>(
      `/api/v1/agents/${encodeURIComponent(agentId)}/audit-logs${query ? '?' + query : ''}`,
      credential,
    );
    // Normalize server response: server returns { logs } but client expects { auditLogs }
    return {
      auditLogs: result.auditLogs ?? result.logs ?? [],
      total: result.total ?? (result.auditLogs ?? result.logs ?? []).length,
      page: result.page ?? 1,
      pageSize: result.pageSize ?? result.limit ?? params?.pageSize ?? 50,
    };
  }

  // ---- Device Authorization (OAuth 2.0 Device Flow) -----------------------

  async requestDeviceCode(clientId: string = 'opena2a-cli'): Promise<DeviceCodeResponse> {
    return this.post('/api/v1/oauth/device/code', { clientId });
  }

  async pollDeviceToken(deviceCode: string): Promise<DeviceTokenResponse> {
    const headers: Record<string, string> = {
      'Accept': 'application/json',
      'Content-Type': 'application/json',
    };
    if (this.apiKey) headers['X-AIM-API-Key'] = this.apiKey;

    const response = await this.fetch('/api/v1/oauth/device/token', {
      method: 'POST',
      headers,
      body: JSON.stringify({
        deviceCode,
        grantType: 'urn:ietf:params:oauth:grant-type:device_code',
      }),
    });

    const text = await response.text();
    const parsed = JSON.parse(text);

    // Device token polling returns 400 with error field for pending/slow_down
    if (!response.ok) {
      if (parsed.error) {
        const err = new AimServerError(
          parsed.error,
          response.status,
          parsed.errorDescription,
        );
        (err as any).oauthError = parsed.error;
        throw err;
      }
      throw new AimServerError(
        `AIM server returned ${response.status}: ${parsed.error ?? parsed.message ?? text}`,
        response.status,
        parsed.error ?? parsed.message,
      );
    }

    return parsed as DeviceTokenResponse;
  }

  async refreshAccessToken(refreshToken: string): Promise<DeviceTokenResponse> {
    return this.post('/api/v1/auth/refresh', { refreshToken });
  }

  // ---- Tags ---------------------------------------------------------------

  async listTags(): Promise<{ tags: any[] }> {
    const result = await this.get<any>('/api/v1/tags');
    // Server may return array directly or { tags: [...] }
    if (Array.isArray(result)) return { tags: result };
    return result;
  }

  async createTag(key: string, value: string, category?: string, color?: string): Promise<any> {
    return this.post('/api/v1/tags', {
      key,
      value,
      category: category ?? 'custom',
      color: color ?? '#06b6d4',
    });
  }

  async addTagsToAgent(agentId: string, tagIds: string[]): Promise<any> {
    return this.post(`/api/v1/agents/${encodeURIComponent(agentId)}/tags`, { tagIds });
  }

  async removeTagFromAgent(agentId: string, tagId: string): Promise<any> {
    return this.del(`/api/v1/agents/${encodeURIComponent(agentId)}/tags/${encodeURIComponent(tagId)}`);
  }

  async getAgentTags(agentId: string): Promise<{ tags: any[] }> {
    const result = await this.get<any>(`/api/v1/agents/${encodeURIComponent(agentId)}/tags`);
    if (Array.isArray(result)) return { tags: result };
    return result;
  }

  // ---- MCPs ---------------------------------------------------------------

  async getAgentMCPs(agentId: string): Promise<{ mcpServers: any[] }> {
    return this.get(`/api/v1/agents/${encodeURIComponent(agentId)}/mcp-servers`);
  }

  async addMCPsToAgent(agentId: string, mcpServerIds: string[]): Promise<any> {
    return this.put(`/api/v1/agents/${encodeURIComponent(agentId)}/mcp-servers`, { mcpServerIds });
  }

  async removeMCPFromAgent(agentId: string, mcpId: string): Promise<any> {
    return this.del(`/api/v1/agents/${encodeURIComponent(agentId)}/mcp-servers/${encodeURIComponent(mcpId)}`);
  }

  // ---- Org-level MCP Server Registry ------------------------------------

  async listOrgMcpServers(): Promise<{ mcpServers: any[]; total: number }> {
    return this.get('/api/v1/mcp-servers');
  }

  async createOrgMcpServer(body: { name: string; description?: string; url?: string; transport?: string }): Promise<any> {
    return this.post('/api/v1/mcp-servers', body);
  }

  // ---- Lifecycle ----------------------------------------------------------

  async suspendAgent(agentId: string): Promise<any> {
    return this.post(`/api/v1/agents/${encodeURIComponent(agentId)}/suspend`, {});
  }

  async reactivateAgent(agentId: string): Promise<any> {
    return this.post(`/api/v1/agents/${encodeURIComponent(agentId)}/reactivate`, {});
  }

  async revokeAgent(agentId: string): Promise<any> {
    return this.post(`/api/v1/agents/${encodeURIComponent(agentId)}/revoke`, {});
  }

  async deleteAgent(agentId: string): Promise<void> {
    await this.del(`/api/v1/agents/${encodeURIComponent(agentId)}`);
  }

  // ---- Server Policies (admin) -------------------------------------------

  async listPolicies(): Promise<{ policies: any[] }> {
    return this.get('/api/v1/admin/security-policies');
  }

  async getPolicy(policyId: string): Promise<any> {
    return this.get(`/api/v1/admin/security-policies/${encodeURIComponent(policyId)}`);
  }

  // ---- Activity -----------------------------------------------------------

  async getAgentActivity(
    agentId: string,
    params?: { page?: number; pageSize?: number },
    signal?: AbortSignal,
  ): Promise<any> {
    const qs = new URLSearchParams();
    if (params?.page) qs.set('page', String(params.page));
    if (params?.pageSize) qs.set('pageSize', String(params.pageSize));
    const query = qs.toString();
    return this.get(`/api/v1/agents/${encodeURIComponent(agentId)}/activity${query ? '?' + query : ''}`, undefined, signal);
  }

  // ---- Generic HTTP helpers -----------------------------------------------

  private async get<T>(path: string, credential?: AimCredential, signal?: AbortSignal): Promise<T> {
    const headers: Record<string, string> = { 'Accept': 'application/json' };
    if (typeof credential === 'object') headers['X-API-Key'] = credential.apiKey;
    else if (credential) headers['Authorization'] = `Bearer ${credential}`;
    else if (this.accessToken) headers['Authorization'] = `Bearer ${this.accessToken}`;
    if (this.requestKey) headers['X-API-Key'] = this.requestKey;
    if (this.apiKey) headers['X-AIM-API-Key'] = this.apiKey;

    const response = await this.fetch(path, { method: 'GET', headers }, signal);
    return this.parseResponse<T>(response);
  }

  private async post<T>(path: string, body: unknown, extraHeaders?: Record<string, string>): Promise<T> {
    const headers: Record<string, string> = {
      'Accept': 'application/json',
      'Content-Type': 'application/json',
    };
    if (this.accessToken) headers['Authorization'] = `Bearer ${this.accessToken}`;
    if (this.requestKey) headers['X-API-Key'] = this.requestKey;
    if (this.apiKey) headers['X-AIM-API-Key'] = this.apiKey;
    Object.assign(headers, extraHeaders);

    const response = await this.fetch(path, {
      method: 'POST',
      headers,
      body: JSON.stringify(body),
    });
    return this.parseResponse<T>(response);
  }

  private async put<T>(path: string, body: unknown): Promise<T> {
    const headers: Record<string, string> = {
      'Accept': 'application/json',
      'Content-Type': 'application/json',
    };
    if (this.accessToken) headers['Authorization'] = `Bearer ${this.accessToken}`;
    if (this.requestKey) headers['X-API-Key'] = this.requestKey;
    if (this.apiKey) headers['X-AIM-API-Key'] = this.apiKey;

    const response = await this.fetch(path, {
      method: 'PUT',
      headers,
      body: JSON.stringify(body),
    });
    return this.parseResponse<T>(response);
  }

  private async del<T>(path: string): Promise<T> {
    const headers: Record<string, string> = { 'Accept': 'application/json' };
    if (this.accessToken) headers['Authorization'] = `Bearer ${this.accessToken}`;
    if (this.requestKey) headers['X-API-Key'] = this.requestKey;
    if (this.apiKey) headers['X-AIM-API-Key'] = this.apiKey;

    const response = await this.fetch(path, { method: 'DELETE', headers });
    return this.parseResponse<T>(response);
  }

  private async fetch(path: string, init: RequestInit, callerSignal?: AbortSignal): Promise<Response> {
    const url = `${this.baseUrl}${path}`;
    const route = routeThroughEnvProxy(url) ?? undefined;
    const proxyNote = route ? ` ${describeProxyRoute(route, url)}` : '';
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    // The caller's signal cancels the request too, e.g. Ctrl+C during a poll.
    const onCallerAbort = () => controller.abort();
    if (callerSignal?.aborted) controller.abort();
    else callerSignal?.addEventListener('abort', onCallerAbort, { once: true });

    try {
      return await fetchWithEnvProxy(url, { ...init, signal: controller.signal }, route);
    } catch (err: unknown) {
      // Cancelled by the caller: pass the abort through, it is not a timeout.
      if (callerSignal?.aborted) throw err;
      if (err instanceof Error && err.name === 'AbortError') {
        throw new AimServerError(
          `Request timed out after ${this.timeoutMs}ms: ${init.method} ${path}${proxyNote}`,
          0,
          undefined,
          route,
        );
      }
      // Connection refused, DNS failure, proxy refusal, etc. fetch reports
      // "fetch failed" and keeps the reason in `cause`.
      let msg = err instanceof Error ? err.message : String(err);
      const cause = err instanceof Error ? (err as { cause?: unknown }).cause : undefined;
      if (cause instanceof Error && cause.message && cause.message !== msg) {
        msg = `${msg}: ${cause.message}`;
      }
      throw new AimServerError(
        `Cannot connect to AIM server at ${this.baseUrl}. ${msg}${proxyNote}`,
        0,
        msg,
        route,
      );
    } finally {
      clearTimeout(timer);
      callerSignal?.removeEventListener('abort', onCallerAbort);
    }
  }

  private async parseResponse<T>(response: Response): Promise<T> {
    // Handle 204 No Content (and other empty-body success responses)
    if (response.status === 204) return {} as T;

    const text = await response.text();

    // Handle empty body on success (some endpoints return 200/201 with no body)
    if (!text.trim() && response.ok) return {} as T;

    if (!response.ok) {
      let serverMsg: string | undefined;
      try {
        const parsed = JSON.parse(text);
        serverMsg = parsed.error ?? parsed.message ?? text;
      } catch {
        serverMsg = text;
      }
      throw new AimServerError(
        `AIM server returned ${response.status}: ${serverMsg}`,
        response.status,
        serverMsg,
      );
    }

    try {
      return JSON.parse(text) as T;
    } catch {
      throw new AimServerError(
        `Invalid JSON response from AIM server: ${text.slice(0, 200)}`,
        response.status,
      );
    }
  }
}

// ---------------------------------------------------------------------------
// Server config persistence
// ---------------------------------------------------------------------------

/**
 * Server connection details stored alongside the local identity.
 */
export interface ServerConfig {
  serverUrl: string;
  agentId: string;
  apiKey?: string;
  accessToken?: string;
  refreshToken?: string;
  registeredAt: string;
}

import { existsSync, readFileSync, writeFileSync, mkdirSync, unlinkSync } from 'node:fs';
import { join } from 'node:path';
import { getAimCoreDir } from './aim-core-dir.js';

function identitiesDir(): string {
  return join(getAimCoreDir(), 'identities');
}

function serverConfigPath(): string {
  return join(identitiesDir(), 'server.json');
}

export function loadServerConfig(): ServerConfig | null {
  const p = serverConfigPath();
  if (!existsSync(p)) return null;
  try {
    return JSON.parse(readFileSync(p, 'utf-8')) as ServerConfig;
  } catch {
    return null;
  }
}

export function saveServerConfig(config: ServerConfig): void {
  const dir = identitiesDir();
  if (!existsSync(dir)) {
    mkdirSync(dir, { recursive: true });
  }
  writeFileSync(serverConfigPath(), JSON.stringify(config, null, 2), { encoding: 'utf-8', mode: 0o600 });
}

export function removeServerConfig(): boolean {
  const p = serverConfigPath();
  if (!existsSync(p)) return false;
  unlinkSync(p);
  return true;
}
