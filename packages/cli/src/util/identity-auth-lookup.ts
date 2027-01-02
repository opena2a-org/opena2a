/**
 * What `opena2a identity` signs in to an AIM server with: the token, API key
 * and agent ID stored for that server, looked up by the server's origin.
 *
 * Two stores hold them. The login `opena2a login` writes holds a token for
 * one server; the agent connection `identity connect`, `identity create` and
 * `opena2a setup` write holds an agent ID, and an API key or a token, for one
 * server. Each value is returned only for the origin (scheme, host and port)
 * of the server it was stored for, so a request to one server never carries
 * what was stored for another.
 */

import { AimClient, loadServerConfig } from './aim-client.js';
import { loadAuth, saveAuth, isAuthValid } from './auth.js';
import { resolveServerUrl } from './server-url.js';

export interface ServerSignIn {
  token?: string;
  apiKey?: string;
  agentId?: string;
  /** The key in AIM_API_KEY, when the variable is set. It is kept apart from `apiKey`. */
  envKey?: string;
}

/** The environment variable identity server commands read an AIM API key from. */
export const AIM_API_KEY_ENV = 'AIM_API_KEY';
export const AIM_INTERNAL_API_KEY_ENV = 'OPENA2A_INTERNAL_API_KEY';

/** An environment API key is set to a value that cannot be a request header. */
export class UnusableEnvApiKeyError extends Error {
  constructor(envName: string = AIM_API_KEY_ENV) {
    // The message names the variable and never its value.
    super(
      `${envName} cannot be sent: its value holds a space, a control character or a non-ASCII character. ` +
        'Set it to the key alone, or unset it.',
    );
    this.name = 'UnusableEnvApiKeyError';
  }
}

/**
 * The AIM API key in AIM_API_KEY (or OPENA2A_INTERNAL_API_KEY as fallback),
 * without the whitespace around it. Undefined when both variables are unset
 * or blank. A value that is not printable ASCII without spaces throws
 * UnusableEnvApiKeyError: it could not be sent as a header value, so it is
 * refused here. Everything in this file that leads to a request calls this
 * first: `authFor` before a command's own requests, `refreshExpiredLogin`
 * before the renewal of an expired login.
 */
export function envApiKey(): string | undefined {
  for (const envName of [AIM_API_KEY_ENV, AIM_INTERNAL_API_KEY_ENV]) {
    const value = process.env[envName]?.trim();
    if (!value) continue;
    if (!/^[\x21-\x7e]+$/.test(value)) throw new UnusableEnvApiKeyError(envName);
    return value;
  }
  return undefined;
}

/** The origin of a server URL or --server value, or undefined when it is not an http(s) URL. */
export function serverOrigin(serverUrl: string): string | undefined {
  try {
    const url = new URL(resolveServerUrl(serverUrl));
    return url.protocol === 'http:' || url.protocol === 'https:' ? url.origin : undefined;
  } catch {
    return undefined;
  }
}

function sameOrigin(a: string | undefined, b: string): boolean {
  if (!a) return false;
  const origin = serverOrigin(a);
  return origin !== undefined && origin === serverOrigin(b);
}

/** A key typed with --api-key, and the --server value typed with it, if any. */
export interface TypedApiKey {
  apiKey?: string;
  apiKeyServer?: string;
}

/**
 * The token, API key and agent ID stored for the origin of `serverUrl`. Each
 * is absent when nothing was stored for that origin. A login that has not
 * expired gives the token before a token kept with the agent connection,
 * which is a copy that is not refreshed. A key typed with --api-key replaces
 * the stored key for the server typed with it, or, typed without --server,
 * for the server the command sends to. The key in AIM_API_KEY
 * is returned apart from both, as `envKey`: it is not stored for any server,
 * and it goes to the server the command sends to.
 */
export function authFor(serverUrl: string, typed: TypedApiKey = {}): ServerSignIn {
  const found: ServerSignIn = {};
  const envKey = envApiKey();
  if (envKey) found.envKey = envKey;
  const login = loadAuth();
  if (login && isAuthValid(login) && sameOrigin(login.serverUrl, serverUrl)) {
    found.token = login.accessToken;
  }
  const connection = loadServerConfig();
  if (connection && sameOrigin(connection.serverUrl, serverUrl)) {
    found.token ??= connection.accessToken || undefined;
    found.apiKey = connection.apiKey || undefined;
    found.agentId = connection.agentId || undefined;
  }
  if (typed.apiKey && (!typed.apiKeyServer || sameOrigin(typed.apiKeyServer, serverUrl))) {
    found.apiKey = typed.apiKey;
  }
  return found;
}

/** The server of the login, when it has not expired. */
export function loginServerUrl(): string | undefined {
  const login = loadAuth();
  return login && isAuthValid(login) ? login.serverUrl : undefined;
}

/** The server identity commands act on without --server: the agent connection's, else the login's. */
export function storedServerUrl(): string | undefined {
  return loadServerConfig()?.serverUrl || loginServerUrl();
}

/**
 * Refresh an expired login with its refresh token, at the server that issued
 * it. If the access token is still valid, this is a no-op. If refresh
 * succeeds, the new tokens are saved to ~/.opena2a/auth.json.
 * Returns true if the login is now valid (was valid or refreshed), false otherwise.
 *
 * The refresh request carries the refresh token alone. The key in
 * AIM_API_KEY is never sent with it: the server that issued the
 * login need not be the one the command acts on, and the key goes only there.
 * The variable is still read before the request, so a value that cannot be a
 * header throws UnusableEnvApiKeyError and nothing is sent.
 */
export async function refreshExpiredLogin(): Promise<boolean> {
  const auth = loadAuth();
  if (!auth) return false;

  // Token still valid -- nothing to do
  if (isAuthValid(auth)) return true;

  // Token expired -- attempt refresh if we have a refresh token
  if (!auth.refreshToken) return false;

  // This is the first request an identity command sends. An unusable value in
  // the variable is refused before it, outside the catch below.
  envApiKey();

  try {
    // No requestKey: the refresh carries the refresh token and nothing else.
    const client = new AimClient(auth.serverUrl);
    const refreshed = await client.refreshAccessToken(auth.refreshToken);
    // Save the new credentials
    const expiresAt = new Date(Date.now() + (refreshed.expiresIn ?? 7200) * 1000).toISOString();
    saveAuth({
      serverUrl: auth.serverUrl,
      accessToken: refreshed.accessToken,
      refreshToken: refreshed.refreshToken ?? auth.refreshToken,
      expiresAt,
      tokenType: refreshed.tokenType ?? 'Bearer',
      authenticatedAt: new Date().toISOString(),
    });
    return true;
  } catch {
    // Refresh failed -- caller should prompt for re-login
    return false;
  }
}
