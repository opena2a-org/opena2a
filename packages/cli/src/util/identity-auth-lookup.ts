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

import { AimClient, loadServerConfig, type StorableApiKey } from './aim-client.js';
import { loadAuth, saveAuth, isAuthValid } from './auth.js';
import { resolveServerUrl } from './server-url.js';
import { envApiKey } from './env-api-key.js';

/**
 * Where an API key came from: typed with --api-key (`flag`), read from
 * OPENA2A_INTERNAL_API_KEY (`env`), or kept with the agent connection
 * (`stored`).
 */
export type ApiKeySource = 'flag' | 'env' | 'stored';

export interface ServerSignIn {
  token?: string;
  apiKey?: string;
  /** Where `apiKey` came from. Set whenever `apiKey` is. */
  apiKeySource?: ApiKeySource;
  agentId?: string;
}

/**
 * The API key a command may write to the stored agent connection: the key,
 * unless it came from the environment or its source is not known. A
 * credential from the environment is never persisted.
 *
 * The source decides, not the value: a key typed with --api-key or already
 * stored is storable also when the environment holds the same value. This is
 * the only place a StorableApiKey is made, and `saveServerConfig` takes no
 * other kind of key, so a command that saves a connection has to come here.
 */
export function storableApiKey(signIn: Pick<ServerSignIn, 'apiKey' | 'apiKeySource'>): StorableApiKey | undefined {
  const { apiKey, apiKeySource } = signIn;
  return apiKey && (apiKeySource === 'flag' || apiKeySource === 'stored') ? (apiKey as StorableApiKey) : undefined;
}

/**
 * The API key a command that takes one from the user signs in with, and where
 * it came from: OPENA2A_INTERNAL_API_KEY first, then --api-key.
 */
export function apiKeyFromEnvOrFlag(flagValue: string | undefined): Pick<ServerSignIn, 'apiKey' | 'apiKeySource'> {
  const fromEnv = envApiKey();
  if (fromEnv) return { apiKey: fromEnv, apiKeySource: 'env' };
  return flagValue ? { apiKey: flagValue, apiKeySource: 'flag' } : {};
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
 * for the server the command sends to. A key in OPENA2A_INTERNAL_API_KEY
 * replaces both: it is read first, for whichever server the command sends to.
 * `apiKeySource` says which of the three the key is, so that a caller that
 * saves a connection can leave out a key that came from the environment.
 *
 * When the environment key is returned, `token` is absent: the command signs
 * in with that key alone and does not fall back to a stored login or token.
 * If the server refuses the key, the command reports the refusal; unset the
 * variable to sign in with what is stored. Nothing stored is changed by this:
 * the token is left out of the returned value only.
 */
export function authFor(serverUrl: string, typed: TypedApiKey = {}): ServerSignIn {
  const found: ServerSignIn = {};
  const login = loadAuth();
  if (login && isAuthValid(login) && sameOrigin(login.serverUrl, serverUrl)) {
    found.token = login.accessToken;
  }
  const connection = loadServerConfig();
  if (connection && sameOrigin(connection.serverUrl, serverUrl)) {
    found.token ??= connection.accessToken || undefined;
    if (connection.apiKey) {
      found.apiKey = connection.apiKey;
      found.apiKeySource = 'stored';
    }
    found.agentId = connection.agentId || undefined;
  }
  if (typed.apiKey && (!typed.apiKeyServer || sameOrigin(typed.apiKeyServer, serverUrl))) {
    found.apiKey = typed.apiKey;
    found.apiKeySource = 'flag';
  }
  const fromEnv = envApiKey();
  if (fromEnv) {
    // The key is read first, so no stored token is used beside it.
    found.apiKey = fromEnv;
    found.apiKeySource = 'env';
    delete found.token;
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
 */
export async function refreshExpiredLogin(): Promise<boolean> {
  const auth = loadAuth();
  if (!auth) return false;

  // Token still valid -- nothing to do
  if (isAuthValid(auth)) return true;

  // Token expired -- attempt refresh if we have a refresh token
  if (!auth.refreshToken) return false;

  try {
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
