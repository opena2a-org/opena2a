/**
 * The AIM API key an identity server command reads from the environment.
 *
 * It is read before --api-key and before a stored key or token, so a key the
 * environment holds (a CI secret, a secrets manager) is the one used and none
 * has to be typed on a command line. It goes to the server the command sends
 * to, as a key typed with --api-key does.
 *
 * A key read here is used for the requests of the command that read it and
 * nothing else: it is never written to the stored agent connection, the login
 * store or any other file (see `storableApiKey` and `saveServerConfig`).
 *
 * The variable is the one `opena2a admin` reads; identity commands read no
 * other. An identity command starts no program. For the programs other
 * commands start, the environment is built by `childEnv` (adapters/registry.ts)
 * over `buildChildEnv` (child-env.ts), whose credential-name guard keeps
 * OPENA2A_INTERNAL_API_KEY out of the base environment and out of every
 * prefix a contract or OPENA2A_CHILD_ENV_ALLOW adds: hackmyagent, claude,
 * ai-trust, docker and cryptoserve do not receive it. Two cases do pass it
 * on, both by an explicit choice that this change leaves as it was:
 * secretless-ai (`opena2a broker`, `opena2a secrets`) is given the parent
 * environment whole, because brokering credentials is its work; and a user
 * who writes this exact name in OPENA2A_CHILD_ENV_ALLOW has asked for it.
 * identity-env-api-key-not-stored.test.ts asserts each of these statements.
 *
 * What a command prints does not carry the key either: an AIM server answer
 * that repeats the key back is passed through `redactEnvApiKey` before it
 * becomes an error message (see `AimClient.parseResponse`).
 */

/** The environment variable that carries the AIM API key, read by every identity server command. */
export const AIM_API_KEY_ENV = 'OPENA2A_INTERNAL_API_KEY';

/** The API key in OPENA2A_INTERNAL_API_KEY, trimmed, or undefined when it is unset or blank. */
export function envApiKey(): string | undefined {
  const key = process.env[AIM_API_KEY_ENV]?.trim();
  return key || undefined;
}

/** What `redactEnvApiKey` puts where the key was. */
export const REDACTED_ENV_API_KEY = '[redacted]';

/**
 * `text` with every occurrence of the key in OPENA2A_INTERNAL_API_KEY
 * replaced by `[redacted]`. The AIM client passes what a server answered
 * through this before the answer becomes an error message, so a server that
 * repeats the key back does not get it printed. With the variable unset or
 * blank the text is returned as it is.
 */
export function redactEnvApiKey(text: string): string {
  const key = envApiKey();
  return key ? text.split(key).join(REDACTED_ENV_API_KEY) : text;
}
