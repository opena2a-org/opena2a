/**
 * Child process for offline-fetch.test.ts ("the stub covers this process and
 * not a child it starts"), started only on a runtime whose own fetch does not
 * take the proxy from the environment (Node.js releases that ignore
 * NODE_USE_ENV_PROXY, 20.x among them).
 *
 * Stands in for a runtime without built-in proxy support, as
 * util/env-proxy.test.ts does, and sends one request for `target` over the
 * CLI's own connection to the proxy in HTTP_PROXY. Prints the status.
 *
 * argv: <target>
 */
import { fetchWithEnvProxy, resetEnvProxy, routeThroughEnvProxy } from '../../src/util/env-proxy.js';

async function main(): Promise<void> {
  const target = process.argv[2];
  resetEnvProxy({ builtInProxySupport: false });
  const res = await fetchWithEnvProxy(target, {}, routeThroughEnvProxy(target));
  process.stdout.write(`${res.status}\n`);
}

void main();
