import { ContributionBatch } from './types.js';
import { normalizeRegistryUrl } from './queue.js';
import { toWire } from './wire.js';

const TIMEOUT_MS = 10_000;

/**
 * Submit a batch to the Registry. Resolves `true` only when the Registry
 * accepted it. `false` means nothing was accepted: the Registry refused the
 * batch, could not be reached, or there was nothing to submit (a `null` or
 * empty batch, e.g. `buildBatch()` on an empty queue, which makes no request).
 * With `verbose`, every outcome prints one line to stderr.
 *
 * The request body is `toWire(batch)`: only the keys in
 * `CONTRIBUTION_WIRE_KEYS` are sent, and an event `toWire` drops is left out.
 * When every event is dropped, no request is made. With
 * `OPENA2A_CONTRIBUTE_DEBUG=print`, the body is written to stderr before it
 * is sent.
 */
export async function submitBatch(
  batch: ContributionBatch | null | undefined,
  registryUrl?: string,
  verbose?: boolean,
): Promise<boolean> {
  if (!batch || !Array.isArray(batch.events) || batch.events.length === 0) {
    if (verbose) {
      process.stderr.write('  Note: nothing to submit (empty batch); no request made\n');
    }
    return false;
  }

  const wire = toWire(batch);
  if (verbose && wire.dropped.length > 0) {
    process.stderr.write(
      `  Note: ${wire.dropped.length} event(s) left out of the batch (a value outside the contribution format)\n`,
    );
  }
  if (wire.batch.events.length === 0) {
    if (verbose) {
      process.stderr.write('  Note: nothing to submit (no event in the contribution format); no request made\n');
    }
    return false;
  }
  const body = JSON.stringify(wire.batch);
  if (process.env.OPENA2A_CONTRIBUTE_DEBUG?.toLowerCase() === 'print') {
    process.stderr.write(`[opena2a:contribute] ${body}\n`);
  }

  const url = `${normalizeRegistryUrl(registryUrl)}/api/v1/contribute`;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);

  try {
    const response = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body,
      signal: controller.signal,
    });

    if (response.ok) {
      if (verbose) {
        process.stderr.write(
          `  Shared: scan summaries for ${wire.batch.events.length} event(s) (community trust)\n`,
        );
      }
      return true;
    }

    if (verbose) {
      process.stderr.write(`  Note: Registry returned ${response.status} (non-blocking)\n`);
    }
    return false;
  } catch (err) {
    // Offline or unreachable -- events stay in queue for next time
    if (verbose) {
      const cause = controller.signal.aborted
        ? `no response within ${TIMEOUT_MS / 1000}s`
        : err instanceof Error ? err.message : String(err);
      process.stderr.write(
        `  Note: could not reach the Registry at ${url} (${cause}); events stay queued (non-blocking)\n`,
      );
    }
    return false;
  } finally {
    // Cleared on every path: a pending abort timer would otherwise hold the
    // process open for up to TIMEOUT_MS after a failed request.
    clearTimeout(timer);
  }
}
