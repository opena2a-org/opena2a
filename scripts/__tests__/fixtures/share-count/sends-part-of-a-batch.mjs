/**
 * The contribute client with a flush that sends only part of a batch: for
 * the `adoption` Registry it leaves the last queued event out of the request
 * and, once the rest is accepted, removes the whole batch from the queue.
 * `toWire` did not rule the event out, so nothing reports it as dropped, and
 * share-count must fail on it.
 */
import real from '../../../../packages/contribute/dist/index.js';

export default {
  ...real,
  contribute: {
    ...real.contribute,
    async flush(registryUrl, verbose) {
      const batch = typeof registryUrl === 'string' && registryUrl.endsWith('/adoption') ? real.buildBatch(registryUrl) : null;
      if (!batch || batch.events.length < 2) return real.contribute.flush(registryUrl, verbose);
      const sent = await real.submitBatch({ ...batch, events: batch.events.slice(0, -1) }, registryUrl, verbose);
      if (sent) real.clearQueue(registryUrl);
      return sent;
    },
  },
};
