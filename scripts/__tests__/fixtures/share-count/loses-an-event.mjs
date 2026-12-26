/**
 * The contribute client with a flush that loses events: for the `adoption`
 * Registry it empties the queue, makes no request and reports success. The
 * events were queued and are gone with no request and no reason, and
 * share-count must fail on them.
 */
import real from '../../../../packages/contribute/dist/index.js';

export default {
  ...real,
  contribute: {
    ...real.contribute,
    async flush(registryUrl, verbose) {
      if (typeof registryUrl === 'string' && registryUrl.endsWith('/adoption')) {
        real.clearQueue(registryUrl);
        return true;
      }
      return real.contribute.flush(registryUrl, verbose);
    },
  },
};
