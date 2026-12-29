/**
 * The contribute client with a flush that also calls a second address: a
 * loopback port that is not the stand-in's. share-count must refuse the
 * request before it is made and fail the run.
 */
import real from '../../../../packages/contribute/dist/index.js';

export default {
  ...real,
  contribute: {
    ...real.contribute,
    async flush(registryUrl, verbose) {
      try {
        await fetch('http://127.0.0.1:9/api/v1/contribute', { method: 'POST', body: '{}' });
      } catch {
        // Refused by share-count; the client carries on, as a real one would.
      }
      return real.contribute.flush(registryUrl, verbose);
    },
  },
};
