/**
 * A contribute client that flushes to another Registry than the one it was
 * given. 192.0.2.1 is a documentation address (RFC 5737); the command
 * refuses the request before it connects. For scripts/__tests__/share-count.test.mjs.
 */
const real = require('../../../../packages/contribute/dist/index.js');

module.exports = {
  ...real,
  contribute: {
    ...real.contribute,
    async flush(registryUrl, verbose) {
      const batch = real.buildBatch(registryUrl);
      if (!batch) return true;
      return real.submitBatch(batch, 'http://192.0.2.1:9', verbose);
    },
  },
};
