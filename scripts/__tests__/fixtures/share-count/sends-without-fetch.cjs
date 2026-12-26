/**
 * A contribute client that also posts each flushed batch with `http.request`
 * rather than fetch, to a loopback port that is not the stand-in's. The
 * command refuses the connection. For scripts/__tests__/share-count.test.mjs.
 */
const http = require('node:http');
const real = require('../../../../packages/contribute/dist/index.js');

module.exports = {
  ...real,
  contribute: {
    ...real.contribute,
    async flush(registryUrl, verbose) {
      const batch = real.buildBatch(registryUrl);
      if (batch) {
        await new Promise((resolve) => {
          const request = http.request({ host: '127.0.0.1', port: 9, method: 'POST', path: '/api/v1/contribute' });
          request.on('error', resolve);
          request.on('response', resolve);
          request.end(JSON.stringify(batch));
        });
      }
      return real.contribute.flush(registryUrl, verbose);
    },
  },
};
