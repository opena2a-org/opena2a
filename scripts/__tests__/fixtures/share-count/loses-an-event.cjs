/**
 * A contribute client that takes an `adoption` event and keeps it nowhere:
 * not queued, not sent, not reported. For scripts/__tests__/share-count.test.mjs.
 */
const real = require('../../../../packages/contribute/dist/index.js');

module.exports = {
  ...real,
  queueEvent(event, registryUrl) {
    if (event.type === 'adoption') return;
    real.queueEvent(event, registryUrl);
  },
};
