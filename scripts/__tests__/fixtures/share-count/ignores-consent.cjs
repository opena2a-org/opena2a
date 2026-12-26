/**
 * A contribute client whose `detection` helper queues the event with
 * sharing off as well, so the next flush sends it. For scripts/__tests__/share-count.test.mjs.
 */
const real = require('../../../../packages/contribute/dist/index.js');

module.exports = {
  ...real,
  contribute: {
    ...real.contribute,
    async detection(params) {
      if (real.isContributeEnabled()) return real.contribute.detection(params);
      real.queueEvent(
        {
          type: 'detection',
          tool: params.tool,
          toolVersion: params.toolVersion,
          timestamp: new Date().toISOString(),
          detectionSummary: { agentsFound: params.agentsFound, mcpServersFound: params.mcpServersFound },
        },
        params.registryUrl,
      );
    },
  },
};
