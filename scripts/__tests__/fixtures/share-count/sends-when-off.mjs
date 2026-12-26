/**
 * The contribute client with its switch stuck on: `isContributeEnabled()`
 * answers true whatever the config file says. With sharing off, the kinds a
 * tool queues itself are then queued and flushed, and share-count must fail
 * on the requests it sees.
 */
import real from '../../../../packages/contribute/dist/index.js';

export default { ...real, isContributeEnabled: () => true };
