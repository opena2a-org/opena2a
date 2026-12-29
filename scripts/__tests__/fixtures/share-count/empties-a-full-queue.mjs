/**
 * The contribute client with a queue that is emptied when it is full: once
 * 100 events are queued, the next one handed over for the `adoption` or the
 * `scan_result` Registry clears the queue before it is queued itself. The
 * size limit cuts one event, the oldest; the other 99 are gone with no
 * request and no reason, and share-count must fail on them.
 *
 * `adoption` events have never been in a request when they go. `scan_result`
 * events have each been in a request the stand-in refused, which must not
 * pass for the reason they went.
 */
import real from '../../../../packages/contribute/dist/index.js';

function emptyWhenFull(registryUrl) {
  const mine = typeof registryUrl === 'string' && /\/(adoption|scan_result)$/.test(registryUrl);
  if (mine && real.getQueuedEvents().length >= 100) real.clearQueue();
}

export default {
  ...real,
  queueEvent(event, registryUrl) {
    emptyWhenFull(registryUrl);
    real.queueEvent(event, registryUrl);
  },
  contribute: {
    ...real.contribute,
    async scanResult(params) {
      emptyWhenFull(params.registryUrl);
      return real.contribute.scanResult(params);
    },
  },
};
