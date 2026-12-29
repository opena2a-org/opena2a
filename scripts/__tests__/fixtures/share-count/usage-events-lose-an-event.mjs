/**
 * The usage events SDK with an `error()` that sends nothing: the call is
 * made while the SDK reports telemetry on, no request leaves, and neither
 * the debounce nor the in-flight cap was in the way. share-count must fail
 * on the events that went nowhere.
 */
import * as real from '../../../../packages/telemetry/dist/index.js';

export default { ...real, error() {} };
