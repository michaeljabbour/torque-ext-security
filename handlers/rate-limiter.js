/**
 * Rate Limiter Handler
 *
 * In-memory, per-IP sliding window rate limiter.
 * Uses a Map: ip → { count, windowStart }.
 * A periodic unref'd cleanup removes stale entries.
 * Throws 429 if count > maxRequests within windowMs.
 */

/**
 * @param {{ windowMs?: number, maxRequests?: number }} options
 * @returns {(ctx: object) => void}
 */
function create({ windowMs = 60_000, maxRequests = 100 } = {}) {
  /** @type {Map<string, { count: number, windowStart: number }>} */
  const store = new Map();

  // Periodic cleanup of stale windows — unref so it doesn't block process exit
  const cleanup = setInterval(() => {
    const now = Date.now();
    for (const [ip, entry] of store) {
      if (now - entry.windowStart >= windowMs) {
        store.delete(ip);
      }
    }
  }, windowMs);

  if (cleanup.unref) cleanup.unref();

  return function rateLimiterHandler(ctx) {
    // Falls back to 'unknown' — all requests without an IP share one counter
    const ip = ctx.options?.ip ?? 'unknown';
    const now = Date.now();

    let entry = store.get(ip);

    if (!entry || now - entry.windowStart >= windowMs) {
      // Start a new window
      entry = { count: 0, windowStart: now };
      store.set(ip, entry);
    }

    entry.count += 1;

    if (entry.count > maxRequests) {
      const err = new Error('Rate limit exceeded');
      err.status = 429;
      throw err;
    }
  };
}

export const rateLimiter = { create };
