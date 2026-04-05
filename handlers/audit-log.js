/**
 * Audit Log Handler
 *
 * Records security-relevant events to a configurable writer.
 * Default writer: console.log('[audit] ...').
 *
 * Event shape:
 *   { timestamp, event, userId, ip, bundle, method, path, details }
 */

/**
 * @param {{ writer?: (entry: object) => void }} options
 * @returns {(ctx: object) => void}
 */
function create({ writer } = {}) {
  const log = typeof writer === 'function'
    ? writer
    : (entry) => console.log('[audit]', JSON.stringify(entry));

  return function auditLogHandler(ctx) {
    const entry = {
      timestamp: new Date().toISOString(),
      event: 'request',
      userId: ctx.options?.currentUser?.id ?? null,
      ip: ctx.options?.ip ?? null,
      bundle: ctx.bundle ?? null,
      method: ctx.method ?? null,
      path: ctx.path ?? null,
      details: ctx.details ?? null,
    };

    try {
      log(entry);
    } catch (writerErr) {
      console.error('[audit] writer failed:', writerErr);
    }
  };
}

export const auditLog = { create };
