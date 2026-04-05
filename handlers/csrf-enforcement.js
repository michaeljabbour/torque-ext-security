/**
 * CSRF Enforcement Handler
 *
 * Fixes the bypass bug from server.js L216-226 which silently passes
 * when the CSRF header is absent even though a cookie exists.
 *
 * Mutating methods: POST, PATCH, PUT, DELETE
 * Exempt paths: anything containing 'sign_in'
 *
 * Logic:
 *   - Safe methods (GET, HEAD, OPTIONS) → allow
 *   - Path contains 'sign_in' → allow (login form can't have a token yet)
 *   - No __torque_csrf cookie → allow (no session, no CSRF risk)
 *   - Cookie exists but x-csrf-token header absent → throw 403 'CSRF token missing'
 *   - Cookie and header mismatch → throw 403 'CSRF token mismatch'
 *   - Cookie and header match → allow
 */

const MUTATING_METHODS = new Set(['POST', 'PATCH', 'PUT', 'DELETE']);

/**
 * @returns {(ctx: object) => void}
 */
function create() {
  return function csrfEnforcementHandler(ctx) {
    const method = ctx.method?.toUpperCase();
    const path = ctx.path ?? '';

    // Safe HTTP methods — no CSRF check needed
    if (!MUTATING_METHODS.has(method)) return;

    // Exempt sign-in paths — no session cookie exists yet at login time
    if (path.includes('sign_in')) return;

    const cookies = ctx.options?.cookies ?? {};
    const headers = ctx.options?.headers ?? {};

    const csrfCookie = cookies['__torque_csrf'];

    // No session cookie → no CSRF risk
    if (!csrfCookie) return;

    const csrfHeader = headers['x-csrf-token'];

    if (!csrfHeader) {
      const err = new Error('CSRF token missing');
      err.status = 403;
      throw err;
    }

    if (csrfHeader !== csrfCookie) {
      const err = new Error('CSRF token mismatch');
      err.status = 403;
      throw err;
    }

    // Tokens match — allow
  };
}

export const csrfEnforcement = { create };
