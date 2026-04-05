/**
 * @torquedev/ext-security
 *
 * Security hardening extension for Torque.
 * Provides: RBAC gates, rate limiting, CSRF enforcement, and audit logging.
 */

export { rbacGate } from './handlers/rbac-gate.js';
export { rateLimiter } from './handlers/rate-limiter.js';
export { csrfEnforcement } from './handlers/csrf-enforcement.js';
export { auditLog } from './handlers/audit-log.js';
