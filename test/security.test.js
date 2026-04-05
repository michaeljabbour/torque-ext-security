/**
 * @torquedev/ext-security — Security extension tests
 *
 * TDD-first test suite. Tests are written before implementation.
 */

import { describe, it, before } from 'node:test';
import assert from 'node:assert/strict';

// ─── Import handlers ──────────────────────────────────────────────────────────
import { rbacGate, rateLimiter, csrfEnforcement, auditLog } from '../index.js';

// ─── rbacGate ─────────────────────────────────────────────────────────────────
describe('rbacGate', () => {
  it('exports create function', () => {
    assert.ok(rbacGate, 'rbacGate should be exported');
    assert.strictEqual(typeof rbacGate.create, 'function', 'rbacGate.create must be a function');
  });

  it('allows access when user has the required role', () => {
    const handler = rbacGate.create({ coordinator: {} });
    const ctx = {
      method: 'deleteRecord',
      _manifest: {
        permissions: {
          deleteRecord: { roles: ['admin', 'superuser'] },
        },
      },
      options: { currentUser: { role: 'admin' } },
    };
    // Should not throw
    assert.doesNotThrow(() => handler(ctx));
  });

  it('rejects access when user does not have the required role (throws /forbidden/i)', () => {
    const handler = rbacGate.create({ coordinator: {} });
    const ctx = {
      method: 'deleteRecord',
      _manifest: {
        permissions: {
          deleteRecord: { roles: ['admin'] },
        },
      },
      options: { currentUser: { role: 'viewer' } },
    };
    assert.throws(
      () => handler(ctx),
      (err) => {
        assert.match(err.message, /forbidden/i, 'Error message should match /forbidden/i');
        assert.strictEqual(err.status, 403);
        return true;
      }
    );
  });

  it('allows access when no permissions declared on manifest', () => {
    const handler = rbacGate.create({ coordinator: {} });
    const ctx = {
      method: 'listRecords',
      _manifest: {},
      options: { currentUser: { role: 'viewer' } },
    };
    assert.doesNotThrow(() => handler(ctx));
  });

  it('allows access when method has no rule in permissions', () => {
    const handler = rbacGate.create({ coordinator: {} });
    const ctx = {
      method: 'listRecords',
      _manifest: {
        permissions: {
          deleteRecord: { roles: ['admin'] },
        },
      },
      options: { currentUser: { role: 'guest' } },
    };
    assert.doesNotThrow(() => handler(ctx));
  });
});

// ─── rateLimiter ──────────────────────────────────────────────────────────────
describe('rateLimiter', () => {
  it('exports create function', () => {
    assert.ok(rateLimiter, 'rateLimiter should be exported');
    assert.strictEqual(typeof rateLimiter.create, 'function', 'rateLimiter.create must be a function');
  });

  it('allows requests under the limit', () => {
    const handler = rateLimiter.create({ windowMs: 60000, maxRequests: 5 });
    const ctx = { options: { ip: '10.0.0.1' } };
    // Send 5 requests — all should pass
    for (let i = 0; i < 5; i++) {
      assert.doesNotThrow(() => handler(ctx));
    }
  });

  it('rejects requests over the limit (throws /rate limit/i)', () => {
    const handler = rateLimiter.create({ windowMs: 60000, maxRequests: 3 });
    const ctx = { options: { ip: '10.0.0.2' } };
    // Exhaust the limit
    for (let i = 0; i < 3; i++) {
      handler(ctx);
    }
    // The next one should throw
    assert.throws(
      () => handler(ctx),
      (err) => {
        assert.match(err.message, /rate limit/i, 'Error message should match /rate limit/i');
        assert.strictEqual(err.status, 429);
        return true;
      }
    );
  });

  it('tracks different IPs separately', () => {
    const handler = rateLimiter.create({ windowMs: 60000, maxRequests: 2 });
    const ctxA = { options: { ip: '192.168.1.1' } };
    const ctxB = { options: { ip: '192.168.1.2' } };

    // Exhaust IP A
    handler(ctxA);
    handler(ctxA);
    assert.throws(() => handler(ctxA), /rate limit/i);

    // IP B should still be allowed (fresh counter)
    assert.doesNotThrow(() => handler(ctxB));
  });
});

// ─── csrfEnforcement ─────────────────────────────────────────────────────────
describe('csrfEnforcement', () => {
  it('exports create function', () => {
    assert.ok(csrfEnforcement, 'csrfEnforcement should be exported');
    assert.strictEqual(typeof csrfEnforcement.create, 'function', 'csrfEnforcement.create must be a function');
  });

  it('rejects when cookie exists but x-csrf-token header is absent (throws /CSRF/)', () => {
    const handler = csrfEnforcement.create();
    const ctx = {
      method: 'POST',
      path: '/api/records',
      options: {
        cookies: { __torque_csrf: 'abc123' },
        headers: {}, // no x-csrf-token
      },
    };
    assert.throws(
      () => handler(ctx),
      (err) => {
        assert.match(err.message, /CSRF/i, 'Error message should mention CSRF');
        assert.strictEqual(err.status, 403);
        return true;
      }
    );
  });

  it('rejects when cookie and header do not match (throws /CSRF/)', () => {
    const handler = csrfEnforcement.create();
    const ctx = {
      method: 'POST',
      path: '/api/records',
      options: {
        cookies: { __torque_csrf: 'abc123' },
        headers: { 'x-csrf-token': 'wrong-token' },
      },
    };
    assert.throws(
      () => handler(ctx),
      (err) => {
        assert.match(err.message, /CSRF/i);
        assert.strictEqual(err.status, 403);
        return true;
      }
    );
  });

  it('allows when cookie and header match', () => {
    const handler = csrfEnforcement.create();
    const ctx = {
      method: 'POST',
      path: '/api/records',
      options: {
        cookies: { __torque_csrf: 'abc123' },
        headers: { 'x-csrf-token': 'abc123' },
      },
    };
    assert.doesNotThrow(() => handler(ctx));
  });

  it('allows GET requests without any CSRF check', () => {
    const handler = csrfEnforcement.create();
    const ctx = {
      method: 'GET',
      path: '/api/records',
      options: {
        cookies: { __torque_csrf: 'abc123' },
        headers: {}, // no header, but GET is safe
      },
    };
    assert.doesNotThrow(() => handler(ctx));
  });

  it('allows when no cookie exists (no session = no CSRF needed)', () => {
    const handler = csrfEnforcement.create();
    const ctx = {
      method: 'POST',
      path: '/api/records',
      options: {
        cookies: {},
        headers: {},
      },
    };
    assert.doesNotThrow(() => handler(ctx));
  });

  it('skips CSRF check for sign_in paths', () => {
    const handler = csrfEnforcement.create();
    const ctx = {
      method: 'POST',
      path: '/api/sign_in',
      options: {
        cookies: { __torque_csrf: 'abc123' },
        headers: {}, // missing header, but sign_in is exempt
      },
    };
    assert.doesNotThrow(() => handler(ctx));
  });
});

// ─── auditLog ─────────────────────────────────────────────────────────────────
describe('auditLog', () => {
  it('exports create function', () => {
    assert.ok(auditLog, 'auditLog should be exported');
    assert.strictEqual(typeof auditLog.create, 'function', 'auditLog.create must be a function');
  });

  it('logs security events with timestamp', () => {
    const events = [];
    const writer = (entry) => events.push(entry);
    const handler = auditLog.create({ writer });

    const ctx = {
      method: 'deleteRecord',
      path: '/api/records/42',
      bundle: 'records-bundle',
      options: {
        ip: '10.0.0.5',
        currentUser: { id: 'user-42' },
      },
    };

    handler(ctx);

    assert.strictEqual(events.length, 1, 'Should have logged one event');
    const entry = events[0];
    assert.ok(entry.timestamp, 'Entry should have a timestamp');
    assert.ok(new Date(entry.timestamp).getTime() > 0, 'Timestamp should be a valid date');
    assert.strictEqual(entry.method, 'deleteRecord');
    assert.strictEqual(entry.path, '/api/records/42');
    assert.strictEqual(entry.userId, 'user-42');
    assert.strictEqual(entry.ip, '10.0.0.5');
    assert.strictEqual(entry.bundle, 'records-bundle');
  });

  it('uses console.log as default writer', () => {
    // Should not throw with default writer
    const handler = auditLog.create({});
    const ctx = {
      method: 'getRecord',
      path: '/api/records/1',
      bundle: 'records-bundle',
      options: { ip: '127.0.0.1', currentUser: { id: 'u1' } },
    };
    assert.doesNotThrow(() => handler(ctx));
  });
});
