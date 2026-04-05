/**
 * RBAC Gate Handler
 *
 * Checks ctx._manifest.permissions[ctx.method] against ctx.options.currentUser.role.
 * If no permissions object or no rule for method, allows.
 * If rule exists, checks role against rule.roles array.
 * Throws 403 if role is not in list.
 */

/**
 * @param {{ coordinator: object }} deps
 * @returns {(ctx: object) => void}
 */
function create({ coordinator: _coordinator } = {}) {
  // _coordinator: reserved for future coordinator integration, unused by design
  return function rbacGateHandler(ctx) {
    const permissions = ctx._manifest?.permissions;
    if (!permissions) return; // no permissions declared — allow

    const rule = permissions[ctx.method];
    if (!rule) return; // no rule for this method — allow

    const userRole = ctx.options?.currentUser?.role;
    const allowed = Array.isArray(rule.roles) && rule.roles.includes(userRole);

    if (!allowed) {
      const err = new Error(
        `Forbidden: role '${userRole}' cannot call '${ctx.method}'. Required: ${rule.roles}`
      );
      err.status = 403;
      throw err;
    }
  };
}

export const rbacGate = { create };
