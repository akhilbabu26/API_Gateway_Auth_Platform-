import test from "node:test";
import assert from "node:assert/strict";

import {
  formatAdminError,
  getDefaultLandingRoute,
  getHealthStatusTone,
  isSuperAdminUser,
} from "./adminAuth.js";

test("isSuperAdminUser strictly checks for global admin role", () => {
  assert.equal(isSuperAdminUser(null), false);
  assert.equal(isSuperAdminUser({ roles: ["user"] }), false);
  assert.equal(isSuperAdminUser({ roles: ["OWNER", "DEVELOPER"] }), false);
  assert.equal(isSuperAdminUser({ roles: ["admin"] }), true);
  assert.equal(isSuperAdminUser({ roles: ["user", "ADMIN"] }), true);
});

test("getDefaultLandingRoute sends super admins to /admin and regular users to /dashboard", () => {
  assert.equal(getDefaultLandingRoute({ roles: ["admin"] }), "/admin");
  assert.equal(getDefaultLandingRoute({ roles: ["user"] }), "/dashboard");
  assert.equal(getDefaultLandingRoute(null), "/dashboard");
});

test("getHealthStatusTone maps Healthy, Unhealthy, and Unknown explicitly", () => {
  assert.equal(getHealthStatusTone("Healthy"), "healthy");
  assert.equal(getHealthStatusTone("Unhealthy"), "unhealthy");
  assert.equal(getHealthStatusTone("Unknown"), "unknown");
  assert.equal(getHealthStatusTone(""), "unknown");
});

test("formatAdminError surfaces 403 and 401 authorization errors clearly", () => {
  const forbidden = Object.assign(new Error("platform super admin privileges required"), {
    status: 403,
  });
  assert.match(formatAdminError(forbidden), /super admin/i);

  const unauth = Object.assign(new Error(""), { status: 401 });
  assert.match(formatAdminError(unauth), /session has expired/i);
});
