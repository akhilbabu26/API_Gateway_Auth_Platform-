import test from "node:test";
import assert from "node:assert/strict";

import {
  EMPTY_ROUTE,
  buildRateLimitPayload,
  buildRouteUpdatePayload,
  readStoredProjectId,
  readStoredRouteId,
  resolveSelectedProjectId,
  resolveSelectedRoute,
  saveRouteAndRateLimit,
  selectRouteState,
  shouldPreserveDirtyRouteForm,
  writeStoredProjectId,
  writeStoredRouteId,
} from "./routeMiddlewareState.js";

function createMemoryStorage() {
  const store = new Map();
  return {
    getItem: (k) => (store.has(k) ? store.get(k) : null),
    setItem: (k, v) => store.set(k, String(v)),
    removeItem: (k) => store.delete(k),
  };
}

test("Rate Limiting OFF + RiskGuard ON + Authentication OFF persists across save and reload", async () => {
  const serverRoute = {
    route_id: "route-1",
    name: "GET /test/*",
    http_method: "GET",
    path_pattern: "/test/*",
    strip_prefix: "/test",
    rewrite_path: "",
    upstream_id: "up-1",
    auth_mode: "public",
    allowed_roles: [],
    risk_enabled: false,
    risk_fail_mode: "closed",
    rate_limit: {
      enabled: true,
      requests_per_window: 25,
      window_seconds: 30,
      key_strategy: "ip",
      failure_mode: "open",
    },
  };

  const mockApi = {
    async updateRoute(_token, _projectId, routeId, payload) {
      assert.equal(routeId, "route-1");
      Object.assign(serverRoute, payload);
      return { ...serverRoute };
    },
    async upsertRateLimit(_token, _projectId, routeId, payload) {
      assert.equal(routeId, "route-1");
      serverRoute.rate_limit = { ...payload };
      return { ...serverRoute.rate_limit };
    },
    async listRoutes() {
      return [structuredClone(serverRoute)];
    },
  };

  // Initial hydration reflects existing server state (Rate Limiting ON 25/30, RiskGuard OFF, Auth OFF)
  let form = selectRouteState(serverRoute);
  assert.equal(form.rate_enabled, true);
  assert.equal(form.requests_per_window, 25);
  assert.equal(form.window_seconds, 30);
  assert.equal(form.risk_enabled, false);
  assert.equal(form.auth_enabled, false);

  // User toggles RiskGuard ON, Rate Limiting OFF, leaves Authentication OFF
  form = {
    ...form,
    risk_enabled: true,
    risk_fail_mode: "closed",
    rate_enabled: false,
    auth_enabled: false,
  };

  let hydratedAfterSave = null;
  const savingRef = { current: false };
  const result = await saveRouteAndRateLimit({
    api: mockApi,
    accessToken: "token-1",
    projectId: "proj-1",
    routeForm: form,
    savingRef,
    reloadResources: async (_projectId, opts) => {
      const reloadedRoutes = await mockApi.listRoutes();
      const target = resolveSelectedRoute(reloadedRoutes, {
        preferredRouteId: opts.preferredRouteId,
      });
      hydratedAfterSave = selectRouteState(target);
    },
  });

  assert.equal(result.status, "success");
  assert.equal(savingRef.current, false);
  assert.equal(hydratedAfterSave.rate_enabled, false);
  assert.equal(hydratedAfterSave.risk_enabled, true);
  assert.equal(hydratedAfterSave.risk_fail_mode, "closed");
  assert.equal(hydratedAfterSave.auth_enabled, false);
  assert.equal(hydratedAfterSave.requests_per_window, 25);
  assert.equal(hydratedAfterSave.window_seconds, 30);

  // Simulated browser refresh reads GET /v1/routes again
  const refreshedRoutes = await mockApi.listRoutes();
  const afterRefresh = selectRouteState(refreshedRoutes[0]);
  assert.equal(afterRefresh.rate_enabled, false);
  assert.equal(afterRefresh.risk_enabled, true);
  assert.equal(afterRefresh.auth_enabled, false);
});

test("Rate Limiting OFF, custom 25/30 ON, and ON->OFF hydration behavior remain intact", () => {
  const offForm = selectRouteState({
    route_id: "r1",
    upstream_id: "u1",
    http_method: "GET",
    path_pattern: "/a",
    auth_mode: "public",
    risk_enabled: false,
  });
  assert.equal(offForm.rate_enabled, false);

  const customOnForm = selectRouteState({
    route_id: "r1",
    upstream_id: "u1",
    http_method: "GET",
    path_pattern: "/a",
    auth_mode: "public",
    risk_enabled: false,
    rate_limit: { enabled: true, requests_per_window: 25, window_seconds: 30 },
  });
  assert.equal(customOnForm.rate_enabled, true);
  assert.equal(customOnForm.requests_per_window, 25);
  assert.equal(customOnForm.window_seconds, 30);

  const customOffPayload = buildRateLimitPayload({
    ...customOnForm,
    rate_enabled: false,
  });
  assert.deepEqual(customOffPayload, {
    enabled: false,
    requests_per_window: 25,
    window_seconds: 30,
    key_strategy: "ip",
    failure_mode: "open",
  });

  const routePayload = buildRouteUpdatePayload({
    ...EMPTY_ROUTE,
    upstream_id: "u1",
    path_pattern: "/orders/*",
    risk_enabled: true,
    risk_fail_mode: "open",
    auth_enabled: false,
  });
  assert.equal(routePayload.auth_mode, "public");
  assert.deepEqual(routePayload.allowed_roles, []);
  assert.equal(routePayload.risk_enabled, true);
  assert.equal(routePayload.risk_fail_mode, "open");
});

test("Unsaved dirty route form is preserved during background reloads (e.g., token refresh)", () => {
  const routes = [{ route_id: "route-1" }, { route_id: "route-2" }];

  assert.equal(
    shouldPreserveDirtyRouteForm({
      isDirty: true,
      forceSelectRoute: false,
      currentRouteId: "route-1",
      routes,
    }),
    true
  );

  // If user is drafting a brand new route (+ Add Route), do not wipe it either.
  assert.equal(
    shouldPreserveDirtyRouteForm({
      isDirty: true,
      forceSelectRoute: false,
      currentRouteId: "",
      routes,
    }),
    true
  );

  // Forced reload (after save or project switch) DOES hydrate fresh server data.
  assert.equal(
    shouldPreserveDirtyRouteForm({
      isDirty: true,
      forceSelectRoute: true,
      currentRouteId: "route-1",
      routes,
    }),
    false
  );

  // If the currently edited route was deleted on server, fall back to server list.
  assert.equal(
    shouldPreserveDirtyRouteForm({
      isDirty: true,
      forceSelectRoute: false,
      currentRouteId: "deleted-route",
      routes,
    }),
    false
  );
});

test("Duplicate submissions are prevented while saveRouteAndRateLimit is in flight", async () => {
  let updateCalls = 0;
  let rateLimitCalls = 0;
  let releaseSave;
  const gate = new Promise((resolve) => {
    releaseSave = resolve;
  });

  const mockApi = {
    async updateRoute() {
      updateCalls += 1;
      await gate;
      return { route_id: "route-1" };
    },
    async upsertRateLimit() {
      rateLimitCalls += 1;
      return { enabled: false };
    },
  };

  const savingRef = { current: false };
  const firstPromise = saveRouteAndRateLimit({
    api: mockApi,
    accessToken: "tok",
    projectId: "proj-1",
    routeForm: { ...EMPTY_ROUTE, route_id: "route-1", upstream_id: "u1", path_pattern: "/test/*" },
    savingRef,
    reloadResources: async () => {},
  });

  const secondResult = await saveRouteAndRateLimit({
    api: mockApi,
    accessToken: "tok",
    projectId: "proj-1",
    routeForm: { ...EMPTY_ROUTE, route_id: "route-1", upstream_id: "u1", path_pattern: "/test/*" },
    savingRef,
    reloadResources: async () => {},
  });

  assert.equal(secondResult.status, "duplicate");
  releaseSave();
  const firstResult = await firstPromise;
  assert.equal(firstResult.status, "success");
  assert.equal(updateCalls, 1);
  assert.equal(rateLimitCalls, 1);
  assert.equal(savingRef.current, false);
});

test("Partial save failure reloads persisted configuration and surfaces explicit partial error", async () => {
  const persistedServerState = {
    route_id: "route-1",
    http_method: "GET",
    path_pattern: "/test/*",
    upstream_id: "up-1",
    auth_mode: "public",
    risk_enabled: false,
    risk_fail_mode: "closed",
    rate_limit: { enabled: true, requests_per_window: 25, window_seconds: 30 },
  };

  const mockApi = {
    async updateRoute(_t, _p, _r, payload) {
      persistedServerState.risk_enabled = payload.risk_enabled;
      persistedServerState.auth_mode = payload.auth_mode;
      return { ...persistedServerState };
    },
    async upsertRateLimit() {
      throw new Error("requests_per_window must be >= 1");
    },
  };

  let reloadedRoute = null;
  const savingRef = { current: false };
  const result = await saveRouteAndRateLimit({
    api: mockApi,
    accessToken: "tok",
    projectId: "proj-1",
    routeForm: {
      ...selectRouteState(persistedServerState),
      risk_enabled: true,
      rate_enabled: false,
      auth_enabled: false,
    },
    savingRef,
    reloadResources: async (_projectId, opts) => {
      assert.equal(opts.forceSelectRoute, true);
      assert.equal(opts.preferredRouteId, "route-1");
      reloadedRoute = selectRouteState(persistedServerState);
    },
  });

  assert.equal(result.status, "partial_error");
  assert.match(result.message, /Rate Limiting failed to save/);
  assert.equal(savingRef.current, false);
  // Reloaded form reflects actual server state: RiskGuard ON persisted, Rate Limiting stayed ON
  assert.equal(reloadedRoute.risk_enabled, true);
  assert.equal(reloadedRoute.rate_enabled, true);
});

test("Project and route selection persist in sessionStorage and fall back safely when deleted", () => {
  const storage = createMemoryStorage();
  const projects = [{ project_id: "p1" }, { project_id: "p2" }];
  const routes = [{ route_id: "r1" }, { route_id: "r2" }];

  writeStoredProjectId("p2", storage);
  writeStoredRouteId("p2", "r2", storage);

  assert.equal(readStoredProjectId(storage), "p2");
  assert.equal(readStoredRouteId("p2", storage), "r2");

  // Across refresh (currentId = ""), stored valid IDs win
  assert.equal(
    resolveSelectedProjectId(projects, "", readStoredProjectId(storage)),
    "p2"
  );
  assert.equal(
    resolveSelectedRoute(routes, { storedRouteId: readStoredRouteId("p2", storage) })?.route_id,
    "r2"
  );

  // Deleted/inaccessible stored project/route fall back gracefully to first available item
  assert.equal(resolveSelectedProjectId([{ project_id: "p1" }], "", "p2"), "p1");
  assert.equal(
    resolveSelectedRoute([{ route_id: "r1" }], { storedRouteId: "r2" })?.route_id,
    "r1"
  );
  assert.equal(resolveSelectedProjectId([], "", "p2"), "");
  assert.equal(resolveSelectedRoute([], { storedRouteId: "r2" }), null);
});
