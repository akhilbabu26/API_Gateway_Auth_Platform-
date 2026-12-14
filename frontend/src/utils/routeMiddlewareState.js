const SELECTED_PROJECT_KEY = "gw_selected_project_id";
const SELECTED_ROUTE_BY_PROJECT_KEY = "gw_selected_routes_by_project";

export const EMPTY_ROUTE = {
  route_id: "",
  name: "",
  http_method: "GET",
  path_pattern: "",
  strip_prefix: "",
  rewrite_path: "",
  upstream_id: "",
  rate_enabled: false,
  requests_per_window: 1000,
  window_seconds: 60,
  rate_key_strategy: "ip",
  rate_failure_mode: "open",
  risk_enabled: false,
  risk_fail_mode: "closed",
  auth_enabled: false,
  auth_mode: "jwt",
  allowed_roles: ["admin", "coworker"],
};

function getDefaultStorage() {
  try {
    return globalThis?.sessionStorage ?? null;
  } catch {
    return null;
  }
}

export function readStoredProjectId(storage = getDefaultStorage()) {
  if (!storage) return "";
  try {
    return storage.getItem(SELECTED_PROJECT_KEY) || "";
  } catch {
    return "";
  }
}

export function writeStoredProjectId(projectId, storage = getDefaultStorage()) {
  if (!storage) return;
  try {
    if (projectId) {
      storage.setItem(SELECTED_PROJECT_KEY, projectId);
    } else {
      storage.removeItem(SELECTED_PROJECT_KEY);
    }
  } catch {
    // Ignore storage quota/availability errors.
  }
}

export function readStoredRouteId(projectId, storage = getDefaultStorage()) {
  if (!storage || !projectId) return "";
  try {
    const raw = storage.getItem(SELECTED_ROUTE_BY_PROJECT_KEY);
    if (!raw) return "";
    const parsed = JSON.parse(raw);
    return typeof parsed?.[projectId] === "string" ? parsed[projectId] : "";
  } catch {
    return "";
  }
}

export function writeStoredRouteId(projectId, routeId, storage = getDefaultStorage()) {
  if (!storage || !projectId) return;
  try {
    const raw = storage.getItem(SELECTED_ROUTE_BY_PROJECT_KEY);
    const map = raw ? JSON.parse(raw) : {};
    const nextMap = map && typeof map === "object" ? { ...map } : {};
    if (routeId) {
      nextMap[projectId] = routeId;
    } else {
      delete nextMap[projectId];
    }
    storage.setItem(SELECTED_ROUTE_BY_PROJECT_KEY, JSON.stringify(nextMap));
  } catch {
    // Ignore storage errors.
  }
}

export function clearStoredSelection(storage = getDefaultStorage()) {
  if (!storage) return;
  try {
    storage.removeItem(SELECTED_PROJECT_KEY);
    storage.removeItem(SELECTED_ROUTE_BY_PROJECT_KEY);
  } catch {
    // Ignore storage errors.
  }
}

/**
 * Hydrates Dashboard route form state from a backend Route object.
 * Missing rate_limit defaults to disabled (OFF).
 */
export function selectRouteState(r) {
  const rl = r?.rate_limit;
  return {
    route_id: r.route_id,
    name: r.name || "",
    http_method: r.http_method || "GET",
    path_pattern: r.path_pattern || "/",
    strip_prefix: r.strip_prefix || "",
    rewrite_path: r.rewrite_path || "",
    upstream_id: r.upstream_id || "",
    rate_enabled: Boolean(rl?.enabled),
    requests_per_window: rl?.requests_per_window ?? 1000,
    window_seconds: rl?.window_seconds ?? 60,
    rate_key_strategy: rl?.key_strategy || "ip",
    rate_failure_mode: rl?.failure_mode || "open",
    risk_enabled: Boolean(r.risk_enabled),
    risk_fail_mode: r.risk_fail_mode || "closed",
    auth_enabled:
      (r.auth_mode || "public") !== "public" && (r.auth_mode || "none") !== "none",
    auth_mode:
      r.auth_mode && r.auth_mode !== "public" && r.auth_mode !== "none"
        ? r.auth_mode
        : "jwt",
    allowed_roles: Array.isArray(r.allowed_roles) ? r.allowed_roles : [],
  };
}

export function buildRouteUpdatePayload(routeForm) {
  return {
    name: routeForm.name || `${routeForm.http_method} ${routeForm.path_pattern}`,
    http_method: routeForm.http_method,
    path_pattern: routeForm.path_pattern,
    strip_prefix: routeForm.strip_prefix,
    rewrite_path: routeForm.rewrite_path,
    upstream_id: routeForm.upstream_id,
    auth_mode: routeForm.auth_enabled ? routeForm.auth_mode : "public",
    allowed_roles: routeForm.auth_enabled ? routeForm.allowed_roles : [],
    risk_enabled: Boolean(routeForm.risk_enabled),
    risk_fail_mode: routeForm.risk_fail_mode || "closed",
    is_active: true,
  };
}

export function buildRateLimitPayload(routeForm) {
  const enabled = Boolean(routeForm.rate_enabled);
  const rawReqs = Number(routeForm.requests_per_window);
  const rawWindow = Number(routeForm.window_seconds);

  return {
    enabled,
    requests_per_window:
      !enabled && (!Number.isFinite(rawReqs) || rawReqs < 1)
        ? 1000
        : rawReqs || 100,
    window_seconds:
      !enabled && (!Number.isFinite(rawWindow) || rawWindow < 1)
        ? 60
        : rawWindow || 60,
    key_strategy: routeForm.rate_key_strategy || "ip",
    failure_mode: routeForm.rate_failure_mode || "open",
  };
}

export function resolveSelectedProjectId(projects, currentId, storedId) {
  if (!Array.isArray(projects) || projects.length === 0) {
    return "";
  }
  if (currentId && projects.some((p) => p.project_id === currentId)) {
    return currentId;
  }
  if (storedId && projects.some((p) => p.project_id === storedId)) {
    return storedId;
  }
  return projects[0].project_id;
}

export function resolveSelectedRoute(
  routes,
  { preferredRouteId = "", storedRouteId = "" } = {}
) {
  if (!Array.isArray(routes) || routes.length === 0) {
    return null;
  }
  if (preferredRouteId) {
    const preferred = routes.find((r) => r.route_id === preferredRouteId);
    if (preferred) return preferred;
  }
  if (storedRouteId) {
    const stored = routes.find((r) => r.route_id === storedRouteId);
    if (stored) return stored;
  }
  return routes[0];
}

export function shouldPreserveDirtyRouteForm({
  isDirty,
  forceSelectRoute,
  currentRouteId,
  routes,
}) {
  if (forceSelectRoute || !isDirty) {
    return false;
  }
  if (!currentRouteId) {
    return true;
  }
  return Array.isArray(routes) && routes.some((r) => r.route_id === currentRouteId);
}

/**
 * Coordinates the two-step save (route update/create + rate-limit upsert),
 * preventing duplicate in-flight submissions and reloading server state on partial failure.
 */
export async function saveRouteAndRateLimit({
  api,
  accessToken,
  projectId,
  routeForm,
  savingRef,
  reloadResources,
}) {
  if (!projectId) {
    return { status: "skipped" };
  }
  if (savingRef?.current) {
    return { status: "duplicate" };
  }
  if (savingRef) {
    savingRef.current = true;
  }

  const routePayload = buildRouteUpdatePayload(routeForm);
  const rateLimitPayload = buildRateLimitPayload(routeForm);

  try {
    let saved;
    try {
      saved = routeForm.route_id
        ? await api.updateRoute(accessToken, projectId, routeForm.route_id, routePayload)
        : await api.createRoute(accessToken, projectId, routePayload);
    } catch (err) {
      return {
        status: "error",
        message: err?.message || "Failed to save route",
      };
    }

    const savedRouteId = saved?.route_id || routeForm.route_id;
    if (!savedRouteId) {
      try {
        await reloadResources(projectId, { preferredRouteId: "", forceSelectRoute: true });
      } catch {
        // Ignore fallback reload error.
      }
      return {
        status: "error",
        message: "Route saved without a route_id; reloaded project configuration.",
      };
    }

    try {
      await api.upsertRateLimit(accessToken, projectId, savedRouteId, rateLimitPayload);
    } catch (rateLimitErr) {
      try {
        await reloadResources(projectId, {
          preferredRouteId: savedRouteId,
          forceSelectRoute: true,
        });
      } catch {
        // Ignore fallback reload error; still report the partial failure.
      }
      return {
        status: "partial_error",
        routeId: savedRouteId,
        message: `Route settings were saved, but Rate Limiting failed to save (${rateLimitErr?.message || "request failed"}). Reloaded persisted server configuration.`,
      };
    }

    await reloadResources(projectId, {
      preferredRouteId: savedRouteId,
      forceSelectRoute: true,
    });

    return {
      status: "success",
      routeId: savedRouteId,
      message: "Route and middleware configuration saved.",
    };
  } finally {
    if (savingRef) {
      savingRef.current = false;
    }
  }
}
