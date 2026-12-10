const RAW_BASE_URL = (
  import.meta.env.VITE_API_BASE_URL ||
  import.meta.env.VITE_AUTH_API_URL ||
  "http://localhost:8080"
).trim();

const BASE_URL = RAW_BASE_URL.replace(/\/+$/, "");

async function request(path, { method = "GET", token, projectId, body } = {}) {
  const headers = {
    "Content-Type": "application/json",
  };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }
  if (projectId) {
    headers["X-Tenant-ID"] = projectId;
  }

  const res = await fetch(`${BASE_URL}${path}`, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });

  if (res.status === 204) {
    return null;
  }

  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    const message =
      payload?.message ||
      payload?.error ||
      `Request failed (${res.status})`;
    throw new Error(message);
  }

  return payload?.data !== undefined ? payload.data : payload;
}

export const gatewayApi = {
  // Projects (/api/v1/projects)
  listProjects: (token) => request("/api/v1/projects", { token }),
  createProject: (token, body) =>
    request("/api/v1/projects", { method: "POST", token, body }),
  deleteProject: (token, projectId) =>
    request(`/api/v1/projects/${projectId}`, { method: "DELETE", token }),

  // Upstreams (/v1/upstreams)
  listUpstreams: (token, projectId) =>
    request("/v1/upstreams", { token, projectId }),
  createUpstream: (token, projectId, body) =>
    request("/v1/upstreams", { method: "POST", token, projectId, body }),
  updateUpstream: (token, projectId, upstreamId, body) =>
    request(`/v1/upstreams/${upstreamId}`, { method: "PUT", token, projectId, body }),
  deleteUpstream: (token, projectId, upstreamId) =>
    request(`/v1/upstreams/${upstreamId}`, { method: "DELETE", token, projectId }),
  addTarget: (token, projectId, upstreamId, body) =>
    request(`/v1/upstreams/${upstreamId}/targets`, {
      method: "POST",
      token,
      projectId,
      body,
    }),

  // Routes & Rate Limits (/v1/routes)
  listRoutes: (token, projectId) =>
    request("/v1/routes", { token, projectId }),
  createRoute: (token, projectId, body) =>
    request("/v1/routes", { method: "POST", token, projectId, body }),
  updateRoute: (token, projectId, routeId, body) =>
    request(`/v1/routes/${routeId}`, { method: "PUT", token, projectId, body }),
  deleteRoute: (token, projectId, routeId) =>
    request(`/v1/routes/${routeId}`, { method: "DELETE", token, projectId }),
  upsertRateLimit: (token, projectId, routeId, body) =>
    request(`/v1/routes/${routeId}/rate-limit`, {
      method: "PUT",
      token,
      projectId,
      body,
    }),

  // API Keys (/v1/api-keys)
  listAPIKeys: (token, projectId) =>
    request("/v1/api-keys", { token, projectId }),
  createAPIKey: (token, projectId, body) =>
    request("/v1/api-keys", { method: "POST", token, projectId, body }),
  revokeAPIKey: (token, projectId, keyId) =>
    request(`/v1/api-keys/${keyId}`, { method: "DELETE", token, projectId }),
};
