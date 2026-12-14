const RAW_BASE_URL = (
  import.meta.env.VITE_API_BASE_URL ||
  "http://localhost:8090"
).trim();

const BASE_URL = RAW_BASE_URL.replace(/\/+$/, "");

async function adminRequest(path, { method = "GET", token, body } = {}) {
  const headers = {
    "Content-Type": "application/json",
  };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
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
    const err = new Error(
      payload?.message || payload?.error || `Request failed (${res.status})`
    );
    err.status = res.status;
    throw err;
  }

  return payload;
}

export const adminApi = {
  getOverview: (token) => adminRequest("/v1/admin/overview", { token }),

  listUsers: (token, search = "") => {
    const qs = search.trim() ? `?search=${encodeURIComponent(search.trim())}` : "";
    return adminRequest(`/v1/admin/users${qs}`, { token });
  },
  getUser: (token, userId) => adminRequest(`/v1/admin/users/${userId}`, { token }),
  updateUserStatus: (token, userId, status) =>
    adminRequest(`/v1/admin/users/${userId}/status`, {
      method: "PATCH",
      token,
      body: { status },
    }),
  updateUserRoles: (token, userId, roles) =>
    adminRequest(`/v1/admin/users/${userId}/roles`, {
      method: "PUT",
      token,
      body: { roles },
    }),

  listTenants: (token, search = "") => {
    const qs = search.trim() ? `?search=${encodeURIComponent(search.trim())}` : "";
    return adminRequest(`/v1/admin/tenants${qs}`, { token });
  },
  getTenant: (token, tenantId) =>
    adminRequest(`/v1/admin/tenants/${tenantId}`, { token }),

  listProjects: (token, search = "") => {
    const qs = search.trim() ? `?search=${encodeURIComponent(search.trim())}` : "";
    return adminRequest(`/v1/admin/projects${qs}`, { token });
  },
  getProject: (token, projectId) =>
    adminRequest(`/v1/admin/projects/${projectId}`, { token }),

  getHealth: (token) => adminRequest("/v1/admin/health", { token }),
};
