const API_BASE_URL = "/api/v1/auth";
const TENANT_STORAGE_KEY = "tenant_id";

export function getActiveTenantId() {
  return localStorage.getItem(TENANT_STORAGE_KEY) || "";
}

export function setActiveTenantId(tenantId) {
  if (tenantId) {
    localStorage.setItem(TENANT_STORAGE_KEY, tenantId.trim());
  } else {
    localStorage.removeItem(TENANT_STORAGE_KEY);
  }
}

async function authRequest(endpoint, data, requiresTenant = true) {
  const headers = {
    "Content-Type": "application/json",
  };

  if (requiresTenant) {
    const tenantId = getActiveTenantId();
    if (!tenantId) {
      throw new Error(
        "Missing Tenant ID. Please register a project/tenant first or enter your Tenant ID."
      );
    }
    headers["X-Tenant-ID"] = tenantId;
  }

  const response = await fetch(`${API_BASE_URL}/${endpoint}`, {
    method: "POST",
    headers,
    body: JSON.stringify(data),
  });

  if (response.status === 204) {
    return null;
  }

  const result = await response.json().catch(() => ({}));

  if (!response.ok) {
    const err = new Error(
      result.message || result.error || "Something went wrong"
    );
    err.status = response.status;
    throw err;
  }

  return result;
}

// 1. Register
export const register = (data) =>
  authRequest("register", data);

// 2. Login
export const login = (data) =>
  authRequest("login", data);

// 3. Verify email
export const verifyEmail = (data) =>
  authRequest("verify-email", data);

// 4. Resend verification OTP
export const resendVerification = (data) =>
  authRequest("resend-verification", data);

// 5. Forgot password
export const forgotPassword = (data) =>
  authRequest("forgot-password", data);

// 6. Reset password
export const resetPassword = (data) =>
  authRequest("reset-password", data);

// 7. Refresh token
export const refreshToken = (data) =>
  authRequest("refresh", data);

// 8. Logout
export const logout = (data) =>
  authRequest("logout", data, false);

// 9. Register Tenant (creates tenant + owner user; saves active tenant_id)
export async function registerTenant(data) {
  const response = await fetch("/tenants/register", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(data),
  });
  const result = await response.json().catch(() => ({}));
  if (!response.ok) {
    const err = new Error(
      result.message || result.error || "Tenant registration failed"
    );
    err.status = response.status;
    throw err;
  }
  const tid = result?.tenant?.tenant_id || result?.tenant_id;
  if (tid) {
    setActiveTenantId(tid);
  }
  return result;
}

// 10. Get Current Tenant
export async function getCurrentTenant(accessToken) {
  const response = await fetch("/tenants/me", {
    method: "GET",
    headers: { Authorization: `Bearer ${accessToken}` },
  });
  const result = await response.json().catch(() => ({}));
  if (!response.ok) {
    const err = new Error(
      result.message || result.error || "Failed to load tenant"
    );
    err.status = response.status;
    throw err;
  }
  return result;
}
