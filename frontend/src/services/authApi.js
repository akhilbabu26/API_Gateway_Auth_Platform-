const API_BASE_URL = "/auth";

const DEFAULT_TENANT_ID =
  import.meta.env.VITE_DEFAULT_TENANT_ID ||
  "a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11";

async function authRequest(endpoint, data, requiresTenant = true) {
  const headers = {
    "Content-Type": "application/json",
  };

  if (requiresTenant) {
    headers["X-Tenant-ID"] = DEFAULT_TENANT_ID;
  }

  const response = await fetch(`${API_BASE_URL}/${endpoint}`, {
    method: "POST",
    headers,
    body: JSON.stringify(data),
  });

  if (response.status === 204) {
    return null;
  }

  const result = await response.json();

  if (!response.ok) {
    throw new Error(result.error || "Something went wrong");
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