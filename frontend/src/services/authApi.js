const RAW_BASE_URL = (
  import.meta.env.VITE_AUTH_API_URL ||
  import.meta.env.VITE_API_BASE_URL ||
  "http://localhost:8090"
).trim();
const AUTH_API_BASE_URL = RAW_BASE_URL.replace(/\/+$/, "");

async function authRequest(endpoint, data) {
  const response = await fetch(`${AUTH_API_BASE_URL}/auth/${endpoint}`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
    },
    body: JSON.stringify(data),
  });

  if (response.status === 204) {
    return null;
  }

  const result = await response.json().catch(() => ({}));

  if (!response.ok) {
    const err = new Error(
      result.error || result.message || "Something went wrong"
    );
    err.status = response.status;
    throw err;
  }

  return result;
}

// 1. User Registration: POST /auth/register
export const register = ({ name, email, password }) =>
  authRequest("register", { name, email, password });

// 2. User Login: POST /auth/login
export const login = ({ email, password }) =>
  authRequest("login", { email, password });

// 3. Verify Email OTP: POST /auth/verify-email
export const verifyEmail = ({ email, code }) =>
  authRequest("verify-email", { email, code });

// 4. Resend Verification OTP: POST /auth/resend-verification
export const resendVerification = ({ email }) =>
  authRequest("resend-verification", { email });

// 5. Forgot Password: POST /auth/forgot-password
export const forgotPassword = ({ email }) =>
  authRequest("forgot-password", { email });

// 6. Reset Password: POST /auth/reset-password
export const resetPassword = ({ email, code, new_password }) =>
  authRequest("reset-password", { email, code, new_password });

// 7. Refresh Access Token: POST /auth/refresh
export const refreshToken = ({ refresh_token }) =>
  authRequest("refresh", { refresh_token });

// 8. Logout: POST /auth/logout
export const logout = ({ refresh_token }) =>
  authRequest("logout", { refresh_token });
