import { useState, useEffect, useCallback, useRef } from "react";

import { AuthContext } from "./useAuth";
import { decodeJwtClaims } from "../utils/jwt";
import {
  login as loginAPI,
  register as registerAPI,
  verifyEmail as verifyEmailAPI,
  resendVerification,
  forgotPassword,
  resetPassword,
  refreshToken as refreshTokenAPI,
  logout as logoutAPI,
} from "../services/authApi";

const SESSION_META_KEY = "auth_session_meta";

function readStoredMeta() {
  try {
    return JSON.parse(sessionStorage.getItem(SESSION_META_KEY)) || null;
  } catch {
    return null;
  }
}

function clearStoredMeta() {
  sessionStorage.removeItem(SESSION_META_KEY);
  // Remove any legacy tenant/token keys from localStorage
  localStorage.removeItem("auth_session");
  localStorage.removeItem("tenant_id");
}

function buildUserFromSession(tokens, fallbackUser = null) {
  const claims = decodeJwtClaims(tokens?.access_token);
  const apiUser = tokens?.user || fallbackUser || {};

  const roles = Array.isArray(claims?.roles) && claims.roles.length > 0
    ? claims.roles
    : Array.isArray(apiUser?.roles) && apiUser.roles.length > 0
      ? apiUser.roles
      : ["user"];

  return {
    user_id: claims?.sub || apiUser?.user_id || "",
    name: apiUser?.name || "",
    email: claims?.email || apiUser?.email || "",
    roles,
    status: apiUser?.status || "ACTIVE",
    iat: claims?.iat || null,
    exp: claims?.exp || null,
  };
}

export function AuthProvider({ children }) {
  // Access token is kept strictly in React memory (never persisted to localStorage).
  const [accessToken, setAccessToken] = useState(null);
  const [sessionMeta, setSessionMeta] = useState(() => readStoredMeta());
  const [initializing, setInitializing] = useState(() => Boolean(readStoredMeta()?.refresh_token));

  // Single-flight lock so concurrent refresh calls never trigger backend replay detection.
  const refreshPromise = useRef(null);

  const clearSession = useCallback(() => {
    clearStoredMeta();
    setAccessToken(null);
    setSessionMeta(null);
  }, []);

  const persistSession = useCallback((tokens, fallbackUser = null) => {
    const user = buildUserFromSession(tokens, fallbackUser);
    const meta = {
      refresh_token: tokens.refresh_token,
      token_type: tokens.token_type || "Bearer",
      expires_in: tokens.expires_in,
      user,
    };

    sessionStorage.setItem(SESSION_META_KEY, JSON.stringify(meta));
    setAccessToken(tokens.access_token);
    setSessionMeta(meta);
    return { ...meta, access_token: tokens.access_token };
  }, []);

  const register = (data) => registerAPI(data);

  const verifyEmail = async (data) => {
    const tokens = await verifyEmailAPI(data);
    persistSession(tokens, { email: data.email });
    return tokens;
  };

  const login = async ({ email, password }) => {
    const tokens = await loginAPI({ email, password });
    persistSession(tokens, { email });
    return tokens;
  };

  const resendOTP = (data) => resendVerification(data);

  const requestPasswordReset = (data) => forgotPassword(data);

  const resetUserPassword = async (data) => {
    const res = await resetPassword(data);
    // Backend revokes all active sessions on password reset
    clearSession();
    return res;
  };

  const refresh = useCallback(async () => {
    if (refreshPromise.current) {
      return refreshPromise.current;
    }

    const currentMeta = readStoredMeta();
    if (!currentMeta?.refresh_token) {
      return null;
    }

    refreshPromise.current = (async () => {
      try {
        const tokens = await refreshTokenAPI({
          refresh_token: currentMeta.refresh_token,
        });
        return persistSession(tokens, currentMeta.user);
      } catch (error) {
        clearSession();
        throw error;
      } finally {
        refreshPromise.current = null;
      }
    })();

    return refreshPromise.current;
  }, [clearSession, persistSession]);

  const logout = useCallback(async () => {
    const currentMeta = readStoredMeta();
    try {
      if (currentMeta?.refresh_token) {
        await logoutAPI({ refresh_token: currentMeta.refresh_token });
      }
    } catch {
      // Clear client session even if token was already expired/revoked
    } finally {
      clearSession();
    }
  }, [clearSession]);

  // Restore in-memory access token on page reload using stored refresh token.
  useEffect(() => {
    let active = true;
    const currentMeta = readStoredMeta();
    if (!currentMeta?.refresh_token) {
      return;
    }

    refresh()
      .catch(() => {
        // Session cleared inside refresh()
      })
      .finally(() => {
        if (active) {
          setInitializing(false);
        }
      });

    return () => {
      active = false;
    };
  }, [refresh]);

  // Proactively rotate access token 60s before expiry while session is active.
  useEffect(() => {
    if (!accessToken || !sessionMeta?.refresh_token || !sessionMeta?.expires_in) {
      return;
    }

    const refreshDelay = Math.max(sessionMeta.expires_in * 1000 - 60000, 5000);
    const timer = setTimeout(() => {
      refresh().catch(() => {
        // Handled by clearSession in refresh()
      });
    }, refreshDelay);

    return () => clearTimeout(timer);
  }, [accessToken, sessionMeta, refresh]);

  const value = {
    accessToken,
    session: sessionMeta ? { ...sessionMeta, access_token: accessToken } : null,
    user: sessionMeta?.user || null,
    isAuthenticated: Boolean(accessToken),
    initializing,
    register,
    login,
    verifyEmail,
    resendOTP,
    requestPasswordReset,
    resetUserPassword,
    refresh,
    logout,
  };

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}
