import {
    createContext,
    useContext,
    useState,
    useEffect,
    useCallback,
    useRef,
} from "react";

import {
    login as loginAPI,
    register as registerAPI,
    registerTenant as registerTenantAPI,
    getCurrentTenant as getCurrentTenantAPI,
    getActiveTenantId,
    setActiveTenantId,
    verifyEmail as verifyEmailAPI,
    resendVerification,
    forgotPassword,
    resetPassword,
    refreshToken as refreshTokenAPI,
    logout as logoutAPI,
} from "../services/authApi";

const AuthContext = createContext(null);

const STORAGE_KEY = "auth_session";

export function AuthProvider({ children }) {
    const [session, setSession] = useState(() => {
        try {
            return JSON.parse(localStorage.getItem(STORAGE_KEY)) || null;
        } catch {
            return null;
        }
    });

    const [tenantId, setTenantIdState] = useState(() => getActiveTenantId());

    const updateTenantId = useCallback((tid) => {
        setActiveTenantId(tid);
        setTenantIdState(tid ? tid.trim() : "");
    }, []);

    // Prevent multiple refresh requests from running together.
    const refreshPromise = useRef(null);

    const saveSession = useCallback((tokens, email = "") => {
        const newSession = {
            access_token: tokens.access_token,
            refresh_token: tokens.refresh_token,
            token_type: tokens.token_type,
            expires_in: tokens.expires_in,
            email,
        };

        localStorage.setItem(STORAGE_KEY, JSON.stringify(newSession));
        setSession(newSession);

        return newSession;
    }, []);

    // Register a new tenant/project and its owner admin user.
    const registerTenant = async (data) => {
        const result = await registerTenantAPI(data);
        const tid = result?.tenant?.tenant_id || result?.tenant_id || "";
        if (tid) {
            updateTenantId(tid);
        }
        return result;
    };

    // Register a new member user inside an existing tenant.
    const register = (data) => registerAPI(data);

    // Verify email and save returned tokens.
    const verifyEmail = async (data) => {
        const tokens = await verifyEmailAPI(data);
        saveSession(tokens, data.email);
        return tokens;
    };

    // Login and save returned tokens.
    const login = async ({ tenantId: suppliedTenantId, email, password }) => {
        if (suppliedTenantId !== undefined) {
            updateTenantId(suppliedTenantId);
        }
        const tokens = await loginAPI({ email, password });
        saveSession(tokens, email);
        return tokens;
    };

    // Fetch current authenticated tenant metadata.
    const getCurrentTenant = useCallback(async () => {
        if (!session?.access_token) {
            throw new Error("Not authenticated");
        }
        return getCurrentTenantAPI(session.access_token);
    }, [session?.access_token]);

    // Resend verification OTP.
    const resendOTP = (data) => resendVerification(data);

    // Forgot password.
    const requestPasswordReset = (data) => forgotPassword(data);

    // Reset password.
    const resetUserPassword = (data) => resetPassword(data);

    // Refresh access token.
    const refresh = useCallback(async () => {
        if (refreshPromise.current) {
            return refreshPromise.current;
        }

        const currentSession = JSON.parse(
            localStorage.getItem(STORAGE_KEY) || "null"
        );

        if (!currentSession?.refresh_token) {
            return null;
        }

        refreshPromise.current = (async () => {
            try {
                const tokens = await refreshTokenAPI({
                    refresh_token: currentSession.refresh_token,
                });

                return saveSession(tokens, currentSession.email);
            } catch (error) {
                localStorage.removeItem(STORAGE_KEY);
                setSession(null);
                throw error;
            } finally {
                refreshPromise.current = null;
            }
        })();

        return refreshPromise.current;
    }, [saveSession]);

    // Logout.
    const logout = async () => {
        const currentSession = session;

        try {
            if (currentSession?.refresh_token) {
                await logoutAPI({
                    refresh_token: currentSession.refresh_token,
                });
            }
        } finally {
            localStorage.removeItem(STORAGE_KEY);
            setSession(null);
        }
    };

    // Automatically refresh the access token before it expires.
    useEffect(() => {
        if (!session?.refresh_token || !session?.expires_in) {
            return;
        }

        const refreshTime = Math.max(
            session.expires_in * 1000 - 60000,
            1000
        );

        const timer = setTimeout(() => {
            refresh().catch(() => {
                console.log("Session expired. Please login again.");
            });
        }, refreshTime);

        return () => clearTimeout(timer);
    }, [session, refresh]);

    const value = {
        session,
        tenantId,
        setTenantId: updateTenantId,
        user: session
            ? { email: session.email }
            : null,
        isAuthenticated: Boolean(session?.access_token),

        registerTenant,
        register,
        login,
        verifyEmail,
        resendOTP,
        requestPasswordReset,
        resetUserPassword,
        refresh,
        logout,
        getCurrentTenant,
    };

    return (
        <AuthContext.Provider value={value}>
            {children}
        </AuthContext.Provider>
    );
}

// Custom hook to access authentication functions.
export function useAuth() {
    const context = useContext(AuthContext);

    if (!context) {
        throw new Error("useAuth must be used inside AuthProvider");
    }

    return context;
}