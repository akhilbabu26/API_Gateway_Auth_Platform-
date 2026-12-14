/**
 * Returns true strictly when the authenticated user carries the global "admin" role.
 */
export function isSuperAdminUser(user) {
  if (!user || !Array.isArray(user.roles)) {
    return false;
  }
  return user.roles.some((r) => String(r).trim().toLowerCase() === "admin");
}

/**
 * Resolves the post-login landing path based on the user's roles.
 */
export function getDefaultLandingRoute(user) {
  return isSuperAdminUser(user) ? "/admin" : "/dashboard";
}

/**
 * Normalizes backend health statuses into predictable badge tones.
 */
export function getHealthStatusTone(status) {
  switch (String(status || "").trim()) {
    case "Healthy":
      return "healthy";
    case "Unhealthy":
      return "unhealthy";
    default:
      return "unknown";
  }
}

export function formatAdminError(err, fallback = "Operation failed") {
  if (!err) return fallback;
  if (err.status === 403) {
    return err.message || "Forbidden: Platform Super Admin privileges are required.";
  }
  if (err.status === 401) {
    return err.message || "Unauthorized: your session has expired.";
  }
  return err.message || fallback;
}
