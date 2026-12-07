import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { useAuth } from "../context/useAuth";

function formatExpiry(expUnixSeconds) {
  if (!expUnixSeconds) {
    return "Active";
  }
  return new Date(expUnixSeconds * 1000).toLocaleTimeString([], {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

function Dashboard() {
  const navigate = useNavigate();
  const { user, refresh, logout } = useAuth();

  const [refreshing, setRefreshing] = useState(false);
  const [loggingOut, setLoggingOut] = useState(false);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");

  const roles = Array.isArray(user?.roles) && user.roles.length > 0
    ? user.roles
    : ["user"];

  const displayName = user?.name || user?.email || "Developer";

  const handleRefresh = async () => {
    try {
      setRefreshing(true);
      setMessage("");
      setError("");

      await refresh();
      setMessage("Access token refreshed and rotated successfully.");
    } catch (err) {
      setError(err.message || "Token refresh failed. Please login again.");
      if (err.status === 401) {
        navigate("/", { replace: true });
      }
    } finally {
      setRefreshing(false);
    }
  };

  const handleLogout = async () => {
    try {
      setLoggingOut(true);
      setError("");
      await logout();
      navigate("/", { replace: true });
    } finally {
      setLoggingOut(false);
    }
  };

  return (
    <div className="login-container">
      <div className="login-box dashboard-box">
        <h1>Welcome, {displayName}</h1>
        <p>You are authenticated with a user-level identity session</p>

        <div className="profile-grid">
          <div className="profile-item">
            <span className="profile-label">User Name</span>
            <span className="profile-value">{user?.name || "—"}</span>
          </div>

          <div className="profile-item">
            <span className="profile-label">Email</span>
            <span className="profile-value">{user?.email || "—"}</span>
          </div>

          <div className="profile-item">
            <span className="profile-label">Role</span>
            <span className="profile-roles">
              {roles.map((role) => (
                <span
                  key={role}
                  className={`role-badge ${
                    role === "admin" ? "role-badge--admin" : "role-badge--user"
                  }`}
                >
                  {role}
                </span>
              ))}
            </span>
          </div>

          <div className="profile-item">
            <span className="profile-label">User ID (sub)</span>
            <span className="profile-value profile-mono">
              {user?.user_id || "—"}
            </span>
          </div>

          <div className="profile-item">
            <span className="profile-label">Access Token Expires</span>
            <span className="profile-value">{formatExpiry(user?.exp)}</span>
          </div>
        </div>

        {message && (
          <p className="status-banner" style={{ color: "green" }}>
            {message}
          </p>
        )}
        {error && (
          <p className="status-banner" style={{ color: "red" }}>
            {error}
          </p>
        )}

        <div className="dashboard-actions">
          <button
            type="button"
            className="secondary-btn"
            onClick={handleRefresh}
            disabled={refreshing || loggingOut}
          >
            {refreshing ? "Refreshing Token..." : "Refresh Access Token"}
          </button>

          <button
            type="submit"
            onClick={handleLogout}
            disabled={loggingOut || refreshing}
          >
            {loggingOut ? "Logging out..." : "Logout"}
          </button>
        </div>
      </div>
    </div>
  );
}

export default Dashboard;
