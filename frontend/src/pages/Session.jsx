import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { useAuth } from "../context/AuthContext";

function Session() {
  const navigate = useNavigate();

  const { user, isAuthenticated, refresh, logout } = useAuth();

  const [refreshing, setRefreshing] = useState(false);
  const [loggingOut, setLoggingOut] = useState(false);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");

  const handleRefresh = async () => {
    try {
      setRefreshing(true);
      setMessage("");
      setError("");

      await refresh();

      setMessage("Access token refreshed successfully!");
    } catch (err) {
      setError(err.message || "Token refresh failed.");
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
    } catch (err) {
      setError(err.message || "Logout failed.");
    } finally {
      setLoggingOut(false);
    }
  };

  if (!isAuthenticated) {
    return (
      <div className="login-container">
        <div className="login-box">
          <h1>Session Expired</h1>
          <p>Please login to continue.</p>

          <button onClick={() => navigate("/")}>
            Go to Login
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="login-container">
      <div className="login-box">
        <h1>Welcome!</h1>

        <p>You are successfully logged in.</p>

        <div style={{ margin: "20px 0" }}>
          <strong>Email:</strong>
          <p>{user?.email}</p>
        </div>

        <div style={{ margin: "20px 0" }}>
          <strong>Authentication Status:</strong>
          <p style={{ color: "green" }}>Authenticated</p>
        </div>

        {message && (
          <p style={{ color: "green" }}>{message}</p>
        )}

        {error && (
          <p style={{ color: "red" }}>{error}</p>
        )}

        <button
          type="button"
          onClick={handleRefresh}
          disabled={refreshing}
        >
          {refreshing ? "Refreshing..." : "Refresh Token"}
        </button>

        <button
          type="button"
          onClick={handleLogout}
          disabled={loggingOut}
          style={{ marginTop: "12px" }}
        >
          {loggingOut ? "Logging out..." : "Logout"}
        </button>
      </div>
    </div>
  );
}

export default Session;