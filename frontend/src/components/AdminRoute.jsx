import { Link, Navigate } from "react-router-dom";
import { useAuth } from "../context/useAuth";
import { isSuperAdminUser } from "../utils/adminAuth";

function AdminRoute({ children }) {
  const { isAuthenticated, initializing, user, logout } = useAuth();

  if (initializing) {
    return (
      <div className="login-container">
        <div className="login-box">
          <h1>Restoring Session</h1>
          <p>Verifying administrator privileges...</p>
        </div>
      </div>
    );
  }

  if (!isAuthenticated) {
    return <Navigate to="/" replace />;
  }

  if (!isSuperAdminUser(user)) {
    return (
      <div className="login-container">
        <div className="login-box">
          <h1>403 — Access Denied</h1>
          <p>
            This area is restricted to Platform Super Administrators. Your account
            does not have global admin privileges.
          </p>
          <div style={{ display: "flex", gap: 10, marginTop: 18, justifyContent: "center" }}>
            <Link
              to="/dashboard"
              className="gw-btn-primary"
              style={{ textDecoration: "none", display: "inline-block" }}
            >
              Back to Dashboard
            </Link>
            <button type="button" className="gw-btn-secondary" onClick={logout}>
              Logout
            </button>
          </div>
        </div>
      </div>
    );
  }

  return children;
}

export default AdminRoute;
