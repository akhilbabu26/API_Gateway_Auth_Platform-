import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { useAuth } from "../context/AuthContext";
import { getCurrentTenant as getCurrentTenantAPI } from "../services/authApi";

function Dashboard() {
  const navigate = useNavigate();
  const { user, session, tenantId, getCurrentTenant, refresh, logout } =
    useAuth();

  const [tenant, setTenant] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    let active = true;

    async function loadTenant() {
      try {
        setLoading(true);
        setError("");
        const data = await getCurrentTenant();
        if (active) {
          setTenant(data?.tenant || data);
        }
      } catch (err) {
        if (err.status === 401 && session?.refresh_token) {
          try {
            const refreshed = await refresh();
            if (refreshed?.access_token) {
              const retried = await getCurrentTenantAPI(refreshed.access_token);
              if (active) {
                setTenant(retried?.tenant || retried);
              }
              return;
            }
          } catch {
            // Refresh failed; fall through to logout
          }
        }

        if (err.status === 401) {
          await logout();
          if (active) {
            navigate("/", { replace: true });
          }
          return;
        }

        if (active) {
          setError(err.message || "Failed to load tenant details.");
        }
      } finally {
        if (active) {
          setLoading(false);
        }
      }
    }

    loadTenant();

    return () => {
      active = false;
    };
  }, [getCurrentTenant, logout, navigate, refresh, session?.refresh_token]);

  const handleLogout = async () => {
    await logout();
    navigate("/", { replace: true });
  };

  return (
    <div className="login-container">
      <div className="login-box">
        <h1>Dashboard</h1>
        {user?.email && <p>Signed in as: {user.email}</p>}

        {loading && <p>Loading project details...</p>}
        {error && <p style={{ color: "red" }}>{error}</p>}

        {tenant && (
          <div>
            <p>
              <strong>Project Name:</strong> {tenant.name}
            </p>
            <p>
              <strong>Slug:</strong> {tenant.slug}
            </p>
            <p>
              <strong>Tenant ID:</strong> {tenant.tenant_id || tenantId}
            </p>
            <p>
              <strong>Status:</strong> {tenant.status}
            </p>
          </div>
        )}

        <button type="button" onClick={handleLogout}>
          Logout
        </button>
      </div>
    </div>
  );
}

export default Dashboard;