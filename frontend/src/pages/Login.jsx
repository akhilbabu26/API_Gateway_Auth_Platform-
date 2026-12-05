import { useState } from "react";
import { Link, useLocation, useNavigate } from "react-router-dom";
import { useAuth } from "../context/AuthContext";

const UUID_REGEX =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function Login() {
  const navigate = useNavigate();
  const location = useLocation();
  const { login, tenantId: storedTenantId } = useAuth();

  const initialTenantId = location.state?.tenantId || storedTenantId || "";
  const initialEmail = location.state?.email || "";
  const registeredMessage = location.state?.registeredMessage || "";

  const [formData, setFormData] = useState({
    tenantId: initialTenantId,
    email: initialEmail,
    password: "",
  });

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const isPendingVerification = error
    .toLowerCase()
    .includes("pending verification");

  const handleChange = (e) => {
    setFormData({
      ...formData,
      [e.target.name]: e.target.value,
    });
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError("");

    const trimmedTenantId = formData.tenantId.trim();
    if (!trimmedTenantId) {
      setError(
        "Tenant ID is required. Please enter your Tenant ID or register a new project first."
      );
      return;
    }

    if (!UUID_REGEX.test(trimmedTenantId)) {
      setError("Invalid Tenant ID format. Must be a valid UUID.");
      return;
    }

    try {
      setLoading(true);

      await login({
        tenantId: trimmedTenantId,
        email: formData.email.trim(),
        password: formData.password,
      });

      navigate("/dashboard");
    } catch (err) {
      setError(err.message || "Login failed. Please try again.");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="login-container">
      <div className="login-box">
        <h1>Welcome Back</h1>
        <p>Login to your project</p>

        {registeredMessage && (
          <p style={{ color: "green" }}>{registeredMessage}</p>
        )}

        <form onSubmit={handleSubmit}>
          <div>
            <label>Tenant ID</label>
            <input
              type="text"
              name="tenantId"
              placeholder="Enter your Tenant UUID"
              value={formData.tenantId}
              onChange={handleChange}
              required
            />
          </div>

          <div>
            <label>Email</label>
            <input
              type="email"
              name="email"
              placeholder="Enter your email"
              value={formData.email}
              onChange={handleChange}
              autoComplete="email"
              required
            />
          </div>

          <div>
            <label>Password</label>
            <input
              type="password"
              name="password"
              placeholder="Enter your password"
              value={formData.password}
              onChange={handleChange}
              autoComplete="current-password"
              required
            />
          </div>

          {error && (
            <div className="login-error-group">
              <p style={{ color: "red" }}>{error}</p>
              {isPendingVerification && (
                <button
                  type="button"
                  className="verify-account-btn"
                  onClick={() =>
                    navigate("/verify-email", {
                      state: { email: formData.email.trim() },
                    })
                  }
                >
                  Verify Account
                </button>
              )}
            </div>
          )}

          <button type="submit" disabled={loading}>
            {loading ? "Logging in..." : "Login"}
          </button>
        </form>

        <p>
          <Link to="/forgot-password">Forgot Password?</Link>
        </p>

        <p>
          Need a new project? <Link to="/register">Create Project</Link>
        </p>
      </div>
    </div>
  );
}

export default Login;