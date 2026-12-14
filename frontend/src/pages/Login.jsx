import { useState } from "react";
import { Link, useLocation, useNavigate } from "react-router-dom";
import { useAuth } from "../context/useAuth";
import { decodeJwtClaims } from "../utils/jwt";
import { getDefaultLandingRoute } from "../utils/adminAuth";

const EMAIL_REGEX = /^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/;

function Login() {
  const navigate = useNavigate();
  const location = useLocation();
  const { login } = useAuth();

  const initialEmail = location.state?.email || "";
  const statusBanner =
    location.state?.registeredMessage || location.state?.message || "";

  const [formData, setFormData] = useState({
    email: initialEmail,
    password: "",
  });

  const [showPassword, setShowPassword] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const isPendingVerification =
    error.toLowerCase().includes("not verified") ||
    error.toLowerCase().includes("pending verification");

  const handleChange = (e) => {
    setFormData((prev) => ({
      ...prev,
      [e.target.name]: e.target.value,
    }));
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError("");

    const trimmedEmail = formData.email.trim().toLowerCase();
    if (!EMAIL_REGEX.test(trimmedEmail)) {
      setError("Please enter a valid email address.");
      return;
    }

    if (!formData.password) {
      setError("Password is required.");
      return;
    }

    try {
      setLoading(true);

      const tokens = await login({
        email: trimmedEmail,
        password: formData.password,
      });

      const claims = decodeJwtClaims(tokens?.access_token);
      const roles =
        Array.isArray(claims?.roles) && claims.roles.length > 0
          ? claims.roles
          : tokens?.user?.roles;
      navigate(getDefaultLandingRoute({ roles }), { replace: true });
    } catch (err) {
      const msg = err.message || "Login failed. Please try again.";
      if (
        msg.toLowerCase().includes("pending verification") ||
        msg.toLowerCase().includes("not verified")
      ) {
        setError("Your email address is not verified.");
      } else {
        setError(msg);
      }
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="login-container">
      <div className="login-box">
        <h1>Welcome Back</h1>
        <p>Sign in to your developer account</p>

        {statusBanner && (
          <p className="status-banner" style={{ color: "green" }}>
            {statusBanner}
          </p>
        )}

        <form onSubmit={handleSubmit}>
          <div>
            <label htmlFor="login-email">Email</label>
            <input
              id="login-email"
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
            <label htmlFor="login-password">Password</label>
            <div className="password-field">
              <input
                id="login-password"
                type={showPassword ? "text" : "password"}
                name="password"
                placeholder="Enter your password"
                value={formData.password}
                onChange={handleChange}
                autoComplete="current-password"
                required
              />
              <button
                type="button"
                className="password-toggle-btn"
                onClick={() => setShowPassword((prev) => !prev)}
                aria-label={showPassword ? "Hide password" : "Show password"}
              >
                {showPassword ? "Hide" : "Show"}
              </button>
            </div>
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
                      state: { email: formData.email.trim().toLowerCase() },
                    })
                  }
                >
                  Verify Email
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
          Don&apos;t have an account? <Link to="/register">Register</Link>
        </p>
      </div>
    </div>
  );
}

export default Login;
