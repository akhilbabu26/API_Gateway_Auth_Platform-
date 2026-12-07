import { useState } from "react";
import { Link, useLocation, useNavigate } from "react-router-dom";
import { useAuth } from "../context/useAuth";

const EMAIL_REGEX = /^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/;

function ResetPassword() {
  const navigate = useNavigate();
  const location = useLocation();
  const { resetUserPassword } = useAuth();

  const infoMessage = location.state?.infoMessage || "";

  const [formData, setFormData] = useState({
    email: location.state?.email || "",
    code: "",
    new_password: "",
    confirmPassword: "",
  });

  const [showPassword, setShowPassword] = useState(false);
  const [showConfirmPassword, setShowConfirmPassword] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const handleChange = (e) => {
    const { name, value } = e.target;
    setFormData((prev) => ({
      ...prev,
      [name]: name === "code" ? value.replace(/\D/g, "").slice(0, 6) : value,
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

    if (!/^\d{6}$/.test(formData.code)) {
      setError("Please enter a valid 6-digit verification code.");
      return;
    }

    if (formData.new_password.length < 8) {
      setError("Password must be at least 8 characters long.");
      return;
    }

    if (new TextEncoder().encode(formData.new_password).length > 72) {
      setError("Password must be 72 bytes or fewer.");
      return;
    }

    if (formData.new_password !== formData.confirmPassword) {
      setError("Passwords do not match.");
      return;
    }

    try {
      setLoading(true);

      const response = await resetUserPassword({
        email: trimmedEmail,
        code: formData.code,
        new_password: formData.new_password,
      });

      navigate("/", {
        state: {
          email: trimmedEmail,
          message:
            response?.message ||
            "Password reset successfully. Please sign in with your new password.",
        },
      });
    } catch (err) {
      setError(err.message || "Unable to reset password.");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="login-container">
      <div className="login-box">
        <h1>Reset Password</h1>
        <p>Enter your 6-digit OTP and create a new password</p>

        {infoMessage && (
          <p className="status-banner" style={{ color: "green" }}>
            {infoMessage}
          </p>
        )}

        <form onSubmit={handleSubmit}>
          <div>
            <label htmlFor="reset-email">Email</label>
            <input
              id="reset-email"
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
            <label htmlFor="reset-code">Verification Code</label>
            <input
              id="reset-code"
              type="text"
              name="code"
              inputMode="numeric"
              placeholder="Enter 6-digit reset code"
              value={formData.code}
              onChange={handleChange}
              maxLength={6}
              required
            />
          </div>

          <div>
            <label htmlFor="reset-password">New Password</label>
            <div className="password-field">
              <input
                id="reset-password"
                type={showPassword ? "text" : "password"}
                name="new_password"
                placeholder="Enter new password (min 8 chars)"
                value={formData.new_password}
                onChange={handleChange}
                autoComplete="new-password"
                required
                minLength={8}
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

          <div>
            <label htmlFor="reset-confirm-password">Confirm New Password</label>
            <div className="password-field">
              <input
                id="reset-confirm-password"
                type={showConfirmPassword ? "text" : "password"}
                name="confirmPassword"
                placeholder="Confirm new password"
                value={formData.confirmPassword}
                onChange={handleChange}
                autoComplete="new-password"
                required
                minLength={8}
              />
              <button
                type="button"
                className="password-toggle-btn"
                onClick={() => setShowConfirmPassword((prev) => !prev)}
                aria-label={
                  showConfirmPassword
                    ? "Hide confirm password"
                    : "Show confirm password"
                }
              >
                {showConfirmPassword ? "Hide" : "Show"}
              </button>
            </div>
          </div>

          {error && <p style={{ color: "red" }}>{error}</p>}

          <button type="submit" disabled={loading}>
            {loading ? "Resetting..." : "Reset Password"}
          </button>
        </form>

        <p>
          Remember your password? <Link to="/">Login</Link>
        </p>
      </div>
    </div>
  );
}

export default ResetPassword;
