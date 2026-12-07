import { useState } from "react";
import { Link, useLocation, useNavigate } from "react-router-dom";
import { useAuth } from "../context/useAuth";
import { verifyEmail as verifyEmailAPI } from "../services/authApi";

const EMAIL_REGEX = /^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/;

function VerifyEmail() {
  const navigate = useNavigate();
  const location = useLocation();
  const { resendOTP } = useAuth();

  const queryEmail = new URLSearchParams(location.search).get("email") || "";
  const [formData, setFormData] = useState({
    email: location.state?.email || queryEmail,
    code: "",
  });

  const [resending, setResending] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [message, setMessage] = useState(location.state?.infoMessage || "");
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
    setMessage("");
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

    try {
      setVerifying(true);

      await verifyEmailAPI({
        email: trimmedEmail,
        code: formData.code,
      });

      setMessage("Email verified successfully!");

      navigate("/", {
        replace: true,
        state: {
          email: trimmedEmail,
          message: "Email verified successfully. Please login.",
        },
      });
    } catch (err) {
      setError(err.message || "Email verification failed.");
    } finally {
      setVerifying(false);
    }
  };

  const handleResendOTP = async () => {
    const trimmedEmail = formData.email.trim().toLowerCase();
    if (!EMAIL_REGEX.test(trimmedEmail)) {
      setError("Please enter a valid email address first.");
      return;
    }

    try {
      setResending(true);
      setMessage("");
      setError("");

      const response = await resendOTP({ email: trimmedEmail });
      setMessage(
        response?.message || "Verification code sent if the account is unverified."
      );
    } catch (err) {
      setError(err.message || "Failed to resend verification code.");
    } finally {
      setResending(false);
    }
  };

  return (
    <div className="login-container">
      <div className="login-box">
        <h1>Verify Your Email</h1>
        <p>Enter the 6-digit verification code sent to your email</p>

        <form onSubmit={handleSubmit}>
          <div>
            <label htmlFor="verify-email">Email</label>
            <input
              id="verify-email"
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
            <label htmlFor="verify-code">Verification Code</label>
            <input
              id="verify-code"
              type="text"
              name="code"
              inputMode="numeric"
              placeholder="Enter 6-digit OTP"
              value={formData.code}
              onChange={handleChange}
              maxLength={6}
              required
            />
          </div>

          {message && <p style={{ color: "green" }}>{message}</p>}
          {error && <p style={{ color: "red" }}>{error}</p>}

          <button type="submit" disabled={verifying}>
            {verifying ? "Verifying..." : "Verify Email"}
          </button>
        </form>

        <button
          type="button"
          onClick={handleResendOTP}
          disabled={resending}
          style={{ marginTop: "12px" }}
        >
          {resending ? "Sending..." : "Resend OTP"}
        </button>

        <p>
          Already verified? <Link to="/">Login</Link>
        </p>
      </div>
    </div>
  );
}

export default VerifyEmail;
