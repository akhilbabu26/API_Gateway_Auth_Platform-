import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { useAuth } from "../context/AuthContext";

function VerifyEmail() {
  const navigate = useNavigate();
  const { resendOTP, verifyEmail } = useAuth();

  const [formData, setFormData] = useState({
    email: "",
    code: "",
  });

  const [resending, setResending] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");

  const handleChange = (e) => {
    setFormData({
      ...formData,
      [e.target.name]: e.target.value,
    });
  };

  // Verify email using backend API
  const handleSubmit = async (e) => {
    e.preventDefault();

    try {
      setVerifying(true);
      setMessage("");
      setError("");

      await verifyEmail({
        email: formData.email,
        code: formData.code,
      });

      setMessage("Email verified successfully!");

      navigate("/");
    } catch (err) {
      setError(err.message || "Email verification failed.");
    } finally {
      setVerifying(false);
    }
  };

  // Resend OTP using backend API
  const handleResendOTP = async () => {
    if (!formData.email.trim()) {
      setError("Please enter your email first.");
      return;
    }

    try {
      setResending(true);
      setMessage("");
      setError("");

      const response = await resendOTP({
        email: formData.email.trim(),
      });

      setMessage(
        response?.message || "Verification code sent successfully."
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

        <p>Enter the verification code sent to your email.</p>

        <form onSubmit={handleSubmit}>
          <div>
            <label>Email</label>

            <input
              type="email"
              name="email"
              placeholder="Enter your email"
              value={formData.email}
              onChange={handleChange}
              required
            />
          </div>

          <div>
            <label>Verification Code</label>

            <input
              type="text"
              name="code"
              placeholder="Enter your OTP"
              value={formData.code}
              onChange={handleChange}
              maxLength={6}
              required
            />
          </div>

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

        {message && (
          <p style={{ color: "green", marginTop: "12px" }}>
            {message}
          </p>
        )}

        {error && (
          <p style={{ color: "red", marginTop: "12px" }}>
            {error}
          </p>
        )}

        <p>
          Already verified?{" "}
          <span
            onClick={() => navigate("/")}
            style={{ color: "#2563eb", cursor: "pointer" }}
          >
            Login
          </span>
        </p>
      </div>
    </div>
  );
}

export default VerifyEmail;