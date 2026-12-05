import { useState } from "react";
import { useNavigate, Link } from "react-router-dom";
import { useAuth } from "../context/AuthContext";

function toSlug(value) {
  return value
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 63);
}

function Register() {
  const navigate = useNavigate();
  const { registerTenant } = useAuth();

  const [formData, setFormData] = useState({
    name: "",
    slug: "",
    email: "",
    password: "",
    confirmPassword: "",
  });

  const [slugEdited, setSlugEdited] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");

  const handleChange = (e) => {
    const { name, value } = e.target;
    if (name === "name") {
      setFormData((prev) => ({
        ...prev,
        name: value,
        slug: slugEdited ? prev.slug : toSlug(value),
      }));
      return;
    }
    if (name === "slug") {
      setSlugEdited(true);
      setFormData((prev) => ({
        ...prev,
        slug: value.toLowerCase().replace(/[^a-z0-9-]/g, ""),
      }));
      return;
    }
    setFormData((prev) => ({
      ...prev,
      [name]: value,
    }));
  };

  const handleSubmit = async (e) => {
    e.preventDefault();

    setError("");
    setMessage("");

    const trimmedName = formData.name.trim();
    const trimmedSlug = formData.slug.trim();
    const trimmedEmail = formData.email.trim();

    if (!trimmedName) {
      setError("Project / Tenant name is required.");
      return;
    }

    if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(trimmedSlug)) {
      setError(
        "Slug must be 1–63 lowercase alphanumeric characters or hyphens, starting and ending with a letter or number."
      );
      return;
    }

    if (formData.password !== formData.confirmPassword) {
      setError("Passwords do not match.");
      return;
    }

    if (formData.password.length < 8) {
      setError("Password must contain at least 8 characters.");
      return;
    }

    try {
      setLoading(true);

      const response = await registerTenant({
        name: trimmedName,
        slug: trimmedSlug,
        owner_email: trimmedEmail,
        owner_password: formData.password,
      });

      const createdTenantId =
        response?.tenant?.tenant_id || response?.tenant_id || "";

      setMessage("Project and admin account created! Redirecting to login...");

      navigate("/", {
        state: {
          email: trimmedEmail,
          tenantId: createdTenantId,
          registeredMessage:
            "Project created successfully. Please log in with your Tenant ID, email, and password.",
        },
      });
    } catch (err) {
      setError(err.message || "Tenant registration failed. Please try again.");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="login-container">
      <div className="login-box">
        <h1>Create Project</h1>
        <p>Register a new tenant and admin account</p>

        <form onSubmit={handleSubmit}>
          <div>
            <label>Project / Tenant Name</label>
            <input
              type="text"
              name="name"
              placeholder="e.g. Acme API"
              value={formData.name}
              onChange={handleChange}
              required
            />
          </div>

          <div>
            <label>Project Slug</label>
            <input
              type="text"
              name="slug"
              placeholder="e.g. acme-api"
              value={formData.slug}
              onChange={handleChange}
              required
              maxLength={63}
            />
          </div>

          <div>
            <label>Admin Email</label>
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
              placeholder="Create a password"
              value={formData.password}
              onChange={handleChange}
              autoComplete="new-password"
              required
              minLength={8}
            />
          </div>

          <div>
            <label>Confirm Password</label>
            <input
              type="password"
              name="confirmPassword"
              placeholder="Confirm your password"
              value={formData.confirmPassword}
              onChange={handleChange}
              autoComplete="new-password"
              required
            />
          </div>

          {error && <p style={{ color: "red" }}>{error}</p>}

          {message && <p style={{ color: "green" }}>{message}</p>}

          <button type="submit" disabled={loading}>
            {loading ? "Creating Project..." : "Create Project"}
          </button>
        </form>

        <p>
          Already have an account? <Link to="/">Login</Link>
        </p>
      </div>
    </div>
  );
}

export default Register;