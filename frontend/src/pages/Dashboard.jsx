import { useCallback, useEffect, useMemo, useState } from "react";
import { useAuth } from "../context/useAuth";
import { gatewayApi } from "../services/gatewayApi";
import "./Dashboard.css";

const EMPTY_ROUTE = {
  route_id: "",
  name: "",
  http_method: "GET",
  path_pattern: "",
  strip_prefix: "",
  rewrite_path: "",
  upstream_id: "",
  rate_enabled: false,
  requests_per_window: 1000,
  window_seconds: 60,
  risk_enabled: false,
  risk_fail_mode: "closed",
  auth_enabled: false,
  auth_mode: "jwt",
  allowed_roles: ["admin", "coworker"],
};

export default function Dashboard() {
  const { user, accessToken, logout } = useAuth();

  const [projects, setProjects] = useState([]);
  const [selectedProjectId, setSelectedProjectId] = useState("");
  const [activeTab, setActiveTab] = useState("routes");

  const [routes, setRoutes] = useState([]);
  const [upstreams, setUpstreams] = useState([]);
  const [upstreamPage, setUpstreamPage] = useState(1);
  const [apiKeys, setApiKeys] = useState([]);

  const [routeForm, setRouteForm] = useState(EMPTY_ROUTE);
  const [roleInput, setRoleInput] = useState("");

  const [showCreateProject, setShowCreateProject] = useState(false);
  const [newProject, setNewProject] = useState({ name: "", description: "" });

  const [newUpstream, setNewUpstream] = useState({
    upstream_id: "",
    name: "",
    lb_strategy: "round_robin",
    health_check_path: "/health",
    target_url: "",
  });

  const [newKeyName, setNewKeyName] = useState("");
  const [createdKeySecret, setCreatedKeySecret] = useState("");
  const [copiedKey, setCopiedKey] = useState(false);
  const [copiedProjectId, setCopiedProjectId] = useState(false);

  async function copyToClipboard(text) {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      return;
    }
    const el = document.createElement("textarea");
    el.value = text;
    document.body.appendChild(el);
    el.select();
    document.execCommand("copy");
    document.body.removeChild(el);
  }

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  const selectedProject = useMemo(
    () => projects.find((p) => p.project_id === selectedProjectId) || null,
    [projects, selectedProjectId]
  );

  const loadProjects = useCallback(async () => {
    if (!accessToken) return;
    setError("");
    try {
      const data = await gatewayApi.listProjects(accessToken);
      const items = (Array.isArray(data?.items) ? data.items : Array.isArray(data) ? data : []).map((p) => ({
        ...p,
        project_id: p.project_id || p.id,
      }));
      setProjects(items);
      if (items.length > 0) {
        setSelectedProjectId((prev) => prev || items[0].project_id);
      }
    } catch (err) {
      setError(err.message || "Failed to load projects");
    }
  }, [accessToken]);

  const loadProjectResources = useCallback(async (projectId) => {
    if (!accessToken || !projectId) return;
    setLoading(true);
    setError("");
    try {
      const [rData, uData, kData] = await Promise.all([
        gatewayApi.listRoutes(accessToken, projectId).catch(() => []),
        gatewayApi.listUpstreams(accessToken, projectId).catch(() => []),
        gatewayApi.listAPIKeys(accessToken, projectId).catch(() => []),
      ]);
      const rList = Array.isArray(rData) ? rData : rData?.routes || rData?.items || [];
      const uList = Array.isArray(uData) ? uData : uData?.upstreams || uData?.items || [];
      const kList = Array.isArray(kData) ? kData : kData?.api_keys || kData?.items || [];
      setRoutes(rList);
      setUpstreams(uList);
      setApiKeys(kList);
      if (rList.length > 0) {
        selectRoute(rList[0]);
      } else {
        setRouteForm({ ...EMPTY_ROUTE, upstream_id: uList[0]?.upstream_id || "" });
      }
    } catch (err) {
      setError(err.message || "Failed to load project configuration");
    } finally {
      setLoading(false);
    }
  }, [accessToken]);

  useEffect(() => {
    loadProjects();
  }, [loadProjects]);

  useEffect(() => {
    let cancelled = false;
    setCreatedKeySecret("");
    setCopiedKey(false);
    if (selectedProjectId && !cancelled) {
      loadProjectResources(selectedProjectId);
    }
    return () => {
      cancelled = true;
    };
  }, [selectedProjectId, loadProjectResources]);

  function selectRoute(r) {
    setRouteForm({
      route_id: r.route_id,
      name: r.name || "",
      http_method: r.http_method || "GET",
      path_pattern: r.path_pattern || "/",
      strip_prefix: r.strip_prefix || "",
      rewrite_path: r.rewrite_path || "",
      upstream_id: r.upstream_id || "",
      rate_enabled: true,
      requests_per_window: 1000,
      window_seconds: 60,
      risk_enabled: Boolean(r.risk_enabled),
      risk_fail_mode: r.risk_fail_mode || "closed",
      auth_enabled: (r.auth_mode || "public") !== "public" && (r.auth_mode || "none") !== "none",
      auth_mode: r.auth_mode && r.auth_mode !== "public" && r.auth_mode !== "none" ? r.auth_mode : "jwt",
      allowed_roles: Array.isArray(r.allowed_roles) ? r.allowed_roles : [],
    });
  }

  async function handleCreateProject(e) {
    e.preventDefault();
    if (!newProject.name.trim()) return;
    setError("");
    setNotice("");
    try {
      const rawCreated = await gatewayApi.createProject(accessToken, newProject);
      const created = { ...rawCreated, project_id: rawCreated.project_id || rawCreated.id };
      setProjects((prev) => [created, ...prev]);
      setSelectedProjectId(created.project_id);
      setNewProject({ name: "", description: "" });
      setShowCreateProject(false);
      setNotice(`Project "${created.name}" created.`);
    } catch (err) {
      setError(err.message || "Failed to create project");
    }
  }

  async function handleSaveRoute(e) {
    e.preventDefault();
    if (!selectedProjectId) return;
    setError("");
    setNotice("");
    const payload = {
      name: routeForm.name || `${routeForm.http_method} ${routeForm.path_pattern}`,
      http_method: routeForm.http_method,
      path_pattern: routeForm.path_pattern,
      strip_prefix: routeForm.strip_prefix,
      rewrite_path: routeForm.rewrite_path,
      upstream_id: routeForm.upstream_id,
      auth_mode: routeForm.auth_enabled ? routeForm.auth_mode : "public",
      allowed_roles: routeForm.auth_enabled ? routeForm.allowed_roles : [],
      risk_enabled: routeForm.risk_enabled,
      risk_fail_mode: routeForm.risk_fail_mode,
      is_active: true,
    };

    try {
      let saved;
      if (routeForm.route_id) {
        saved = await gatewayApi.updateRoute(accessToken, selectedProjectId, routeForm.route_id, payload);
      } else {
        saved = await gatewayApi.createRoute(accessToken, selectedProjectId, payload);
      }
      if (saved?.route_id) {
        await gatewayApi.upsertRateLimit(accessToken, selectedProjectId, saved.route_id, {
          enabled: routeForm.rate_enabled,
          requests_per_window: Number(routeForm.requests_per_window) || 100,
          window_seconds: Number(routeForm.window_seconds) || 60,
          key_strategy: "ip",
          failure_mode: "open",
        });
      }
      await loadProjectResources(selectedProjectId);
      setNotice("Route and middleware configuration saved.");
    } catch (err) {
      setError(err.message || "Failed to save route");
    }
  }

  async function handleCreateUpstream(e) {
    e.preventDefault();
    if (!selectedProjectId || !newUpstream.name.trim()) return;
    setError("");
    setNotice("");
    try {
      let created;
      if (newUpstream.upstream_id) {
        created = await gatewayApi.updateUpstream(accessToken, selectedProjectId, newUpstream.upstream_id, {
          name: newUpstream.name.trim(),
          lb_strategy: newUpstream.lb_strategy,
          health_check_path: newUpstream.health_check_path || "/health",
          timeout_ms: 5000,
          max_retries: 2,
          cb_failure_threshold: 5,
          cb_cooldown_ms: 10000,
          cb_half_open_max_calls: 2,
          is_active: true,
        });
        setNotice("Upstream updated.");
      } else {
        created = await gatewayApi.createUpstream(accessToken, selectedProjectId, {
          name: newUpstream.name.trim(),
          lb_strategy: newUpstream.lb_strategy,
          health_check_path: newUpstream.health_check_path || "/health",
          timeout_ms: 5000,
          max_retries: 2,
          cb_failure_threshold: 5,
          cb_cooldown_ms: 10000,
          cb_half_open_max_calls: 2,
          is_active: true,
        });
        setNotice("Upstream created.");
      }
      if (newUpstream.target_url.trim() && created?.upstream_id) {
        await gatewayApi.addTarget(accessToken, selectedProjectId, created.upstream_id, {
          target_url: newUpstream.target_url.trim(),
          weight: 100,
          is_active: true,
        });
      }
      setNewUpstream({ upstream_id: "", name: "", lb_strategy: "round_robin", health_check_path: "/health", target_url: "" });
      await loadProjectResources(selectedProjectId);
    } catch (err) {
      setError(err.message || "Failed to save upstream");
    }
  }

  async function handleDeleteUpstream(upstreamId) {
    if (!selectedProjectId || !upstreamId) return;
    if (!window.confirm("Delete this upstream?")) return;
    try {
      await gatewayApi.deleteUpstream(accessToken, selectedProjectId, upstreamId);
      await loadProjectResources(selectedProjectId);
      setNotice("Upstream deleted.");
    } catch (err) {
      setError(err.message || "Failed to delete upstream");
    }
  }

  async function handleCreateAPIKey(e) {
    e.preventDefault();
    if (!selectedProjectId || !newKeyName.trim()) return;
    setError("");
    setNotice("");
    try {
      const res = await gatewayApi.createAPIKey(accessToken, selectedProjectId, { name: newKeyName.trim() });
      setCreatedKeySecret(res?.plaintext_key || res?.raw_key || res?.key || "");
      setNewKeyName("");
      await loadProjectResources(selectedProjectId);
      setNotice("API key generated.");
    } catch (err) {
      setError(err.message || "Failed to create API key");
    }
  }

  async function handleRevokeKey(keyId) {
    if (!selectedProjectId) return;
    try {
      await gatewayApi.revokeAPIKey(accessToken, selectedProjectId, keyId);
      await loadProjectResources(selectedProjectId);
    } catch (err) {
      setError(err.message || "Failed to revoke API key");
    }
  }

  async function handleDeleteRoute(routeId) {
    if (!selectedProjectId || !routeId) return;
    if (!window.confirm("Delete this route?")) return;
    try {
      await gatewayApi.deleteRoute(accessToken, selectedProjectId, routeId);
      await loadProjectResources(selectedProjectId);
      setNotice("Route deleted.");
    } catch (err) {
      setError(err.message || "Failed to delete route");
    }
  }

  async function handleDeleteProject() {
    if (!selectedProjectId || !selectedProject) return;
    if (!window.confirm(`Are you sure you want to delete "${selectedProject.name}"?`)) {
      return;
    }
    try {
      await gatewayApi.deleteProject(accessToken, selectedProjectId);
      setSelectedProjectId("");
      await loadProjects();
      setNotice("Project deleted.");
    } catch (err) {
      setError(err.message || "Failed to delete project");
    }
  }

  function addRoleChip(e) {
    if (e.key === "Enter" || e.key === ",") {
      e.preventDefault();
      const val = roleInput.trim().replace(/,$/, "");
      if (val && !routeForm.allowed_roles.includes(val)) {
        setRouteForm((prev) => ({ ...prev, allowed_roles: [...prev.allowed_roles, val] }));
      }
      setRoleInput("");
    }
  }

  const initials = (user?.name || user?.email || "U")
    .split(" ")
    .map((s) => s[0])
    .join("")
    .slice(0, 2)
    .toUpperCase();

  return (
    <div className="gw-shell">
      <aside className="gw-sidebar">
        <div>
          <div className="gw-brand">
            <div className="gw-brand-icon">G</div>
            <div>
              <div className="gw-brand-title">API Gateway</div>
              <div className="gw-brand-sub">Developer Platform</div>
            </div>
          </div>
          <nav className="gw-nav">
            <button type="button" className="gw-nav-item active">Dashboard</button>
            <button type="button" className="gw-nav-item disabled" disabled>
              API Playground <span className="gw-soon-pill">Soon</span>
            </button>
            <button type="button" className="gw-nav-item disabled" disabled>
              Documentation <span className="gw-soon-pill">Soon</span>
            </button>
          </nav>
        </div>

        <div className="gw-user-box">
          <div className="gw-user-info">
            <div className="gw-avatar">{initials}</div>
            <div>
              <div className="gw-user-name">{user?.name || user?.email}</div>
              <div className="gw-user-role">Developer</div>
            </div>
          </div>
          <button type="button" className="gw-btn-secondary" onClick={logout}>
            Logout
          </button>
        </div>
      </aside>

      <main className="gw-main">
        <div className="gw-topbar">
          <div>
            <h1>Dashboard</h1>
            <p>Manage your API Gateway projects and configurations</p>
          </div>
        </div>

        {error && <div className="gw-banner-err">{error}</div>}
        {notice && <div className="gw-banner-ok">{notice}</div>}

        <div className="gw-stats">
          <div className="gw-stat-card">
            <div className="gw-stat-icon">P</div>
            <div>
              <div className="gw-stat-val">{projects.length}</div>
              <div className="gw-stat-label">Total Projects</div>
            </div>
          </div>
          <div className="gw-stat-card">
            <div className="gw-stat-icon">R</div>
            <div>
              <div className="gw-stat-val">{routes.length}</div>
              <div className="gw-stat-label">Active Routes</div>
            </div>
          </div>
          <div className="gw-stat-card">
            <div className="gw-stat-icon">U</div>
            <div>
              <div className="gw-stat-val">{upstreams.length}</div>
              <div className="gw-stat-label">Upstreams</div>
            </div>
          </div>
          <div className="gw-stat-card">
            <div className="gw-stat-icon">K</div>
            <div>
              <div className="gw-stat-val">{apiKeys.length}</div>
              <div className="gw-stat-label">API Keys</div>
            </div>
          </div>
        </div>

        <div className="gw-workspace">
          <section className="gw-card">
            <div className="gw-card-header">
              <h2 className="gw-card-title">Your Projects</h2>
              <button
                type="button"
                className="gw-btn-primary"
                onClick={() => setShowCreateProject((v) => !v)}
              >
                + Create Project
              </button>
            </div>

            {showCreateProject && (
              <form onSubmit={handleCreateProject} style={{ marginBottom: 14 }}>
                <div className="gw-field" style={{ marginBottom: 8 }}>
                  <label>Project Name</label>
                  <input
                    className="gw-input"
                    value={newProject.name}
                    onChange={(e) => setNewProject((p) => ({ ...p, name: e.target.value }))}
                    placeholder="Payment API"
                    required
                  />
                </div>
                <div className="gw-field" style={{ marginBottom: 8 }}>
                  <label>Description</label>
                  <input
                    className="gw-input"
                    value={newProject.description}
                    onChange={(e) => setNewProject((p) => ({ ...p, description: e.target.value }))}
                    placeholder="Payment processing service"
                  />
                </div>
                <button type="submit" className="gw-btn-primary" style={{ width: "100%" }}>
                  Create
                </button>
              </form>
            )}

            <div className="gw-project-list">
              {projects.length === 0 ? (
                <p style={{ color: "#9ca3af", fontSize: 13 }}>No projects yet. Create one to begin.</p>
              ) : (
                projects.map((p) => (
                  <button
                    key={p.project_id}
                    type="button"
                    className={`gw-project-item ${p.project_id === selectedProjectId ? "active" : ""}`}
                    onClick={() => setSelectedProjectId(p.project_id)}
                  >
                    <div className="gw-project-top">
                      <span className="gw-project-name">
                        <span className="gw-dot" />
                        {p.name}
                      </span>
                      <span className="gw-badge-active">{p.status || "Active"}</span>
                    </div>
                    {p.description && <p className="gw-project-desc">{p.description}</p>}
                  </button>
                ))
              )}
            </div>
          </section>

          <section className="gw-card">
            {!selectedProject ? (
              <p style={{ color: "#9ca3af", fontSize: 13 }}>Select or create a project to configure it.</p>
            ) : (
              <>
                <div className="gw-card-header">
                  <div>
                    <h2 className="gw-card-title">{selectedProject.name}</h2>
                    <div style={{ fontSize: 12, color: "#9ca3af", marginTop: 4 }}>
                      Project ID: {selectedProject.project_id}{" "}
                      <button
                        type="button"
                        className="gw-btn-secondary"
                        style={{ padding: "2px 8px", fontSize: 11, marginLeft: 6 }}
                        onClick={async () => {
                          await copyToClipboard(selectedProject.project_id);
                          setCopiedProjectId(true);
                          setTimeout(() => setCopiedProjectId(false), 2000);
                        }}
                      >
                        {copiedProjectId ? "Copied!" : "Copy"}
                      </button>
                    </div>
                  </div>
                  <span className="gw-badge-active">{selectedProject.status || "Active"}</span>
                </div>

                <div className="gw-tabs">
                  {[
                    ["routes", "Routes & Middlewares"],
                    ["upstreams", "Upstreams"],
                    ["keys", "API Keys"],
                    ["settings", "Project Settings"],
                  ].map(([id, label]) => (
                    <button
                      key={id}
                      type="button"
                      className={`gw-tab ${activeTab === id ? "active" : ""}`}
                      onClick={() => setActiveTab(id)}
                    >
                      {label}
                    </button>
                  ))}
                </div>

                {loading && <p style={{ fontSize: 13, color: "#9ca3af" }}>Loading...</p>}

                {activeTab === "routes" && (
                  <div className="gw-routes-split">
                    <div>
                      <div className="gw-card-header">
                        <span style={{ fontSize: 13, fontWeight: 600 }}>Routes ({routes.length})</span>
                        <button
                          type="button"
                          className="gw-btn-primary"
                          style={{ padding: "5px 10px", fontSize: 12 }}
                          onClick={() =>
                            setRouteForm({ ...EMPTY_ROUTE, upstream_id: upstreams[0]?.upstream_id || "" })
                          }
                        >
                          + Add Route
                        </button>
                      </div>
                      {routes.map((r) => (
                        <div key={r.route_id} style={{ display: "flex", gap: 6, alignItems: "center", marginBottom: 8 }}>
                          <button
                            type="button"
                            className={`gw-route-item ${routeForm.route_id === r.route_id ? "active" : ""}`}
                            style={{ marginBottom: 0, flex: 1 }}
                            onClick={() => selectRoute(r)}
                          >
                            <span className="gw-method">{r.http_method}</span>
                            <span>{r.path_pattern}</span>
                          </button>
                          <button
                            type="button"
                            className="gw-btn-danger"
                            style={{ padding: "8px 10px" }}
                            onClick={() => handleDeleteRoute(r.route_id)}
                            title="Delete route"
                          >
                            ×
                          </button>
                        </div>
                      ))}
                    </div>

                    <form onSubmit={handleSaveRoute}>
                      <div className="gw-form-grid">
                        <div className="gw-field">
                          <label>HTTP Method</label>
                          <select
                            className="gw-select"
                            value={routeForm.http_method}
                            onChange={(e) => setRouteForm((p) => ({ ...p, http_method: e.target.value }))}
                          >
                            {["GET", "POST", "PUT", "PATCH", "DELETE"].map((m) => (
                              <option key={m} value={m}>{m}</option>
                            ))}
                          </select>
                        </div>
                        <div className="gw-field">
                          <label>
                            Incoming Request *{" "}
                            <span title="Incoming URL path on the API Gateway that clients call (e.g. /payments/*)." style={{ cursor: "help", color: "#a78bfa" }}>
                              (?)
                            </span>
                          </label>
                          <input
                            className="gw-input"
                            value={routeForm.path_pattern}
                            onChange={(e) => setRouteForm((p) => ({ ...p, path_pattern: e.target.value }))}
                            placeholder="/orders/*"
                            required
                          />
                        </div>
                        <div className="gw-field">
                          <label>
                            Strip Prefix (Optional){" "}
                            <span title="Removes this prefix before forwarding to your backend (e.g. /payments/charge -> /charge)." style={{ cursor: "help", color: "#a78bfa" }}>
                              (?)
                            </span>
                          </label>
                          <input
                            className="gw-input"
                            value={routeForm.strip_prefix}
                            onChange={(e) => setRouteForm((p) => ({ ...p, strip_prefix: e.target.value }))}
                            placeholder="/payments"
                          />
                        </div>
                        <div className="gw-field">
                          <label>
                            Rewrite Path (Optional){" "}
                            <span title="Replaces the matched path with a different path on your backend (e.g. /v2/process)." style={{ cursor: "help", color: "#a78bfa" }}>
                              (?)
                            </span>
                          </label>
                          <input
                            className="gw-input"
                            value={routeForm.rewrite_path}
                            onChange={(e) => setRouteForm((p) => ({ ...p, rewrite_path: e.target.value }))}
                            placeholder="e.g. /v2/process"
                          />
                        </div>
                      </div>

                      <div className="gw-field" style={{ marginBottom: 14 }}>
                        <label>
                          Target Upstream *{" "}
                          <span title="The backend service where matching requests will be forwarded." style={{ cursor: "help", color: "#a78bfa" }}>
                            (?)
                          </span>
                        </label>
                        <select
                          className="gw-select"
                          value={routeForm.upstream_id}
                          onChange={(e) => setRouteForm((p) => ({ ...p, upstream_id: e.target.value }))}
                          required
                        >
                          <option value="">Select upstream...</option>
                          {upstreams.map((u) => (
                            <option key={u.upstream_id} value={u.upstream_id}>
                              {u.name}
                            </option>
                          ))}
                        </select>
                      </div>

                      <div className="gw-mw-row">
                        <div className="gw-mw-left">
                          <label className="gw-switch">
                            <input
                              type="checkbox"
                              checked={routeForm.rate_enabled}
                              onChange={(e) => setRouteForm((p) => ({ ...p, rate_enabled: e.target.checked }))}
                            />
                            <span className="gw-slider" />
                          </label>
                          <div>
                            <div className="gw-mw-title">Rate Limiting</div>
                            <div className="gw-mw-sub">Limit the number of requests</div>
                          </div>
                        </div>
                        {routeForm.rate_enabled && (
                          <div className="gw-mw-controls">
                            <input
                              type="number"
                              className="gw-input"
                              style={{ width: 90 }}
                              value={routeForm.requests_per_window}
                              onChange={(e) => setRouteForm((p) => ({ ...p, requests_per_window: e.target.value }))}
                            />
                            <input
                              type="number"
                              className="gw-input"
                              style={{ width: 75 }}
                              value={routeForm.window_seconds}
                              onChange={(e) => setRouteForm((p) => ({ ...p, window_seconds: e.target.value }))}
                            />
                          </div>
                        )}
                      </div>

                      <div className="gw-mw-row">
                        <div className="gw-mw-left">
                          <label className="gw-switch">
                            <input
                              type="checkbox"
                              checked={routeForm.risk_enabled}
                              onChange={(e) => setRouteForm((p) => ({ ...p, risk_enabled: e.target.checked }))}
                            />
                            <span className="gw-slider" />
                          </label>
                          <div>
                            <div className="gw-mw-title">RiskGuard</div>
                            <div className="gw-mw-sub">Device and request risk analysis</div>
                          </div>
                        </div>
                        {routeForm.risk_enabled && (
                          <select
                            className="gw-select"
                            style={{ width: 120 }}
                            value={routeForm.risk_fail_mode}
                            onChange={(e) => setRouteForm((p) => ({ ...p, risk_fail_mode: e.target.value }))}
                          >
                            <option value="closed">Closed</option>
                            <option value="open">Open</option>
                          </select>
                        )}
                      </div>

                      <div className="gw-mw-row">
                        <div className="gw-mw-left">
                          <label className="gw-switch">
                            <input
                              type="checkbox"
                              checked={routeForm.auth_enabled}
                              onChange={(e) => setRouteForm((p) => ({ ...p, auth_enabled: e.target.checked }))}
                            />
                            <span className="gw-slider" />
                          </label>
                          <div>
                            <div className="gw-mw-title">Authentication</div>
                            <div className="gw-mw-sub">Protect this route with JWT or API key</div>
                          </div>
                        </div>
                        {routeForm.auth_enabled && (
                          <div className="gw-mw-controls" style={{ flexWrap: "wrap" }}>
                            <select
                              className="gw-select"
                              style={{ width: 150 }}
                              value={routeForm.auth_mode}
                              onChange={(e) => setRouteForm((p) => ({ ...p, auth_mode: e.target.value }))}
                            >
                              <option value="jwt">JWT</option>
                              <option value="api_key">API Key</option>
                            </select>
                            <div className="gw-roles-wrap">
                              {routeForm.allowed_roles.map((role) => (
                                <span key={role} className="gw-role-chip">
                                  {role}
                                  <button
                                    type="button"
                                    onClick={() =>
                                      setRouteForm((p) => ({
                                        ...p,
                                        allowed_roles: p.allowed_roles.filter((x) => x !== role),
                                      }))
                                    }
                                  >
                                    ×
                                  </button>
                                </span>
                              ))}
                              <input
                                className="gw-input"
                                style={{ width: 110, padding: "4px 8px", fontSize: 12 }}
                                placeholder="+ role (Enter)"
                                value={roleInput}
                                onChange={(e) => setRoleInput(e.target.value)}
                                onKeyDown={addRoleChip}
                              />
                            </div>
                          </div>
                        )}
                      </div>

                      <div style={{ display: "flex", justifyContent: "flex-end", gap: 10, marginTop: 14 }}>
                        <button type="submit" className="gw-btn-primary">
                          Save Changes
                        </button>
                      </div>
                    </form>
                  </div>
                )}

                {activeTab === "upstreams" && (
                  <div>
                    <form onSubmit={handleCreateUpstream} className="gw-form-grid">
                      <div className="gw-field">
                        <label>Upstream Name</label>
                        <input
                          className="gw-input"
                          value={newUpstream.name}
                          onChange={(e) => setNewUpstream((u) => ({ ...u, name: e.target.value }))}
                          placeholder="payment-service"
                          required
                        />
                      </div>
                      <div className="gw-field">
                        <label>Target URL</label>
                        <input
                          className="gw-input"
                          value={newUpstream.target_url}
                          onChange={(e) => setNewUpstream((u) => ({ ...u, target_url: e.target.value }))}
                          placeholder="http://localhost:9000"
                        />
                      </div>
                      <div className="gw-field">
                        <label>Load Balancing</label>
                        <select
                          className="gw-select"
                          value={newUpstream.lb_strategy}
                          onChange={(e) => setNewUpstream((u) => ({ ...u, lb_strategy: e.target.value }))}
                        >
                          <option value="round_robin">Round Robin</option>
                          <option value="weighted">Weighted</option>
                        </select>
                      </div>
                      <div className="gw-field">
                        <label>Health Check Path</label>
                        <input
                          className="gw-input"
                          value={newUpstream.health_check_path}
                          onChange={(e) => setNewUpstream((u) => ({ ...u, health_check_path: e.target.value }))}
                        />
                      </div>
                      <div style={{ display: "flex", gap: 8 }}>
                        <button type="submit" className="gw-btn-primary">
                          {newUpstream.upstream_id ? "Save Upstream" : "+ Add Upstream"}
                        </button>
                        {newUpstream.upstream_id && (
                          <button
                            type="button"
                            className="gw-btn-secondary"
                            onClick={() =>
                              setNewUpstream({
                                upstream_id: "",
                                name: "",
                                lb_strategy: "round_robin",
                                health_check_path: "/health",
                                target_url: "",
                              })
                            }
                          >
                            Cancel
                          </button>
                        )}
                      </div>
                    </form>
                    {upstreams
                      .slice((upstreamPage - 1) * 6, upstreamPage * 6)
                      .map((u) => (
                        <div key={u.upstream_id} className="gw-mw-row">
                          <div>
                            <div className="gw-mw-title">{u.name}</div>
                            <div className="gw-mw-sub">
                              Strategy: {u.lb_strategy} · Health: {u.health_check_path}
                            </div>
                          </div>
                          <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                            <span className="gw-badge-active">Active</span>
                            <button
                              type="button"
                              className="gw-btn-secondary"
                              style={{ padding: "5px 10px", fontSize: 12 }}
                              onClick={() =>
                                setNewUpstream({
                                  upstream_id: u.upstream_id,
                                  name: u.name || "",
                                  lb_strategy: u.lb_strategy || "round_robin",
                                  health_check_path: u.health_check_path || "/health",
                                  target_url: "",
                                })
                              }
                            >
                              Edit
                            </button>
                            <button
                              type="button"
                              className="gw-btn-danger"
                              onClick={() => handleDeleteUpstream(u.upstream_id)}
                            >
                              Delete
                            </button>
                          </div>
                        </div>
                      ))}
                    {upstreams.length > 6 && (
                      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginTop: 12 }}>
                        <button
                          type="button"
                          className="gw-btn-secondary"
                          disabled={upstreamPage <= 1}
                          onClick={() => setUpstreamPage((p) => Math.max(1, p - 1))}
                        >
                          Previous
                        </button>
                        <span style={{ fontSize: 12, color: "#9ca3af" }}>
                          Page {upstreamPage} of {Math.ceil(upstreams.length / 6)}
                        </span>
                        <button
                          type="button"
                          className="gw-btn-secondary"
                          disabled={upstreamPage >= Math.ceil(upstreams.length / 6)}
                          onClick={() => setUpstreamPage((p) => p + 1)}
                        >
                          Next
                        </button>
                      </div>
                    )}
                  </div>
                )}

                {activeTab === "keys" && (
                  <div>
                    <form onSubmit={handleCreateAPIKey} style={{ display: "flex", gap: 10, marginBottom: 14 }}>
                      <input
                        className="gw-input"
                        value={newKeyName}
                        onChange={(e) => setNewKeyName(e.target.value)}
                        placeholder="Key name (e.g. mobile-app)"
                        required
                      />
                      <button type="submit" className="gw-btn-primary">Generate Key</button>
                    </form>
                    {createdKeySecret && (
                      <div className="gw-banner-ok" style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10 }}>
                        <span>
                          Copy your new API key now (shown once): <code>{createdKeySecret}</code>
                        </span>
                        <button
                          type="button"
                          className="gw-btn-secondary"
                          style={{ padding: "4px 10px", fontSize: 12 }}
                          onClick={() => {
                            navigator.clipboard?.writeText(createdKeySecret);
                            setCopiedKey(true);
                            setTimeout(() => setCopiedKey(false), 2000);
                          }}
                        >
                          {copiedKey ? "Copied!" : "Copy"}
                        </button>
                      </div>
                    )}
                    {apiKeys.map((k) => (
                      <div key={k.api_key_id} className="gw-mw-row">
                        <div>
                          <div className="gw-mw-title">{k.name}</div>
                          <div className="gw-mw-sub">Prefix: {k.key_prefix} · Status: {k.status}</div>
                        </div>
                        {k.status !== "REVOKED" && (
                          <button
                            type="button"
                            className="gw-btn-danger"
                            onClick={() => handleRevokeKey(k.api_key_id)}
                          >
                            Revoke
                          </button>
                        )}
                      </div>
                    ))}
                  </div>
                )}

                {activeTab === "settings" && (
                  <div className="gw-mw-row">
                    <div>
                      <div className="gw-mw-title">Delete Project</div>
                      <div className="gw-mw-sub">Permanently archive this project and its routes.</div>
                    </div>
                    <button type="button" className="gw-btn-danger" onClick={handleDeleteProject}>
                      Delete Project
                    </button>
                  </div>
                )}
              </>
            )}
          </section>
        </div>
      </main>
    </div>
  );
}
