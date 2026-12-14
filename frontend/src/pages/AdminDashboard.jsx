import { useCallback, useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { useAuth } from "../context/useAuth";
import { adminApi } from "../services/adminApi";
import { formatAdminError, getHealthStatusTone } from "../utils/adminAuth";
import "./Dashboard.css";
import "./AdminDashboard.css";

const NAV_SECTIONS = [
  { id: "overview", label: "Overview" },
  { id: "users", label: "Users" },
  { id: "tenants", label: "Tenants" },
  { id: "projects", label: "Projects" },
  { id: "health", label: "System Health" },
];

function formatDate(val) {
  if (!val) return "—";
  const d = new Date(val);
  if (Number.isNaN(d.getTime())) return "—";
  return d.toLocaleString();
}

function StatusBadge({ status }) {
  const clean = String(status || "Unknown");
  let cls = "adm-pill adm-pill-unknown";
  if (clean === "Healthy" || clean === "ACTIVE") {
    cls = "adm-pill adm-pill-healthy";
  } else if (clean === "Unhealthy" || clean === "SUSPENDED") {
    cls = "adm-pill adm-pill-unhealthy";
  }
  return <span className={cls}>{clean}</span>;
}

export default function AdminDashboard() {
  const { user, accessToken, logout } = useAuth();
  const tokenRef = useRef(accessToken);
  const hasToken = Boolean(accessToken);

  const [section, setSection] = useState("overview");
  const [loading, setLoading] = useState(false);
  const [detailLoading, setDetailLoading] = useState(false);
  const [actionBusy, setActionBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  // Overview state
  const [overview, setOverview] = useState(null);

  // Users state
  const [userSearch, setUserSearch] = useState("");
  const [users, setUsers] = useState([]);
  const [selectedUser, setSelectedUser] = useState(null);
  const [roleDraft, setRoleDraft] = useState(["user"]);

  // Tenants state
  const [tenantSearch, setTenantSearch] = useState("");
  const [tenants, setTenants] = useState([]);
  const [selectedTenant, setSelectedTenant] = useState(null);

  // Projects state
  const [projectSearch, setProjectSearch] = useState("");
  const [projects, setProjects] = useState([]);
  const [selectedProject, setSelectedProject] = useState(null);

  // Health state
  const [healthReport, setHealthReport] = useState(null);

  // Confirmation modal
  const [confirmState, setConfirmState] = useState(null);

  useEffect(() => {
    tokenRef.current = accessToken;
  }, [accessToken]);

  const loadOverview = useCallback(async () => {
    const tok = tokenRef.current;
    if (!tok) return;
    setLoading(true);
    setError("");
    try {
      const [ov, hp] = await Promise.all([
        adminApi.getOverview(tok),
        adminApi.getHealth(tok),
      ]);
      setOverview(ov);
      setHealthReport(hp);
    } catch (err) {
      setError(formatAdminError(err, "Failed to load platform overview"));
    } finally {
      setLoading(false);
    }
  }, []);

  const loadUsers = useCallback(async (search = "") => {
    const tok = tokenRef.current;
    if (!tok) return;
    setLoading(true);
    setError("");
    try {
      const data = await adminApi.listUsers(tok, search);
      setUsers(Array.isArray(data?.users) ? data.users : []);
    } catch (err) {
      setError(formatAdminError(err, "Failed to load users"));
    } finally {
      setLoading(false);
    }
  }, []);

  const inspectUser = useCallback(async (userId) => {
    const tok = tokenRef.current;
    if (!tok || !userId) return;
    setDetailLoading(true);
    setError("");
    try {
      const detail = await adminApi.getUser(tok, userId);
      setSelectedUser(detail);
      setRoleDraft(Array.isArray(detail?.roles) && detail.roles.length > 0 ? detail.roles : ["user"]);
    } catch (err) {
      setError(formatAdminError(err, "Failed to load user details"));
    } finally {
      setDetailLoading(false);
    }
  }, []);

  const loadTenants = useCallback(async (search = "") => {
    const tok = tokenRef.current;
    if (!tok) return;
    setLoading(true);
    setError("");
    try {
      const data = await adminApi.listTenants(tok, search);
      setTenants(Array.isArray(data?.tenants) ? data.tenants : []);
    } catch (err) {
      setError(formatAdminError(err, "Failed to load tenants"));
    } finally {
      setLoading(false);
    }
  }, []);

  const inspectTenant = useCallback(async (tenantId) => {
    const tok = tokenRef.current;
    if (!tok || !tenantId) return;
    setDetailLoading(true);
    setError("");
    try {
      const detail = await adminApi.getTenant(tok, tenantId);
      setSelectedTenant(detail);
    } catch (err) {
      setError(formatAdminError(err, "Failed to load tenant details"));
    } finally {
      setDetailLoading(false);
    }
  }, []);

  const loadProjects = useCallback(async (search = "") => {
    const tok = tokenRef.current;
    if (!tok) return;
    setLoading(true);
    setError("");
    try {
      const data = await adminApi.listProjects(tok, search);
      setProjects(Array.isArray(data?.projects) ? data.projects : []);
    } catch (err) {
      setError(formatAdminError(err, "Failed to load projects"));
    } finally {
      setLoading(false);
    }
  }, []);

  const inspectProject = useCallback(async (projectId) => {
    const tok = tokenRef.current;
    if (!tok || !projectId) return;
    setDetailLoading(true);
    setError("");
    try {
      const detail = await adminApi.getProject(tok, projectId);
      setSelectedProject(detail);
    } catch (err) {
      setError(formatAdminError(err, "Failed to load project details"));
    } finally {
      setDetailLoading(false);
    }
  }, []);

  const loadHealth = useCallback(async () => {
    const tok = tokenRef.current;
    if (!tok) return;
    setLoading(true);
    setError("");
    try {
      const report = await adminApi.getHealth(tok);
      setHealthReport(report);
    } catch (err) {
      setError(formatAdminError(err, "Failed to check system health"));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (!hasToken) return;
    if (section === "overview") {
      loadOverview();
    } else if (section === "users") {
      loadUsers("");
    } else if (section === "tenants") {
      loadTenants("");
    } else if (section === "projects") {
      loadProjects("");
    } else if (section === "health") {
      loadHealth();
    }
  }, [hasToken, section, loadOverview, loadUsers, loadTenants, loadProjects, loadHealth]);

  function switchSection(nextSection) {
    setError("");
    setNotice("");
    setSection(nextSection);
  }

  function requestStatusChange(targetUser) {
    const nextStatus = targetUser.status === "SUSPENDED" ? "ACTIVE" : "SUSPENDED";
    const verb = nextStatus === "SUSPENDED" ? "Suspend" : "Activate";
    setConfirmState({
      title: `${verb} User Account`,
      message:
        nextStatus === "SUSPENDED"
          ? `Suspending ${targetUser.email} will immediately block sign-in and revoke all active refresh sessions. Continue?`
          : `Reactivate ${targetUser.email} so they can sign in again?`,
      confirmLabel: verb,
      danger: nextStatus === "SUSPENDED",
      onConfirm: async () => {
        setActionBusy(true);
        setError("");
        setNotice("");
        try {
          await adminApi.updateUserStatus(tokenRef.current, targetUser.user_id, nextStatus);
          await Promise.all([loadUsers(userSearch), inspectUser(targetUser.user_id)]);
          setNotice(`User ${targetUser.email} status updated to ${nextStatus}.`);
        } catch (err) {
          setError(formatAdminError(err, "Failed to update user status"));
        } finally {
          setActionBusy(false);
          setConfirmState(null);
        }
      },
    });
  }

  function requestRoleSave(targetUser) {
    if (roleDraft.length === 0) {
      setError("Select at least one role before saving.");
      return;
    }
    const includesAdmin = roleDraft.includes("admin");
    setConfirmState({
      title: "Confirm Role Assignment",
      message: includesAdmin
        ? `Assign roles [${roleDraft.join(", ")}] to ${targetUser.email}? Note that the "admin" role grants full Platform Super Admin access.`
        : `Update roles for ${targetUser.email} to [${roleDraft.join(", ")}]?`,
      confirmLabel: "Save Roles",
      danger: includesAdmin,
      onConfirm: async () => {
        setActionBusy(true);
        setError("");
        setNotice("");
        try {
          await adminApi.updateUserRoles(tokenRef.current, targetUser.user_id, roleDraft);
          await Promise.all([loadUsers(userSearch), inspectUser(targetUser.user_id)]);
          setNotice(`Updated roles for ${targetUser.email}.`);
        } catch (err) {
          setError(formatAdminError(err, "Failed to update user roles"));
        } finally {
          setActionBusy(false);
          setConfirmState(null);
        }
      },
    });
  }

  const initials = (user?.name || user?.email || "A")
    .split(" ")
    .map((s) => s[0])
    .join("")
    .slice(0, 2)
    .toUpperCase();

  const healthTone = getHealthStatusTone(overview?.overall_health || healthReport?.overall_status);

  return (
    <div className="gw-shell">
      <aside className="gw-sidebar">
        <div>
          <div className="gw-brand">
            <div className="gw-brand-icon">A</div>
            <div>
              <div className="gw-brand-title">Platform Admin</div>
              <div className="gw-brand-sub">Super Admin Console</div>
            </div>
          </div>
          <nav className="gw-nav" aria-label="Admin navigation">
            {NAV_SECTIONS.map((item) => (
              <button
                key={item.id}
                type="button"
                className={`gw-nav-item ${section === item.id ? "active" : ""}`}
                onClick={() => switchSection(item.id)}
              >
                <span>{item.label}</span>
              </button>
            ))}
            <button
              type="button"
              className="gw-nav-item"
              onClick={logout}
            >
              <span>Logout</span>
            </button>
          </nav>
        </div>

        <div>
          <div style={{ marginBottom: 12 }}>
            <Link
              to="/dashboard"
              className="gw-btn-secondary"
              style={{ display: "block", textAlign: "center", textDecoration: "none", fontSize: 12 }}
            >
              Developer Dashboard
            </Link>
          </div>
          <div className="gw-user-box">
            <div className="gw-user-info">
              <div className="gw-avatar">{initials}</div>
              <div>
                <div className="gw-user-name">{user?.name || user?.email}</div>
                <div className="gw-user-role">Super Admin</div>
              </div>
            </div>
          </div>
        </div>
      </aside>

      <main className="gw-main">
        <div className="gw-topbar">
          <div>
            <h1>
              {section === "overview" && "Platform Overview"}
              {section === "users" && "User Management"}
              {section === "tenants" && "Tenant Management"}
              {section === "projects" && "Project Management"}
              {section === "health" && "System Health"}
            </h1>
            <p>
              {section === "overview" && "Cross-tenant platform usage and real-time service status"}
              {section === "users" && "Search users, inspect memberships, manage account status and roles"}
              {section === "tenants" && "Inspect registered tenants, memberships, and associated projects"}
              {section === "projects" && "Read-only inspection of platform projects, routes, and upstreams"}
              {section === "health" && "Live readiness and dependency checks across core services"}
            </p>
          </div>
        </div>

        {error && <div className="gw-banner-err">{error}</div>}
        {notice && <div className="gw-banner-ok">{notice}</div>}

        {section === "overview" && (
          <>
            <div className="adm-stats">
              <div className="gw-stat-card">
                <div className="gw-stat-icon">U</div>
                <div>
                  <div className="gw-stat-val">{overview?.total_users ?? "—"}</div>
                  <div className="gw-stat-label">Registered Users</div>
                </div>
              </div>
              <div className="gw-stat-card">
                <div className="gw-stat-icon">T</div>
                <div>
                  <div className="gw-stat-val">{overview?.total_tenants ?? "—"}</div>
                  <div className="gw-stat-label">Total Tenants</div>
                </div>
              </div>
              <div className="gw-stat-card">
                <div className="gw-stat-icon">P</div>
                <div>
                  <div className="gw-stat-val">{overview?.total_projects ?? "—"}</div>
                  <div className="gw-stat-label">Total Projects</div>
                </div>
              </div>
              <div className="gw-stat-card">
                <div className="gw-stat-icon">R</div>
                <div>
                  <div className="gw-stat-val">{overview?.total_routes ?? "—"}</div>
                  <div className="gw-stat-label">API Routes</div>
                </div>
              </div>
              <div className="gw-stat-card">
                <div className="gw-stat-icon">H</div>
                <div>
                  <div className="gw-stat-val">
                    <span className={`adm-pill adm-pill-${healthTone}`}>
                      {overview?.overall_health || "Unknown"}
                    </span>
                  </div>
                  <div className="gw-stat-label">Service Health</div>
                </div>
              </div>
            </div>

            <div className="adm-split">
              <section className="gw-card">
                <div className="gw-card-header">
                  <h2 className="gw-card-title">Platform Breakdown</h2>
                  <button type="button" className="gw-btn-secondary" onClick={loadOverview} disabled={loading}>
                    {loading ? "Refreshing..." : "Refresh"}
                  </button>
                </div>
                {loading && !overview ? (
                  <p className="adm-empty">Loading platform metrics...</p>
                ) : (
                  <div className="adm-detail-grid">
                    <div>
                      <div className="adm-kv-label">Active Users</div>
                      <div className="adm-kv-val">{overview?.active_users ?? 0}</div>
                    </div>
                    <div>
                      <div className="adm-kv-label">Suspended Users</div>
                      <div className="adm-kv-val">{overview?.suspended_users ?? 0}</div>
                    </div>
                    <div>
                      <div className="adm-kv-label">Pending Verification</div>
                      <div className="adm-kv-val">{overview?.pending_users ?? 0}</div>
                    </div>
                    <div>
                      <div className="adm-kv-label">Active Routes / Upstreams</div>
                      <div className="adm-kv-val">
                        {overview?.active_routes ?? 0} routes · {overview?.total_upstreams ?? 0} upstreams
                      </div>
                    </div>
                  </div>
                )}
              </section>

              <section className="gw-card">
                <div className="gw-card-header">
                  <h2 className="gw-card-title">Service Health Snapshot</h2>
                  <button
                    type="button"
                    className="gw-btn-secondary"
                    onClick={() => switchSection("health")}
                  >
                    View All
                  </button>
                </div>
                {!healthReport?.services?.length ? (
                  <p className="adm-empty">No health report loaded.</p>
                ) : (
                  <div className="adm-table-wrap">
                    <table className="adm-table">
                      <thead>
                        <tr>
                          <th>Component</th>
                          <th>Status</th>
                          <th>Latency</th>
                        </tr>
                      </thead>
                      <tbody>
                        {healthReport.services.map((svc) => (
                          <tr key={svc.id}>
                            <td>{svc.name}</td>
                            <td><StatusBadge status={svc.status} /></td>
                            <td className="adm-mono">{svc.status === "Unknown" ? "—" : `${svc.latency_ms} ms`}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </section>
            </div>
          </>
        )}

        {section === "users" && (
          <div className="adm-split">
            <section className="gw-card">
              <form
                className="adm-toolbar"
                onSubmit={(e) => {
                  e.preventDefault();
                  loadUsers(userSearch);
                }}
              >
                <div className="adm-search">
                  <input
                    className="gw-input"
                    placeholder="Search by name or email..."
                    value={userSearch}
                    onChange={(e) => setUserSearch(e.target.value)}
                  />
                  <button type="submit" className="gw-btn-primary" disabled={loading}>
                    Search
                  </button>
                </div>
                <button
                  type="button"
                  className="gw-btn-secondary"
                  onClick={() => {
                    setUserSearch("");
                    loadUsers("");
                  }}
                >
                  Reset
                </button>
              </form>

              {loading ? (
                <p className="adm-empty">Loading users...</p>
              ) : users.length === 0 ? (
                <p className="adm-empty">No matching users found.</p>
              ) : (
                <div className="adm-table-wrap">
                  <table className="adm-table">
                    <thead>
                      <tr>
                        <th>User</th>
                        <th>Roles</th>
                        <th>Status</th>
                        <th>Action</th>
                      </tr>
                    </thead>
                    <tbody>
                      {users.map((u) => (
                        <tr
                          key={u.user_id}
                          className={selectedUser?.user_id === u.user_id ? "adm-row-selected" : ""}
                        >
                          <td>
                            <div>{u.name || "—"}</div>
                            <div className="adm-subtext">{u.email}</div>
                          </td>
                          <td>
                            <div style={{ display: "flex", gap: 4, flexWrap: "wrap" }}>
                              {(u.roles || ["user"]).map((r) => (
                                <span
                                  key={r}
                                  className={`adm-pill ${r === "admin" ? "adm-pill-admin" : "adm-pill-role"}`}
                                >
                                  {r}
                                </span>
                              ))}
                            </div>
                          </td>
                          <td><StatusBadge status={u.status} /></td>
                          <td>
                            <button
                              type="button"
                              className="gw-btn-secondary"
                              style={{ padding: "5px 10px", fontSize: 12 }}
                              onClick={() => inspectUser(u.user_id)}
                            >
                              Inspect
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>

            <section className="gw-card">
              <div className="gw-card-header">
                <h2 className="gw-card-title">User Details</h2>
              </div>
              {detailLoading ? (
                <p className="adm-empty">Loading user details...</p>
              ) : !selectedUser ? (
                <p className="adm-empty">Select a user from the table to inspect details and manage access.</p>
              ) : (
                <>
                  <div className="adm-detail-grid">
                    <div>
                      <div className="adm-kv-label">Name</div>
                      <div className="adm-kv-val">{selectedUser.name || "—"}</div>
                    </div>
                    <div>
                      <div className="adm-kv-label">Email</div>
                      <div className="adm-kv-val">{selectedUser.email}</div>
                    </div>
                    <div>
                      <div className="adm-kv-label">User ID</div>
                      <div className="adm-kv-val adm-mono">{selectedUser.user_id}</div>
                    </div>
                    <div>
                      <div className="adm-kv-label">Account Status</div>
                      <div className="adm-kv-val"><StatusBadge status={selectedUser.status} /></div>
                    </div>
                    <div>
                      <div className="adm-kv-label">Created</div>
                      <div className="adm-kv-val">{formatDate(selectedUser.created_at)}</div>
                    </div>
                    <div>
                      <div className="adm-kv-label">Updated</div>
                      <div className="adm-kv-val">{formatDate(selectedUser.updated_at)}</div>
                    </div>
                  </div>

                  <hr className="adm-divider" />

                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 10 }}>
                    <div>
                      <div className="gw-mw-title">Account Access</div>
                      <div className="gw-mw-sub">
                        {selectedUser.status === "PENDING_VERIFICATION"
                          ? "Awaiting email verification; activate to bypass or wait for OTP."
                          : selectedUser.status === "SUSPENDED"
                            ? "User is currently suspended and blocked from login."
                            : "User can sign in and access assigned projects."}
                      </div>
                    </div>
                    <button
                      type="button"
                      className={selectedUser.status === "SUSPENDED" ? "gw-btn-primary" : "gw-btn-danger"}
                      disabled={actionBusy || selectedUser.user_id === user?.user_id}
                      title={
                        selectedUser.user_id === user?.user_id
                          ? "You cannot change your own active status here"
                          : ""
                      }
                      onClick={() => requestStatusChange(selectedUser)}
                    >
                      {selectedUser.status === "SUSPENDED" ? "Activate" : "Suspend"}
                    </button>
                  </div>

                  <hr className="adm-divider" />

                  <div>
                    <div className="gw-mw-title">Global Roles</div>
                    <div className="gw-mw-sub">Assign global platform roles returned in JWT claims.</div>
                    <div className="adm-role-checks">
                      {["user", "admin"].map((role) => (
                        <label key={role} className="adm-check-label">
                          <input
                            type="checkbox"
                            checked={roleDraft.includes(role)}
                            onChange={(e) => {
                              const checked = e.target.checked;
                              setRoleDraft((prev) =>
                                checked
                                  ? [...new Set([...prev, role])]
                                  : prev.filter((r) => r !== role)
                              );
                            }}
                          />
                          <span>{role}</span>
                        </label>
                      ))}
                    </div>
                    <button
                      type="button"
                      className="gw-btn-primary"
                      disabled={actionBusy}
                      onClick={() => requestRoleSave(selectedUser)}
                    >
                      Save Roles
                    </button>
                  </div>

                  <hr className="adm-divider" />

                  <div className="gw-mw-title" style={{ marginBottom: 8 }}>
                    Project Memberships ({selectedUser.projects?.length || 0})
                  </div>
                  {!selectedUser.projects?.length ? (
                    <p className="adm-subtext">User does not belong to any active projects.</p>
                  ) : (
                    <div className="adm-table-wrap">
                      <table className="adm-table">
                        <thead>
                          <tr>
                            <th>Project</th>
                            <th>Role</th>
                            <th>Status</th>
                          </tr>
                        </thead>
                        <tbody>
                          {selectedUser.projects.map((p) => (
                            <tr key={p.project_id}>
                              <td>{p.project_name}</td>
                              <td><span className="adm-pill adm-pill-role">{p.role}</span></td>
                              <td><StatusBadge status={p.status} /></td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </>
              )}
            </section>
          </div>
        )}

        {section === "tenants" && (
          <div className="adm-split">
            <section className="gw-card">
              <form
                className="adm-toolbar"
                onSubmit={(e) => {
                  e.preventDefault();
                  loadTenants(tenantSearch);
                }}
              >
                <div className="adm-search">
                  <input
                    className="gw-input"
                    placeholder="Search tenants by name or slug..."
                    value={tenantSearch}
                    onChange={(e) => setTenantSearch(e.target.value)}
                  />
                  <button type="submit" className="gw-btn-primary" disabled={loading}>
                    Search
                  </button>
                </div>
                <button
                  type="button"
                  className="gw-btn-secondary"
                  onClick={() => {
                    setTenantSearch("");
                    loadTenants("");
                  }}
                >
                  Reset
                </button>
              </form>

              {loading ? (
                <p className="adm-empty">Loading tenants...</p>
              ) : tenants.length === 0 ? (
                <p className="adm-empty">No matching tenants found.</p>
              ) : (
                <div className="adm-table-wrap">
                  <table className="adm-table">
                    <thead>
                      <tr>
                        <th>Tenant</th>
                        <th>Members</th>
                        <th>Projects</th>
                        <th>Status</th>
                        <th>Action</th>
                      </tr>
                    </thead>
                    <tbody>
                      {tenants.map((t) => (
                        <tr
                          key={t.tenant_id}
                          className={selectedTenant?.tenant_id === t.tenant_id ? "adm-row-selected" : ""}
                        >
                          <td>
                            <div>{t.name}</div>
                            <div className="adm-subtext adm-mono">{t.slug}</div>
                          </td>
                          <td>{t.member_count}</td>
                          <td>{t.project_count}</td>
                          <td><StatusBadge status={t.status} /></td>
                          <td>
                            <button
                              type="button"
                              className="gw-btn-secondary"
                              style={{ padding: "5px 10px", fontSize: 12 }}
                              onClick={() => inspectTenant(t.tenant_id)}
                            >
                              Inspect
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>

            <section className="gw-card">
              <div className="gw-card-header">
                <h2 className="gw-card-title">Tenant Details</h2>
              </div>
              {detailLoading ? (
                <p className="adm-empty">Loading tenant details...</p>
              ) : !selectedTenant ? (
                <p className="adm-empty">Select a tenant to inspect members and associated projects.</p>
              ) : (
                <>
                  <div className="adm-detail-grid">
                    <div>
                      <div className="adm-kv-label">Name</div>
                      <div className="adm-kv-val">{selectedTenant.name}</div>
                    </div>
                    <div>
                      <div className="adm-kv-label">Slug</div>
                      <div className="adm-kv-val adm-mono">{selectedTenant.slug || "—"}</div>
                    </div>
                    <div>
                      <div className="adm-kv-label">Tenant ID</div>
                      <div className="adm-kv-val adm-mono">{selectedTenant.tenant_id}</div>
                    </div>
                    <div>
                      <div className="adm-kv-label">Status</div>
                      <div className="adm-kv-val"><StatusBadge status={selectedTenant.status} /></div>
                    </div>
                  </div>

                  <hr className="adm-divider" />

                  <div className="gw-mw-title" style={{ marginBottom: 8 }}>
                    Tenant Members ({selectedTenant.members?.length || 0})
                  </div>
                  {!selectedTenant.members?.length ? (
                    <p className="adm-subtext">No members assigned to this tenant.</p>
                  ) : (
                    <div className="adm-table-wrap">
                      <table className="adm-table">
                        <thead>
                          <tr>
                            <th>Member</th>
                            <th>Role</th>
                            <th>Status</th>
                          </tr>
                        </thead>
                        <tbody>
                          {selectedTenant.members.map((m) => (
                            <tr key={m.user_id}>
                              <td>
                                <div>{m.name || "—"}</div>
                                <div className="adm-subtext">{m.email}</div>
                              </td>
                              <td><span className="adm-pill adm-pill-role">{m.role}</span></td>
                              <td><StatusBadge status={m.status} /></td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}

                  <hr className="adm-divider" />

                  <div className="gw-mw-title" style={{ marginBottom: 8 }}>
                    Associated Projects ({selectedTenant.projects?.length || 0})
                  </div>
                  {!selectedTenant.projects?.length ? (
                    <p className="adm-subtext">No active projects associated with this tenant.</p>
                  ) : (
                    <div className="adm-table-wrap">
                      <table className="adm-table">
                        <thead>
                          <tr>
                            <th>Project</th>
                            <th>Status</th>
                            <th>Created</th>
                          </tr>
                        </thead>
                        <tbody>
                          {selectedTenant.projects.map((p) => (
                            <tr key={p.project_id}>
                              <td>
                                <div>{p.name}</div>
                                <div className="adm-subtext">{p.description || "—"}</div>
                              </td>
                              <td><StatusBadge status={p.status} /></td>
                              <td className="adm-subtext">{formatDate(p.created_at)}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </>
              )}
            </section>
          </div>
        )}

        {section === "projects" && (
          <div className="adm-split">
            <section className="gw-card">
              <form
                className="adm-toolbar"
                onSubmit={(e) => {
                  e.preventDefault();
                  loadProjects(projectSearch);
                }}
              >
                <div className="adm-search">
                  <input
                    className="gw-input"
                    placeholder="Search projects, tenants, or owner email..."
                    value={projectSearch}
                    onChange={(e) => setProjectSearch(e.target.value)}
                  />
                  <button type="submit" className="gw-btn-primary" disabled={loading}>
                    Search
                  </button>
                </div>
                <button
                  type="button"
                  className="gw-btn-secondary"
                  onClick={() => {
                    setProjectSearch("");
                    loadProjects("");
                  }}
                >
                  Reset
                </button>
              </form>

              {loading ? (
                <p className="adm-empty">Loading projects...</p>
              ) : projects.length === 0 ? (
                <p className="adm-empty">No matching projects found.</p>
              ) : (
                <div className="adm-table-wrap">
                  <table className="adm-table">
                    <thead>
                      <tr>
                        <th>Project / Tenant</th>
                        <th>Owner</th>
                        <th>Resources</th>
                        <th>Status</th>
                        <th>Action</th>
                      </tr>
                    </thead>
                    <tbody>
                      {projects.map((p) => (
                        <tr
                          key={p.project_id}
                          className={selectedProject?.project_id === p.project_id ? "adm-row-selected" : ""}
                        >
                          <td>
                            <div>{p.name}</div>
                            <div className="adm-subtext">Tenant: {p.tenant_name}</div>
                          </td>
                          <td>
                            <div>{p.owner_name || "—"}</div>
                            <div className="adm-subtext">{p.owner_email}</div>
                          </td>
                          <td className="adm-subtext">
                            {p.route_count} routes · {p.upstream_count} upstreams · {p.member_count} members
                          </td>
                          <td><StatusBadge status={p.status} /></td>
                          <td>
                            <button
                              type="button"
                              className="gw-btn-secondary"
                              style={{ padding: "5px 10px", fontSize: 12 }}
                              onClick={() => inspectProject(p.project_id)}
                            >
                              Inspect
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>

            <section className="gw-card">
              <div className="gw-card-header">
                <h2 className="gw-card-title">Project Details (Read-Only)</h2>
              </div>
              {detailLoading ? (
                <p className="adm-empty">Loading project details...</p>
              ) : !selectedProject ? (
                <p className="adm-empty">Select a project to inspect routes and upstream services.</p>
              ) : (
                <>
                  <div className="adm-detail-grid">
                    <div>
                      <div className="adm-kv-label">Project Name</div>
                      <div className="adm-kv-val">{selectedProject.name}</div>
                    </div>
                    <div>
                      <div className="adm-kv-label">Tenant</div>
                      <div className="adm-kv-val">{selectedProject.tenant_name}</div>
                    </div>
                    <div>
                      <div className="adm-kv-label">Project ID</div>
                      <div className="adm-kv-val adm-mono">{selectedProject.project_id}</div>
                    </div>
                    <div>
                      <div className="adm-kv-label">Owner</div>
                      <div className="adm-kv-val">{selectedProject.owner_email || selectedProject.owner_id}</div>
                    </div>
                  </div>
                  {selectedProject.description && (
                    <p className="adm-subtext" style={{ marginBottom: 12 }}>{selectedProject.description}</p>
                  )}

                  <hr className="adm-divider" />

                  <div className="gw-mw-title" style={{ marginBottom: 8 }}>
                    API Routes ({selectedProject.routes?.length || 0})
                  </div>
                  {!selectedProject.routes?.length ? (
                    <p className="adm-subtext">No routes configured for this project.</p>
                  ) : (
                    <div className="adm-table-wrap">
                      <table className="adm-table">
                        <thead>
                          <tr>
                            <th>Route</th>
                            <th>Auth</th>
                            <th>RiskGuard</th>
                            <th>Rate Limit</th>
                          </tr>
                        </thead>
                        <tbody>
                          {selectedProject.routes.map((rt) => (
                            <tr key={rt.route_id}>
                              <td>
                                <span className="gw-method">{rt.http_method}</span>{" "}
                                <span className="adm-mono">{rt.path_pattern}</span>
                              </td>
                              <td><span className="adm-pill adm-pill-role">{rt.auth_mode}</span></td>
                              <td>
                                {rt.risk_enabled ? (
                                  <span className="adm-pill adm-pill-healthy">ON ({rt.risk_fail_mode})</span>
                                ) : (
                                  <span className="adm-subtext">OFF</span>
                                )}
                              </td>
                              <td className="adm-subtext">
                                {rt.rate_limit?.enabled
                                  ? `${rt.rate_limit.requests_per_window} / ${rt.rate_limit.window_seconds}s`
                                  : "OFF"}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}

                  <hr className="adm-divider" />

                  <div className="gw-mw-title" style={{ marginBottom: 8 }}>
                    Upstreams ({selectedProject.upstreams?.length || 0})
                  </div>
                  {!selectedProject.upstreams?.length ? (
                    <p className="adm-subtext">No upstreams configured for this project.</p>
                  ) : (
                    <div className="adm-table-wrap">
                      <table className="adm-table">
                        <thead>
                          <tr>
                            <th>Upstream</th>
                            <th>Strategy</th>
                            <th>Targets</th>
                          </tr>
                        </thead>
                        <tbody>
                          {selectedProject.upstreams.map((up) => (
                            <tr key={up.upstream_id}>
                              <td>
                                <div>{up.name}</div>
                                <div className="adm-subtext">Timeout: {up.timeout_ms}ms</div>
                              </td>
                              <td className="adm-subtext">{up.lb_strategy}</td>
                              <td className="adm-mono">
                                {up.targets?.length
                                  ? up.targets.map((t) => t.target_url).join(", ")
                                  : "No targets"}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </>
              )}
            </section>
          </div>
        )}

        {section === "health" && (
          <section className="gw-card">
            <div className="gw-card-header">
              <div>
                <h2 className="gw-card-title">Infrastructure & Microservices Status</h2>
                <div className="adm-subtext">
                  Last checked: {formatDate(healthReport?.checked_at)}
                </div>
              </div>
              <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                <StatusBadge status={healthReport?.overall_status || "Unknown"} />
                <button type="button" className="gw-btn-primary" onClick={loadHealth} disabled={loading}>
                  {loading ? "Checking..." : "Refresh Health"}
                </button>
              </div>
            </div>

            {loading && !healthReport ? (
              <p className="adm-empty">Probing platform services...</p>
            ) : !healthReport?.services?.length ? (
              <p className="adm-empty">No service health data returned.</p>
            ) : (
              <div className="adm-health-grid">
                {healthReport.services.map((svc) => (
                  <div key={svc.id} className="adm-health-card">
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 8 }}>
                      <strong>{svc.name}</strong>
                      <StatusBadge status={svc.status} />
                    </div>
                    <div className="adm-subtext">
                      Latency: {svc.status === "Unknown" ? "—" : `${svc.latency_ms} ms`}
                    </div>
                    <div className="adm-subtext" style={{ marginTop: 4 }}>
                      Detail: {svc.detail || "—"}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>
        )}
      </main>

      {confirmState && (
        <div className="adm-modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="adm-confirm-title">
          <div className="adm-modal">
            <h3 id="adm-confirm-title">{confirmState.title}</h3>
            <p>{confirmState.message}</p>
            <div className="adm-modal-actions">
              <button
                type="button"
                className="gw-btn-secondary"
                disabled={actionBusy}
                onClick={() => setConfirmState(null)}
              >
                Cancel
              </button>
              <button
                type="button"
                className={confirmState.danger ? "gw-btn-danger" : "gw-btn-primary"}
                disabled={actionBusy}
                onClick={confirmState.onConfirm}
              >
                {actionBusy ? "Processing..." : confirmState.confirmLabel}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
