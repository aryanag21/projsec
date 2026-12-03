import { useEffect, useState } from "react";
import { PageHeader } from "../components/PageHeader";
import { useAuth } from "../features/auth/AuthContext";
import { api } from "../services/api";
import type {
  AuditLogResponse,
  EnvironmentResponse,
  PrerequisiteStatusResponse,
  ScopeRuleResponse,
  ScopeTargetType,
  UserResponse,
  UserRole,
} from "../types/api";

interface Props {
  token: string;
  envId: string;
  environments: EnvironmentResponse[];
  onEnvironmentsChanged: (selectId?: string) => Promise<void>;
}

export function SettingsPage({
  token,
  envId,
  environments,
  onEnvironmentsChanged,
}: Props) {
  const { user } = useAuth();
  const isAdmin = user?.role === "admin";

  const [prereq, setPrereq] = useState<PrerequisiteStatusResponse | null>(null);
  const [scopes, setScopes] = useState<ScopeRuleResponse[]>([]);
  const [users, setUsers] = useState<UserResponse[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogResponse[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);

  const [envName, setEnvName] = useState("");
  const [envPlatform, setEnvPlatform] = useState<"windows" | "linux" | "mixed">("windows");

  const [ruleType, setRuleType] = useState<ScopeTargetType>("cidr");
  const [ruleValue, setRuleValue] = useState("");
  const [allowActive, setAllowActive] = useState(true);
  const [allowIntrusive, setAllowIntrusive] = useState(false);

  const [intelFile, setIntelFile] = useState<File | null>(null);

  const [newUser, setNewUser] = useState("");
  const [newPass, setNewPass] = useState("");
  const [newRole, setNewRole] = useState<UserRole>("standard");

  async function refresh() {
    try {
      const pRes = await api.platformOps.prerequisites(token);
      setPrereq(pRes);
      if (envId) {
        const sRes = await api.environments.listScopes(token, envId);
        setScopes(sRes);
      } else {
        setScopes([]);
      }
      if (isAdmin) {
        const [uRes, aRes] = await Promise.all([
          api.auth.listUsers(token),
          api.auth.auditLogs(token, 50),
        ]);
        setUsers(uRes);
        setAuditLogs(aRes);
      }
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load settings");
    }
  }

  useEffect(() => {
    void refresh();
  }, [token, envId, isAdmin]);

  async function handleCreateEnv(e: React.FormEvent) {
    e.preventDefault();
    try {
      const created = await api.environments.create(token, {
        name: envName.trim(),
        os_platform: envPlatform,
      });
      setEnvName("");
      setStatusMsg(`Created environment '${created.name}'.`);
      await onEnvironmentsChanged(created.id);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Environment creation failed");
    }
  }

  async function handleDeleteEnv(target: EnvironmentResponse) {
    try {
      await api.environments.delete(token, target.id);
      setStatusMsg(`Deleted environment '${target.name}'.`);
      await onEnvironmentsChanged(target.id === envId ? undefined : envId);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to delete environment");
    }
  }

  async function handleToggleUserActive(target: UserResponse) {
    try {
      const updated = await api.auth.updateUser(token, target.id, {
        is_active: !target.is_active,
      });
      setStatusMsg(
        `User '${updated.username}' is now ${updated.is_active ? "Active" : "Disabled"}.`,
      );
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update user status");
    }
  }

  async function handleToggleUserRole(target: UserResponse) {
    const nextRole: UserRole = target.role === "admin" ? "standard" : "admin";
    try {
      const updated = await api.auth.updateUser(token, target.id, { role: nextRole });
      setStatusMsg(`Updated role for '${updated.username}' to '${updated.role}'.`);
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update user role");
    }
  }

  async function handleAddScope(e: React.FormEvent) {
    e.preventDefault();
    if (!envId) return;
    try {
      await api.environments.addScope(token, envId, {
        target_type: ruleType,
        target_value: ruleValue.trim(),
        allow_active: allowActive,
        allow_intrusive: allowIntrusive,
      });
      setRuleValue("");
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to add scope rule");
    }
  }

  async function handleImportIntel(e: React.FormEvent) {
    e.preventDefault();
    if (!intelFile) return;
    try {
      const res = await api.platformOps.importIntelBundle(token, intelFile);
      setStatusMsg(
        `Imported ${res.files_imported.length} intel files (manifest verified: ${res.manifest_verified}).`,
      );
      setIntelFile(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Intel bundle import failed");
    }
  }

  async function handleCreateUser(e: React.FormEvent) {
    e.preventDefault();
    try {
      await api.auth.createUser(token, newUser.trim(), newPass, newRole);
      setNewUser("");
      setNewPass("");
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "User creation failed");
    }
  }

  return (
    <div>
      <PageHeader
        title="Settings, Scope Governance & Prerequisite Wizard"
        subtitle="Manage assessment environments, authorised scope allowlists, offline intelligence bundles, prerequisites, RBAC users, and audit logs."
      />
      {error && <div className="alert alert-error">{error}</div>}
      {statusMsg && <div className="alert alert-info">{statusMsg}</div>}

      {prereq && (
        <div className="card">
          <h2>Prerequisite Wizard &amp; Distribution Posture</h2>
          <p className="page-subtitle">
            OS: <strong>{prereq.os_family}</strong> · Packaging Profile:{" "}
            <span className="mono">{prereq.packaging_profile}</span> · SAST Profile:{" "}
            <span className="mono">{prereq.sast_profile}</span> · Linux Worker:{" "}
            <span className="mono">
              {prereq.linux_worker_configured
                ? (prereq.linux_worker_url ?? "Configured")
                : "Not configured (optional)"}
            </span>
          </p>
          <p className="page-subtitle mono" style={{ marginBottom: 12 }}>
            Capture: {JSON.stringify(prereq.capture_prerequisites)}
          </p>
          <table>
            <thead>
              <tr>
                <th>Tool</th>
                <th>Available</th>
                <th>Mode</th>
                <th>Version</th>
                <th>Details</th>
                <th>Licence Note</th>
              </tr>
            </thead>
            <tbody>
              {prereq.tools.map((t) => (
                <tr key={t.tool_name}>
                  <td className="mono">
                    <strong>{t.tool_name}</strong>
                  </td>
                  <td>
                    <span
                      className={`badge ${
                        t.available ? "status-verified" : "sev-informational"
                      }`}
                    >
                      {t.available ? "Ready" : "Unavailable"}
                    </span>
                  </td>
                  <td className="mono">{t.execution_mode}</td>
                  <td className="mono">{t.version ?? "—"}</td>
                  <td>{t.details}</td>
                  <td>{t.licence_note}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <div className="grid-2">
        {isAdmin && (
          <div className="card">
            <h3>Environments ({environments.length})</h3>
            <form className="form-row" onSubmit={(e) => void handleCreateEnv(e)}>
              <div className="field" style={{ flex: 1 }}>
                <label htmlFor="env-name">Environment Name</label>
                <input
                  id="env-name"
                  required
                  value={envName}
                  onChange={(e) => setEnvName(e.target.value)}
                  placeholder="Corp Staging / IoT Lab"
                />
              </div>
              <div className="field">
                <label htmlFor="env-os">OS Platform</label>
                <select
                  id="env-os"
                  value={envPlatform}
                  onChange={(e) =>
                    setEnvPlatform(e.target.value as "windows" | "linux" | "mixed")
                  }
                >
                  <option value="windows">windows</option>
                  <option value="linux">linux</option>
                  <option value="mixed">mixed</option>
                </select>
              </div>
              <button type="submit" className="btn primary">
                Create Environment
              </button>
            </form>
            {environments.length > 0 && (
              <table>
                <thead>
                  <tr>
                    <th>Name</th>
                    <th>Platform</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {environments.map((envItem) => (
                    <tr key={envItem.id}>
                      <td>
                        <strong>{envItem.name}</strong>
                      </td>
                      <td className="mono">{envItem.os_platform}</td>
                      <td>
                        <button
                          type="button"
                          className="btn danger"
                          onClick={() => void handleDeleteEnv(envItem)}
                        >
                          Delete
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        )}

        {isAdmin && (
          <div className="card">
            <h3>Offline Intelligence Bundle (.tar.gz)</h3>
            <form className="form-row" onSubmit={(e) => void handleImportIntel(e)}>
              <div className="field" style={{ flex: 1 }}>
                <label htmlFor="intel-bundle">Bundle File (verified via manifest.sha256)</label>
                <input
                  id="intel-bundle"
                  type="file"
                  accept=".tar.gz,.tgz"
                  onChange={(e) => setIntelFile(e.target.files?.[0] ?? null)}
                />
              </div>
              <button type="submit" className="btn primary" disabled={!intelFile}>
                Import Offline Intel
              </button>
            </form>
          </div>
        )}
      </div>

      {envId && (
        <div className="card">
          <h2>Authorised Target Scope Rules ({scopes.length})</h2>
          {isAdmin && (
            <form className="form-row" onSubmit={(e) => void handleAddScope(e)}>
              <div className="field">
                <label htmlFor="sc-type">Target Type</label>
                <select
                  id="sc-type"
                  value={ruleType}
                  onChange={(e) => setRuleType(e.target.value as ScopeTargetType)}
                >
                  <option value="cidr">cidr</option>
                  <option value="ip">ip</option>
                  <option value="hostname">hostname</option>
                  <option value="url">url</option>
                  <option value="repo_path">repo_path</option>
                  <option value="container_ref">container_ref</option>
                  <option value="firmware_hash">firmware_hash</option>
                  <option value="nic_interface">nic_interface</option>
                </select>
              </div>
              <div className="field" style={{ flex: 1 }}>
                <label htmlFor="sc-val">Target Value</label>
                <input
                  id="sc-val"
                  required
                  value={ruleValue}
                  onChange={(e) => setRuleValue(e.target.value)}
                  placeholder="192.168.50.0/24 or C:\repos\app"
                />
              </div>
              <label className="sw" style={{ marginBottom: 8 }}>
                <input
                  type="checkbox"
                  checked={allowActive}
                  onChange={(e) => setAllowActive(e.target.checked)}
                />
                <i />
                <span>Allow Active</span>
              </label>
              <label className="sw" style={{ marginBottom: 8 }}>
                <input
                  type="checkbox"
                  checked={allowIntrusive}
                  onChange={(e) => setAllowIntrusive(e.target.checked)}
                />
                <i />
                <span>Allow Intrusive</span>
              </label>
              <button type="submit" className="btn primary">
                Add Scope Rule
              </button>
            </form>
          )}
          <table>
            <thead>
              <tr>
                <th>Type</th>
                <th>Target Value</th>
                <th>Active</th>
                <th>Intrusive</th>
                {isAdmin && <th>Action</th>}
              </tr>
            </thead>
            <tbody>
              {scopes.map((r) => (
                <tr key={r.id}>
                  <td className="mono">{r.target_type}</td>
                  <td className="mono">{r.target_value}</td>
                  <td>{r.allow_active ? "Yes" : "No"}</td>
                  <td>{r.allow_intrusive ? "Yes" : "No"}</td>
                  {isAdmin && (
                    <td>
                      <button
                        type="button"
                        className="btn danger"
                        onClick={() =>
                          void api.environments
                            .deleteScope(token, envId, r.id)
                            .then(() => refresh())
                        }
                      >
                        Delete
                      </button>
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {isAdmin && (
        <div className="grid-2">
          <div className="card">
            <h3>Local RBAC Users ({users.length})</h3>
            <form className="form-row" onSubmit={(e) => void handleCreateUser(e)}>
              <div className="field">
                <label htmlFor="usr-name">Username</label>
                <input
                  id="usr-name"
                  required
                  minLength={3}
                  value={newUser}
                  onChange={(e) => setNewUser(e.target.value)}
                />
              </div>
              <div className="field">
                <label htmlFor="usr-pass">Password (12+ chars)</label>
                <input
                  id="usr-pass"
                  type="password"
                  required
                  minLength={12}
                  value={newPass}
                  onChange={(e) => setNewPass(e.target.value)}
                />
              </div>
              <div className="field">
                <label htmlFor="usr-role">Role</label>
                <select
                  id="usr-role"
                  value={newRole}
                  onChange={(e) => setNewRole(e.target.value as UserRole)}
                >
                  <option value="standard">standard</option>
                  <option value="admin">admin</option>
                </select>
              </div>
              <button type="submit" className="btn primary">
                Create User
              </button>
            </form>
            <table>
              <thead>
                <tr>
                  <th>Username</th>
                  <th>Role</th>
                  <th>Status</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {users.map((u) => (
                  <tr key={u.id}>
                    <td>{u.username}</td>
                    <td className="mono">{u.role}</td>
                    <td>{u.is_active ? "Active" : "Disabled"}</td>
                    <td>
                      <div className="btn-row">
                        <button
                          type="button"
                          className="btn"
                          onClick={() => void handleToggleUserRole(u)}
                        >
                          Switch Role
                        </button>
                        <button
                          type="button"
                          className="btn"
                          onClick={() => void handleToggleUserActive(u)}
                        >
                          {u.is_active ? "Disable" : "Enable"}
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="card">
            <h3>Immutable Audit Log (Latest {auditLogs.length})</h3>
            <table>
              <thead>
                <tr>
                  <th>Actor</th>
                  <th>Action</th>
                  <th>Outcome</th>
                  <th>Time</th>
                </tr>
              </thead>
              <tbody>
                {auditLogs.slice(0, 12).map((log) => (
                  <tr key={log.id}>
                    <td>{log.username}</td>
                    <td className="mono">{log.action}</td>
                    <td>{log.outcome}</td>
                    <td className="mono">{log.created_at}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
