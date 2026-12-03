import { useCallback, useEffect, useMemo, useState } from "react";
import { DomainFindingsPanel } from "../components/DomainFindingsPanel";
import type { PageKey } from "../components/Layout";
import { PageHeader } from "../components/PageHeader";
import { useAuth } from "../features/auth/AuthContext";
import { api } from "../services/api";
import type {
  ProjectAuditResponse,
  Severity,
  ToolHealthStatus,
  UnifiedFindingResponse,
} from "../types/api";

interface ProjectAuditPageProps {
  token: string;
  envId: string;
  initialDirectory?: string;
  onConsumeInitialDirectory?: () => void;
  onAuditCompleted: (envId: string) => Promise<void>;
  onNavigate: (page: PageKey) => void;
}

const SEV_RANK: Record<Severity, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  informational: 1,
};

function normaliseRelPath(raw: string | null | undefined): string {
  if (!raw) return "";
  return raw.replaceAll("\\", "/").replace(/^\.\//, "").toLowerCase();
}

export function ProjectAuditPage({
  token,
  envId,
  initialDirectory,
  onConsumeInitialDirectory,
  onAuditCompleted,
  onNavigate,
}: ProjectAuditPageProps) {
  const { user } = useAuth();
  const isAdmin = user?.role === "admin";

  const [directoryPath, setDirectoryPath] = useState(initialDirectory ?? "");
  const [authoriseScope, setAuthoriseScope] = useState(true);
  const [includeTests, setIncludeTests] = useState(true);
  const [busy, setBusy] = useState(false);
  const [exportBusy, setExportBusy] = useState(false);
  const [scanPulseIdx, setScanPulseIdx] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [statusNote, setStatusNote] = useState<string | null>(null);
  const [result, setResult] = useState<ProjectAuditResponse | null>(null);
  const [severityFilter, setSeverityFilter] = useState<Severity | "">("");
  const [fileFilter, setFileFilter] = useState<string>("");

  const executeAudit = useCallback(
    async (targetDir: string) => {
      const cleaned = targetDir.trim();
      if (!cleaned) {
        setError("Enter a local project directory path to audit.");
        return;
      }
      setBusy(true);
      setError(null);
      setStatusNote(null);
      setSeverityFilter("");
      setFileFilter("");
      try {
        const res = await api.scans.auditDirectory(token, {
          directory_path: cleaned,
          environment_id: envId || undefined,
          authorise_scope: isAdmin ? authoriseScope : false,
          include_tests: includeTests,
        });
        setResult(res);
        await onAuditCompleted(res.environment_id);
      } catch (err) {
        setError(err instanceof Error ? err.message : "Project audit failed");
      } finally {
        setBusy(false);
      }
    },
    [token, envId, isAdmin, authoriseScope, includeTests, onAuditCompleted],
  );

  useEffect(() => {
    if (initialDirectory && initialDirectory.trim()) {
      setDirectoryPath(initialDirectory);
      onConsumeInitialDirectory?.();
      void executeAudit(initialDirectory);
    }
  }, [initialDirectory, onConsumeInitialDirectory, executeAudit]);

  useEffect(() => {
    if (!busy) return;
    const prefersReduced =
      typeof window !== "undefined" &&
      typeof window.matchMedia === "function" &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (prefersReduced) return;
    const timer = window.setInterval(() => {
      setScanPulseIdx((prev) => (prev + 1) % 72);
    }, 35);
    return () => window.clearInterval(timer);
  }, [busy]);

  async function handleExportPdf() {
    const targetEnvId = result?.environment_id || envId;
    if (!targetEnvId) return;
    setExportBusy(true);
    setError(null);
    setStatusNote(null);
    try {
      const rep = await api.reports.create(token, targetEnvId, {
        report_format: "pdf",
        include_resolved: true,
        title_note: result
          ? `Project Audit: ${result.profile.project_name}`
          : "Security Assessment Report",
      });
      await api.reports.downloadBlob(token, rep.id, rep.filename);
      setStatusNote(`Exported ${rep.filename}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to export PDF report");
    } finally {
      setExportBusy(false);
    }
  }

  function handleFindingUpdated(updated: UnifiedFindingResponse) {
    setResult((prev) =>
      prev
        ? {
            ...prev,
            alerts: prev.alerts.map((a) => (a.id === updated.id ? updated : a)),
          }
        : prev,
    );
  }

  const fileAlertMap = useMemo(() => {
    const map = new Map<string, { highest: Severity; count: number }>();
    if (!result) return map;
    for (const alert of result.alerts) {
      const norm = normaliseRelPath(alert.location.file_path);
      if (!norm) continue;
      const cur = map.get(norm);
      if (!cur) {
        map.set(norm, { highest: alert.severity, count: 1 });
      } else {
        const nextHighest =
          SEV_RANK[alert.severity] > SEV_RANK[cur.highest] ? alert.severity : cur.highest;
        map.set(norm, { highest: nextHighest, count: cur.count + 1 });
      }
    }
    return map;
  }, [result]);

  const auditedSquares = useMemo(() => {
    if (!result) return [];
    if (result.profile.audited_files.length > 0) {
      return result.profile.audited_files;
    }
    return Array.from({ length: result.profile.files_scanned }, (_, i) => `file-${i + 1}`);
  }, [result]);

  const filteredAlerts = useMemo(() => {
    if (!result) return [];
    return result.alerts.filter((alert) => {
      if (severityFilter && alert.severity !== severityFilter) return false;
      if (fileFilter && normaliseRelPath(alert.location.file_path) !== normaliseRelPath(fileFilter)) {
        return false;
      }
      return true;
    });
  }, [result, severityFilter, fileFilter]);

  const toolStatusMap = useMemo(() => {
    const map = new Map<string, ToolHealthStatus>();
    if (result?.tool_statuses) {
      for (const ts of result.tool_statuses) {
        map.set(ts.tool_name, ts);
      }
    }
    return map;
  }, [result]);

  const engineCards = useMemo(() => {
    const ranSet = new Set(result?.scanners_used ?? []);
    const externalList = [
      { key: "gitleaks", label: "Gitleaks" },
      { key: "semgrep", label: "Semgrep" },
      { key: "trivy", label: "Trivy" },
      { key: "checkov", label: "Checkov" },
    ];
    return [
      {
        key: "builtin_project_audit",
        label: "Built-in checks",
        ran: ranSet.has("builtin_project_audit"),
        note: ranSet.has("builtin_project_audit") ? "Ran" : "Ready",
      },
      ...externalList.map((t) => {
        const ran = ranSet.has(t.key);
        const health = toolStatusMap.get(t.key);
        const note = ran
          ? "Ran"
          : health?.available
            ? "Available (skipped)"
            : "Not found";
        return { key: t.key, label: t.label, ran, note };
      }),
    ];
  }, [result, toolStatusMap]);

  const totalAlerts = result?.alert_counts.total ?? 0;

  return (
    <div>
      <PageHeader
        title="Audit a project"
        subtitle="Point it at a local folder. It reads the tech stack, pulls out dependencies, runs every test that applies, and lists what it finds."
        actions={
          <>
            <button
              type="button"
              className="btn"
              onClick={() => onNavigate("dependencies")}
            >
              View dependencies
            </button>
            <button
              type="button"
              className="btn"
              disabled={exportBusy || (!result && !envId)}
              onClick={() => void handleExportPdf()}
            >
              {exportBusy ? "Exporting PDF..." : "Export PDF report"}
            </button>
          </>
        }
      />

      {error && (
        <div className="alert alert-error" role="alert">
          {error}
        </div>
      )}
      {statusNote && <div className="alert alert-info">{statusNote}</div>}

      <section className="cmd" aria-label="Scan target">
        <form
          onSubmit={(e) => {
            e.preventDefault();
            void executeAudit(directoryPath);
          }}
        >
          <div className="bar">
            <div className="field">
              <label htmlFor="path">Folder</label>
              <input
                id="path"
                spellCheck={false}
                required
                value={directoryPath}
                onChange={(e) => setDirectoryPath(e.target.value)}
                placeholder="e.g. C:\Users\you\projects\my-service or /opt/myapp"
              />
            </div>
            <button
              id="run"
              type="submit"
              className="btn primary"
              disabled={busy || !directoryPath.trim()}
            >
              {busy ? "Scanning…" : result ? "Scan again" : "Scan folder"}
            </button>
          </div>
          <div className="opts">
            {isAdmin && (
              <label className="sw">
                <input
                  type="checkbox"
                  checked={authoriseScope}
                  onChange={(e) => setAuthoriseScope(e.target.checked)}
                />
                <i />
                Add this path to scope
              </label>
            )}
            <label className="sw">
              <input
                type="checkbox"
                checked={includeTests}
                onChange={(e) => setIncludeTests(e.target.checked)}
              />
              <i />
              Include test files
            </label>
          </div>
        </form>
        <p className="hint">
          Checks project structure, manifests, code, secrets, Docker and infrastructure files.
          Also runs any scanners you have installed: Gitleaks, Semgrep, Trivy and Checkov.
        </p>
      </section>

      {(busy || result) && (
        <div className="result" aria-live="polite">
          <section className="verdict">
            <h2 id="headline">
              {busy ? (
                <>Scanning…</>
              ) : totalAlerts === 0 ? (
                <>
                  <span className="st">No alerts</span> in {result?.profile.files_scanned} files
                </>
              ) : (
                <>
                  <span className="st-alert">
                    {totalAlerts} alert{totalAlerts === 1 ? "" : "s"}
                  </span>{" "}
                  in {result?.profile.files_scanned} files
                </>
              )}
            </h2>
            <p id="sub">
              {busy
                ? "Reading project manifests, source code, secrets, and config files."
                : "Every file was read. Each square below is one file — click any highlighted square or severity dot to filter alerts."}
            </p>

            <div className="grid" aria-label="Scanned files map">
              {busy
                ? Array.from({ length: 72 }, (_, idx) => (
                    <button
                      key={idx}
                      type="button"
                      className={`cell ${idx === scanPulseIdx ? "on" : idx < scanPulseIdx ? "ok" : ""}`}
                      aria-hidden="true"
                      tabIndex={-1}
                    />
                  ))
                : auditedSquares.map((relPath) => {
                    const info = fileAlertMap.get(normaliseRelPath(relPath));
                    const isSelected =
                      Boolean(fileFilter) &&
                      normaliseRelPath(fileFilter) === normaliseRelPath(relPath);
                    const cellClass = info
                      ? `cell sev-dot-${info.highest} ${isSelected ? "selected" : ""}`
                      : `cell ok ${isSelected ? "selected" : ""}`;
                    const label = info
                      ? `${relPath} — ${info.count} alert(s) (${info.highest})`
                      : `${relPath} — clean`;
                    return (
                      <button
                        key={relPath}
                        type="button"
                        className={cellClass}
                        title={label}
                        aria-label={label}
                        onClick={() =>
                          setFileFilter((prev) =>
                            normaliseRelPath(prev) === normaliseRelPath(relPath) ? "" : relPath,
                          )
                        }
                      />
                    );
                  })}
            </div>

            <div className="legend">
              {(
                [
                  ["critical", "Critical", "var(--crit)"],
                  ["high", "High", "var(--high)"],
                  ["medium", "Medium", "var(--med)"],
                  ["low", "Low", "var(--low)"],
                ] as const
              ).map(([sevKey, label, colorVar]) => {
                const count = result?.alert_counts[sevKey] ?? 0;
                const active = severityFilter === sevKey;
                return (
                  <button
                    key={sevKey}
                    type="button"
                    className={active ? "active" : undefined}
                    onClick={() =>
                      setSeverityFilter((prev) => (prev === sevKey ? "" : sevKey))
                    }
                  >
                    <i className="dot" style={{ background: colorVar }} />
                    {label} <b>{count}</b>
                  </button>
                );
              })}
              {(severityFilter || fileFilter) && (
                <button
                  type="button"
                  onClick={() => {
                    setSeverityFilter("");
                    setFileFilter("");
                  }}
                >
                  Clear filter
                </button>
              )}
            </div>
          </section>

          <dl className="facts">
            <div>
              <dt>Files inspected</dt>
              <dd>{result ? result.profile.files_scanned : "—"}</dd>
            </div>
            <div>
              <dt>Skipped</dt>
              <dd>
                {result ? result.profile.skipped_files : "—"}
                <small>ignored or oversized</small>
              </dd>
            </div>
            <div>
              <dt>Dependencies parsed</dt>
              <dd>{result ? result.profile.dependencies_discovered : "—"}</dd>
            </div>
            <div>
              <dt>Engines run</dt>
              <dd>
                {result ? result.scanners_used.length : "—"}
                <small>of 5</small>
              </dd>
            </div>
          </dl>

          {result && (
            <section className="engines">
              <h3>
                {result.scanners_used.length === 1
                  ? "Only the built-in checks ran"
                  : `${result.scanners_used.length} of 5 assessment engines ran`}
              </h3>
              <p>
                {result.scanners_used.length < 5 ? (
                  <>
                    Install the missing scanners to widen coverage.{" "}
                    <a
                      href="#settings"
                      onClick={(e) => {
                        e.preventDefault();
                        onNavigate("settings");
                      }}
                    >
                      Settings &amp; prerequisites
                    </a>{" "}
                    shows what is missing.
                  </>
                ) : (
                  "Built-in checks and all registered repository scanners executed cleanly."
                )}
              </p>
              <div className="eng">
                {engineCards.map((eng) => (
                  <div key={eng.key} className={eng.ran ? "ran" : "off"}>
                    <b>{eng.label}</b>
                    <span>{eng.note}</span>
                  </div>
                ))}
              </div>
            </section>
          )}
        </div>
      )}

      {result && (
        <>
          <section className="panel">
            <h2>Project Understanding: {result.profile.project_name}</h2>
            <p>{result.profile.summary_text}</p>
            <div className="grid-2">
              <div>
                <strong>Detected Languages</strong>
                {Object.keys(result.profile.languages).length === 0 ? (
                  <p className="page-subtitle">None detected</p>
                ) : (
                  <div className="pill-list">
                    {Object.entries(result.profile.languages).map(([lang, count]) => (
                      <span key={lang} className="badge">
                        {lang}: {count}
                      </span>
                    ))}
                  </div>
                )}
              </div>
              <div>
                <strong>Stack &amp; Frameworks</strong>
                {result.profile.frameworks.length === 0 ? (
                  <p className="page-subtitle">General project</p>
                ) : (
                  <div className="pill-list">
                    {result.profile.frameworks.map((fw) => (
                      <span key={fw} className="badge">
                        {fw}
                      </span>
                    ))}
                  </div>
                )}
              </div>
            </div>
            {result.profile.manifests.length > 0 && (
              <p className="page-subtitle mono" style={{ marginTop: 12 }}>
                Manifests: {result.profile.manifests.join(", ")}
              </p>
            )}
          </section>

          <DomainFindingsPanel
            token={token}
            findings={filteredAlerts}
            emptyMessage={
              fileFilter || severityFilter
                ? "No alerts matched the active file/severity filter."
                : "No security alerts were flagged inside this project directory."
            }
            onFindingUpdated={handleFindingUpdated}
          />
        </>
      )}
    </div>
  );
}
