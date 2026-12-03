import { useEffect, useState } from "react";
import { PageHeader } from "../components/PageHeader";
import { api } from "../services/api";
import type { ReportResponse } from "../types/api";

interface Props {
  token: string;
  envId: string;
}

export function ReportsPage({ token, envId }: Props) {
  const [reports, setReports] = useState<ReportResponse[]>([]);
  const [format, setFormat] = useState<"pdf" | "json">("pdf");
  const [titleNote, setTitleNote] = useState("");
  const [includeResolved, setIncludeResolved] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function refresh() {
    if (!envId) return;
    try {
      const list = await api.reports.list(token, envId);
      setReports(list);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load reports");
    }
  }

  useEffect(() => {
    void refresh();
  }, [token, envId]);

  async function handleGenerate(e: React.FormEvent) {
    e.preventDefault();
    if (!envId) return;
    setBusy(true);
    setError(null);
    try {
      await api.reports.create(token, envId, {
        report_format: format,
        include_resolved: includeResolved,
        title_note: titleNote.trim(),
      });
      setTitleNote("");
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Report generation failed");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div>
      <PageHeader
        title="Security Assessment Reports"
        subtitle="Generate local executive and technical PDF or JSON reports with honest coverage limitations and SHA-256 verification."
      />
      {error && <div className="alert alert-error">{error}</div>}

      <div className="card">
        <h3>Compile Assessment Report</h3>
        <form className="form-row" onSubmit={(e) => void handleGenerate(e)}>
          <div className="field">
            <label htmlFor="rep-fmt">Format</label>
            <select
              id="rep-fmt"
              value={format}
              onChange={(e) => setFormat(e.target.value as "pdf" | "json")}
            >
              <option value="pdf">PDF (ReportLab Local)</option>
              <option value="json">Structured JSON</option>
            </select>
          </div>
          <div className="field" style={{ flex: 1 }}>
            <label htmlFor="rep-note">Report Title Note (optional)</label>
            <input
              id="rep-note"
              value={titleNote}
              onChange={(e) => setTitleNote(e.target.value)}
              placeholder="e.g. Q4 Pre-Release Security Audit"
            />
          </div>
          <label className="sw" style={{ marginBottom: 8 }}>
            <input
              type="checkbox"
              checked={includeResolved}
              onChange={(e) => setIncludeResolved(e.target.checked)}
            />
            <i />
            <span>Include Resolved Findings</span>
          </label>
          <button type="submit" className="btn primary" disabled={busy || !envId}>
            {busy ? "Generating..." : "Generate Report"}
          </button>
        </form>
      </div>

      <div className="card">
        <h2>Generated Reports ({reports.length})</h2>
        {reports.length === 0 ? (
          <p className="page-subtitle">No reports compiled for this environment yet.</p>
        ) : (
          <table>
            <thead>
              <tr>
                <th>Filename</th>
                <th>Format</th>
                <th>Size</th>
                <th>SHA-256</th>
                <th>Created At</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {reports.map((r) => (
                <tr key={r.id}>
                  <td className="mono">{r.filename}</td>
                  <td>{r.report_format.toUpperCase()}</td>
                  <td>{(r.size_bytes / 1024).toFixed(1)} KiB</td>
                  <td className="mono">{r.sha256.slice(0, 16)}...</td>
                  <td>{r.created_at}</td>
                  <td>
                    <button
                      type="button"
                      className="btn"
                      onClick={() => void api.reports.downloadBlob(token, r.id, r.filename)}
                    >
                      Download
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}
