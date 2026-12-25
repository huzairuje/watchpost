import { StatusBadge } from "../components/StatusBadge";
import { StateView } from "../components/StateView";
import type { NavPage } from "../components/Sidebar";
import type { Incident, IntegrityFinding, SecurityCheck } from "../types/watchpost";

interface OverviewPageProps {
  checks: SecurityCheck[];
  integrity: IntegrityFinding[];
  incidents: Incident[];
  loading: boolean;
  error: string | null;
  onScanAll: () => void;
  onNavigate: (page: NavPage) => void;
}

export function OverviewPage({
  checks,
  integrity,
  incidents,
  loading,
  error,
  onScanAll,
  onNavigate,
}: OverviewPageProps) {
  const failingChecks = checks.filter((c) => c.status === "fail" || c.status === "warn");
  const driftFiles = integrity.filter((f) => f.status !== "clean");
  const openIncidents = incidents.filter((i) => !i.resolved);

  return (
    <section aria-labelledby="overview-heading">
      <div className="page-header">
        <div>
          <h1 id="overview-heading" className="page-title">
            Host Overview
          </h1>
          <p className="page-desc">
            Items requiring review on this machine, based on your latest local scan.
          </p>
        </div>
        <button
          type="button"
          className="btn btn-primary"
          disabled={loading}
          onClick={onScanAll}
        >
          {loading ? "Scanning host..." : "Run Host Scan"}
        </button>
      </div>

      {error && (
        <StateView
          kind="error"
          title="Host scan failed"
          description={error}
          actionLabel="Retry scan"
          onAction={onScanAll}
        />
      )}

      {!error && loading && checks.length === 0 && (
        <StateView
          kind="loading"
          title="Scanning host posture"
          description="Checking system settings, file baselines, and listening ports locally."
        />
      )}

      {!error && !loading && failingChecks.length === 0 && driftFiles.length === 0 && openIncidents.length === 0 && (
        <StateView
          kind="empty"
          title="No active findings"
          description="All scanned checks, file baselines, and incidents are currently clear."
          actionLabel="Inspect Security Checks"
          onAction={() => onNavigate("checks")}
        />
      )}

      {!error && (failingChecks.length > 0 || driftFiles.length > 0) && (
        <div className="panel">
          <table className="data-table">
            <thead>
              <tr>
                <th>Finding</th>
                <th>Area</th>
                <th>Status</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {failingChecks.map((check) => (
                <tr key={check.id}>
                  <td>
                    <div style={{ fontWeight: 600 }}>{check.title}</div>
                    <div style={{ color: "var(--text-secondary)", marginTop: 2 }}>
                      {check.summary}
                    </div>
                  </td>
                  <td style={{ textTransform: "capitalize" }}>{check.category}</td>
                  <td>
                    <StatusBadge
                      variant={check.status === "fail" ? "fail" : "warn"}
                      label={check.status === "fail" ? "Fail" : "Warning"}
                    />
                  </td>
                  <td>
                    <button
                      type="button"
                      className="btn"
                      onClick={() => onNavigate("checks")}
                    >
                      Review
                    </button>
                  </td>
                </tr>
              ))}
              {driftFiles.map((file) => (
                <tr key={file.path}>
                  <td>
                    <div className="mono">{file.path}</div>
                    <div style={{ color: "var(--text-secondary)", marginTop: 2 }}>
                      Baseline hash mismatch or missing file.
                    </div>
                  </td>
                  <td>File Integrity</td>
                  <td>
                    <StatusBadge variant="fail" label={file.status} />
                  </td>
                  <td>
                    <button
                      type="button"
                      className="btn"
                      onClick={() => onNavigate("integrity")}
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
  );
}
