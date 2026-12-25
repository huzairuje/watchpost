import { StatusBadge } from "../components/StatusBadge";
import { StateView } from "../components/StateView";
import type { IntegrityFinding } from "../types/watchpost";

interface IntegrityPageProps {
  findings: IntegrityFinding[];
  loading: boolean;
  error: string | null;
  onVerify: () => void;
  onRebuildBaseline: () => void;
}

export function IntegrityPage({
  findings,
  loading,
  error,
  onVerify,
  onRebuildBaseline,
}: IntegrityPageProps) {
  return (
    <section aria-labelledby="integrity-heading">
      <div className="page-header">
        <div>
          <h1 id="integrity-heading" className="page-title">
            File Integrity
          </h1>
          <p className="page-desc">
            SHA-256 baseline verification for critical system and SSH files.
          </p>
        </div>
        <div style={{ display: "flex", gap: 10 }}>
          <button type="button" className="btn" disabled={loading} onClick={onRebuildBaseline}>
            Rebuild Baseline
          </button>
          <button type="button" className="btn btn-primary" disabled={loading} onClick={onVerify}>
            {loading ? "Verifying..." : "Verify Files"}
          </button>
        </div>
      </div>

      {error && (
        <StateView
          kind="error"
          title="Integrity check failed"
          description={error}
          actionLabel="Retry"
          onAction={onVerify}
        />
      )}

      {!error && loading && findings.length === 0 && (
        <StateView
          kind="loading"
          title="Hashing watched files"
          description="Comparing live SHA-256 digests against your local SQLite baseline."
        />
      )}

      {!error && !loading && findings.length === 0 && (
        <StateView
          kind="empty"
          title="No baseline recorded yet"
          description="Initialize a SHA-256 baseline for watched configuration files."
          actionLabel="Create Baseline"
          onAction={onRebuildBaseline}
        />
      )}

      {!error && findings.length > 0 && (
        <div className="panel">
          <table className="data-table">
            <thead>
              <tr>
                <th>Path</th>
                <th>Status</th>
                <th>Size</th>
                <th>SHA-256</th>
              </tr>
            </thead>
            <tbody>
              {findings.map((item) => (
                <tr key={item.path}>
                  <td className="mono">{item.path}</td>
                  <td>
                    <StatusBadge
                      variant={item.status === "clean" ? "pass" : "fail"}
                      label={item.status}
                    />
                  </td>
                  <td>{item.size_bytes} B</td>
                  <td className="mono">
                    {item.actual_sha256 ? item.actual_sha256.slice(0, 16) + "..." : "N/A"}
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
