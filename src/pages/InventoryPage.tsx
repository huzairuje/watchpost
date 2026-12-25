import { StatusBadge } from "../components/StatusBadge";
import { StateView } from "../components/StateView";
import type { InventorySnapshot } from "../types/watchpost";

interface InventoryPageProps {
  snapshot: InventorySnapshot | null;
  loading: boolean;
  error: string | null;
  onRefresh: () => void;
}

export function InventoryPage({
  snapshot,
  loading,
  error,
  onRefresh,
}: InventoryPageProps) {
  return (
    <section aria-labelledby="inventory-heading">
      <div className="page-header">
        <div>
          <h1 id="inventory-heading" className="page-title">
            Inventory &amp; AI Tool Audit
          </h1>
          <p className="page-desc">
            Listening network ports, local AI MCP/hook configs (secrets redacted), and installed apps.
          </p>
        </div>
        <button type="button" className="btn" disabled={loading} onClick={onRefresh}>
          {loading ? "Scanning..." : "Refresh Inventory"}
        </button>
      </div>

      {error && (
        <StateView
          kind="error"
          title="Inventory scan failed"
          description={error}
          actionLabel="Retry"
          onAction={onRefresh}
        />
      )}

      {!error && loading && !snapshot && (
        <StateView
          kind="loading"
          title="Collecting host inventory"
          description="Checking listening sockets, AI tool configs, and installed desktop apps."
        />
      )}

      {!error && snapshot && (
        <div style={{ display: "grid", gap: 24 }}>
          <div>
            <h2 style={{ fontSize: 16, marginBottom: 10 }}>
              AI Tool Configurations ({snapshot.ai_findings.length})
            </h2>
            {snapshot.ai_findings.length === 0 ? (
              <StateView
                kind="empty"
                title="No AI tool configs found"
                description="Checked .claude, .cursor, .codex, .gemini, Windsurf, and VS Code MCP paths."
              />
            ) : (
              <div className="panel">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Tool</th>
                      <th>Server / Scope</th>
                      <th>Risk</th>
                      <th>Redacted Config Preview</th>
                    </tr>
                  </thead>
                  <tbody>
                    {snapshot.ai_findings.map((f, idx) => (
                      <tr key={`${f.config_path}-${f.server_name}-${idx}`}>
                        <td>
                          <div style={{ fontWeight: 600 }}>{f.tool}</div>
                          <div className="mono" style={{ color: "var(--text-secondary)" }}>
                            {f.config_path}
                          </div>
                        </td>
                        <td>{f.server_name}</td>
                        <td>
                          <StatusBadge
                            variant={
                              f.risk_level === "high"
                                ? "fail"
                                : f.risk_level === "medium"
                                ? "warn"
                                : "info"
                            }
                            label={f.risk_level}
                          />
                        </td>
                        <td>
                          <pre className="code-block" style={{ margin: 0, maxWidth: 420 }}>
                            {f.redacted_preview}
                          </pre>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          <div>
            <h2 style={{ fontSize: 16, marginBottom: 10 }}>
              Listening Ports ({snapshot.open_ports.length})
            </h2>
            {snapshot.open_ports.length === 0 ? (
              <StateView
                kind="empty"
                title="No listening ports reported"
                description="No listening TCP/UDP sockets were returned by the system probe."
              />
            ) : (
              <div className="panel">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Protocol</th>
                      <th>Address</th>
                      <th>Port</th>
                      <th>Process</th>
                    </tr>
                  </thead>
                  <tbody>
                    {snapshot.open_ports.map((p, idx) => (
                      <tr key={`${p.proto}-${p.address}-${p.port}-${idx}`}>
                        <td style={{ textTransform: "uppercase" }}>{p.proto}</td>
                        <td className="mono">{p.address}</td>
                        <td className="mono">{p.port}</td>
                        <td>
                          {p.process_name}
                          {p.pid ? ` (PID ${p.pid})` : ""}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          <div>
            <h2 style={{ fontSize: 16, marginBottom: 10 }}>
              Installed Applications ({snapshot.installed_apps_count} on {snapshot.os_name})
            </h2>
            <div className="panel" style={{ padding: 16 }}>
              {snapshot.installed_apps.length === 0 ? (
                <span style={{ color: "var(--text-secondary)" }}>
                  No desktop applications discovered.
                </span>
              ) : (
                <div className="mono" style={{ color: "var(--text-secondary)" }}>
                  {snapshot.installed_apps.slice(0, 40).join(", ")}
                  {snapshot.installed_apps.length > 40
                    ? ` (+${snapshot.installed_apps.length - 40} more)`
                    : ""}
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </section>
  );
}
