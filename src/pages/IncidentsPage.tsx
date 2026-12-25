import { StatusBadge } from "../components/StatusBadge";
import { StateView } from "../components/StateView";
import type { Incident, SecurityEvent } from "../types/watchpost";

interface IncidentsPageProps {
  incidents: Incident[];
  events: SecurityEvent[];
  loading: boolean;
  error: string | null;
  onToggleResolved: (id: string, resolved: boolean) => void;
  onRefresh: () => void;
}

export function IncidentsPage({
  incidents,
  events,
  loading,
  error,
  onToggleResolved,
  onRefresh,
}: IncidentsPageProps) {
  return (
    <section aria-labelledby="incidents-heading">
      <div className="page-header">
        <div>
          <h1 id="incidents-heading" className="page-title">
            Incidents &amp; Security Log
          </h1>
          <p className="page-desc">
            Correlated findings persisted in your local SQLite database.
          </p>
        </div>
        <button type="button" className="btn" disabled={loading} onClick={onRefresh}>
          Refresh Log
        </button>
      </div>

      {error && (
        <StateView
          kind="error"
          title="Could not load incidents"
          description={error}
          actionLabel="Retry"
          onAction={onRefresh}
        />
      )}

      {!error && incidents.length === 0 && (
        <StateView
          kind="empty"
          title="No recorded incidents"
          description="Run a host scan from Overview to populate local posture findings."
        />
      )}

      {!error && incidents.length > 0 && (
        <div className="panel" style={{ marginBottom: 24 }}>
          <table className="data-table">
            <thead>
              <tr>
                <th>Incident</th>
                <th>Severity</th>
                <th>Occurrences</th>
                <th>State</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {incidents.map((inc) => (
                <tr key={inc.id}>
                  <td>
                    <div style={{ fontWeight: 600 }}>{inc.title}</div>
                    <div className="mono" style={{ color: "var(--text-secondary)" }}>
                      {inc.key}
                    </div>
                  </td>
                  <td>
                    <StatusBadge
                      variant={
                        inc.severity === "critical"
                          ? "fail"
                          : inc.severity === "warn"
                          ? "warn"
                          : "info"
                      }
                      label={inc.severity}
                    />
                  </td>
                  <td>{inc.event_count}</td>
                  <td>
                    <StatusBadge
                      variant={inc.resolved ? "pass" : "warn"}
                      label={inc.resolved ? "Resolved" : "Open"}
                    />
                  </td>
                  <td>
                    <button
                      type="button"
                      className="btn"
                      onClick={() => onToggleResolved(inc.id, !inc.resolved)}
                    >
                      {inc.resolved ? "Reopen" : "Mark Resolved"}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {!error && events.length > 0 && (
        <div>
          <h2 style={{ fontSize: 16, marginBottom: 10 }}>Recent Events ({events.length})</h2>
          <div className="panel">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Category</th>
                  <th>Event</th>
                </tr>
              </thead>
              <tbody>
                {events.slice(0, 25).map((ev) => (
                  <tr key={ev.id}>
                    <td className="mono">
                      {new Date(ev.created_at * 1000).toLocaleString()}
                    </td>
                    <td>{ev.category}</td>
                    <td>
                      <div style={{ fontWeight: 600 }}>{ev.title}</div>
                      <div style={{ color: "var(--text-secondary)" }}>{ev.detail}</div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </section>
  );
}
