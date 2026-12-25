export type NavPage = "overview" | "incidents" | "checks" | "integrity" | "inventory";

interface SidebarProps {
  current: NavPage;
  onSelect: (page: NavPage) => void;
  attentionCount: number;
  openIncidents: number;
  integrityIssues: number;
}

export function Sidebar({
  current,
  onSelect,
  attentionCount,
  openIncidents,
  integrityIssues,
}: SidebarProps) {
  const topItems: { id: NavPage; label: string; count?: number }[] = [
    { id: "overview", label: "Overview", count: attentionCount },
    { id: "incidents", label: "Incidents", count: openIncidents },
  ];

  const monitorItems: { id: NavPage; label: string; count?: number }[] = [
    { id: "checks", label: "Security Checks" },
    { id: "integrity", label: "File Integrity", count: integrityIssues },
    { id: "inventory", label: "Inventory & AI" },
  ];

  return (
    <aside className="sidebar">
      <div className="brand">
        <svg width="24" height="24" viewBox="0 0 24 24" fill="none" aria-hidden="true">
          <path
            d="M12 2L4 5.5V11.5C4 16.5 7.4 20.9 12 22C16.6 20.9 20 16.5 20 11.5V5.5L12 2Z"
            stroke="#60A5FA"
            strokeWidth="2"
          />
          <circle cx="12" cy="12" r="2.5" fill="#60A5FA" />
        </svg>
        <div>
          <div className="brand-title">Watchpost</div>
          <div className="brand-sub">Local Host Monitor</div>
        </div>
      </div>

      <nav aria-label="Primary navigation">
        <div className="nav-group-label">Posture</div>
        <div className="nav-list">
          {topItems.map((item) => (
            <button
              key={item.id}
              type="button"
              className="nav-btn"
              aria-current={current === item.id ? "page" : undefined}
              onClick={() => onSelect(item.id)}
            >
              <span>{item.label}</span>
              {typeof item.count === "number" && item.count > 0 && (
                <span className="nav-count">{item.count}</span>
              )}
            </button>
          ))}
        </div>

        <div className="nav-group-label" style={{ marginTop: 18 }}>
          Modules
        </div>
        <div className="nav-list">
          {monitorItems.map((item) => (
            <button
              key={item.id}
              type="button"
              className="nav-btn"
              aria-current={current === item.id ? "page" : undefined}
              onClick={() => onSelect(item.id)}
            >
              <span>{item.label}</span>
              {typeof item.count === "number" && item.count > 0 && (
                <span className="nav-count">{item.count}</span>
              )}
            </button>
          ))}
        </div>
      </nav>
    </aside>
  );
}
