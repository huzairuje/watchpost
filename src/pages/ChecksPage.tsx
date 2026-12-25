import { useEffect, useState } from "react";
import { StatusBadge } from "../components/StatusBadge";
import { StateView } from "../components/StateView";
import type { CheckCategory, FixAction, SecurityCheck } from "../types/watchpost";

interface ChecksPageProps {
  checks: SecurityCheck[];
  loading: boolean;
  error: string | null;
  onRefresh: () => void;
}

const CATEGORIES: { id: "all" | CheckCategory; label: string }[] = [
  { id: "all", label: "All" },
  { id: "access", label: "Access" },
  { id: "firewall", label: "Firewall" },
  { id: "integrity", label: "Integrity" },
  { id: "updates", label: "Updates" },
];

export function ChecksPage({ checks, loading, error, onRefresh }: ChecksPageProps) {
  const [category, setCategory] = useState<"all" | CheckCategory>("all");
  const [selectedFix, setSelectedFix] = useState<{ title: string; fix: FixAction } | null>(null);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setSelectedFix(null);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  const filtered =
    category === "all" ? checks : checks.filter((c) => c.category === category);

  const handleCopy = async (cmd: string) => {
    await navigator.clipboard.writeText(cmd);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  return (
    <section aria-labelledby="checks-heading">
      <div className="page-header">
        <div>
          <h1 id="checks-heading" className="page-title">
            Security Checks
          </h1>
          <p className="page-desc">
            OS posture checks with transparent commands. Nothing is modified without your review.
          </p>
        </div>
        <button type="button" className="btn" disabled={loading} onClick={onRefresh}>
          {loading ? "Checking..." : "Re-run Checks"}
        </button>
      </div>

      <div className="filter-row" role="tablist" aria-label="Check categories">
        {CATEGORIES.map((cat) => (
          <button
            key={cat.id}
            type="button"
            role="tab"
            className="tab-btn"
            aria-selected={category === cat.id}
            onClick={() => setCategory(cat.id)}
          >
            {cat.label}
          </button>
        ))}
      </div>

      {error && (
        <StateView
          kind="error"
          title="Could not run security checks"
          description={error}
          actionLabel="Retry"
          onAction={onRefresh}
        />
      )}

      {!error && loading && checks.length === 0 && (
        <StateView
          kind="loading"
          title="Running security checks"
          description="Inspecting firewall, encryption, SSH, and credential settings."
        />
      )}

      {!error && !loading && filtered.length === 0 && (
        <StateView
          kind="empty"
          title="No checks in this category"
          description="Switch to All or re-run the host scan."
          actionLabel="Show All"
          onAction={() => setCategory("all")}
        />
      )}

      {!error && filtered.length > 0 && (
        <div className="panel">
          <table className="data-table">
            <thead>
              <tr>
                <th>Check</th>
                <th>Category</th>
                <th>Status</th>
                <th>Remediation</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((check) => (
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
                      variant={check.status}
                      label={check.status.toUpperCase()}
                    />
                  </td>
                  <td>
                    {check.fix ? (
                      <button
                        type="button"
                        className="btn"
                        onClick={() => {
                          setCopied(false);
                          setSelectedFix({ title: check.title, fix: check.fix! });
                        }}
                      >
                        Review Command
                      </button>
                    ) : (
                      <span style={{ color: "var(--text-secondary)" }}>None</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {selectedFix && (
        <div
          className="modal-backdrop"
          role="dialog"
          aria-modal="true"
          aria-labelledby="fix-modal-title"
          onClick={() => setSelectedFix(null)}
        >
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <h2 id="fix-modal-title" style={{ marginTop: 0, fontSize: 18 }}>
              {selectedFix.title}
            </h2>
            <p style={{ color: "var(--text-secondary)", fontSize: 14 }}>
              {selectedFix.fix.explanation}
            </p>
            <pre className="code-block">{selectedFix.fix.command}</pre>
            <div style={{ display: "flex", justifyContent: "flex-end", gap: 10, marginTop: 16 }}>
              <button type="button" className="btn" onClick={() => setSelectedFix(null)}>
                Close
              </button>
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => handleCopy(selectedFix.fix.command)}
              >
                {copied ? "Copied" : "Copy Command"}
              </button>
            </div>
          </div>
        </div>
      )}
    </section>
  );
}
