import { useCallback, useEffect, useState } from "react";
import { Sidebar, type NavPage } from "./components/Sidebar";
import { ChecksPage } from "./pages/ChecksPage";
import { IncidentsPage } from "./pages/IncidentsPage";
import { IntegrityPage } from "./pages/IntegrityPage";
import { InventoryPage } from "./pages/InventoryPage";
import { OverviewPage } from "./pages/OverviewPage";
import { ipc } from "./services/ipc";
import type {
  Incident,
  IntegrityFinding,
  InventorySnapshot,
  SecurityCheck,
  SecurityEvent,
} from "./types/watchpost";

export function App() {
  const [page, setPage] = useState<NavPage>("overview");
  const [checks, setChecks] = useState<SecurityCheck[]>([]);
  const [integrity, setIntegrity] = useState<IntegrityFinding[]>([]);
  const [inventory, setInventory] = useState<InventorySnapshot | null>(null);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const refreshEvents = useCallback(async () => {
    const [incList, evList] = await Promise.all([
      ipc.listIncidents(),
      ipc.listEvents(100),
    ]);
    setIncidents(incList);
    setEvents(evList);
  }, []);

  const runFullScan = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [c, i, inv] = await Promise.all([
        ipc.runSecurityChecks(),
        ipc.verifyFileIntegrity(),
        ipc.getInventorySnapshot(),
      ]);
      setChecks(c);
      setIntegrity(i);
      setInventory(inv);
      await refreshEvents();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, [refreshEvents]);

  useEffect(() => {
    void runFullScan();
  }, [runFullScan]);

  const handleRebuildBaseline = async () => {
    setLoading(true);
    setError(null);
    try {
      await ipc.rebuildFileBaseline();
      const verified = await ipc.verifyFileIntegrity();
      setIntegrity(verified);
      await refreshEvents();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  };

  const handleToggleIncident = async (id: string, resolved: boolean) => {
    await ipc.setIncidentResolved(id, resolved);
    await refreshEvents();
  };

  const attentionCount =
    checks.filter((c) => c.status === "fail" || c.status === "warn").length +
    integrity.filter((f) => f.status !== "clean").length;
  const openIncidents = incidents.filter((i) => !i.resolved).length;
  const integrityIssues = integrity.filter((f) => f.status !== "clean").length;

  return (
    <div className="app-shell">
      <Sidebar
        current={page}
        onSelect={setPage}
        attentionCount={attentionCount}
        openIncidents={openIncidents}
        integrityIssues={integrityIssues}
      />
      <main className="main-area">
        {page === "overview" && (
          <OverviewPage
            checks={checks}
            integrity={integrity}
            incidents={incidents}
            loading={loading}
            error={error}
            onScanAll={runFullScan}
            onNavigate={setPage}
          />
        )}
        {page === "incidents" && (
          <IncidentsPage
            incidents={incidents}
            events={events}
            loading={loading}
            error={error}
            onToggleResolved={handleToggleIncident}
            onRefresh={refreshEvents}
          />
        )}
        {page === "checks" && (
          <ChecksPage
            checks={checks}
            loading={loading}
            error={error}
            onRefresh={runFullScan}
          />
        )}
        {page === "integrity" && (
          <IntegrityPage
            findings={integrity}
            loading={loading}
            error={error}
            onVerify={runFullScan}
            onRebuildBaseline={handleRebuildBaseline}
          />
        )}
        {page === "inventory" && (
          <InventoryPage
            snapshot={inventory}
            loading={loading}
            error={error}
            onRefresh={runFullScan}
          />
        )}
      </main>
    </div>
  );
}
export default App;
