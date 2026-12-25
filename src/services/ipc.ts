import { invoke } from "@tauri-apps/api/core";
import type {
  FileBaseline,
  Incident,
  IntegrityFinding,
  InventorySnapshot,
  SecurityCheck,
  SecurityEvent,
} from "../types/watchpost";

export const ipc = {
  runSecurityChecks: () => invoke<SecurityCheck[]>("run_security_checks"),
  verifyFileIntegrity: () => invoke<IntegrityFinding[]>("verify_file_integrity"),
  rebuildFileBaseline: () => invoke<FileBaseline[]>("rebuild_file_baseline"),
  getInventorySnapshot: () => invoke<InventorySnapshot>("get_inventory_snapshot"),
  listIncidents: () => invoke<Incident[]>("list_incidents"),
  listEvents: (limit = 100) => invoke<SecurityEvent[]>("list_events", { limit }),
  setIncidentResolved: (id: string, resolved: boolean) =>
    invoke<void>("set_incident_resolved", { id, resolved }),
};
