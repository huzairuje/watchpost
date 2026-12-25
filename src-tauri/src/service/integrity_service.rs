use crate::domain::error::WatchpostError;
use crate::domain::event::{Incident, SecurityEvent, Severity};
use crate::domain::integrity::{FileBaseline, IntegrityFinding, IntegrityStatus};
use crate::platform::SystemProbe;
use crate::repository::baseline_repo::BaselineRepository;
use crate::repository::event_repo::EventRepository;
use chrono::Utc;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::path::Path;
use std::sync::Arc;
use std::time::UNIX_EPOCH;

pub struct IntegrityService {
    probe: Arc<dyn SystemProbe>,
    baselines: Arc<dyn BaselineRepository>,
    events: Arc<dyn EventRepository>,
}

impl IntegrityService {
    pub fn new(
        probe: Arc<dyn SystemProbe>,
        baselines: Arc<dyn BaselineRepository>,
        events: Arc<dyn EventRepository>,
    ) -> Self {
        Self {
            probe,
            baselines,
            events,
        }
    }

    pub fn initialize_baseline(&self) -> Result<Vec<FileBaseline>, WatchpostError> {
        let mut items = Vec::new();
        for path in self.probe.watched_integrity_paths() {
            if let Ok(b) = hash_file(&path) {
                items.push(b);
            }
        }
        self.baselines.replace_baselines(&items)?;
        Ok(items)
    }

    pub fn verify(&self) -> Result<Vec<IntegrityFinding>, WatchpostError> {
        let stored = self.baselines.list_baselines()?;
        if stored.is_empty() {
            let initialized = self.initialize_baseline()?;
            return Ok(initialized
                .into_iter()
                .map(|b| IntegrityFinding {
                    path: b.path,
                    status: IntegrityStatus::Clean,
                    expected_sha256: Some(b.sha256.clone()),
                    actual_sha256: Some(b.sha256),
                    size_bytes: b.size_bytes,
                })
                .collect());
        }

        let map: HashMap<String, FileBaseline> =
            stored.into_iter().map(|b| (b.path.clone(), b)).collect();
        let now = Utc::now().timestamp();
        let mut findings = Vec::new();

        for (path_str, expected) in &map {
            let p = Path::new(path_str);
            if !p.exists() {
                findings.push(IntegrityFinding {
                    path: path_str.clone(),
                    status: IntegrityStatus::Missing,
                    expected_sha256: Some(expected.sha256.clone()),
                    actual_sha256: None,
                    size_bytes: 0,
                });
                self.record_drift(path_str, "Watched file is missing", Severity::Critical, now)?;
                continue;
            }

            match hash_file(p) {
                Ok(live) if live.sha256 == expected.sha256 => {
                    findings.push(IntegrityFinding {
                        path: path_str.clone(),
                        status: IntegrityStatus::Clean,
                        expected_sha256: Some(expected.sha256.clone()),
                        actual_sha256: Some(live.sha256),
                        size_bytes: live.size_bytes,
                    });
                }
                Ok(live) => {
                    findings.push(IntegrityFinding {
                        path: path_str.clone(),
                        status: IntegrityStatus::Modified,
                        expected_sha256: Some(expected.sha256.clone()),
                        actual_sha256: Some(live.sha256.clone()),
                        size_bytes: live.size_bytes,
                    });
                    self.record_drift(
                        path_str,
                        "SHA-256 mismatch against baseline",
                        Severity::Critical,
                        now,
                    )?;
                }
                Err(_) => {
                    findings.push(IntegrityFinding {
                        path: path_str.clone(),
                        status: IntegrityStatus::Unreadable,
                        expected_sha256: Some(expected.sha256.clone()),
                        actual_sha256: None,
                        size_bytes: 0,
                    });
                }
            }
        }

        Ok(findings)
    }

    fn record_drift(
        &self,
        path: &str,
        detail: &str,
        severity: Severity,
        now: i64,
    ) -> Result<(), WatchpostError> {
        let key = format!("integrity:{}", path);
        self.events.record_event(&SecurityEvent {
            id: format!("{}-{}", key, now),
            key: key.clone(),
            category: "integrity".into(),
            severity,
            title: format!("File integrity change: {}", path),
            detail: detail.into(),
            created_at: now,
            reviewed: false,
        })?;
        self.events.upsert_incident(&Incident {
            id: format!("inc-{}", key),
            key,
            severity,
            title: format!("File modified: {}", path),
            event_count: 1,
            updated_at: now,
            resolved: false,
        })
    }
}

pub fn hash_file(path: &Path) -> Result<FileBaseline, WatchpostError> {
    let mut file = fs::File::open(path)?;
    let meta = file.metadata()?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher
        .finalize()
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect::<String>();
    let modified_epoch = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);

    Ok(FileBaseline {
        path: path.to_string_lossy().to_string(),
        sha256: digest,
        size_bytes: meta.len(),
        modified_epoch,
    })
}
