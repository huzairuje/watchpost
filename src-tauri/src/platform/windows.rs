use crate::domain::check::{CheckCategory, CheckStatus, FixAction, SecurityCheck};
use crate::domain::inventory::OpenPort;
use crate::platform::SystemProbe;
use std::path::PathBuf;
use std::process::Command;

pub struct WindowsProbe;

fn run_cmd(bin: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(bin).args(args).output().ok()?;
    if out.status.success() {
        Some(String::from_utf8_lossy(&out.stdout).to_string())
    } else {
        None
    }
}

impl SystemProbe for WindowsProbe {
    fn os_name(&self) -> &'static str {
        "Windows"
    }

    fn run_security_checks(&self) -> Vec<SecurityCheck> {
        vec![
            check_defender_firewall(),
            check_uac(),
            check_rdp(),
            check_bitlocker(),
            check_plain_aws_credentials(),
        ]
    }

    fn watched_integrity_paths(&self) -> Vec<PathBuf> {
        let mut paths = vec![PathBuf::from(r"C:\Windows\System32\drivers\etc\hosts")];
        if let Some(home) = dirs::home_dir() {
            for rel in [".ssh/authorized_keys", ".ssh/config"] {
                let p = home.join(rel);
                if p.exists() {
                    paths.push(p);
                }
            }
        }
        paths
    }

    fn list_open_ports(&self) -> Vec<OpenPort> {
        let raw = run_cmd("netstat", &["-ano"]).unwrap_or_default();
        parse_netstat_output(&raw)
    }

    fn list_installed_apps(&self) -> Vec<String> {
        let raw = run_cmd(
            "powershell",
            &[
                "-NoProfile",
                "-Command",
                "Get-ItemProperty HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\* | Select-Object -ExpandProperty DisplayName",
            ],
        )
        .unwrap_or_default();
        let mut apps: Vec<String> = raw
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(ToString::to_string)
            .collect();
        apps.sort();
        apps.dedup();
        apps
    }
}

fn check_defender_firewall() -> SecurityCheck {
    let out = run_cmd("netsh", &["advfirewall", "show", "allprofiles", "state"]).unwrap_or_default();
    let all_on = !out.is_empty() && !out.to_ascii_uppercase().contains("OFF");
    SecurityCheck {
        id: "windows.firewall".into(),
        title: "Windows Defender Firewall".into(),
        category: CheckCategory::Firewall,
        status: if all_on { CheckStatus::Pass } else { CheckStatus::Fail },
        summary: if all_on {
            "All Windows Firewall profiles are enabled.".into()
        } else {
            "One or more Windows Firewall profiles are disabled.".into()
        },
        fix: (!all_on).then(|| FixAction {
            command: "netsh advfirewall set allprofiles state on".into(),
            explanation: "Enable Windows Defender Firewall for Domain, Private, and Public profiles.".into(),
            requires_admin: true,
        }),
    }
}

fn check_uac() -> SecurityCheck {
    let out = run_cmd(
        "reg",
        &[
            "query",
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
            "/v",
            "EnableLUA",
        ],
    )
    .unwrap_or_default();
    let enabled = out.contains("0x1");
    SecurityCheck {
        id: "windows.uac".into(),
        title: "User Account Control (UAC)".into(),
        category: CheckCategory::Access,
        status: if enabled { CheckStatus::Pass } else { CheckStatus::Fail },
        summary: if enabled {
            "UAC is enabled.".into()
        } else {
            "UAC appears disabled in registry.".into()
        },
        fix: (!enabled).then(|| FixAction {
            command: r#"reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System /v EnableLUA /t REG_DWORD /d 1 /f"#.into(),
            explanation: "Enable User Account Control prompts for elevation.".into(),
            requires_admin: true,
        }),
    }
}

fn check_rdp() -> SecurityCheck {
    let out = run_cmd(
        "reg",
        &[
            "query",
            r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server",
            "/v",
            "fDenyTSConnections",
        ],
    )
    .unwrap_or_default();
    let rdp_disabled = out.contains("0x1");
    SecurityCheck {
        id: "windows.rdp".into(),
        title: "Remote Desktop (RDP)".into(),
        category: CheckCategory::Firewall,
        status: if rdp_disabled { CheckStatus::Pass } else { CheckStatus::Warn },
        summary: if rdp_disabled {
            "Remote Desktop connections are disabled.".into()
        } else {
            "Remote Desktop is enabled; verify NLA and firewall restrictions.".into()
        },
        fix: (!rdp_disabled).then(|| FixAction {
            command: r#"reg add "HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server" /v fDenyTSConnections /t REG_DWORD /d 1 /f"#.into(),
            explanation: "Disable incoming Remote Desktop connections if unused.".into(),
            requires_admin: true,
        }),
    }
}

fn check_bitlocker() -> SecurityCheck {
    let out = run_cmd("manage-bde", &["-status", "C:"]).unwrap_or_default();
    let encrypted = out.contains("Protection On") || out.contains("Fully Encrypted");
    SecurityCheck {
        id: "windows.bitlocker".into(),
        title: "BitLocker Drive Encryption".into(),
        category: CheckCategory::Integrity,
        status: if encrypted { CheckStatus::Pass } else { CheckStatus::Warn },
        summary: if encrypted {
            "Drive C: has BitLocker protection enabled.".into()
        } else {
            "BitLocker protection not detected on C: (or requires elevation to query).".into()
        },
        fix: None,
    }
}

fn check_plain_aws_credentials() -> SecurityCheck {
    let exists = dirs::home_dir()
        .map(|h| h.join(".aws").join("credentials").exists())
        .unwrap_or(false);
    SecurityCheck {
        id: "windows.dev_creds".into(),
        title: "Plain-Text Cloud Credentials".into(),
        category: CheckCategory::Access,
        status: if exists { CheckStatus::Warn } else { CheckStatus::Pass },
        summary: if exists {
            "Found ~/.aws/credentials stored in plain text.".into()
        } else {
            "No plain-text ~/.aws/credentials file detected.".into()
        },
        fix: None,
    }
}

pub fn parse_netstat_output(raw: &str) -> Vec<OpenPort> {
    let mut ports = Vec::new();
    for line in raw.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 4 {
            continue;
        }
        let proto = parts[0].to_ascii_lowercase();
        if proto != "tcp" && proto != "udp" {
            continue;
        }
        if proto == "tcp" && parts.get(3).copied() != Some("LISTENING") {
            continue;
        }
        let local = parts[1];
        let Some((addr, port_str)) = local.rsplit_once(':') else {
            continue;
        };
        let Ok(port) = port_str.parse::<u16>() else {
            continue;
        };
        let pid = parts.last().and_then(|s| s.parse::<u32>().ok());
        ports.push(OpenPort {
            proto,
            address: addr.to_string(),
            port,
            process_name: "pid-lookup".into(),
            pid,
        });
    }
    ports
}
