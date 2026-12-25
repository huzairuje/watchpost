use crate::domain::check::{CheckCategory, CheckStatus, FixAction, SecurityCheck};
use crate::domain::inventory::OpenPort;
use crate::platform::SystemProbe;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

pub struct LinuxProbe;

fn run_cmd(bin: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(bin).args(args).output().ok()?;
    if out.status.success() {
        Some(String::from_utf8_lossy(&out.stdout).to_string())
    } else {
        None
    }
}

impl SystemProbe for LinuxProbe {
    fn os_name(&self) -> &'static str {
        "Linux"
    }

    fn run_security_checks(&self) -> Vec<SecurityCheck> {
        vec![
            check_firewall(),
            check_disk_encryption(),
            check_ssh_daemon(),
            check_ssh_key_permissions(),
            check_plain_aws_credentials(),
            check_sudo_nopasswd(),
            check_aslr(),
            check_unattended_or_pending_updates(),
        ]
    }

    fn watched_integrity_paths(&self) -> Vec<PathBuf> {
        let mut paths = vec![
            PathBuf::from("/etc/hosts"),
            PathBuf::from("/etc/passwd"),
            PathBuf::from("/etc/group"),
            PathBuf::from("/etc/ssh/sshd_config"),
            PathBuf::from("/etc/sudoers"),
        ];
        if let Some(home) = dirs::home_dir() {
            for rel in [".bashrc", ".zshrc", ".profile", ".ssh/authorized_keys", ".ssh/config"] {
                let p = home.join(rel);
                if p.exists() {
                    paths.push(p);
                }
            }
        }
        paths
    }

    fn list_open_ports(&self) -> Vec<OpenPort> {
        parse_ss_output(run_cmd("ss", &["-tulnpH"]).as_deref().unwrap_or(""))
    }

    fn list_installed_apps(&self) -> Vec<String> {
        let mut apps = Vec::new();
        for dir in [
            Path::new("/usr/share/applications"),
            Path::new("/usr/local/share/applications"),
        ] {
            if let Ok(entries) = fs::read_dir(dir) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.extension().and_then(|e| e.to_str()) == Some("desktop") {
                        if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                            apps.push(stem.to_string());
                        }
                    }
                }
            }
        }
        apps.sort();
        apps.dedup();
        apps
    }
}

fn check_firewall() -> SecurityCheck {
    let ufw = run_cmd("ufw", &["status"]);
    if let Some(out) = ufw {
        let active = out.lines().any(|l| l.contains("Status: active"));
        return SecurityCheck {
            id: "linux.firewall".into(),
            title: "Host Firewall (UFW)".into(),
            category: CheckCategory::Firewall,
            status: if active { CheckStatus::Pass } else { CheckStatus::Fail },
            summary: if active {
                "UFW firewall is active.".into()
            } else {
                "UFW is installed but inactive.".into()
            },
            fix: (!active).then(|| FixAction {
                command: "sudo ufw enable".into(),
                explanation: "Enable UFW default-deny incoming firewall.".into(),
                requires_admin: true,
            }),
        };
    }

    let fw_state = run_cmd("firewall-cmd", &["--state"]);
    if let Some(out) = fw_state {
        let active = out.trim() == "running";
        return SecurityCheck {
            id: "linux.firewall".into(),
            title: "Host Firewall (firewalld)".into(),
            category: CheckCategory::Firewall,
            status: if active { CheckStatus::Pass } else { CheckStatus::Fail },
            summary: format!("firewalld state: {}", out.trim()),
            fix: (!active).then(|| FixAction {
                command: "sudo systemctl enable --now firewalld".into(),
                explanation: "Start and enable firewalld.".into(),
                requires_admin: true,
            }),
        };
    }

    let nft = run_cmd("nft", &["list", "ruleset"]);
    let has_rules = nft.as_deref().is_some_and(|s| !s.trim().is_empty());
    SecurityCheck {
        id: "linux.firewall".into(),
        title: "Host Firewall".into(),
        category: CheckCategory::Firewall,
        status: if has_rules { CheckStatus::Pass } else { CheckStatus::Warn },
        summary: if has_rules {
            "nftables ruleset is loaded.".into()
        } else {
            "No active UFW, firewalld, or readable nftables ruleset detected.".into()
        },
        fix: (!has_rules).then(|| FixAction {
            command: "sudo ufw enable".into(),
            explanation: "Install or enable UFW/nftables to filter unsolicited inbound traffic.".into(),
            requires_admin: true,
        }),
    }
}

fn check_disk_encryption() -> SecurityCheck {
    let lsblk = run_cmd("lsblk", &["-o", "TYPE", "-nr"]).unwrap_or_default();
    let has_crypt = lsblk.lines().any(|l| l.trim() == "crypt");
    SecurityCheck {
        id: "linux.disk_encryption".into(),
        title: "Full Disk Encryption (LUKS)".into(),
        category: CheckCategory::Integrity,
        status: if has_crypt { CheckStatus::Pass } else { CheckStatus::Warn },
        summary: if has_crypt {
            "At least one dm-crypt / LUKS encrypted volume is active.".into()
        } else {
            "No active dm-crypt / LUKS encrypted block device detected.".into()
        },
        fix: None,
    }
}

fn check_ssh_daemon() -> SecurityCheck {
    let sshd_active = run_cmd("systemctl", &["is-active", "sshd"])
        .or_else(|| run_cmd("systemctl", &["is-active", "ssh"]))
        .is_some_and(|s| s.trim() == "active");

    if !sshd_active {
        return SecurityCheck {
            id: "linux.sshd".into(),
            title: "SSH Server Exposure".into(),
            category: CheckCategory::Firewall,
            status: CheckStatus::Pass,
            summary: "SSH daemon is not running.".into(),
            fix: None,
        };
    }

    let cfg = fs::read_to_string("/etc/ssh/sshd_config").unwrap_or_default();
    let permits_root = cfg.lines().any(|l| {
        let t = l.trim();
        !t.starts_with('#') && t.eq_ignore_ascii_case("PermitRootLogin yes")
    });

    SecurityCheck {
        id: "linux.sshd".into(),
        title: "SSH Server Hardening".into(),
        category: CheckCategory::Firewall,
        status: if permits_root { CheckStatus::Fail } else { CheckStatus::Warn },
        summary: if permits_root {
            "sshd is active and PermitRootLogin yes is enabled.".into()
        } else {
            "sshd is active; verify key-only authentication is enforced.".into()
        },
        fix: Some(FixAction {
            command: "sudo systemctl disable --now sshd".into(),
            explanation: "Stop SSH server if remote login is not needed, or set PermitRootLogin no.".into(),
            requires_admin: true,
        }),
    }
}

fn check_ssh_key_permissions() -> SecurityCheck {
    let Some(home) = dirs::home_dir() else {
        return SecurityCheck {
            id: "linux.ssh_perms".into(),
            title: "SSH Private Key Permissions".into(),
            category: CheckCategory::Access,
            status: CheckStatus::Info,
            summary: "Could not resolve home directory.".into(),
            fix: None,
        };
    };
    let ssh_dir = home.join(".ssh");
    if !ssh_dir.exists() {
        return SecurityCheck {
            id: "linux.ssh_perms".into(),
            title: "SSH Private Key Permissions".into(),
            category: CheckCategory::Access,
            status: CheckStatus::Pass,
            summary: "No ~/.ssh directory found.".into(),
            fix: None,
        };
    }

    let mut loose = Vec::new();
    if let Ok(entries) = fs::read_dir(&ssh_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if path.is_file() && (name.starts_with("id_") && !name.ends_with(".pub")) {
                if let Ok(meta) = fs::metadata(&path) {
                    let mode = meta.permissions().mode() & 0o777;
                    if mode & 0o077 != 0 {
                        loose.push(format!("{} ({:o})", name, mode));
                    }
                }
            }
        }
    }

    SecurityCheck {
        id: "linux.ssh_perms".into(),
        title: "SSH Private Key Permissions".into(),
        category: CheckCategory::Access,
        status: if loose.is_empty() { CheckStatus::Pass } else { CheckStatus::Fail },
        summary: if loose.is_empty() {
            "All private keys in ~/.ssh restrict group/other access.".into()
        } else {
            format!("Loose permissions on private keys: {}", loose.join(", "))
        },
        fix: (!loose.is_empty()).then(|| FixAction {
            command: "chmod 600 ~/.ssh/id_*".into(),
            explanation: "Restrict private key files to owner read/write only.".into(),
            requires_admin: false,
        }),
    }
}

fn check_plain_aws_credentials() -> SecurityCheck {
    let Some(home) = dirs::home_dir() else {
        return SecurityCheck {
            id: "linux.dev_creds".into(),
            title: "Plain-Text Cloud Credentials".into(),
            category: CheckCategory::Access,
            status: CheckStatus::Info,
            summary: "Could not resolve home directory.".into(),
            fix: None,
        };
    };
    let aws_creds = home.join(".aws/credentials");
    let exists = aws_creds.exists();
    SecurityCheck {
        id: "linux.dev_creds".into(),
        title: "Plain-Text Cloud Credentials".into(),
        category: CheckCategory::Access,
        status: if exists { CheckStatus::Warn } else { CheckStatus::Pass },
        summary: if exists {
            "Found ~/.aws/credentials stored in plain text.".into()
        } else {
            "No plain-text ~/.aws/credentials file detected.".into()
        },
        fix: exists.then(|| FixAction {
            command: "chmod 600 ~/.aws/credentials".into(),
            explanation: "Ensure file permissions are 600 or migrate to SSO / short-lived tokens.".into(),
            requires_admin: false,
        }),
    }
}

fn check_sudo_nopasswd() -> SecurityCheck {
    let mut found = false;
    if let Ok(entries) = fs::read_dir("/etc/sudoers.d") {
        for entry in entries.flatten() {
            if let Ok(content) = fs::read_to_string(entry.path()) {
                if content.lines().any(|l| !l.trim().starts_with('#') && l.contains("NOPASSWD")) {
                    found = true;
                }
            }
        }
    }
    SecurityCheck {
        id: "linux.sudo_nopasswd".into(),
        title: "Sudo Password Prompt".into(),
        category: CheckCategory::Access,
        status: if found { CheckStatus::Warn } else { CheckStatus::Pass },
        summary: if found {
            "Detected NOPASSWD rule in /etc/sudoers.d.".into()
        } else {
            "No readable NOPASSWD rule found in /etc/sudoers.d.".into()
        },
        fix: None,
    }
}

fn check_aslr() -> SecurityCheck {
    let val = fs::read_to_string("/proc/sys/kernel/randomize_va_space")
        .ok()
        .and_then(|s| s.trim().parse::<u8>().ok())
        .unwrap_or(0);
    SecurityCheck {
        id: "linux.aslr".into(),
        title: "Kernel ASLR".into(),
        category: CheckCategory::Integrity,
        status: if val == 2 { CheckStatus::Pass } else { CheckStatus::Fail },
        summary: format!("randomize_va_space = {} (expected 2).", val),
        fix: (val != 2).then(|| FixAction {
            command: "sudo sysctl -w kernel.randomize_va_space=2".into(),
            explanation: "Enable full address space layout randomization.".into(),
            requires_admin: true,
        }),
    }
}

fn check_unattended_or_pending_updates() -> SecurityCheck {
    let pacman_updates = run_cmd("checkupdates", &[]);
    if let Some(out) = pacman_updates {
        let count = out.lines().filter(|l| !l.trim().is_empty()).count();
        return SecurityCheck {
            id: "linux.updates".into(),
            title: "System Package Updates".into(),
            category: CheckCategory::Updates,
            status: if count == 0 { CheckStatus::Pass } else { CheckStatus::Warn },
            summary: format!("{} pending package update(s).", count),
            fix: (count > 0).then(|| FixAction {
                command: "sudo pacman -Syu".into(),
                explanation: "Upgrade installed system packages.".into(),
                requires_admin: true,
            }),
        };
    }

    SecurityCheck {
        id: "linux.updates".into(),
        title: "System Package Updates".into(),
        category: CheckCategory::Updates,
        status: CheckStatus::Info,
        summary: "Run your distro package manager (apt/dnf/pacman) to verify pending updates.".into(),
        fix: None,
    }
}

pub fn parse_ss_output(raw: &str) -> Vec<OpenPort> {
    let mut ports = Vec::new();
    for line in raw.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 5 {
            continue;
        }
        let proto = parts[0].to_string();
        let local = parts[4];
        let Some((addr, port_str)) = local.rsplit_once(':') else {
            continue;
        };
        let Ok(port) = port_str.parse::<u16>() else {
            continue;
        };
        let proc_col = parts.get(6).copied().unwrap_or("");
        let process_name = proc_col
            .split('"')
            .nth(1)
            .unwrap_or("unknown")
            .to_string();
        let pid = proc_col
            .split("pid=")
            .nth(1)
            .and_then(|s| s.split(',').next())
            .and_then(|n| n.parse::<u32>().ok());
        ports.push(OpenPort {
            proto,
            address: addr.to_string(),
            port,
            process_name,
            pid,
        });
    }
    ports
}
