use crate::domain::check::SecurityCheck;
use crate::domain::inventory::OpenPort;
use std::path::PathBuf;

#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "windows")]
pub mod windows;

pub trait SystemProbe: Send + Sync {
    fn os_name(&self) -> &'static str;
    fn run_security_checks(&self) -> Vec<SecurityCheck>;
    fn watched_integrity_paths(&self) -> Vec<PathBuf>;
    fn list_open_ports(&self) -> Vec<OpenPort>;
    fn list_installed_apps(&self) -> Vec<String>;
}

pub fn default_probe() -> Box<dyn SystemProbe> {
    #[cfg(target_os = "linux")]
    {
        Box::new(linux::LinuxProbe)
    }
    #[cfg(target_os = "windows")]
    {
        Box::new(windows::WindowsProbe)
    }
}
