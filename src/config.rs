use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

/// Critical Windows processes that should never be trimmed or throttled.
const SYSTEM_PROTECTED_PROCESSES: &[&str] = &[
    "system",
    "registry",
    "memory compression",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "lsaiso.exe",
    "svchost.exe",
    "fontdrvhost.exe",
    "dwm.exe",
    "winlogon.exe",
    "audiodg.exe",
    "conhost.exe",
    "explorer.exe",
    "shellexperiencehost.exe",
    "startmenuexperiencehost.exe",
    "searchhost.exe",
    "ram-optimizer.exe",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct OptimizerConfig {
    /// How often the background monitor samples memory (seconds).
    pub poll_interval_secs: u64,
    /// Yellow memory pressure starts when available RAM drops below this percentage.
    pub yellow_available_ram_percent: f64,
    /// Red (emergency) memory pressure starts when available RAM drops below this percentage.
    pub red_available_ram_percent: f64,
    /// Yellow memory pressure starts when Commit Charge exceeds this percentage.
    pub yellow_commit_percent: f64,
    /// Red memory pressure starts when Commit Charge exceeds this percentage.
    pub red_commit_percent: f64,
    /// Minimum Standby List size (MiB) required before purging standby memory.
    pub min_standby_mib: u64,
    /// Only trim/nap background processes whose working set exceeds this size (MiB).
    pub min_trim_working_set_mib: u64,
    /// Seconds a process must remain out of the foreground before App Nap engages.
    pub app_nap_idle_secs: u64,
    /// Minimum seconds between automatic trim/purge cycles to avoid pagefile thrashing.
    pub cooldown_secs: u64,
    /// Enable macOS-style App Nap (EcoQoS + Low Memory Priority) on idle background apps.
    pub enable_app_nap: bool,
    /// Purge the Standby List during Yellow/Red pressure (requires Administrator).
    pub purge_standby_on_auto: bool,
    /// Trim idle background process working sets during Yellow/Red pressure.
    pub trim_idle_on_auto: bool,
    /// Warn when a process's private bytes grow monotonically by at least this amount (MiB).
    pub leak_growth_mib_threshold: u64,
    /// Number of consecutive samples used to evaluate steady memory growth.
    pub leak_sample_window: usize,
    /// Additional user-configured process names (e.g. "chrome.exe", "cs2.exe") to skip.
    pub user_exclusions: Vec<String>,
}

impl Default for OptimizerConfig {
    fn default() -> Self {
        Self {
            poll_interval_secs: 5,
            yellow_available_ram_percent: 25.0,
            red_available_ram_percent: 12.0,
            yellow_commit_percent: 75.0,
            red_commit_percent: 90.0,
            min_standby_mib: 1024,
            min_trim_working_set_mib: 120,
            app_nap_idle_secs: 90,
            cooldown_secs: 60,
            enable_app_nap: true,
            purge_standby_on_auto: true,
            trim_idle_on_auto: true,
            leak_growth_mib_threshold: 256,
            leak_sample_window: 12,
            user_exclusions: Vec::new(),
        }
    }
}

impl OptimizerConfig {
    /// Loads configuration from a JSON file if provided, or falls back to defaults.
    pub fn load_or_default(path: Option<&Path>) -> Result<Self, String> {
        let Some(path) = path else {
            return Ok(Self::default());
        };
        if !path.exists() {
            return Err(format!("Config file not found: {}", path.display()));
        }
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("Failed to read config {}: {e}", path.display()))?;
        serde_json::from_str(&raw)
            .map_err(|e| format!("Failed to parse config {}: {e}", path.display()))
    }

    /// Saves the configuration as pretty-printed JSON.
    pub fn save_to(&self, path: &Path) -> Result<(), String> {
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| format!("Failed to serialize config: {e}"))?;
        fs::write(path, json)
            .map_err(|e| format!("Failed to write config {}: {e}", path.display()))
    }

    /// Returns true if the process name matches a critical OS process or user exclusion
    /// without allocating on the hot path.
    pub fn is_excluded(&self, process_name: &str) -> bool {
        let trimmed = process_name.trim();
        if SYSTEM_PROTECTED_PROCESSES
            .iter()
            .any(|&p| trimmed.eq_ignore_ascii_case(p))
        {
            return true;
        }
        self.user_exclusions
            .iter()
            .any(|u| trimmed.eq_ignore_ascii_case(u.trim()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_processes_are_always_excluded() {
        let cfg = OptimizerConfig::default();
        assert!(cfg.is_excluded("System"));
        assert!(cfg.is_excluded("DWM.EXE"));
        assert!(cfg.is_excluded("svchost.exe"));
        assert!(cfg.is_excluded("explorer.exe"));
        assert!(!cfg.is_excluded("notepad.exe"));
    }

    #[test]
    fn user_exclusions_are_case_insensitive() {
        let mut cfg = OptimizerConfig::default();
        cfg.user_exclusions.push("Code.exe".to_string());
        assert!(cfg.is_excluded("code.exe"));
        assert!(cfg.is_excluded("CODE.EXE"));
    }
}
