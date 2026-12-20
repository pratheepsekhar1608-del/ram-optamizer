use crate::config::OptimizerConfig;
use crate::optimizer::{
    execute_memory_list_command, restore_process_priority, set_process_app_nap,
    trim_single_process, AppNapTier, MemoryListCommand,
};
use crate::privileges::{is_elevated, trim_self_working_set};
use crate::telemetry::{
    capture_system_memory_fast, foreground_pid, format_bytes, LeakDetector, MemoryPressure,
    ProcessMemoryInfo, SystemMemorySnapshot, SystemScanner,
};
use std::collections::{HashMap, HashSet};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

/// Shared lightweight state published by the background monitor for the UI.
#[derive(Debug, Clone)]
pub struct SharedMonitorState {
    pub snapshot: Option<SystemMemorySnapshot>,
    pub pressure: MemoryPressure,
    pub top_processes: Vec<ProcessMemoryInfo>,
    pub napped_pids: HashSet<u32>,
    pub leak_pids: HashSet<u32>,
    pub scan_duration_us: u64,
    pub last_auto_note: String,
}

impl Default for SharedMonitorState {
    fn default() -> Self {
        Self {
            snapshot: None,
            pressure: MemoryPressure::Green,
            top_processes: Vec::new(),
            napped_pids: HashSet::new(),
            leak_pids: HashSet::new(),
            scan_duration_us: 0,
            last_auto_note: String::new(),
        }
    }
}

/// Classifies system memory pressure like macOS (Green / Yellow / Red) using both
/// Available RAM % and Commit Charge %.
pub fn classify_pressure(
    snapshot: &SystemMemorySnapshot,
    config: &OptimizerConfig,
) -> MemoryPressure {
    let avail = snapshot.available_percent();
    let commit = snapshot.commit_percent();

    if avail < config.red_available_ram_percent || commit >= config.red_commit_percent {
        MemoryPressure::Red
    } else if avail < config.yellow_available_ram_percent || commit >= config.yellow_commit_percent
    {
        MemoryPressure::Yellow
    } else {
        MemoryPressure::Green
    }
}

struct Logger {
    file: Option<std::fs::File>,
    silent_stdout: bool,
}

impl Logger {
    fn new(log_path: Option<&PathBuf>, silent: bool) -> Result<Self, String> {
        let file = if let Some(path) = log_path {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)
                        .map_err(|e| format!("Failed to create log directory: {e}"))?;
                }
            }
            let f = OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .map_err(|e| format!("Failed to open log file {}: {e}", path.display()))?;
            Some(f)
        } else {
            None
        };
        Ok(Self {
            file,
            silent_stdout: silent,
        })
    }

    fn log(&mut self, msg: &str) {
        if !self.silent_stdout {
            println!("{msg}");
        }
        if let Some(f) = &mut self.file {
            let _ = writeln!(f, "{msg}");
        }
    }
}

static CTRL_STOP_FLAG: OnceLock<Arc<AtomicBool>> = OnceLock::new();

unsafe extern "system" fn console_ctrl_handler(_ctrl_type: u32) -> i32 {
    if let Some(flag) = CTRL_STOP_FLAG.get() {
        flag.store(false, Ordering::SeqCst);
    }
    1
}

/// Runs the macOS-inspired background monitor loop until Ctrl+C.
pub fn run_watch_loop(
    config: &OptimizerConfig,
    verbose: bool,
    silent: bool,
    log_file: Option<PathBuf>,
) -> Result<(), String> {
    let running = Arc::new(AtomicBool::new(true));
    let _ = CTRL_STOP_FLAG.set(Arc::clone(&running));
    unsafe {
        if windows_sys::Win32::System::Console::SetConsoleCtrlHandler(
            Some(console_ctrl_handler),
            1,
        ) == 0
        {
            return Err("Failed to register console Ctrl+C handler".to_string());
        }
    }
    run_watch_loop_with_signal(config, verbose, silent, log_file, running, None, None)
}

/// Runs the fast single-syscall background monitor loop with optional pause gate and shared UI state.
pub fn run_watch_loop_with_signal(
    config: &OptimizerConfig,
    verbose: bool,
    silent: bool,
    log_file: Option<PathBuf>,
    running: Arc<AtomicBool>,
    active_gate: Option<Arc<AtomicBool>>,
    shared_state: Option<Arc<Mutex<SharedMonitorState>>>,
) -> Result<(), String> {
    let mut logger = Logger::new(log_file.as_ref(), silent)?;
    let elevated = is_elevated();
    let self_pid = std::process::id();

    logger.log(&format!(
        "ram-optimizer v1.2 watch started (poll={}s, yellow_avail<{:.0}%, red_avail<{:.0}%, app_nap={}, standby_purge={}, admin={})",
        config.poll_interval_secs,
        config.yellow_available_ram_percent,
        config.red_available_ram_percent,
        config.enable_app_nap,
        config.purge_standby_on_auto && elevated,
        if elevated { "yes" } else { "no" }
    ));

    let mut scanner = SystemScanner::new();
    let mut processes: Vec<ProcessMemoryInfo> = Vec::with_capacity(512);
    let mut leak_detector = LeakDetector::default();
    let mut last_foreground_seen: HashMap<u32, Instant> = HashMap::new();
    let mut napped_pids: HashSet<u32> = HashSet::new();
    let mut alive_pids: HashSet<u32> = HashSet::with_capacity(512);
    let mut last_clean: Option<Instant> = None;
    let mut last_auto_note = String::new();
    let mut prev_pressure = MemoryPressure::Green;
    let poll_step = Duration::from_secs(config.poll_interval_secs.max(1));

    // Keep our own initial working set small.
    trim_self_working_set();

    while running.load(Ordering::SeqCst) {
        let auto_enabled = active_gate
            .as_ref()
            .map(|g| g.load(Ordering::SeqCst))
            .unwrap_or(true);

        let now = Instant::now();
        let fg_pid = foreground_pid();

        if auto_enabled {
            if let Some(fg) = fg_pid {
                last_foreground_seen.insert(fg, now);
                if napped_pids.remove(&fg) {
                    restore_process_priority(fg);
                    if verbose {
                        logger.log(&format!(
                            "[app-nap] Restored foreground PID {fg} to normal priority"
                        ));
                    }
                }
            }
        } else if !napped_pids.is_empty() {
            for pid in napped_pids.drain() {
                restore_process_priority(pid);
            }
        }

        let scan_start = Instant::now();
        let compression = scanner.scan_processes_into(&mut processes).unwrap_or(false);
        let scan_duration_us = scan_start.elapsed().as_micros() as u64;

        if let Ok(snapshot) = capture_system_memory_fast(compression) {
            let pressure = classify_pressure(&snapshot, config);

            if pressure != prev_pressure || verbose {
                let standby = snapshot
                    .memory_lists
                    .as_ref()
                    .map(|m| format_bytes(m.standby_bytes))
                    .unwrap_or_else(|| "n/a".to_string());
                logger.log(&format!(
                    "[pressure={pressure}] Avail: {} ({:.1}%) | Commit: {:.1}% | Standby: {} | Scan: {:.2}ms",
                    format_bytes(snapshot.available_physical_bytes),
                    snapshot.available_percent(),
                    snapshot.commit_percent(),
                    standby,
                    scan_duration_us as f64 / 1000.0
                ));
                prev_pressure = pressure;
            }

            alive_pids.clear();
            for p in &processes {
                alive_pids.insert(p.pid);
                last_foreground_seen.entry(p.pid).or_insert(now);
            }
            last_foreground_seen.retain(|pid, _| alive_pids.contains(pid));
            napped_pids.retain(|pid| alive_pids.contains(pid));

            let leak_bytes = config.leak_growth_mib_threshold * 1024 * 1024;
            for w in leak_detector.record_and_detect(
                &processes,
                config.leak_sample_window,
                leak_bytes,
            ) {
                let msg = format!(
                    "Leak watch: {} ({}) +{}",
                    w.name,
                    w.pid,
                    format_bytes(w.growth_bytes)
                );
                logger.log(&format!(
                    "[leak-watch] {} (PID {}) grew steadily from {} to {} (+{})",
                    w.name,
                    w.pid,
                    format_bytes(w.start_bytes),
                    format_bytes(w.current_bytes),
                    format_bytes(w.growth_bytes)
                ));
                last_auto_note = msg;
            }

            if auto_enabled {
                let min_ws_bytes = config.min_trim_working_set_mib * 1024 * 1024;
                let cooldown_ready = last_clean
                    .map(|t| now.duration_since(t).as_secs() >= config.cooldown_secs)
                    .unwrap_or(true);

                match pressure {
                    MemoryPressure::Green => {
                        if config.enable_app_nap {
                            let mut newly_napped = 0usize;
                            for p in &processes {
                                if p.pid == self_pid
                                    || fg_pid == Some(p.pid)
                                    || config.is_excluded(&p.name)
                                    || p.working_set_bytes < min_ws_bytes
                                    || napped_pids.contains(&p.pid)
                                {
                                    continue;
                                }
                                let idle_secs = last_foreground_seen
                                    .get(&p.pid)
                                    .map(|t| now.duration_since(*t).as_secs())
                                    .unwrap_or(0);
                                if idle_secs >= config.app_nap_idle_secs
                                    && set_process_app_nap(p.pid, AppNapTier::Low)
                                {
                                    napped_pids.insert(p.pid);
                                    newly_napped += 1;
                                }
                            }
                            if newly_napped > 0 {
                                last_auto_note =
                                    format!("App Nap engaged on {newly_napped} idle app(s)");
                                if verbose {
                                    logger.log(&format!("[app-nap] {last_auto_note}"));
                                }
                            }
                        }
                    }

                    MemoryPressure::Yellow | MemoryPressure::Red => {
                        let is_red = pressure == MemoryPressure::Red;
                        let nap_tier = if is_red {
                            AppNapTier::VeryLow
                        } else {
                            AppNapTier::Low
                        };

                        if cooldown_ready {
                            let act_start = Instant::now();
                            let mut trimmed = 0usize;
                            let mut napped = 0usize;

                            for p in &processes {
                                if p.pid == self_pid
                                    || fg_pid == Some(p.pid)
                                    || config.is_excluded(&p.name)
                                {
                                    continue;
                                }
                                if !is_red && p.working_set_bytes < min_ws_bytes {
                                    continue;
                                }

                                let idle_secs = last_foreground_seen
                                    .get(&p.pid)
                                    .map(|t| now.duration_since(*t).as_secs())
                                    .unwrap_or(0);

                                if is_red || idle_secs >= config.app_nap_idle_secs {
                                    if config.enable_app_nap
                                        && set_process_app_nap(p.pid, nap_tier)
                                        && napped_pids.insert(p.pid)
                                    {
                                        napped += 1;
                                    }
                                    if config.trim_idle_on_auto && trim_single_process(p.pid) {
                                        trimmed += 1;
                                    }
                                }
                            }

                            let mut standby_purged = false;
                            if config.purge_standby_on_auto && elevated {
                                let standby_bytes = snapshot
                                    .memory_lists
                                    .as_ref()
                                    .map(|m| m.standby_bytes)
                                    .unwrap_or(0);
                                if is_red
                                    || standby_bytes >= config.min_standby_mib * 1024 * 1024
                                {
                                    let cmd = if is_red {
                                        MemoryListCommand::PurgeStandbyList
                                    } else {
                                        MemoryListCommand::PurgeLowPriorityStandbyList
                                    };
                                    standby_purged = execute_memory_list_command(cmd).is_ok();
                                }
                            }

                            trim_self_working_set();
                            last_clean = Some(now);
                            let act_ms = act_start.elapsed().as_millis();
                            last_auto_note = format!(
                                "{pressure} clean in {act_ms}ms: trimmed {trimmed}, napped {napped}{}",
                                if standby_purged {
                                    ", standby purged"
                                } else {
                                    ""
                                }
                            );
                            logger.log(&format!("[{pressure}-action] {last_auto_note}"));
                        }
                    }
                }
            }

            if let Some(shared) = &shared_state {
                if let Ok(mut guard) = shared.lock() {
                    let g = &mut *guard;
                    g.top_processes.clear();
                    for p in processes.iter() {
                        if !config.is_excluded(&p.name) && p.pid != self_pid {
                            g.top_processes.push(p.clone());
                            if g.top_processes.len() >= 7 {
                                break;
                            }
                        }
                    }
                    g.leak_pids.clear();
                    for p in &g.top_processes {
                        if leak_detector.is_flagged(p.pid) {
                            g.leak_pids.insert(p.pid);
                        }
                    }
                    g.napped_pids = napped_pids.clone();
                    g.snapshot = Some(snapshot);
                    g.pressure = pressure;
                    g.scan_duration_us = scan_duration_us;
                    if !last_auto_note.is_empty() {
                        g.last_auto_note = last_auto_note.clone();
                    }
                }
            }
        }

        let deadline = Instant::now() + poll_step;
        while running.load(Ordering::SeqCst) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(250));
        }
    }

    for pid in napped_pids.drain() {
        restore_process_priority(pid);
    }
    logger.log("ram-optimizer watch stopped cleanly; all App Nap priorities restored.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::telemetry::MemoryListBreakdown;

    fn mock_snapshot(
        total_gib: u64,
        avail_gib: u64,
        commit_used_gib: u64,
        commit_limit_gib: u64,
    ) -> SystemMemorySnapshot {
        let gib = 1024 * 1024 * 1024;
        SystemMemorySnapshot {
            total_physical_bytes: total_gib * gib,
            available_physical_bytes: avail_gib * gib,
            used_physical_bytes: (total_gib - avail_gib) * gib,
            memory_load_percent: (((total_gib - avail_gib) * 100) / total_gib) as u32,
            commit_total_bytes: commit_used_gib * gib,
            commit_limit_bytes: commit_limit_gib * gib,
            page_size_bytes: 4096,
            process_count: 100,
            memory_compression_active: true,
            memory_lists: Some(MemoryListBreakdown {
                zeroed_bytes: 0,
                free_bytes: 0,
                modified_bytes: 0,
                standby_bytes: 2 * gib,
                standby_by_priority_bytes: [0; 8],
            }),
        }
    }

    #[test]
    fn classifies_green_yellow_red_pressure() {
        let cfg = OptimizerConfig::default();
        assert_eq!(
            classify_pressure(&mock_snapshot(16, 8, 8, 24), &cfg),
            MemoryPressure::Green
        );
        assert_eq!(
            classify_pressure(&mock_snapshot(16, 3, 12, 24), &cfg),
            MemoryPressure::Yellow
        );
        assert_eq!(
            classify_pressure(&mock_snapshot(16, 1, 22, 24), &cfg),
            MemoryPressure::Red
        );
    }
}
