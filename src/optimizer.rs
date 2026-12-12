use crate::config::OptimizerConfig;
use crate::privileges::{enable_privilege, to_wide, OwnedHandle};
use crate::telemetry::{
    capture_system_memory, foreground_pid, list_processes_by_memory, SystemMemorySnapshot,
};
use serde::Serialize;
use std::ffi::{c_void, CStr};
use std::mem::size_of;
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::ProcessStatus::EmptyWorkingSet;
use windows_sys::Win32::System::Threading::{
    OpenProcess, ProcessMemoryPriority, ProcessPowerThrottling, SetProcessInformation,
    MEMORY_PRIORITY_INFORMATION, MEMORY_PRIORITY_LOW, MEMORY_PRIORITY_NORMAL,
    MEMORY_PRIORITY_VERY_LOW, PROCESS_POWER_THROTTLING_CURRENT_VERSION,
    PROCESS_POWER_THROTTLING_EXECUTION_SPEED, PROCESS_POWER_THROTTLING_STATE,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SET_INFORMATION, PROCESS_SET_QUOTA,
};

const SYSTEM_MEMORY_LIST_INFORMATION_CLASS: u32 = 80;

#[repr(i32)]
#[derive(Debug, Clone, Copy)]
pub enum MemoryListCommand {
    FlushModifiedList = 3,
    PurgeStandbyList = 4,
    PurgeLowPriorityStandbyList = 5,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppNapTier {
    /// Mild background throttling (macOS App Nap equivalent): Low Memory Priority + EcoQoS.
    Low,
    /// Aggressive throttling under Red memory pressure: Very Low Memory Priority + EcoQoS.
    VeryLow,
}

type NtSetSystemInformationFn = unsafe extern "system" fn(
    system_information_class: u32,
    system_information: *mut c_void,
    system_information_length: u32,
) -> i32;

#[derive(Debug, Clone, Serialize)]
pub struct TrimReport {
    pub dry_run: bool,
    pub trimmed_processes: usize,
    pub skipped_excluded: usize,
    pub skipped_foreground: usize,
    pub skipped_below_threshold: usize,
    pub access_denied: usize,
    pub estimated_ws_freed_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct CleanSummary {
    pub before: SystemMemorySnapshot,
    pub after: SystemMemorySnapshot,
    pub trim_report: Option<TrimReport>,
    pub standby_purged: bool,
    pub standby_error: Option<String>,
    pub modified_flushed: bool,
}

/// Puts an idle background process into macOS-style App Nap using Windows EcoQoS
/// (`ProcessPowerThrottling`) and lowered page priority (`ProcessMemoryPriority`),
/// signaling the kernel to compress/reclaim its inactive pages before active apps.
pub fn set_process_app_nap(pid: u32, tier: AppNapTier) -> bool {
    let mem_prio = match tier {
        AppNapTier::Low => MEMORY_PRIORITY_LOW as u32,
        AppNapTier::VeryLow => MEMORY_PRIORITY_VERY_LOW as u32,
    };
    apply_process_qos_and_priority(pid, true, mem_prio)
}

/// Immediately restores normal CPU and Memory Priority when a process returns to the
/// foreground or when the daemon exits.
pub fn restore_process_priority(pid: u32) -> bool {
    apply_process_qos_and_priority(pid, false, MEMORY_PRIORITY_NORMAL as u32)
}

fn apply_process_qos_and_priority(pid: u32, throttle: bool, memory_priority: u32) -> bool {
    unsafe {
        let handle = OpenProcess(
            PROCESS_SET_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION,
            0,
            pid,
        );
        if handle.is_null() {
            return false;
        }
        let _guard = OwnedHandle(handle);

        let mut mem_info = MEMORY_PRIORITY_INFORMATION {
            MemoryPriority: memory_priority,
        };
        let mem_ok = SetProcessInformation(
            handle,
            ProcessMemoryPriority,
            (&mut mem_info as *mut MEMORY_PRIORITY_INFORMATION).cast::<c_void>(),
            size_of::<MEMORY_PRIORITY_INFORMATION>() as u32,
        ) != 0;

        let mut power_state = PROCESS_POWER_THROTTLING_STATE {
            Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION as u32,
            ControlMask: PROCESS_POWER_THROTTLING_EXECUTION_SPEED as u32,
            StateMask: if throttle {
                PROCESS_POWER_THROTTLING_EXECUTION_SPEED as u32
            } else {
                0
            },
        };
        let power_ok = SetProcessInformation(
            handle,
            ProcessPowerThrottling,
            (&mut power_state as *mut PROCESS_POWER_THROTTLING_STATE).cast::<c_void>(),
            size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
        ) != 0;

        mem_ok || power_ok
    }
}

/// Trims a single process's working set if accessible.
pub fn trim_single_process(pid: u32) -> bool {
    unsafe {
        let handle = OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SET_QUOTA,
            0,
            pid,
        );
        if handle.is_null() {
            return false;
        }
        let _guard = OwnedHandle(handle);
        EmptyWorkingSet(handle) != 0
    }
}

/// Safely trims working sets of eligible background processes.
pub fn trim_idle_working_sets(
    config: &OptimizerConfig,
    include_foreground: bool,
    dry_run: bool,
) -> Result<TrimReport, String> {
    let processes = list_processes_by_memory()?;
    let fg_pid = foreground_pid();
    let current_pid = std::process::id();
    let min_ws_bytes = config.min_trim_working_set_mib * 1024 * 1024;

    let mut report = TrimReport {
        dry_run,
        trimmed_processes: 0,
        skipped_excluded: 0,
        skipped_foreground: 0,
        skipped_below_threshold: 0,
        access_denied: 0,
        estimated_ws_freed_bytes: 0,
    };

    for proc_info in processes {
        if proc_info.pid == current_pid || config.is_excluded(&proc_info.name) {
            report.skipped_excluded += 1;
            continue;
        }

        if !include_foreground && fg_pid == Some(proc_info.pid) {
            report.skipped_foreground += 1;
            continue;
        }

        if proc_info.working_set_bytes < min_ws_bytes {
            report.skipped_below_threshold += 1;
            continue;
        }

        if dry_run {
            report.trimmed_processes += 1;
            report.estimated_ws_freed_bytes = report
                .estimated_ws_freed_bytes
                .saturating_add(proc_info.working_set_bytes.saturating_sub(proc_info.private_bytes));
            continue;
        }

        if trim_single_process(proc_info.pid) {
            report.trimmed_processes += 1;
            report.estimated_ws_freed_bytes = report
                .estimated_ws_freed_bytes
                .saturating_add(proc_info.working_set_bytes.saturating_sub(proc_info.private_bytes));
        } else {
            report.access_denied += 1;
        }
    }

    Ok(report)
}

/// Executes a `SYSTEM_MEMORY_LIST_COMMAND` via `NtSetSystemInformation`.
/// Requires Administrator privileges (`SeProfileSingleProcessPrivilege`).
pub fn execute_memory_list_command(cmd: MemoryListCommand) -> Result<(), String> {
    enable_privilege("SeProfileSingleProcessPrivilege")?;

    unsafe {
        let ntdll_name = to_wide("ntdll.dll");
        let ntdll = GetModuleHandleW(ntdll_name.as_ptr());
        if ntdll.is_null() {
            return Err("Failed to locate ntdll.dll".to_string());
        }

        let proc_name = CStr::from_bytes_with_nul_unchecked(b"NtSetSystemInformation\0");
        let proc_addr = GetProcAddress(ntdll, proc_name.as_ptr().cast::<u8>());
        let Some(func) = proc_addr else {
            return Err("NtSetSystemInformation not found in ntdll.dll".to_string());
        };
        let nt_set: NtSetSystemInformationFn = std::mem::transmute(func);

        let mut command = cmd as i32;
        let status = nt_set(
            SYSTEM_MEMORY_LIST_INFORMATION_CLASS,
            (&mut command as *mut i32).cast::<c_void>(),
            size_of::<i32>() as u32,
        );

        if status != 0 {
            return Err(format!(
                "NtSetSystemInformation({cmd:?}) failed with NTSTATUS 0x{status:08X}"
            ));
        }
    }

    Ok(())
}

/// Runs a coordinated clean pass: optional working-set trim, optional modified flush, and optional Standby List purge.
pub fn run_clean_cycle(
    config: &OptimizerConfig,
    trim_working_sets: bool,
    purge_standby: bool,
    low_priority_standby_only: bool,
    flush_modified: bool,
    include_foreground: bool,
    dry_run: bool,
) -> Result<CleanSummary, String> {
    let before = capture_system_memory()?;

    let trim_report = if trim_working_sets {
        Some(trim_idle_working_sets(config, include_foreground, dry_run)?)
    } else {
        None
    };

    let mut modified_flushed = false;
    let mut standby_purged = false;
    let mut standby_error = None;

    if !dry_run && flush_modified {
        if let Err(err) = execute_memory_list_command(MemoryListCommand::FlushModifiedList) {
            standby_error = Some(err);
        } else {
            modified_flushed = true;
        }
    }

    if !dry_run && purge_standby {
        let cmd = if low_priority_standby_only {
            MemoryListCommand::PurgeLowPriorityStandbyList
        } else {
            MemoryListCommand::PurgeStandbyList
        };
        match execute_memory_list_command(cmd) {
            Ok(()) => standby_purged = true,
            Err(err) => {
                standby_error = Some(err);
            }
        }
    }

    let after = capture_system_memory()?;

    Ok(CleanSummary {
        before,
        after,
        trim_report,
        standby_purged,
        standby_error,
        modified_flushed,
    })
}
