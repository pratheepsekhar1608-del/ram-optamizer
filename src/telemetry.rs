use crate::privileges::{to_wide, OwnedHandle};
use serde::Serialize;
use std::collections::HashMap;
use std::ffi::{c_void, CStr};
use std::mem::{size_of, zeroed};
use windows_sys::Win32::Foundation::{GetLastError, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::ProcessStatus::{
    GetPerformanceInfo, GetProcessMemoryInfo, PERFORMANCE_INFORMATION, PROCESS_MEMORY_COUNTERS,
    PROCESS_MEMORY_COUNTERS_EX,
};
use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{GetForegroundWindow, GetWindowThreadProcessId};

const SYSTEM_MEMORY_LIST_INFORMATION_CLASS: u32 = 80;

type NtQuerySystemInformationFn = unsafe extern "system" fn(
    system_information_class: u32,
    system_information: *mut c_void,
    system_information_length: u32,
    return_length: *mut u32,
) -> i32;

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct SystemMemoryListInformation {
    zero_page_count: usize,
    free_page_count: usize,
    modified_page_count: usize,
    modified_no_write_page_count: usize,
    bad_page_count: usize,
    page_count_by_priority: [usize; 8],
    repurposed_pages_by_priority: [usize; 8],
    modified_page_count_page_file: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct MemoryListBreakdown {
    pub zeroed_bytes: u64,
    pub free_bytes: u64,
    pub modified_bytes: u64,
    pub standby_bytes: u64,
    pub standby_by_priority_bytes: [u64; 8],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum MemoryPressure {
    Green,
    Yellow,
    Red,
}

impl std::fmt::Display for MemoryPressure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MemoryPressure::Green => write!(f, "GREEN"),
            MemoryPressure::Yellow => write!(f, "YELLOW"),
            MemoryPressure::Red => write!(f, "RED"),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SystemMemorySnapshot {
    pub total_physical_bytes: u64,
    pub available_physical_bytes: u64,
    pub used_physical_bytes: u64,
    pub memory_load_percent: u32,
    pub commit_total_bytes: u64,
    pub commit_limit_bytes: u64,
    pub page_size_bytes: u64,
    pub process_count: u32,
    pub memory_compression_active: bool,
    pub memory_lists: Option<MemoryListBreakdown>,
}

impl SystemMemorySnapshot {
    pub fn available_percent(&self) -> f64 {
        if self.total_physical_bytes == 0 {
            return 0.0;
        }
        (self.available_physical_bytes as f64 / self.total_physical_bytes as f64) * 100.0
    }

    pub fn commit_percent(&self) -> f64 {
        if self.commit_limit_bytes == 0 {
            return 0.0;
        }
        (self.commit_total_bytes as f64 / self.commit_limit_bytes as f64) * 100.0
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ProcessMemoryInfo {
    pub pid: u32,
    pub name: String,
    pub working_set_bytes: u64,
    pub private_bytes: u64,
    pub page_fault_count: u32,
}

/// Captures system-wide physical memory, commit charge, and (when permitted) page list breakdown.
pub fn capture_system_memory() -> Result<SystemMemorySnapshot, String> {
    let mem_status = unsafe {
        let mut ms: MEMORYSTATUSEX = zeroed();
        ms.dwLength = size_of::<MEMORYSTATUSEX>() as u32;
        if GlobalMemoryStatusEx(&mut ms) == 0 {
            return Err(format!(
                "GlobalMemoryStatusEx failed with Win32 error {}",
                GetLastError()
            ));
        }
        ms
    };

    let perf_info = unsafe {
        let mut pi: PERFORMANCE_INFORMATION = zeroed();
        pi.cb = size_of::<PERFORMANCE_INFORMATION>() as u32;
        if GetPerformanceInfo(&mut pi, pi.cb) == 0 {
            return Err(format!(
                "GetPerformanceInfo failed with Win32 error {}",
                GetLastError()
            ));
        }
        pi
    };

    let page_size = perf_info.PageSize as u64;
    let memory_lists = query_memory_list_breakdown(page_size).ok();
    let memory_compression_active = is_memory_compression_running();

    Ok(SystemMemorySnapshot {
        total_physical_bytes: mem_status.ullTotalPhys,
        available_physical_bytes: mem_status.ullAvailPhys,
        used_physical_bytes: mem_status
            .ullTotalPhys
            .saturating_sub(mem_status.ullAvailPhys),
        memory_load_percent: mem_status.dwMemoryLoad,
        commit_total_bytes: (perf_info.CommitTotal as u64) * page_size,
        commit_limit_bytes: (perf_info.CommitLimit as u64) * page_size,
        page_size_bytes: page_size,
        process_count: perf_info.ProcessCount,
        memory_compression_active,
        memory_lists,
    })
}

/// Checks whether the Windows kernel "Memory Compression" system process is active.
pub fn is_memory_compression_running() -> bool {
    unsafe {
        let snapshot: HANDLE = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot == INVALID_HANDLE_VALUE || snapshot.is_null() {
            return false;
        }
        let _guard = OwnedHandle(snapshot);

        let mut entry: PROCESSENTRY32W = zeroed();
        entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snapshot, &mut entry) == 0 {
            return false;
        }

        loop {
            let name = utf16_slice_to_string(&entry.szExeFile);
            if name.eq_ignore_ascii_case("Memory Compression") {
                return true;
            }
            if Process32NextW(snapshot, &mut entry) == 0 {
                break;
            }
        }
    }
    false
}

/// Queries `NtQuerySystemInformation(SystemMemoryListInformation)` to inspect Standby/Modified/Free lists.
/// Note: requires `SeProfileSingleProcessPrivilege` (typically Administrator).
fn query_memory_list_breakdown(page_size: u64) -> Result<MemoryListBreakdown, String> {
    unsafe {
        let ntdll_name = to_wide("ntdll.dll");
        let ntdll = GetModuleHandleW(ntdll_name.as_ptr());
        if ntdll.is_null() {
            return Err("Failed to locate ntdll.dll".to_string());
        }

        let proc_name = CStr::from_bytes_with_nul_unchecked(b"NtQuerySystemInformation\0");
        let proc_addr = GetProcAddress(ntdll, proc_name.as_ptr().cast::<u8>());
        let Some(func) = proc_addr else {
            return Err("NtQuerySystemInformation not found in ntdll.dll".to_string());
        };
        let nt_query: NtQuerySystemInformationFn = std::mem::transmute(func);

        let mut info = SystemMemoryListInformation::default();
        let mut ret_len = 0u32;
        let status = nt_query(
            SYSTEM_MEMORY_LIST_INFORMATION_CLASS,
            (&mut info as *mut SystemMemoryListInformation).cast::<c_void>(),
            size_of::<SystemMemoryListInformation>() as u32,
            &mut ret_len,
        );

        if status != 0 {
            return Err(format!("NtQuerySystemInformation failed: NTSTATUS 0x{status:08X}"));
        }

        let mut standby_by_priority_bytes = [0u64; 8];
        let mut standby_pages: u64 = 0;
        for (i, &pages) in info.page_count_by_priority.iter().enumerate() {
            let p = pages as u64;
            standby_by_priority_bytes[i] = p * page_size;
            standby_pages = standby_pages.saturating_add(p);
        }

        Ok(MemoryListBreakdown {
            zeroed_bytes: (info.zero_page_count as u64) * page_size,
            free_bytes: (info.free_page_count as u64) * page_size,
            modified_bytes: (info.modified_page_count as u64) * page_size,
            standby_bytes: standby_pages * page_size,
            standby_by_priority_bytes,
        })
    }
}

/// Returns the PID owning the currently focused foreground window, if any.
pub fn foreground_pid() -> Option<u32> {
    unsafe {
        let hwnd = GetForegroundWindow();
        if hwnd.is_null() {
            return None;
        }
        let mut pid: u32 = 0;
        GetWindowThreadProcessId(hwnd, &mut pid);
        if pid == 0 {
            None
        } else {
            Some(pid)
        }
    }
}

/// Enumerates accessible processes along with their Working Set and Private Bytes.
pub fn list_processes_by_memory() -> Result<Vec<ProcessMemoryInfo>, String> {
    unsafe {
        let snapshot: HANDLE = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot == INVALID_HANDLE_VALUE || snapshot.is_null() {
            return Err(format!(
                "CreateToolhelp32Snapshot failed with Win32 error {}",
                GetLastError()
            ));
        }
        let _snap_guard = OwnedHandle(snapshot);

        let mut entry: PROCESSENTRY32W = zeroed();
        entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;

        if Process32FirstW(snapshot, &mut entry) == 0 {
            return Err(format!(
                "Process32FirstW failed with Win32 error {}",
                GetLastError()
            ));
        }

        let mut results = Vec::new();
        loop {
            let pid = entry.th32ProcessID;
            if pid > 4 {
                let name = utf16_slice_to_string(&entry.szExeFile);
                if let Some((ws, priv_bytes, faults)) = read_process_counters(pid) {
                    results.push(ProcessMemoryInfo {
                        pid,
                        name,
                        working_set_bytes: ws,
                        private_bytes: priv_bytes,
                        page_fault_count: faults,
                    });
                }
            }

            if Process32NextW(snapshot, &mut entry) == 0 {
                break;
            }
        }

        results.sort_by(|a, b| b.working_set_bytes.cmp(&a.working_set_bytes));
        Ok(results)
    }
}

fn read_process_counters(pid: u32) -> Option<(u64, u64, u32)> {
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, 0, pid);
        let handle = if handle.is_null() {
            // Fallback to limited query only if VM_READ is denied.
            OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid)
        } else {
            handle
        };
        if handle.is_null() {
            return None;
        }
        let _guard = OwnedHandle(handle);

        let mut counters: PROCESS_MEMORY_COUNTERS_EX = zeroed();
        counters.cb = size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32;
        let ok = GetProcessMemoryInfo(
            handle,
            (&mut counters as *mut PROCESS_MEMORY_COUNTERS_EX).cast::<PROCESS_MEMORY_COUNTERS>(),
            counters.cb,
        );
        if ok == 0 {
            return None;
        }

        Some((
            counters.WorkingSetSize as u64,
            counters.PrivateUsage as u64,
            counters.PageFaultCount,
        ))
    }
}

fn utf16_slice_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

/// Tracks per-PID private memory history to flag steady, non-shrinking memory growth (potential leaks).
#[derive(Debug, Default)]
pub struct LeakDetector {
    history: HashMap<u32, (String, Vec<u64>)>,
    last_alerted: HashMap<u32, u64>,
}

#[derive(Debug, Clone)]
pub struct LeakWarning {
    pub pid: u32,
    pub name: String,
    pub start_bytes: u64,
    pub current_bytes: u64,
    pub growth_bytes: u64,
}

impl LeakDetector {
    pub fn record_and_detect(
        &mut self,
        processes: &[ProcessMemoryInfo],
        window_size: usize,
        growth_threshold_bytes: u64,
    ) -> Vec<LeakWarning> {
        let window = window_size.max(3);
        let mut active_pids = HashMap::with_capacity(processes.len());
        let mut warnings = Vec::new();

        for proc_info in processes {
            active_pids.insert(proc_info.pid, ());
            let entry = self
                .history
                .entry(proc_info.pid)
                .or_insert_with(|| (proc_info.name.clone(), Vec::with_capacity(window)));

            if entry.0 != proc_info.name {
                entry.0 = proc_info.name.clone();
                entry.1.clear();
            }

            entry.1.push(proc_info.private_bytes);
            if entry.1.len() > window {
                entry.1.remove(0);
            }

            if entry.1.len() == window {
                let first = entry.1[0];
                let last = entry.1[window - 1];
                let growth = last.saturating_sub(first);

                // Count steps where private memory did not drop significantly (allow tiny 1 MiB jitter).
                let non_decreasing = entry
                    .1
                    .windows(2)
                    .all(|w| w[1] + (1024 * 1024) >= w[0]);

                if non_decreasing && growth >= growth_threshold_bytes {
                    let prev_alert = self.last_alerted.get(&proc_info.pid).copied().unwrap_or(0);
                    if last >= prev_alert + growth_threshold_bytes {
                        self.last_alerted.insert(proc_info.pid, last);
                        warnings.push(LeakWarning {
                            pid: proc_info.pid,
                            name: proc_info.name.clone(),
                            start_bytes: first,
                            current_bytes: last,
                            growth_bytes: growth,
                        });
                    }
                }
            }
        }

        self.history.retain(|pid, _| active_pids.contains_key(pid));
        self.last_alerted.retain(|pid, _| active_pids.contains_key(pid));
        warnings
    }
}

pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.0} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}
