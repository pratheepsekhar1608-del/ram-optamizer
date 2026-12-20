use crate::privileges::to_wide;
use serde::Serialize;
use std::collections::HashMap;
use std::ffi::{c_void, CStr};
use std::mem::{size_of, zeroed};
use std::sync::OnceLock;
use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::ProcessStatus::{GetPerformanceInfo, PERFORMANCE_INFORMATION};
use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
use windows_sys::Win32::UI::WindowsAndMessaging::{GetForegroundWindow, GetWindowThreadProcessId};

const SYSTEM_PROCESS_INFORMATION_CLASS: u32 = 5;
const SYSTEM_MEMORY_LIST_INFORMATION_CLASS: u32 = 80;
const STATUS_INFO_LENGTH_MISMATCH: i32 = -1073741820; // 0xC0000004

type NtQuerySystemInformationFn = unsafe extern "system" fn(
    system_information_class: u32,
    system_information: *mut c_void,
    system_information_length: u32,
    return_length: *mut u32,
) -> i32;

static NT_QUERY_SYS_INFO: OnceLock<Option<NtQuerySystemInformationFn>> = OnceLock::new();

fn nt_query_system_information() -> Option<NtQuerySystemInformationFn> {
    *NT_QUERY_SYS_INFO.get_or_init(|| unsafe {
        let ntdll_name = to_wide("ntdll.dll");
        let ntdll = GetModuleHandleW(ntdll_name.as_ptr());
        if ntdll.is_null() {
            return None;
        }
        let proc_name = CStr::from_bytes_with_nul_unchecked(b"NtQuerySystemInformation\0");
        let proc_addr = GetProcAddress(ntdll, proc_name.as_ptr().cast::<u8>())?;
        Some(std::mem::transmute::<_, NtQuerySystemInformationFn>(proc_addr))
    })
}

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
    pub private_working_set_bytes: u64,
    pub private_bytes: u64,
    pub page_fault_count: u32,
}

/// Reusable single-syscall process scanner using `NtQuerySystemInformation(SystemProcessInformation)`.
/// Avoids ToolHelp snapshots and hundreds of per-PID `OpenProcess` calls.
pub struct SystemScanner {
    /// 8-byte aligned scratch buffer reused across scans.
    buffer: Vec<u64>,
}

impl Default for SystemScanner {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemScanner {
    pub fn new() -> Self {
        // Pre-allocate ~384 KiB (enough for ~400-500 processes in one syscall without resizing).
        Self {
            buffer: vec![0u64; (384 * 1024) / size_of::<u64>()],
        }
    }

    /// Scans all processes in a single NT kernel call, filling `out` (sorted by working set desc)
    /// and returning whether Windows `Memory Compression` is active.
    pub fn scan_processes_into(&mut self, out: &mut Vec<ProcessMemoryInfo>) -> Result<bool, String> {
        let nt_query = nt_query_system_information()
            .ok_or_else(|| "NtQuerySystemInformation unavailable".to_string())?;

        loop {
            let cap_bytes = (self.buffer.len() * size_of::<u64>()) as u32;
            let mut returned = 0u32;
            let status = unsafe {
                nt_query(
                    SYSTEM_PROCESS_INFORMATION_CLASS,
                    self.buffer.as_mut_ptr().cast::<c_void>(),
                    cap_bytes,
                    &mut returned,
                )
            };

            if status == STATUS_INFO_LENGTH_MISMATCH {
                let target_bytes = (returned as usize).saturating_add(32 * 1024);
                let target_u64s = target_bytes.div_ceil(size_of::<u64>());
                if self.buffer.len() < target_u64s {
                    self.buffer.resize(target_u64s, 0);
                }
                continue;
            }

            if status != 0 {
                return Err(format!(
                    "NtQuerySystemInformation(SystemProcessInformation) failed: NTSTATUS 0x{status:08X}"
                ));
            }
            break;
        }

        out.clear();
        let mut compression_active = false;
        let base = self.buffer.as_ptr().cast::<u8>();
        let buf_bytes = self.buffer.len() * size_of::<u64>();
        let mut offset: usize = 0;

        #[cfg(target_pointer_width = "64")]
        unsafe {
            while offset + 0xD0 <= buf_bytes {
                let node = base.add(offset);
                let next_offset = *(node.add(0x00) as *const u32) as usize;
                let ws_private = *(node.add(0x08) as *const u64);
                let name_len_bytes = *(node.add(0x38) as *const u16) as usize;
                let name_ptr = *(node.add(0x40) as *const *const u16);
                let pid = (*(node.add(0x50) as *const usize)) as u32;
                let page_faults = *(node.add(0x80) as *const u32);
                let working_set = *(node.add(0x90) as *const usize) as u64;
                let private_bytes = *(node.add(0xC8) as *const usize) as u64;

                let name = if name_len_bytes >= 2 && !name_ptr.is_null() {
                    let chars = name_len_bytes / 2;
                    let slice = std::slice::from_raw_parts(name_ptr, chars);
                    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
                    String::from_utf16_lossy(&slice[..end])
                } else if pid == 0 {
                    "System Idle Process".to_string()
                } else {
                    format!("pid-{pid}")
                };

                if name.eq_ignore_ascii_case("Memory Compression") {
                    compression_active = true;
                }

                if pid > 4 {
                    out.push(ProcessMemoryInfo {
                        pid,
                        name,
                        working_set_bytes: working_set,
                        private_working_set_bytes: ws_private,
                        private_bytes,
                        page_fault_count: page_faults,
                    });
                }

                if next_offset == 0 {
                    break;
                }
                offset = offset.saturating_add(next_offset);
            }
        }

        out.sort_unstable_by(|a, b| b.working_set_bytes.cmp(&a.working_set_bytes));
        Ok(compression_active)
    }
}

/// Captures system-wide physical memory, commit charge, compression status, and page list breakdown.
pub fn capture_system_memory() -> Result<SystemMemorySnapshot, String> {
    let mut scanner = SystemScanner::new();
    let mut scratch = Vec::new();
    let compression = scanner.scan_processes_into(&mut scratch).unwrap_or(false);
    capture_system_memory_fast(compression)
}

/// Fast path when `memory_compression_active` was already discovered by a persistent `SystemScanner`.
pub fn capture_system_memory_fast(memory_compression_active: bool) -> Result<SystemMemorySnapshot, String> {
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

/// Queries `NtQuerySystemInformation(SystemMemoryListInformation)` to inspect Standby/Modified/Free lists.
fn query_memory_list_breakdown(page_size: u64) -> Result<MemoryListBreakdown, String> {
    let nt_query = nt_query_system_information()
        .ok_or_else(|| "NtQuerySystemInformation unavailable".to_string())?;

    unsafe {
        let mut info = SystemMemoryListInformation::default();
        let mut ret_len = 0u32;
        let status = nt_query(
            SYSTEM_MEMORY_LIST_INFORMATION_CLASS,
            (&mut info as *mut SystemMemoryListInformation).cast::<c_void>(),
            size_of::<SystemMemoryListInformation>() as u32,
            &mut ret_len,
        );

        if status != 0 {
            return Err(format!(
                "NtQuerySystemInformation failed: NTSTATUS 0x{status:08X}"
            ));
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

/// One-shot convenience wrapper around `SystemScanner`.
pub fn list_processes_by_memory() -> Result<Vec<ProcessMemoryInfo>, String> {
    let mut scanner = SystemScanner::new();
    let mut procs = Vec::with_capacity(512);
    scanner.scan_processes_into(&mut procs)?;
    Ok(procs)
}

/// Tracks per-PID private memory history to flag steady, non-shrinking memory growth (potential leaks).
#[derive(Debug, Default)]
pub struct LeakDetector {
    history: HashMap<u32, (String, Vec<u64>)>,
    last_alerted: HashMap<u32, u64>,
    flagged_pids: HashMap<u32, u64>,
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
    pub fn is_flagged(&self, pid: u32) -> bool {
        self.flagged_pids.contains_key(&pid)
    }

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
                self.flagged_pids.remove(&proc_info.pid);
            }

            entry.1.push(proc_info.private_bytes);
            if entry.1.len() > window {
                entry.1.remove(0);
            }

            if entry.1.len() == window {
                let first = entry.1[0];
                let last = entry.1[window - 1];
                let growth = last.saturating_sub(first);

                let non_decreasing = entry
                    .1
                    .windows(2)
                    .all(|w| w[1] + (1024 * 1024) >= w[0]);

                if non_decreasing && growth >= growth_threshold_bytes {
                    self.flagged_pids.insert(proc_info.pid, growth);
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
        self.flagged_pids.retain(|pid, _| active_pids.contains_key(pid));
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
