use crate::config::OptimizerConfig;
use crate::monitor::{classify_pressure, run_watch_loop_with_signal, SharedMonitorState};
use crate::optimizer::run_clean_cycle;
use crate::privileges::{is_elevated, to_wide, trim_self_working_set};
use crate::telemetry::{
    capture_system_memory, format_bytes, list_processes_by_memory, MemoryPressure,
    ProcessMemoryInfo, SystemMemorySnapshot,
};
use std::collections::HashSet;
use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Instant;
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    BeginPaint, BitBlt, CreateBitmap, CreateCompatibleBitmap, CreateCompatibleDC, CreateFontW,
    CreatePen, CreateSolidBrush, DeleteDC, DeleteObject, DrawTextW, EndPaint, FillRect,
    InvalidateRect, RoundRect, SelectObject, SetBkMode, SetTextColor, CLEARTYPE_QUALITY,
    CLIP_DEFAULT_PRECIS, DEFAULT_CHARSET, DEFAULT_PITCH, DT_LEFT, DT_RIGHT, DT_SINGLELINE,
    FW_NORMAL, FW_SEMIBOLD, HDC, HFONT, OUT_DEFAULT_PRECIS, PAINTSTRUCT, PS_SOLID, SRCCOPY,
    TRANSPARENT,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Shell::{
    Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY,
    NOTIFYICONDATAW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreateIconIndirect, CreatePopupMenu, CreateWindowExW, DefWindowProcW,
    DestroyIcon, DestroyMenu, DestroyWindow, DispatchMessageW, GetClientRect, GetCursorPos,
    GetMessageW, GetSystemMetrics, GetWindowLongPtrW, IsWindowVisible, KillTimer, LoadCursorW,
    PostQuitMessage, RegisterClassW, RegisterWindowMessageW, SendMessageW, SetForegroundWindow,
    SetTimer, SetWindowLongPtrW, SetWindowTextW, ShowWindow, TrackPopupMenu, TranslateMessage,
    BS_PUSHBUTTON, CS_HREDRAW, CS_VREDRAW, GWLP_USERDATA, HICON, ICONINFO, IDC_ARROW, MF_CHECKED,
    MF_SEPARATOR, MF_STRING, MF_UNCHECKED, MSG, SM_CXSCREEN, SM_CYSCREEN, SW_HIDE, SW_RESTORE,
    SW_SHOW, TPM_BOTTOMALIGN, TPM_LEFTALIGN, WM_CLOSE, WM_COMMAND, WM_CREATE, WM_DESTROY,
    WM_ERASEBKGND, WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_PAINT, WM_RBUTTONUP, WM_SETFONT, WM_TIMER,
    WM_USER, WNDCLASSW, WS_CAPTION, WS_CHILD, WS_MINIMIZEBOX, WS_OVERLAPPED, WS_SYSMENU,
    WS_VISIBLE,
};

const WM_TRAY_ICON: u32 = WM_USER + 42;
const TIMER_REFRESH_ID: usize = 1;
const REFRESH_INTERVAL_MS: u32 = 1500;

const WIN_W: i32 = 536;
const WIN_H: i32 = 478;

const CMD_OPEN_STATUS: usize = 1001;
const CMD_CLEAN_NOW: usize = 1002;
const CMD_TOGGLE_AUTO: usize = 1003;
const CMD_EXIT: usize = 1004;

const BTN_CLEAN_ID: isize = 2001;
const BTN_AUTO_ID: isize = 2002;
const BTN_HIDE_ID: isize = 2003;
const BTN_QUIT_ID: isize = 2004;

struct TrayAppState {
    config: OptimizerConfig,
    running: Arc<AtomicBool>,
    auto_watch: Arc<AtomicBool>,
    shared: Arc<Mutex<SharedMonitorState>>,
    elevated: bool,
    snapshot: Option<SystemMemorySnapshot>,
    pressure: MemoryPressure,
    top_processes: Vec<ProcessMemoryInfo>,
    napped_pids: HashSet<u32>,
    leak_pids: HashSet<u32>,
    scan_duration_us: u64,
    last_action_note: String,
    tray_icon_added: bool,
    current_icon: HICON,
    taskbar_created_msg: u32,
    btn_clean: HWND,
    btn_auto: HWND,
    btn_hide: HWND,
    btn_quit: HWND,
    font_regular: HFONT,
    font_small: HFONT,
    font_bold: HFONT,
}

impl TrayAppState {
    fn sync_from_shared(&mut self) {
        let mut pulled = false;
        if let Ok(guard) = self.shared.lock() {
            if let Some(snap) = &guard.snapshot {
                self.snapshot = Some(snap.clone());
                self.pressure = guard.pressure;
                self.top_processes = guard.top_processes.clone();
                self.napped_pids = guard.napped_pids.clone();
                self.leak_pids = guard.leak_pids.clone();
                self.scan_duration_us = guard.scan_duration_us;
                if !guard.last_auto_note.is_empty() && self.last_action_note.starts_with("Ready") {
                    self.last_action_note = guard.last_auto_note.clone();
                }
                pulled = true;
            }
        }
        if !pulled {
            self.refresh_direct();
        }
    }

    fn refresh_direct(&mut self) {
        let t0 = Instant::now();
        if let Ok(procs) = list_processes_by_memory() {
            let self_pid = std::process::id();
            self.top_processes = procs
                .into_iter()
                .filter(|p| p.pid != self_pid && !self.config.is_excluded(&p.name))
                .take(7)
                .collect();
        }
        self.scan_duration_us = t0.elapsed().as_micros() as u64;
        if let Ok(snap) = capture_system_memory() {
            self.pressure = classify_pressure(&snap, &self.config);
            self.snapshot = Some(snap);
        }
    }

    fn perform_clean_now(&mut self) {
        match run_clean_cycle(
            &self.config,
            true,
            self.elevated,
            false,
            false,
            false,
            false,
        ) {
            Ok(summary) => {
                let gain = summary
                    .after
                    .available_physical_bytes
                    .saturating_sub(summary.before.available_physical_bytes);
                let trimmed = summary
                    .trim_report
                    .as_ref()
                    .map(|r| r.trimmed_processes)
                    .unwrap_or(0);
                let gain_str = format_bytes(gain);
                let standby_note = if summary.standby_purged {
                    ", standby purged"
                } else {
                    ""
                };
                self.last_action_note = format!(
                    "Turbo Clean in {} ms: +{gain_str} avail ({trimmed} apps trimmed{standby_note})",
                    summary.elapsed_ms
                );
                self.pressure = classify_pressure(&summary.after, &self.config);
                self.snapshot = Some(summary.after);
                self.refresh_direct();
            }
            Err(err) => {
                self.last_action_note = format!("Clean error: {err}");
            }
        }
    }

    fn update_auto_button_label(&self) {
        if !self.btn_auto.is_null() {
            let label = if self.auto_watch.load(Ordering::SeqCst) {
                to_wide("Auto-Optimize: ON")
            } else {
                to_wide("Auto-Optimize: OFF")
            };
            unsafe {
                SetWindowTextW(self.btn_auto, label.as_ptr());
            }
        }
    }

    fn update_tray_icon(&mut self, hwnd: HWND, force_add: bool) {
        let new_icon = create_pressure_icon(self.pressure);
        let tip_text = match &self.snapshot {
            Some(s) => format!(
                "RAM Optimizer v1.2 | {}% ({}/{}) | {}",
                s.memory_load_percent,
                format_bytes(s.used_physical_bytes),
                format_bytes(s.total_physical_bytes),
                self.pressure
            ),
            None => "RAM Optimizer v1.2".to_string(),
        };

        let mut nid: NOTIFYICONDATAW = unsafe { zeroed() };
        nid.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = hwnd;
        nid.uID = 1;
        nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        nid.uCallbackMessage = WM_TRAY_ICON;
        nid.hIcon = if !new_icon.is_null() {
            new_icon
        } else {
            self.current_icon
        };
        write_wide_fixed(&tip_text, &mut nid.szTip);

        unsafe {
            let msg = if force_add || !self.tray_icon_added {
                NIM_ADD
            } else {
                NIM_MODIFY
            };
            if Shell_NotifyIconW(msg, &nid) != 0 {
                self.tray_icon_added = true;
            }
            if !new_icon.is_null() {
                if !self.current_icon.is_null() {
                    DestroyIcon(self.current_icon);
                }
                self.current_icon = new_icon;
            }
        }
    }

    fn remove_tray_icon(&mut self, hwnd: HWND) {
        if self.tray_icon_added {
            let mut nid: NOTIFYICONDATAW = unsafe { zeroed() };
            nid.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
            nid.hWnd = hwnd;
            nid.uID = 1;
            unsafe {
                Shell_NotifyIconW(NIM_DELETE, &nid);
            }
            self.tray_icon_added = false;
        }
        if !self.current_icon.is_null() {
            unsafe {
                DestroyIcon(self.current_icon);
            }
            self.current_icon = std::ptr::null_mut();
        }
    }
}

/// Launches the lean v1.2 Win32 tray + double-buffered dashboard window.
pub fn run_tray_app(
    config: OptimizerConfig,
    start_minimized: bool,
    log_file: Option<PathBuf>,
) -> Result<(), String> {
    let running = Arc::new(AtomicBool::new(true));
    let auto_watch = Arc::new(AtomicBool::new(true));
    let shared = Arc::new(Mutex::new(SharedMonitorState::default()));

    let bg_cfg = config.clone();
    let bg_running = Arc::clone(&running);
    let bg_auto = Arc::clone(&auto_watch);
    let bg_shared = Arc::clone(&shared);
    let bg_handle = thread::spawn(move || {
        let _ = run_watch_loop_with_signal(
            &bg_cfg,
            false,
            true,
            log_file,
            bg_running,
            Some(bg_auto),
            Some(bg_shared),
        );
    });

    let elevated = is_elevated();
    let mut state = Box::new(TrayAppState {
        config,
        running: Arc::clone(&running),
        auto_watch,
        shared,
        elevated,
        snapshot: None,
        pressure: MemoryPressure::Green,
        top_processes: Vec::new(),
        napped_pids: HashSet::new(),
        leak_pids: HashSet::new(),
        scan_duration_us: 0,
        last_action_note: if elevated {
            "Ready (Admin: Standby purge + App Nap active)".to_string()
        } else {
            "Ready (Standard mode: run as Admin for Standby purge)".to_string()
        },
        tray_icon_added: false,
        current_icon: std::ptr::null_mut(),
        taskbar_created_msg: 0,
        btn_clean: std::ptr::null_mut(),
        btn_auto: std::ptr::null_mut(),
        btn_hide: std::ptr::null_mut(),
        btn_quit: std::ptr::null_mut(),
        font_regular: std::ptr::null_mut(),
        font_small: std::ptr::null_mut(),
        font_bold: std::ptr::null_mut(),
    });
    state.refresh_direct();

    unsafe {
        let hinstance = GetModuleHandleW(std::ptr::null()).cast();
        let class_name = to_wide("RamOptimizerTrayV12");
        let taskbar_msg_name = to_wide("TaskbarCreated");
        state.taskbar_created_msg = RegisterWindowMessageW(taskbar_msg_name.as_ptr());

        let wc = WNDCLASSW {
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(window_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinstance,
            hIcon: std::ptr::null_mut(),
            hCursor: LoadCursorW(std::ptr::null_mut(), IDC_ARROW),
            hbrBackground: std::ptr::null_mut(),
            lpszMenuName: std::ptr::null(),
            lpszClassName: class_name.as_ptr(),
        };
        RegisterClassW(&wc);

        let screen_w = GetSystemMetrics(SM_CXSCREEN);
        let screen_h = GetSystemMetrics(SM_CYSCREEN);
        let pos_x = ((screen_w - WIN_W) / 2).max(40);
        let pos_y = ((screen_h - WIN_H) / 2).max(40);

        let title = to_wide("RAM Optimizer v1.2");
        let style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;
        let state_ptr = Box::into_raw(state);

        let hwnd = CreateWindowExW(
            0,
            class_name.as_ptr(),
            title.as_ptr(),
            style,
            pos_x,
            pos_y,
            WIN_W,
            WIN_H,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            hinstance,
            state_ptr.cast::<c_void>(),
        );

        if hwnd.is_null() {
            drop(Box::from_raw(state_ptr));
            running.store(false, Ordering::SeqCst);
            let _ = bg_handle.join();
            return Err("Failed to create tray window".to_string());
        }

        if !start_minimized {
            ShowWindow(hwnd, SW_SHOW);
        }
        trim_self_working_set();

        let mut msg: MSG = zeroed();
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        drop(Box::from_raw(state_ptr));
    }

    running.store(false, Ordering::SeqCst);
    let _ = bg_handle.join();
    Ok(())
}

unsafe extern "system" fn window_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if msg == WM_CREATE {
        let create_struct =
            &*(lparam as *const windows_sys::Win32::UI::WindowsAndMessaging::CREATESTRUCTW);
        let state_ptr = create_struct.lpCreateParams as *mut TrayAppState;
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, state_ptr as isize);

        let state = &mut *state_ptr;
        let font_name = to_wide("Segoe UI");
        state.font_small = CreateFontW(
            -12,
            0,
            0,
            0,
            FW_NORMAL as i32,
            0,
            0,
            0,
            DEFAULT_CHARSET as u32,
            OUT_DEFAULT_PRECIS as u32,
            CLIP_DEFAULT_PRECIS as u32,
            CLEARTYPE_QUALITY as u32,
            DEFAULT_PITCH as u32,
            font_name.as_ptr(),
        );
        state.font_regular = CreateFontW(
            -13,
            0,
            0,
            0,
            FW_NORMAL as i32,
            0,
            0,
            0,
            DEFAULT_CHARSET as u32,
            OUT_DEFAULT_PRECIS as u32,
            CLIP_DEFAULT_PRECIS as u32,
            CLEARTYPE_QUALITY as u32,
            DEFAULT_PITCH as u32,
            font_name.as_ptr(),
        );
        state.font_bold = CreateFontW(
            -16,
            0,
            0,
            0,
            FW_SEMIBOLD as i32,
            0,
            0,
            0,
            DEFAULT_CHARSET as u32,
            OUT_DEFAULT_PRECIS as u32,
            CLIP_DEFAULT_PRECIS as u32,
            CLEARTYPE_QUALITY as u32,
            DEFAULT_PITCH as u32,
            font_name.as_ptr(),
        );

        let button_cls = to_wide("BUTTON");
        let lbl_clean = to_wide("Turbo Clean");
        let lbl_auto = to_wide("Auto-Optimize: ON");
        let lbl_hide = to_wide("Hide to Tray");
        let lbl_quit = to_wide("Quit");
        let btn_style = WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON as u32;

        state.btn_clean = CreateWindowExW(
            0,
            button_cls.as_ptr(),
            lbl_clean.as_ptr(),
            btn_style,
            16,
            400,
            124,
            30,
            hwnd,
            BTN_CLEAN_ID as _,
            create_struct.hInstance,
            std::ptr::null(),
        );
        state.btn_auto = CreateWindowExW(
            0,
            button_cls.as_ptr(),
            lbl_auto.as_ptr(),
            btn_style,
            148,
            400,
            154,
            30,
            hwnd,
            BTN_AUTO_ID as _,
            create_struct.hInstance,
            std::ptr::null(),
        );
        state.btn_hide = CreateWindowExW(
            0,
            button_cls.as_ptr(),
            lbl_hide.as_ptr(),
            btn_style,
            310,
            400,
            108,
            30,
            hwnd,
            BTN_HIDE_ID as _,
            create_struct.hInstance,
            std::ptr::null(),
        );
        state.btn_quit = CreateWindowExW(
            0,
            button_cls.as_ptr(),
            lbl_quit.as_ptr(),
            btn_style,
            426,
            400,
            78,
            30,
            hwnd,
            BTN_QUIT_ID as _,
            create_struct.hInstance,
            std::ptr::null(),
        );

        for btn in [
            state.btn_clean,
            state.btn_auto,
            state.btn_hide,
            state.btn_quit,
        ] {
            if !btn.is_null() && !state.font_regular.is_null() {
                SendMessageW(btn, WM_SETFONT, state.font_regular as usize, 1);
            }
        }

        state.update_auto_button_label();
        state.update_tray_icon(hwnd, true);
        SetTimer(hwnd, TIMER_REFRESH_ID, REFRESH_INTERVAL_MS, None);
        return 0;
    }

    let state_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut TrayAppState;
    if state_ptr.is_null() {
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    }
    let state = &mut *state_ptr;

    if state.taskbar_created_msg != 0 && msg == state.taskbar_created_msg {
        state.update_tray_icon(hwnd, true);
        return 0;
    }

    match msg {
        WM_ERASEBKGND => 1, // Handled by double-buffered WM_PAINT for zero flicker.

        WM_TIMER if wparam == TIMER_REFRESH_ID => {
            state.sync_from_shared();
            state.update_tray_icon(hwnd, false);
            if IsWindowVisible(hwnd) != 0 {
                InvalidateRect(hwnd, std::ptr::null(), 0);
            }
            0
        }

        WM_TRAY_ICON => {
            let event = (lparam as u32) & 0xFFFF;
            if event == WM_LBUTTONUP || event == WM_LBUTTONDBLCLK {
                toggle_window_visibility(hwnd);
            } else if event == WM_RBUTTONUP {
                show_context_menu(hwnd, state);
            }
            0
        }

        WM_COMMAND => {
            let cmd = wparam & 0xFFFF;
            if cmd == CMD_OPEN_STATUS {
                state.sync_from_shared();
                ShowWindow(hwnd, SW_RESTORE);
                ShowWindow(hwnd, SW_SHOW);
                SetForegroundWindow(hwnd);
                InvalidateRect(hwnd, std::ptr::null(), 0);
            } else if cmd == CMD_CLEAN_NOW || cmd == BTN_CLEAN_ID as usize {
                state.perform_clean_now();
                state.update_tray_icon(hwnd, false);
                InvalidateRect(hwnd, std::ptr::null(), 0);
            } else if cmd == CMD_TOGGLE_AUTO || cmd == BTN_AUTO_ID as usize {
                let prev = state.auto_watch.load(Ordering::SeqCst);
                state.auto_watch.store(!prev, Ordering::SeqCst);
                state.update_auto_button_label();
                state.last_action_note = if !prev {
                    "Auto-Optimize enabled (App Nap + pressure watch)".to_string()
                } else {
                    "Auto-Optimize paused".to_string()
                };
                InvalidateRect(hwnd, std::ptr::null(), 0);
            } else if cmd == BTN_HIDE_ID as usize {
                ShowWindow(hwnd, SW_HIDE);
            } else if cmd == CMD_EXIT || cmd == BTN_QUIT_ID as usize {
                state.remove_tray_icon(hwnd);
                DestroyWindow(hwnd);
            }
            0
        }

        WM_PAINT => {
            paint_status_window(hwnd, state);
            0
        }

        WM_CLOSE => {
            ShowWindow(hwnd, SW_HIDE);
            0
        }

        WM_DESTROY => {
            KillTimer(hwnd, TIMER_REFRESH_ID);
            state.remove_tray_icon(hwnd);
            for f in [state.font_small, state.font_regular, state.font_bold] {
                if !f.is_null() {
                    DeleteObject(f.cast());
                }
            }
            state.font_small = std::ptr::null_mut();
            state.font_regular = std::ptr::null_mut();
            state.font_bold = std::ptr::null_mut();
            state.running.store(false, Ordering::SeqCst);
            PostQuitMessage(0);
            0
        }

        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

unsafe fn toggle_window_visibility(hwnd: HWND) {
    if IsWindowVisible(hwnd) != 0 {
        ShowWindow(hwnd, SW_HIDE);
    } else {
        ShowWindow(hwnd, SW_RESTORE);
        ShowWindow(hwnd, SW_SHOW);
        SetForegroundWindow(hwnd);
        InvalidateRect(hwnd, std::ptr::null(), 0);
    }
}

unsafe fn show_context_menu(hwnd: HWND, state: &TrayAppState) {
    let menu = CreatePopupMenu();
    if menu.is_null() {
        return;
    }

    let lbl_open = to_wide("Open RAM Optimizer v1.2");
    let lbl_clean = to_wide("Turbo Clean Now");
    let lbl_auto = to_wide("Auto-Optimize (App Nap)");
    let lbl_exit = to_wide("Exit");

    AppendMenuW(menu, MF_STRING, CMD_OPEN_STATUS, lbl_open.as_ptr());
    AppendMenuW(menu, MF_STRING, CMD_CLEAN_NOW, lbl_clean.as_ptr());
    let auto_flags = MF_STRING
        | if state.auto_watch.load(Ordering::SeqCst) {
            MF_CHECKED
        } else {
            MF_UNCHECKED
        };
    AppendMenuW(menu, auto_flags, CMD_TOGGLE_AUTO, lbl_auto.as_ptr());
    AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
    AppendMenuW(menu, MF_STRING, CMD_EXIT, lbl_exit.as_ptr());

    let mut pt: POINT = zeroed();
    GetCursorPos(&mut pt);
    SetForegroundWindow(hwnd);
    TrackPopupMenu(
        menu,
        TPM_LEFTALIGN | TPM_BOTTOMALIGN,
        pt.x,
        pt.y,
        0,
        hwnd,
        std::ptr::null(),
    );
    DestroyMenu(menu);
}

unsafe fn paint_status_window(hwnd: HWND, state: &TrayAppState) {
    let mut ps: PAINTSTRUCT = zeroed();
    let screen_dc = BeginPaint(hwnd, &mut ps);
    let mut client: RECT = zeroed();
    GetClientRect(hwnd, &mut client);

    let width = (client.right - client.left).max(1);
    let height = (client.bottom - client.top).max(1);

    // Off-screen backbuffer for flicker-free rendering.
    let mem_dc = CreateCompatibleDC(screen_dc);
    let mem_bmp = CreateCompatibleBitmap(screen_dc, width, height);
    let old_bmp = SelectObject(mem_dc, mem_bmp.cast());
    let hdc = if !mem_dc.is_null() && !mem_bmp.is_null() {
        mem_dc
    } else {
        screen_dc
    };

    // Palette (COLORREF = 0x00BBGGRR)
    const BG_MAIN: u32 = 0x001C1512;
    const BG_CARD: u32 = 0x002B201B;
    const BORDER_CARD: u32 = 0x0042322A;
    const BAR_TRACK: u32 = 0x00382B24;
    const STANDBY_BLUE: u32 = 0x00F6823B;
    const TEXT_PRIMARY: u32 = 0x00F4F4F5;
    const TEXT_MUTED: u32 = 0x00B0A39C;

    let accent = match state.pressure {
        MemoryPressure::Green => 0x005EC522,
        MemoryPressure::Yellow => 0x000B9EF5,
        MemoryPressure::Red => 0x004444EF,
    };

    let bg_brush = CreateSolidBrush(BG_MAIN);
    FillRect(hdc, &client, bg_brush);
    DeleteObject(bg_brush.cast());
    SetBkMode(hdc, TRANSPARENT as i32);

    // Header
    let old_font = if !state.font_bold.is_null() {
        SelectObject(hdc, state.font_bold.cast())
    } else {
        std::ptr::null_mut()
    };
    SetTextColor(hdc, TEXT_PRIMARY);
    draw_text(hdc, 16, 12, 230, 36, "RAM Optimizer v1.2", DT_LEFT);

    // Badges on header right
    if !state.font_small.is_null() {
        SelectObject(hdc, state.font_small.cast());
    }
    let admin_label = if state.elevated { "ADMIN" } else { "STD" };
    draw_pill(
        hdc,
        292,
        13,
        352,
        35,
        BG_CARD,
        BORDER_CARD,
        if state.elevated { 0x005EC522 } else { TEXT_MUTED },
        admin_label,
    );
    draw_pill(
        hdc,
        360,
        13,
        504,
        35,
        BG_CARD,
        accent,
        accent,
        &format!("PRESSURE: {}", state.pressure),
    );

    // Card 1: Memory Overview & Segmented Bar
    draw_card(hdc, 16, 46, 504, 182, BG_CARD, BORDER_CARD);

    if let Some(snap) = &state.snapshot {
        let bar_x = 28;
        let bar_w = 464;
        let bar_y = 58;
        let bar_h = 16;

        let track_rc = RECT {
            left: bar_x,
            top: bar_y,
            right: bar_x + bar_w,
            bottom: bar_y + bar_h,
        };
        let track_brush = CreateSolidBrush(BAR_TRACK);
        FillRect(hdc, &track_rc, track_brush);
        DeleteObject(track_brush.cast());

        let total = snap.total_physical_bytes.max(1) as f64;
        let standby = snap
            .memory_lists
            .as_ref()
            .map(|m| m.standby_bytes)
            .unwrap_or(0);
        let active_used = snap.used_physical_bytes as f64;
        let active_px = ((active_used / total) * bar_w as f64).round() as i32;
        let standby_px = ((standby as f64 / total) * bar_w as f64).round() as i32;

        let active_end = (bar_x + active_px).min(bar_x + bar_w);
        if active_end > bar_x {
            let active_rc = RECT {
                left: bar_x,
                top: bar_y,
                right: active_end,
                bottom: bar_y + bar_h,
            };
            let b = CreateSolidBrush(accent);
            FillRect(hdc, &active_rc, b);
            DeleteObject(b.cast());
        }
        let standby_end = (active_end + standby_px).min(bar_x + bar_w);
        if standby_end > active_end {
            let sb_rc = RECT {
                left: active_end,
                top: bar_y,
                right: standby_end,
                bottom: bar_y + bar_h,
            };
            let b = CreateSolidBrush(STANDBY_BLUE);
            FillRect(hdc, &sb_rc, b);
            DeleteObject(b.cast());
        }

        if !state.font_regular.is_null() {
            SelectObject(hdc, state.font_regular.cast());
        }
        SetTextColor(hdc, TEXT_PRIMARY);
        draw_text(
            hdc,
            28,
            84,
            262,
            106,
            &format!(
                "Used: {} / {} ({}%)",
                format_bytes(snap.used_physical_bytes),
                format_bytes(snap.total_physical_bytes),
                snap.memory_load_percent
            ),
            DT_LEFT,
        );
        draw_text(
            hdc,
            28,
            108,
            262,
            130,
            &format!(
                "Available: {} ({:.1}%)",
                format_bytes(snap.available_physical_bytes),
                snap.available_percent()
            ),
            DT_LEFT,
        );
        draw_text(
            hdc,
            28,
            132,
            262,
            154,
            &format!(
                "Commit: {} ({:.1}%)",
                format_bytes(snap.commit_total_bytes),
                snap.commit_percent()
            ),
            DT_LEFT,
        );

        let standby_str = snap
            .memory_lists
            .as_ref()
            .map(|m| format_bytes(m.standby_bytes))
            .unwrap_or_else(|| "Admin req.".to_string());
        let mod_str = snap
            .memory_lists
            .as_ref()
            .map(|m| format_bytes(m.modified_bytes))
            .unwrap_or_else(|| "Admin req.".to_string());
        let comp_str = if snap.memory_compression_active {
            "Active"
        } else {
            "Off"
        };

        draw_text(
            hdc,
            274,
            84,
            492,
            106,
            &format!("Standby Cache: {standby_str}"),
            DT_LEFT,
        );
        draw_text(
            hdc,
            274,
            108,
            492,
            130,
            &format!("Modified List: {mod_str}"),
            DT_LEFT,
        );
        draw_text(
            hdc,
            274,
            132,
            492,
            154,
            &format!(
                "Compression: {comp_str}  |  Scan: {:.1}ms",
                state.scan_duration_us as f64 / 1000.0
            ),
            DT_LEFT,
        );

        SetTextColor(hdc, TEXT_MUTED);
        if !state.font_small.is_null() {
            SelectObject(hdc, state.font_small.cast());
        }
        draw_text(
            hdc,
            28,
            158,
            492,
            176,
            "Bar: Active RAM (accent)  |  Standby Cache (blue)  |  Free (dark)",
            DT_LEFT,
        );
    }

    // Card 2: Top Memory / Junk Consumers
    draw_card(hdc, 16, 192, 504, 370, BG_CARD, BORDER_CARD);

    if !state.font_regular.is_null() {
        SelectObject(hdc, state.font_regular.cast());
    }
    SetTextColor(hdc, TEXT_PRIMARY);
    draw_text(hdc, 28, 200, 260, 220, "Top App Memory (Live)", DT_LEFT);

    if !state.font_small.is_null() {
        SelectObject(hdc, state.font_small.cast());
    }
    SetTextColor(hdc, TEXT_MUTED);
    draw_text(hdc, 270, 202, 348, 220, "Working", DT_RIGHT);
    draw_text(hdc, 352, 202, 426, 220, "Private", DT_RIGHT);
    draw_text(hdc, 432, 202, 492, 220, "State", DT_RIGHT);

    for (idx, p) in state.top_processes.iter().take(6).enumerate() {
        let y = 226 + (idx as i32 * 23);
        let is_leak = state.leak_pids.contains(&p.pid);
        let is_napped = state.napped_pids.contains(&p.pid);

        SetTextColor(hdc, TEXT_PRIMARY);
        let label = format!("{} ({})", truncate_ascii(&p.name, 24), p.pid);
        draw_text(hdc, 28, y, 268, y + 20, &label, DT_LEFT);

        SetTextColor(hdc, TEXT_MUTED);
        draw_text(
            hdc,
            270,
            y,
            348,
            y + 20,
            &format_bytes(p.working_set_bytes),
            DT_RIGHT,
        );
        draw_text(
            hdc,
            352,
            y,
            426,
            y + 20,
            &format_bytes(p.private_working_set_bytes),
            DT_RIGHT,
        );

        let (tag, tag_col) = if is_leak {
            ("LEAK!", 0x004444EF)
        } else if is_napped {
            ("NAPPED", 0x005EC522)
        } else {
            ("ACTIVE", TEXT_MUTED)
        };
        SetTextColor(hdc, tag_col);
        draw_text(hdc, 432, y, 492, y + 20, tag, DT_RIGHT);
    }

    // Bottom status bar
    SetTextColor(hdc, TEXT_MUTED);
    draw_text(hdc, 16, 376, 504, 394, &state.last_action_note, DT_LEFT);

    if !old_font.is_null() {
        SelectObject(hdc, old_font);
    }

    if !mem_dc.is_null() && !mem_bmp.is_null() {
        BitBlt(screen_dc, 0, 0, width, height, mem_dc, 0, 0, SRCCOPY);
        SelectObject(mem_dc, old_bmp);
        DeleteObject(mem_bmp.cast());
        DeleteDC(mem_dc);
    }

    EndPaint(hwnd, &ps);
}

unsafe fn draw_card(
    hdc: HDC,
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
    fill: u32,
    border: u32,
) {
    let pen = CreatePen(PS_SOLID as i32, 1, border);
    let brush = CreateSolidBrush(fill);
    let old_pen = SelectObject(hdc, pen.cast());
    let old_brush = SelectObject(hdc, brush.cast());
    RoundRect(hdc, left, top, right, bottom, 10, 10);
    SelectObject(hdc, old_pen);
    SelectObject(hdc, old_brush);
    DeleteObject(pen.cast());
    DeleteObject(brush.cast());
}

unsafe fn draw_pill(
    hdc: HDC,
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
    fill: u32,
    border: u32,
    text_color: u32,
    text: &str,
) {
    draw_card(hdc, left, top, right, bottom, fill, border);
    SetTextColor(hdc, text_color);
    let mut wide = to_wide(text);
    let mut rc = RECT {
        left: left + 4,
        top: top + 3,
        right: right - 4,
        bottom: bottom - 2,
    };
    DrawTextW(
        hdc,
        wide.as_mut_ptr(),
        (wide.len().saturating_sub(1)) as i32,
        &mut rc,
        windows_sys::Win32::Graphics::Gdi::DT_CENTER | DT_SINGLELINE,
    );
}

unsafe fn draw_text(hdc: HDC, left: i32, top: i32, right: i32, bottom: i32, text: &str, align: u32) {
    let mut wide = to_wide(text);
    let mut rc = RECT {
        left,
        top,
        right,
        bottom,
    };
    DrawTextW(
        hdc,
        wide.as_mut_ptr(),
        (wide.len().saturating_sub(1)) as i32,
        &mut rc,
        align | DT_SINGLELINE,
    );
}

fn truncate_ascii(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max.saturating_sub(2)).collect();
        out.push_str("..");
        out
    }
}

/// Generates a crisp 16x16 circular badge HICON in memory colored by current MemoryPressure.
fn create_pressure_icon(pressure: MemoryPressure) -> HICON {
    let fill: u32 = match pressure {
        MemoryPressure::Green => 0xFF22C55E,
        MemoryPressure::Yellow => 0xFFF59E0B,
        MemoryPressure::Red => 0xFFEF4444,
    };
    let border: u32 = 0xFF18181B;

    let mut pixels = [0u32; 16 * 16];
    let mut mask = [0xFFFFu16; 16];

    for y in 0..16i32 {
        let mut mask_row = 0u16;
        for x in 0..16i32 {
            let dx = (x * 2 + 1) - 16;
            let dy = (y * 2 + 1) - 16;
            let dist2 = dx * dx + dy * dy;
            let idx = (y * 16 + x) as usize;
            if dist2 <= 14 * 14 {
                pixels[idx] = if dist2 >= 11 * 11 { border } else { fill };
            } else {
                pixels[idx] = 0x00000000;
                mask_row |= 1 << (15 - x);
            }
        }
        mask[y as usize] = mask_row;
    }

    unsafe {
        let hbm_color = CreateBitmap(16, 16, 1, 32, pixels.as_ptr().cast());
        let hbm_mask = CreateBitmap(16, 16, 1, 1, mask.as_ptr().cast());
        if hbm_color.is_null() || hbm_mask.is_null() {
            if !hbm_color.is_null() {
                DeleteObject(hbm_color.cast());
            }
            if !hbm_mask.is_null() {
                DeleteObject(hbm_mask.cast());
            }
            return std::ptr::null_mut();
        }

        let icon_info = ICONINFO {
            fIcon: 1,
            xHotspot: 0,
            yHotspot: 0,
            hbmMask: hbm_mask,
            hbmColor: hbm_color,
        };
        let icon = CreateIconIndirect(&icon_info);
        DeleteObject(hbm_color.cast());
        DeleteObject(hbm_mask.cast());
        icon
    }
}

fn write_wide_fixed(s: &str, dest: &mut [u16]) {
    dest.fill(0);
    let max_chars = dest.len().saturating_sub(1);
    for (i, ch) in s.encode_utf16().take(max_chars).enumerate() {
        dest[i] = ch;
    }
}
