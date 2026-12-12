use crate::config::OptimizerConfig;
use crate::monitor::{classify_pressure, run_watch_loop_with_signal};
use crate::optimizer::run_clean_cycle;
use crate::privileges::{is_elevated, to_wide};
use crate::telemetry::{
    capture_system_memory, format_bytes, MemoryPressure, SystemMemorySnapshot,
};
use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    BeginPaint, CreateBitmap, CreateFontW, CreateSolidBrush, DeleteObject, DrawTextW, EndPaint,
    FillRect, InvalidateRect, SelectObject, SetBkMode, SetTextColor, CLEARTYPE_QUALITY,
    CLIP_DEFAULT_PRECIS, DEFAULT_CHARSET, DEFAULT_PITCH, DT_LEFT, DT_SINGLELINE, FW_NORMAL,
    FW_SEMIBOLD, HFONT, OUT_DEFAULT_PRECIS, PAINTSTRUCT, TRANSPARENT,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Shell::{
    Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY,
    NOTIFYICONDATAW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreateIconIndirect, CreatePopupMenu, CreateWindowExW, DefWindowProcW,
    DestroyIcon, DestroyMenu, DispatchMessageW, GetClientRect, GetCursorPos, GetMessageW,
    GetWindowLongPtrW, IsWindowVisible, KillTimer, LoadCursorW, PostQuitMessage, RegisterClassW,
    RegisterWindowMessageW, SetForegroundWindow, SetTimer, SetWindowLongPtrW, SetWindowTextW,
    ShowWindow, TrackPopupMenu, TranslateMessage, BS_PUSHBUTTON, CS_HREDRAW, CS_VREDRAW,
    GWLP_USERDATA, HICON, ICONINFO, IDC_ARROW, MF_CHECKED, MF_SEPARATOR, MF_STRING, MF_UNCHECKED,
    MSG, SW_HIDE, SW_RESTORE, SW_SHOW, TPM_BOTTOMALIGN, TPM_LEFTALIGN, WM_CLOSE, WM_COMMAND,
    WM_CREATE, WM_DESTROY, WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_PAINT, WM_RBUTTONUP, WM_SETFONT,
    WM_TIMER, WM_USER, WNDCLASSW, WS_CAPTION, WS_CHILD, WS_MINIMIZEBOX, WS_OVERLAPPED,
    WS_SYSMENU, WS_VISIBLE,
};

const WM_TRAY_ICON: u32 = WM_USER + 42;
const TIMER_REFRESH_ID: usize = 1;
const REFRESH_INTERVAL_MS: u32 = 2000;

const CMD_OPEN_STATUS: usize = 1001;
const CMD_CLEAN_NOW: usize = 1002;
const CMD_TOGGLE_AUTO: usize = 1003;
const CMD_EXIT: usize = 1004;

const BTN_CLEAN_ID: isize = 2001;
const BTN_AUTO_ID: isize = 2002;
const BTN_HIDE_ID: isize = 2003;

struct TrayAppState {
    config: OptimizerConfig,
    running: Arc<AtomicBool>,
    auto_watch: Arc<AtomicBool>,
    elevated: bool,
    snapshot: Option<SystemMemorySnapshot>,
    pressure: MemoryPressure,
    last_action_note: String,
    tray_icon_added: bool,
    current_icon: HICON,
    taskbar_created_msg: u32,
    btn_clean: HWND,
    btn_auto: HWND,
    btn_hide: HWND,
    font_regular: HFONT,
    font_bold: HFONT,
}

impl TrayAppState {
    fn refresh_snapshot(&mut self) {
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
                    ", Standby purged"
                } else {
                    ""
                };
                self.last_action_note = format!(
                    "Cleaned: +{gain_str} avail ({trimmed} apps trimmed{standby_note})"
                );
                self.pressure = classify_pressure(&summary.after, &self.config);
                self.snapshot = Some(summary.after);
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
                "RAM: {}% ({} / {}) | Pressure: {}",
                s.memory_load_percent,
                format_bytes(s.used_physical_bytes),
                format_bytes(s.total_physical_bytes),
                self.pressure
            ),
            None => "ram-optimizer".to_string(),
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

/// Launches the minimal Win32 system-tray + live status window alongside the
/// macOS-style background memory pressure optimizer thread.
pub fn run_tray_app(
    config: OptimizerConfig,
    start_minimized: bool,
    log_file: Option<PathBuf>,
) -> Result<(), String> {
    let running = Arc::new(AtomicBool::new(true));
    let auto_watch = Arc::new(AtomicBool::new(true));

    let bg_cfg = config.clone();
    let bg_running = Arc::clone(&running);
    let bg_auto = Arc::clone(&auto_watch);
    let bg_handle = thread::spawn(move || {
        let _ = run_watch_loop_with_signal(&bg_cfg, false, true, log_file, bg_running, Some(bg_auto));
    });

    let elevated = is_elevated();
    let mut state = Box::new(TrayAppState {
        config,
        running: Arc::clone(&running),
        auto_watch,
        elevated,
        snapshot: None,
        pressure: MemoryPressure::Green,
        last_action_note: if elevated {
            "Ready (Admin: Standby purge active)".to_string()
        } else {
            "Ready (Standard user: working-set trim active)".to_string()
        },
        tray_icon_added: false,
        current_icon: std::ptr::null_mut(),
        taskbar_created_msg: 0,
        btn_clean: std::ptr::null_mut(),
        btn_auto: std::ptr::null_mut(),
        btn_hide: std::ptr::null_mut(),
        font_regular: std::ptr::null_mut(),
        font_bold: std::ptr::null_mut(),
    });
    state.refresh_snapshot();

    unsafe {
        let hinstance = GetModuleHandleW(std::ptr::null()).cast();
        let class_name = to_wide("RamOptimizerTrayClass");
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

        let title = to_wide("RAM Optimizer");
        let style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;
        let state_ptr = Box::into_raw(state);

        let hwnd = CreateWindowExW(
            0,
            class_name.as_ptr(),
            title.as_ptr(),
            style,
            200,
            200,
            400,
            290,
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
        let create_struct = &*(lparam as *const windows_sys::Win32::UI::WindowsAndMessaging::CREATESTRUCTW);
        let state_ptr = create_struct.lpCreateParams as *mut TrayAppState;
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, state_ptr as isize);

        let state = &mut *state_ptr;
        let font_name = to_wide("Segoe UI");
        state.font_regular = CreateFontW(
            -14,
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
        let lbl_clean = to_wide("Clean RAM Now");
        let lbl_auto = to_wide("Auto-Optimize: ON");
        let lbl_hide = to_wide("Hide to Tray");
        let btn_style = WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON as u32;

        state.btn_clean = CreateWindowExW(
            0,
            button_cls.as_ptr(),
            lbl_clean.as_ptr(),
            btn_style,
            18,
            204,
            115,
            32,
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
            141,
            204,
            135,
            32,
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
            284,
            204,
            84,
            32,
            hwnd,
            BTN_HIDE_ID as _,
            create_struct.hInstance,
            std::ptr::null(),
        );

        for btn in [state.btn_clean, state.btn_auto, state.btn_hide] {
            if !btn.is_null() && !state.font_regular.is_null() {
                windows_sys::Win32::UI::WindowsAndMessaging::SendMessageW(
                    btn,
                    WM_SETFONT,
                    state.font_regular as usize,
                    1,
                );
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
        WM_TIMER if wparam == TIMER_REFRESH_ID => {
            state.refresh_snapshot();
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
            } else if cmd == CMD_EXIT {
                state.remove_tray_icon(hwnd);
                windows_sys::Win32::UI::WindowsAndMessaging::DestroyWindow(hwnd);
            }
            0
        }

        WM_PAINT => {
            paint_status_window(hwnd, state);
            0
        }

        WM_CLOSE => {
            // Minimize/hide to tray instead of quitting so background optimization keeps running.
            ShowWindow(hwnd, SW_HIDE);
            0
        }

        WM_DESTROY => {
            KillTimer(hwnd, TIMER_REFRESH_ID);
            state.remove_tray_icon(hwnd);
            if !state.font_regular.is_null() {
                DeleteObject(state.font_regular.cast());
                state.font_regular = std::ptr::null_mut();
            }
            if !state.font_bold.is_null() {
                DeleteObject(state.font_bold.cast());
                state.font_bold = std::ptr::null_mut();
            }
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

    let lbl_open = to_wide("Open Status");
    let lbl_clean = to_wide("Clean RAM Now");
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
    let hdc = BeginPaint(hwnd, &mut ps);
    let mut client: RECT = zeroed();
    GetClientRect(hwnd, &mut client);

    // Clean dark background (COLORREF is 0x00BBGGRR)
    let bg_brush = CreateSolidBrush(0x001E1915);
    FillRect(hdc, &client, bg_brush);
    DeleteObject(bg_brush.cast());

    SetBkMode(hdc, TRANSPARENT as i32);

    let accent_color = match state.pressure {
        MemoryPressure::Green => 0x005EC522,
        MemoryPressure::Yellow => 0x000B9EF5,
        MemoryPressure::Red => 0x004444EF,
    };

    // Header
    let old_font = if !state.font_bold.is_null() {
        SelectObject(hdc, state.font_bold.cast())
    } else {
        std::ptr::null_mut()
    };
    SetTextColor(hdc, 0x00F5F5F5);
    draw_line(hdc, 18, 14, 240, 38, "RAM Optimizer");

    SetTextColor(hdc, accent_color);
    draw_line(
        hdc,
        245,
        14,
        370,
        38,
        &format!("Pressure: {}", state.pressure),
    );

    if !state.font_regular.is_null() {
        SelectObject(hdc, state.font_regular.cast());
    }

    if let Some(snap) = &state.snapshot {
        let bar_bg = RECT {
            left: 18,
            top: 46,
            right: 368,
            bottom: 64,
        };
        let track_brush = CreateSolidBrush(0x00342D28);
        FillRect(hdc, &bar_bg, track_brush);
        DeleteObject(track_brush.cast());

        let pct = snap.memory_load_percent.min(100) as i32;
        let fill_right = 18 + ((350 * pct) / 100);
        let bar_fill = RECT {
            left: 18,
            top: 46,
            right: fill_right.max(20),
            bottom: 64,
        };
        let fill_brush = CreateSolidBrush(accent_color);
        FillRect(hdc, &bar_fill, fill_brush);
        DeleteObject(fill_brush.cast());

        SetTextColor(hdc, 0x00E4E4E7);
        draw_line(
            hdc,
            18,
            74,
            370,
            96,
            &format!(
                "Physical RAM : {} / {} ({}%)",
                format_bytes(snap.used_physical_bytes),
                format_bytes(snap.total_physical_bytes),
                snap.memory_load_percent
            ),
        );
        draw_line(
            hdc,
            18,
            98,
            370,
            120,
            &format!(
                "Available    : {} ({:.1}%)",
                format_bytes(snap.available_physical_bytes),
                snap.available_percent()
            ),
        );
        draw_line(
            hdc,
            18,
            122,
            370,
            144,
            &format!(
                "Commit Charge: {} / {} ({:.1}%)",
                format_bytes(snap.commit_total_bytes),
                format_bytes(snap.commit_limit_bytes),
                snap.commit_percent()
            ),
        );

        let standby_str = snap
            .memory_lists
            .as_ref()
            .map(|m| format_bytes(m.standby_bytes))
            .unwrap_or_else(|| "Admin required".to_string());
        let comp_str = if snap.memory_compression_active {
            "Active"
        } else {
            "Off"
        };
        draw_line(
            hdc,
            18,
            146,
            370,
            168,
            &format!("Standby Cache: {standby_str}   |   Compression: {comp_str}"),
        );
    }

    SetTextColor(hdc, 0x00A1A1AA);
    draw_line(hdc, 18, 174, 370, 196, &state.last_action_note);

    if !old_font.is_null() {
        SelectObject(hdc, old_font);
    }
    EndPaint(hwnd, &ps);
}

unsafe fn draw_line(
    hdc: windows_sys::Win32::Graphics::Gdi::HDC,
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
    text: &str,
) {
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
        DT_LEFT | DT_SINGLELINE,
    );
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
    let mut mask = [0xFFFFu16; 16]; // 1bpp row stride is 2 bytes (16 pixels)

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
