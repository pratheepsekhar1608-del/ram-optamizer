# ram-optimizer (v1.2.0)

An ultra-lean, native Windows RAM monitor, leak detector, and macOS-style memory pressure optimizer written in Rust.

## What's New in v1.2.0

- **Double-Buffered Dark Win32 Dashboard (`tray` / double-click `.exe`):** Flicker-free live window showing segmented Active/Standby/Free RAM bar, Commit Charge, Memory Compression status, top live app memory consumers (`ACTIVE` / `NAPPED` / `LEAK!`), and **Turbo Clean** / **Auto-Optimize** / **Hide to Tray** / **Quit** controls.
- **Single-Syscall Junk & Process Scanner:** Replaced ToolHelp + per-PID `OpenProcess` loops with a single-call `NtQuerySystemInformation(SystemProcessInformation)` scanner using a reused buffer, cutting scan latency to a couple milliseconds.
- **Smaller Footprint:** `panic = "abort"`, fat LTO, zero `ctrlc` overhead, and self working-set trimming (`EmptyWorkingSet(GetCurrentProcess())`) keep both disk size and own RAM usage minimal.

## How It Imitates macOS Memory Management on Windows

macOS stays responsive under heavy simulations using three ideas: **Memory Compression**, **App Nap**, and **Pressure-tiered eviction**. `ram-optimizer` maps those to native Windows APIs:

1. **Green / Yellow / Red Memory Pressure (`watch` / `status`):**
   - **Green:** System has plenty of headroom. Long-idle background apps are gently put into **App Nap** so they stay lean without touching your active app.
   - **Yellow:** Available RAM < 25% or Commit Charge >= 75%. Idle background apps are trimmed and low-priority Standby cache is evicted.
   - **Red:** Available RAM < 12% or Commit Charge >= 90%. All non-protected background apps are shifted to `MEMORY_PRIORITY_VERY_LOW` + trimmed, and the full Standby List is purged so your active workload never freezes.
2. **Windows App Nap (`SetProcessInformation`):**
   - Applies **EcoQoS** (`ProcessPowerThrottling`) and lowered **Memory Priority** (`ProcessMemoryPriority`) to idle background processes, telling the Windows kernel to compress or page out idle apps first while keeping your foreground app fast.
   - **Instant Foreground Restore:** The moment you switch focus back to a napped app (or stop `watch`), its normal CPU and Memory Priority are restored immediately.
3. **Kernel Memory Compression Check (`status`):**
   - Verifies whether Windows's built-in `Memory Compression` process (the Windows counterpart to macOS compressed memory) is active.
4. **Memory Leak Watchdog:**
   - Flags background processes whose `PrivateUsage` grows steadily without shrinking.

## Prerequisites (Windows)

Install **Rust** (`rustup`):
```powershell
winget install Rustlang.Rustup
```
Choose either Visual Studio C++ Build Tools (`x86_64-pc-windows-msvc`) or MinGW (`rustup default stable-x86_64-pc-windows-gnu`).

## Build & Run

```powershell
cargo test
cargo build --release
```

The compiled binary will be at `target\release\ram-optimizer.exe`.

### Examples

```powershell
# Launch minimalist system-tray icon + live status window (also runs when double-clicking the .exe)
.\target\release\ram-optimizer.exe tray

# Check Memory Pressure, Compression status, and page lists (run as Admin for Standby List stats)
.\target\release\ram-optimizer.exe status

# Show top 15 processes by Working Set
.\target\release\ram-optimizer.exe top --limit 15

# Run a safe one-time clean (trim idle working sets + purge Standby List if Admin)
.\target\release\ram-optimizer.exe clean --trim --standby

# Run the macOS-style Memory Pressure & App Nap monitor in the foreground
.\target\release\ram-optimizer.exe watch --verbose

# Install as a silent elevated tray app at Windows logon (Admin terminal)
.\target\release\ram-optimizer.exe install-task --tray --log-file C:\Users\PRATHEEP\.gemini\antigravity\scratch\ram-optimizer\daemon.log

# Remove the logon task
.\target\release\ram-optimizer.exe uninstall-task
```
