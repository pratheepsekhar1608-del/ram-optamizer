mod config;
mod monitor;
mod optimizer;
mod privileges;
mod telemetry;
mod tray;

use clap::{Parser, Subcommand};
use config::OptimizerConfig;
use monitor::{classify_pressure, run_watch_loop};
use optimizer::run_clean_cycle;
use privileges::is_elevated;
use std::path::PathBuf;
use std::process::Command;
use telemetry::{capture_system_memory, format_bytes, list_processes_by_memory};
use tray::run_tray_app;

const TASK_NAME: &str = "RamOptimizerDaemon";

#[derive(Parser)]
#[command(name = "ram-optimizer")]
#[command(version, about = "Lightweight Windows RAM monitor, leak detector, and macOS-style memory pressure optimizer")]
struct Cli {
    /// Optional path to a JSON configuration file
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Show current system RAM, Memory Pressure (Green/Yellow/Red), commit charge, and page lists
    Status {
        /// Output raw JSON
        #[arg(long)]
        json: bool,
    },
    /// Show top processes sorted by Working Set memory usage
    Top {
        /// Number of processes to display
        #[arg(short, long, default_value_t = 15)]
        limit: usize,
        /// Output raw JSON
        #[arg(long)]
        json: bool,
    },
    /// Safely trim idle background working sets and/or purge the Standby List
    Clean {
        /// Trim working sets of idle background processes
        #[arg(long)]
        trim: bool,
        /// Purge the Windows Standby List (requires Administrator)
        #[arg(long)]
        standby: bool,
        /// When purging Standby List, target only low-priority standby pages
        #[arg(long)]
        low_priority_standby: bool,
        /// Flush modified pages to disk before purging (requires Administrator)
        #[arg(long)]
        flush_modified: bool,
        /// Allow trimming the currently focused foreground application
        #[arg(long)]
        include_foreground: bool,
        /// Preview what would be trimmed without modifying memory
        #[arg(long)]
        dry_run: bool,
        /// Output raw JSON
        #[arg(long)]
        json: bool,
    },
    /// Run macOS-style Memory Pressure + App Nap background monitor
    Watch {
        /// Override poll interval in seconds
        #[arg(long)]
        poll: Option<u64>,
        /// Override Yellow pressure available RAM % threshold
        #[arg(long)]
        yellow_avail_pct: Option<f64>,
        /// Override Red pressure available RAM % threshold
        #[arg(long)]
        red_avail_pct: Option<f64>,
        /// Override minimum Standby List size (MiB) before purging
        #[arg(long)]
        min_standby_mib: Option<u64>,
        /// Override cooldown between cleanup cycles in seconds
        #[arg(long)]
        cooldown: Option<u64>,
        /// Print periodic memory status on each poll
        #[arg(short, long)]
        verbose: bool,
        /// Suppress stdout output (useful for background scheduled tasks)
        #[arg(long)]
        silent: bool,
        /// Append logs to a file
        #[arg(long)]
        log_file: Option<PathBuf>,
    },
    /// Launch minimalist system-tray icon + live status popup + background optimizer
    Tray {
        /// Start hidden in the system tray without opening the status window immediately
        #[arg(long)]
        minimized: bool,
        /// Append background optimizer logs to a file
        #[arg(long)]
        log_file: Option<PathBuf>,
    },
    /// Register a hidden elevated Windows Scheduled Task to run at logon
    InstallTask {
        /// Run the minimal system-tray icon instead of headless CLI watch mode
        #[arg(long)]
        tray: bool,
        /// Optional log file path for background daemon output
        #[arg(long)]
        log_file: Option<PathBuf>,
    },
    /// Remove the Windows Scheduled Task registered by `install-task`
    UninstallTask,
    /// Generate a default JSON configuration file
    InitConfig {
        /// Output file path
        #[arg(short, long, default_value = "ram-optimizer.json")]
        out: PathBuf,
    },
}

fn main() {
    if let Err(err) = run() {
        eprintln!("Error: {err}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let cli = Cli::parse();
    let mut cfg = OptimizerConfig::load_or_default(cli.config.as_deref())?;
    let command = cli.command.unwrap_or(Commands::Tray {
        minimized: false,
        log_file: None,
    });

    match command {
        Commands::Status { json } => {
            let snap = capture_system_memory()?;
            let pressure = classify_pressure(&snap, &cfg);
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&snap).map_err(|e| e.to_string())?
                );
                return Ok(());
            }

            println!("=== System Memory Status ===");
            println!("Pressure     : {pressure}");
            println!(
                "Physical RAM : {} used / {} total ({}% load)",
                format_bytes(snap.used_physical_bytes),
                format_bytes(snap.total_physical_bytes),
                snap.memory_load_percent
            );
            println!(
                "Available    : {} ({:.1}%)",
                format_bytes(snap.available_physical_bytes),
                snap.available_percent()
            );
            println!(
                "Commit Charge: {} / {} ({:.1}%)",
                format_bytes(snap.commit_total_bytes),
                format_bytes(snap.commit_limit_bytes),
                snap.commit_percent()
            );
            println!(
                "Compression  : {}",
                if snap.memory_compression_active {
                    "active (Windows Memory Compression)"
                } else {
                    "inactive (tip: run `Enable-MMAgent -MemoryCompression` as Admin)"
                }
            );
            println!("Processes    : {}", snap.process_count);

            match &snap.memory_lists {
                Some(lists) => {
                    println!("Standby List : {}", format_bytes(lists.standby_bytes));
                    println!("Modified List: {}", format_bytes(lists.modified_bytes));
                    println!(
                        "Free / Zeroed: {} / {}",
                        format_bytes(lists.free_bytes),
                        format_bytes(lists.zeroed_bytes)
                    );
                }
                None => {
                    println!(
                        "Page Lists   : unavailable (run as Administrator to inspect Standby/Modified lists)"
                    );
                }
            }
        }

        Commands::Top { limit, json } => {
            let mut procs = list_processes_by_memory()?;
            procs.truncate(limit);
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&procs).map_err(|e| e.to_string())?
                );
                return Ok(());
            }

            println!("{:<8} {:<30} {:>12} {:>12}", "PID", "Process", "WorkingSet", "Private");
            println!("{}", "-".repeat(66));
            for p in procs {
                println!(
                    "{:<8} {:<30} {:>12} {:>12}",
                    p.pid,
                    truncate_name(&p.name, 30),
                    format_bytes(p.working_set_bytes),
                    format_bytes(p.private_bytes)
                );
            }
        }

        Commands::Clean {
            trim,
            standby,
            low_priority_standby,
            flush_modified,
            include_foreground,
            dry_run,
            json,
        } => {
            let explicit_mode = trim || standby || flush_modified;
            let do_trim = if explicit_mode { trim } else { true };
            let do_standby = if explicit_mode {
                standby
            } else {
                is_elevated()
            };

            let summary = run_clean_cycle(
                &cfg,
                do_trim,
                do_standby,
                low_priority_standby,
                flush_modified,
                include_foreground,
                dry_run,
            )?;

            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&summary).map_err(|e| e.to_string())?
                );
                return Ok(());
            }

            let gain = summary
                .after
                .available_physical_bytes
                .saturating_sub(summary.before.available_physical_bytes);
            println!(
                "=== Clean Summary {} ({} ms) ===",
                if dry_run { "(DRY RUN)" } else { "" },
                summary.elapsed_ms
            );
            println!(
                "Available RAM: {} -> {} (+{})",
                format_bytes(summary.before.available_physical_bytes),
                format_bytes(summary.after.available_physical_bytes),
                format_bytes(gain)
            );

            if let Some(tr) = summary.trim_report {
                println!(
                    "Working Sets : trimmed={}, skipped_excluded={}, skipped_fg={}, skipped_small={}, access_denied={}",
                    tr.trimmed_processes,
                    tr.skipped_excluded,
                    tr.skipped_foreground,
                    tr.skipped_below_threshold,
                    tr.access_denied
                );
            }
            println!("Standby Purge: {}", if summary.standby_purged { "yes" } else { "no" });
            if let Some(err) = summary.standby_error {
                eprintln!("Standby Note : {err}");
            } else if !explicit_mode && !is_elevated() {
                println!("Note         : Standby List purge skipped (not running as Administrator).");
            }
        }

        Commands::Watch {
            poll,
            yellow_avail_pct,
            red_avail_pct,
            min_standby_mib,
            cooldown,
            verbose,
            silent,
            log_file,
        } => {
            if let Some(v) = poll {
                cfg.poll_interval_secs = v;
            }
            if let Some(v) = yellow_avail_pct {
                cfg.yellow_available_ram_percent = v;
            }
            if let Some(v) = red_avail_pct {
                cfg.red_available_ram_percent = v;
            }
            if let Some(v) = min_standby_mib {
                cfg.min_standby_mib = v;
            }
            if let Some(v) = cooldown {
                cfg.cooldown_secs = v;
            }
            run_watch_loop(&cfg, verbose, silent, log_file)?;
        }

        Commands::Tray {
            minimized,
            log_file,
        } => {
            detach_owned_console();
            run_tray_app(cfg, minimized, log_file)?;
        }

        Commands::InstallTask { tray, log_file } => {
            if !is_elevated() {
                return Err(
                    "Installing an elevated logon task requires running this terminal as Administrator."
                        .to_string(),
                );
            }
            let exe = std::env::current_exe()
                .map_err(|e| format!("Failed to resolve current executable path: {e}"))?;
            let subcmd = if tray {
                "tray --minimized"
            } else {
                "watch --silent"
            };
            let mut tr_cmd = format!("\"{}\" {subcmd}", exe.display());
            if let Some(cfg_path) = &cli.config {
                tr_cmd = format!(
                    "\"{}\" --config \"{}\" {subcmd}",
                    exe.display(),
                    cfg_path.display()
                );
            }
            if let Some(log) = log_file {
                tr_cmd.push_str(&format!(" --log-file \"{}\"", log.display()));
            }

            let output = Command::new("schtasks.exe")
                .args([
                    "/Create",
                    "/TN",
                    TASK_NAME,
                    "/SC",
                    "ONLOGON",
                    "/RL",
                    "HIGHEST",
                    "/F",
                    "/TR",
                    &tr_cmd,
                ])
                .output()
                .map_err(|e| format!("Failed to run schtasks.exe: {e}"))?;

            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                return Err(format!("schtasks.exe failed: {stderr}"));
            }
            println!("Installed scheduled task '{TASK_NAME}' to run silently at logon.");
        }

        Commands::UninstallTask => {
            let output = Command::new("schtasks.exe")
                .args(["/Delete", "/TN", TASK_NAME, "/F"])
                .output()
                .map_err(|e| format!("Failed to run schtasks.exe: {e}"))?;

            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                return Err(format!("schtasks.exe failed: {stderr}"));
            }
            println!("Removed scheduled task '{TASK_NAME}'.");
        }

        Commands::InitConfig { out } => {
            cfg.save_to(&out)?;
            println!("Wrote default config to {}", out.display());
        }
    }

    Ok(())
}

fn truncate_name(name: &str, max_len: usize) -> String {
    if name.chars().count() <= max_len {
        name.to_string()
    } else {
        let mut s: String = name.chars().take(max_len.saturating_sub(3)).collect();
        s.push_str("...");
        s
    }
}

/// If launched by double-clicking in Explorer (this process is the sole owner of its console),
/// detaches the console window immediately so only the minimal UI/tray appears.
fn detach_owned_console() {
    extern "system" {
        fn GetConsoleProcessList(lpdwProcessList: *mut u32, dwProcessCount: u32) -> u32;
    }
    unsafe {
        let mut pids = [0u32; 2];
        if GetConsoleProcessList(pids.as_mut_ptr(), 2) == 1 {
            windows_sys::Win32::System::Console::FreeConsole();
        }
    }
}
