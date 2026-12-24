use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

static START_HANDLE: Mutex<Option<JoinHandle<()>>> = Mutex::new(None);
static STOP_STARTED: AtomicBool = AtomicBool::new(false);
const START_RETRY_DELAYS: [Duration; 7] = [
    Duration::from_millis(250),
    Duration::from_millis(500),
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(4),
    Duration::from_secs(8),
    Duration::from_secs(15),
];
const GUARD_HEALTH_ADDRESS: &str = "127.0.0.1:18080";
const GUARD_START_VERIFY_DELAY: Duration = Duration::from_secs(1);
const GUARD_HEALTH_POLL_DELAY: Duration = Duration::from_secs(5);

#[cfg(target_os = "macos")]
const UNIX_CONTROL: &str = "/usr/local/agenticguard/bin/agenticguard-control";

#[cfg(target_os = "linux")]
const UNIX_CONTROL: &str = "/usr/local/agenticguard/bin/agenticguard-control";

pub fn start_guard_async() {
    let mut handle = START_HANDLE.lock().expect("lifecycle start lock failed");
    if handle.is_some() {
        return;
    }
    *handle = Some(thread::spawn(|| {
        'supervise: loop {
            let result = retry_until_started(
                || {
                    let outcome = run_desktop_start();
                    if let Err(error) = &outcome {
                        eprintln!("AgenticGuard lifecycle start will retry: {error}");
                    }
                    outcome
                },
                wait_for_start_retry,
            );
            if let Err(error) = result {
                eprintln!("AgenticGuard lifecycle start stopped: {error}");
                break;
            }

            // The controller exits after handing off to Guard. Verify that the
            // process remains reachable, then keep supervising it for the
            // lifetime of Desktop instead of treating one successful launch
            // as permanent health.
            if !wait_for_start_retry(GUARD_START_VERIFY_DELAY) {
                break;
            }
            loop {
                if !wait_for_start_retry(GUARD_HEALTH_POLL_DELAY) {
                    break 'supervise;
                }
                if !guard_local_healthy() {
                    eprintln!("AgenticGuard lifecycle monitor detected an unavailable Guard; requesting recovery");
                    continue 'supervise;
                }
            }
        }
        *START_HANDLE.lock().expect("lifecycle start lock failed") = None;
    }));
}

/// Returns whether this process is attached to an interactive display
/// session. Headless hosts still need Guard and its independent watchdog, but
/// must never create a hidden Tauri window or tray process.
pub fn graphical_session_available() -> bool {
    #[cfg(target_os = "linux")]
    {
        let display = std::env::var("DISPLAY").ok();
        let wayland = std::env::var("WAYLAND_DISPLAY").ok();
        return display_environment_available(display.as_deref(), wayland.as_deref());
    }

    #[cfg(target_os = "macos")]
    {
        let uid = match Command::new("/usr/bin/id").arg("-u").output() {
            Ok(output) if output.status.success() => {
                String::from_utf8_lossy(&output.stdout).trim().to_string()
            }
            _ => return false,
        };
        if uid.is_empty() || !uid.chars().all(|value| value.is_ascii_digit()) {
            return false;
        }
        // /dev/console can remain owned by a non-root loginwindow user when
        // there is no Aqua session (for example an SSH-only server). The user's
        // launchd GUI domain exists only when a graphical login is active.
        return Command::new("/bin/launchctl")
            .args(["print", &format!("gui/{uid}")])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|status| status.success());
    }

    #[cfg(target_os = "windows")]
    {
        #[link(name = "user32")]
        extern "system" {
            fn GetSystemMetrics(index: i32) -> i32;
        }

        const SM_CMONITORS: i32 = 80;
        // This is measured in the current window station. Session 0 services
        // and headless Windows installations report zero even though the
        // Desktop executable itself can be started there.
        return unsafe { GetSystemMetrics(SM_CMONITORS) > 0 };
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        true
    }
}

#[cfg(any(target_os = "linux", test))]
fn display_environment_available(display: Option<&str>, wayland: Option<&str>) -> bool {
    [display, wayland]
        .into_iter()
        .any(|value| value.is_some_and(|value| !value.trim().is_empty()))
}

/// Ensures the installed Guard and independent watchdog stack is running
/// without starting the GUI. This is used when the Desktop executable is
/// invoked on a headless Windows, Linux, or macOS host.
pub fn start_runtime_blocking() -> Result<(), String> {
    run_action("start")
}

pub fn start_shutdown_watchdog() {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;

        let mut command = Command::new("schtasks.exe");
        command.args(["/Run", "/TN", "AgenticGuard Desktop Watchdog"]);
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
        if let Err(error) = command.status() {
            eprintln!("AgenticGuard shutdown watchdog failed: {error}");
        }
    }
}

pub fn stop_guard() {
    if STOP_STARTED.swap(true, Ordering::SeqCst) {
        return;
    }

    let handle = START_HANDLE
        .lock()
        .expect("lifecycle start lock failed")
        .take();
    if let Some(handle) = handle {
        let _ = handle.join();
    }
    #[cfg(target_os = "macos")]
    let action = "quit";
    #[cfg(not(target_os = "macos"))]
    let action = "stop";

    if let Err(error) = run_action(action) {
        eprintln!("AgenticGuard lifecycle stop failed: {error}");
    }
}

pub fn configure_upstream(gateway: &str, server_name: &str) -> Result<(), String> {
    let output = lifecycle_command_with_args(
        "configure",
        &["--gateway", gateway, "--server-name", server_name],
    )
    .output()
    .map_err(|error| format!("cannot run lifecycle controller: {error}"))?;
    command_result("configure", output)
}

pub fn import_credentials(
    ca_path: &std::path::Path,
    mtls_path: &std::path::Path,
) -> Result<(), String> {
    let ca = ca_path
        .to_str()
        .ok_or_else(|| "CA path is not valid UTF-8".to_string())?;
    let mtls = mtls_path
        .to_str()
        .ok_or_else(|| "mTLS path is not valid UTF-8".to_string())?;
    #[cfg(unix)]
    let args = ["--ca", ca, "--mtls", mtls];
    #[cfg(target_os = "windows")]
    let args = [ca, mtls];
    let output = lifecycle_command_with_args("import-credentials", &args)
        .output()
        .map_err(|error| format!("cannot run credential importer: {error}"))?;
    command_result("import-credentials", output)
}

pub fn complete_macos_access_onboarding(desktop_verified: bool) -> Result<(), String> {
    let args: &[&str] = if desktop_verified {
        &["--desktop-verified"]
    } else {
        &[]
    };
    let output = lifecycle_command_with_args("complete-access-onboarding", args)
        .output()
        .map_err(|error| format!("cannot run lifecycle controller: {error}"))?;
    command_result("complete-access-onboarding", output)
}

fn run_action(action: &str) -> Result<(), String> {
    let output = lifecycle_command_with_args(action, &[])
        .output()
        .map_err(|error| format!("cannot run lifecycle controller: {error}"))?;
    command_result(action, output)
}

fn run_desktop_start() -> Result<(), String> {
    let output = desktop_start_command()
        .output()
        .map_err(|error| format!("cannot run lifecycle controller: {error}"))?;
    command_result("start", output)
}

fn desktop_start_command() -> Command {
    #[cfg(unix)]
    let mut command = {
        let mut command = Command::new("/usr/bin/sudo");
        command.args(["-n", "-E", UNIX_CONTROL, "start"]);
        command
    };
    #[cfg(not(unix))]
    let mut command = lifecycle_command_with_args("start", &[]);
    command.env("AGENTICGUARD_DESKTOP_PID", std::process::id().to_string());
    command
}

// A new Desktop process can race the previous watchdog's quit transaction or
// a network-safety recovery call. Both hold the controller lock briefly and
// return exit 75 to a one-shot start. Keep retrying until Guard starts or the
// application explicitly stops, so a transient lock never strands the UI in a
// permanent "Guard unreachable" state.
fn retry_until_started<F, W>(mut attempt: F, mut wait: W) -> Result<(), String>
where
    F: FnMut() -> Result<(), String>,
    W: FnMut(Duration) -> bool,
{
    let mut delay_index = 0;
    loop {
        if STOP_STARTED.load(Ordering::SeqCst) {
            return Err("start canceled".to_string());
        }
        if attempt().is_ok() {
            return Ok(());
        }
        let delay = START_RETRY_DELAYS[delay_index.min(START_RETRY_DELAYS.len() - 1)];
        delay_index += 1;
        if !wait(delay) {
            return Err("start canceled".to_string());
        }
    }
}

fn wait_for_start_retry(delay: Duration) -> bool {
    let deadline = Instant::now() + delay;
    loop {
        if STOP_STARTED.load(Ordering::SeqCst) {
            return false;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return true;
        }
        thread::sleep(remaining.min(Duration::from_millis(100)));
    }
}

fn guard_local_healthy() -> bool {
    guard_health_at(GUARD_HEALTH_ADDRESS)
}

fn guard_health_at(address: &str) -> bool {
    let Ok(address): Result<SocketAddr, _> = address.parse() else {
        return false;
    };
    let Ok(mut stream) = TcpStream::connect_timeout(&address, Duration::from_millis(500)) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
    if stream
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .is_err()
    {
        return false;
    }
    let mut response = [0_u8; 64];
    let Ok(read) = stream.read(&mut response) else {
        return false;
    };
    guard_http_response_ok(&response[..read])
}

fn guard_http_response_ok(response: &[u8]) -> bool {
    let first_line = response
        .split(|byte| *byte == b'\n')
        .next()
        .unwrap_or_default();
    let first_line = String::from_utf8_lossy(first_line);
    let mut parts = first_line.split_whitespace();
    matches!(parts.next(), Some("HTTP/1.0" | "HTTP/1.1"))
        && parts.next().is_some_and(|code| code == "200")
}

fn command_result(action: &str, output: Output) -> Result<(), String> {
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let detail = if stderr.trim().is_empty() {
        stdout.trim()
    } else {
        stderr.trim()
    };
    let detail = if detail.is_empty() {
        "controller returned no diagnostic"
    } else {
        detail
    };
    Err(format!("{action} exited with {}: {detail}", output.status))
}

#[cfg(unix)]
fn lifecycle_command_with_args(action: &str, args: &[&str]) -> Command {
    let mut command = Command::new("/usr/bin/sudo");
    command.args(["-n", UNIX_CONTROL, action]).args(args);
    command
}

#[cfg(target_os = "windows")]
fn lifecycle_command_with_args(action: &str, args: &[&str]) -> Command {
    use std::os::windows::process::CommandExt;

    let mut command = Command::new("powershell.exe");
    command
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            r"C:\ProgramData\AgenticGuard\agenticguard-control.ps1",
            action,
        ])
        .args(args);
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    command.creation_flags(CREATE_NO_WINDOW);
    command
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;
    use std::process::ExitStatus;

    #[test]
    fn command_failure_includes_controller_diagnostic() {
        let output = Output {
            status: ExitStatus::from_raw(1 << 8),
            stdout: Vec::new(),
            stderr: b"lifecycle denied".to_vec(),
        };
        let error = command_result("start", output).unwrap_err();
        assert!(error.contains("lifecycle denied"));
        assert!(error.contains("start"));
    }

    #[test]
    fn start_retries_until_controller_lock_is_released() {
        let mut attempts = 0;
        let mut waits = Vec::new();
        let result = retry_until_started(
            || {
                attempts += 1;
                if attempts < 3 {
                    Err("another AgenticGuard lifecycle operation is active".to_string())
                } else {
                    Ok(())
                }
            },
            |delay| {
                waits.push(delay);
                true
            },
        );
        assert!(result.is_ok());
        assert_eq!(attempts, 3);
        assert_eq!(waits, vec![START_RETRY_DELAYS[0], START_RETRY_DELAYS[1]]);
    }

    #[test]
    fn start_retry_stops_when_desktop_exits() {
        let mut attempts = 0;
        let result = retry_until_started(
            || {
                attempts += 1;
                Err("busy".to_string())
            },
            |_| false,
        );
        assert_eq!(result.unwrap_err(), "start canceled");
        assert_eq!(attempts, 1);
    }

    #[test]
    fn headless_launch_requires_a_nonempty_display_environment() {
        assert!(!display_environment_available(None, None));
        assert!(!display_environment_available(Some(""), Some("  ")));
        assert!(display_environment_available(Some(":0"), None));
        assert!(display_environment_available(None, Some("wayland-0")));
    }

    #[test]
    fn local_guard_health_requires_an_http_200_response() {
        assert!(guard_http_response_ok(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
        ));
        assert!(guard_http_response_ok(b"HTTP/1.0 200 OK\r\n"));
        assert!(!guard_http_response_ok(
            b"HTTP/1.1 503 Service Unavailable\r\n"
        ));
        assert!(!guard_http_response_ok(b"not an HTTP response"));
        assert!(!guard_http_response_ok(b""));
    }

    #[cfg(unix)]
    #[test]
    fn desktop_start_passes_its_pid_to_the_watchdog() {
        let command = desktop_start_command();
        let arguments = command.get_args().collect::<Vec<_>>();
        assert!(arguments.contains(&std::ffi::OsStr::new("-E")));
        let value = command
            .get_envs()
            .find(|(name, _)| *name == "AGENTICGUARD_DESKTOP_PID")
            .and_then(|(_, value)| value)
            .and_then(|value| value.to_str());
        let expected = std::process::id().to_string();
        assert_eq!(value, Some(expected.as_str()));
    }
}
