use reqwest::{Client, Method, Url};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
#[cfg(target_os = "macos")]
use std::io::Read;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, UNIX_EPOCH};
use tauri::{
    menu::{Menu, MenuItem},
    tray::{TrayIconBuilder, TrayIconEvent},
    webview::WebviewWindowBuilder,
    AppHandle, Emitter, Manager, WebviewUrl,
};

mod lifecycle;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BridgeResponse {
    status: u16,
    body: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UpstreamConfiguration {
    gateway: String,
    server_name: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct MacOSAccessState {
    supported: bool,
    pending: bool,
    defer_scan: bool,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct AlertNotice {
    alert_id: String,
    title: String,
    message: String,
    severity: String,
    action_label: String,
}

#[derive(Default)]
struct AlertNoticeState(Mutex<Option<AlertNotice>>);

const ALERT_WINDOW_LABEL: &str = "alert-notice";
const ALERT_WINDOW_WIDTH: f64 = 480.0;
const ALERT_WINDOW_HEIGHT: f64 = 104.0;

#[cfg(target_os = "macos")]
const MACOS_ACCESS_PENDING_FILE: &str =
    "/Library/Application Support/AgenticGuard/tcc-onboarding-pending";
#[cfg(target_os = "macos")]
const MACOS_TCC_DATABASE: &str = "/Library/Application Support/com.apple.TCC/TCC.db";
#[cfg(target_os = "macos")]
const MACOS_FULL_DISK_ACCESS_URL: &str =
    "x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension?Privacy_AllFiles";

#[tauri::command]
async fn guard_request(
    base_url: String,
    method: String,
    path: String,
    body: Option<String>,
) -> Result<BridgeResponse, String> {
    let base = validate_base_url(&base_url)?;
    let request_url = validate_request_path(&base, &path)?;
    let body_limit = if request_url.path() == "/api/assets/inventory" {
        64 * 1024 * 1024
    } else {
        64 * 1024
    };
    let request_timeout = if request_url.path() == "/api/assets/inventory" {
        Duration::from_secs(90)
    } else {
        Duration::from_secs(10)
    };
    if body.as_ref().is_some_and(|value| value.len() > body_limit) {
        return Err("request body exceeds the local bridge limit".to_string());
    }

    let method =
        Method::from_bytes(method.as_bytes()).map_err(|_| "unsupported HTTP method".to_string())?;
    if !matches!(
        method,
        Method::GET | Method::POST | Method::PUT | Method::DELETE
    ) {
        return Err("unsupported HTTP method".to_string());
    }

    let client = Client::builder()
        .timeout(request_timeout)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|error| format!("build local client: {error}"))?;

    let token = if method == Method::GET {
        None
    } else {
        Some(load_control_token(&client, &base).await?)
    };

    let mut response = send_guard_request(
        &client,
        method.clone(),
        request_url.clone(),
        body.clone(),
        token,
    )
    .await?;
    if response.status() == reqwest::StatusCode::FORBIDDEN && method != Method::GET {
        // Guard may restart between reading the token and sending the mutation.
        // Retry once with the token from the replacement Guard process.
        let token = load_control_token(&client, &base).await?;
        response = send_guard_request(&client, method, request_url, body, Some(token)).await?;
    }
    let status = response.status().as_u16();
    let bytes = response
        .bytes()
        .await
        .map_err(|error| format!("read local guard response: {error}"))?;
    if bytes.len() > 32 * 1024 * 1024 {
        return Err("local guard response exceeds the desktop bridge limit".to_string());
    }
    let body = String::from_utf8(bytes.to_vec())
        .map_err(|_| "local guard returned non-UTF-8 data".to_string())?;
    Ok(BridgeResponse { status, body })
}

async fn send_guard_request(
    client: &Client,
    method: Method,
    url: Url,
    body: Option<String>,
    token: Option<String>,
) -> Result<reqwest::Response, String> {
    let mut request = client.request(method, url);
    if let Some(body) = body {
        request = request
            .header("Content-Type", "application/json")
            .body(body);
    }
    if let Some(token) = token {
        request = request.header("X-AgenticGuard-UI-Token", token);
    }
    request
        .send()
        .await
        .map_err(|error| format!("local guard request failed: {error}"))
}

async fn load_control_token(client: &Client, base: &Url) -> Result<String, String> {
    // Guard creates a fresh token on every process start. Read it for each
    // mutation instead of caching it, otherwise controls keep failing with 403
    // after Guard restarts while this long-lived desktop App remains open.
    let response = client
        .get(base.clone())
        .send()
        .await
        .map_err(|error| format!("read local guard dashboard: {error}"))?;
    if !response.status().is_success() {
        return Err(format!(
            "local guard dashboard returned HTTP {}",
            response.status().as_u16()
        ));
    }
    let html = response
        .text()
        .await
        .map_err(|error| format!("read control handshake: {error}"))?;
    let token = extract_control_token(&html)
        .ok_or_else(|| "local guard control token was not found".to_string())?;
    Ok(token)
}

fn validate_base_url(value: &str) -> Result<Url, String> {
    let url = Url::parse(value).map_err(|_| "local guard URL is invalid".to_string())?;
    if url.scheme() != "http" {
        return Err("the desktop bridge only accepts http loopback URLs".to_string());
    }
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err("local guard URL must not contain credentials, query, or fragment".to_string());
    }
    let host = url
        .host_str()
        .ok_or_else(|| "local guard URL has no host".to_string())?;
    let normalized_host = host.trim_start_matches('[').trim_end_matches(']');
    if !matches!(normalized_host, "127.0.0.1" | "localhost" | "::1") {
        return Err("the desktop bridge only connects to the current machine".to_string());
    }
    if url.port().is_none() {
        return Err("local guard URL must include an explicit port".to_string());
    }
    if url.path() != "/" {
        return Err("local guard URL must use the origin only".to_string());
    }
    Ok(url)
}

fn validate_request_path(base: &Url, path: &str) -> Result<Url, String> {
    if !path.starts_with("/api/")
        || path.contains("..")
        || path.contains("://")
        || path.contains('#')
        || path.starts_with("//")
    {
        return Err("only local guard /api paths are allowed".to_string());
    }
    let url = base
        .join(path)
        .map_err(|_| "local guard path is invalid".to_string())?;
    if url.host_str() != base.host_str() || url.port() != base.port() {
        return Err("local guard path escaped the configured origin".to_string());
    }
    let allowed = url.path() == "/api/snapshot"
        || url.path() == "/api/assets/inventory"
        || url.path() == "/api/skills"
        || url.path().starts_with("/api/skills/")
        || url.path() == "/api/sessions"
        || url.path() == "/api/sessions/clear"
        || url.path().starts_with("/api/sessions/")
        || url.path() == "/api/domains"
        || url.path() == "/api/external-access"
        || url.path() == "/api/proxy"
        || url.path() == "/api/reproxy"
        || url.path().starts_with("/api/processes/")
        || url.path() == "/api/gateway/check";
    if !allowed {
        return Err("local guard path is outside the desktop bridge allowlist".to_string());
    }
    Ok(url)
}

fn extract_control_token(html: &str) -> Option<String> {
    let name = html.find("name=\"guard-ui-token\"")?;
    let after_name = &html[name..];
    let content = after_name.find("content=\"")? + "content=\"".len();
    let rest = &after_name[content..];
    let end = rest.find('"')?;
    let token = &rest[..end];
    (!token.is_empty()).then(|| token.to_string())
}

#[tauri::command]
fn configure_upstream(
    gateway: String,
    server_name: String,
) -> Result<UpstreamConfiguration, String> {
    let gateway = gateway.trim().to_string();
    let server_name = server_name.trim().to_string();
    validate_upstream_configuration(&gateway, &server_name)?;
    lifecycle::configure_upstream(&gateway, &server_name)?;
    Ok(UpstreamConfiguration {
        gateway,
        server_name,
    })
}

#[tauri::command]
async fn import_credentials(package_bytes: Vec<u8>, password: String) -> Result<(), String> {
    validate_credential_package(&package_bytes, &password)?;
    tauri::async_runtime::spawn_blocking(move || {
        let candidates = credential_temp_base_candidates();
        with_credential_staging_dir(&candidates, |directory| {
            let package_path = directory.join("terminal.agcred");
            let unpacked = directory.join("unpacked");
            write_secret_file(&package_path, &package_bytes)?;
            unpack_credential_package(&package_path, &unpacked, &password)?;
            let manifest_bytes = fs::read(unpacked.join("manifest.json"))
                .map_err(|error| format!("read credential manifest: {error}"))?;
            let manifest: CredentialManifest = serde_json::from_slice(&manifest_bytes)
                .map_err(|error| format!("parse credential manifest: {error}"))?;
            validate_upstream_configuration(
                &manifest.gateway_address,
                &manifest.gateway_server_name,
            )?;
            lifecycle::import_credentials(&unpacked.join("ca.pem"), &unpacked.join("mtls.pem"))?;
            lifecycle::configure_upstream(&manifest.gateway_address, &manifest.gateway_server_name)
        })
    })
    .await
    .map_err(|error| format!("cannot join credential import: {error}"))?
}

#[tauri::command]
#[cfg_attr(not(target_os = "macos"), allow(unused_variables))]
async fn run_user_asset_scan(mode: Option<String>) -> Result<String, String> {
    #[cfg(target_os = "macos")]
    {
        let scan_mode = match mode.as_deref() {
            None | Some("full") => "full",
            Some("processes") => "processes",
            Some(_) => return Err("asset scan mode must be full or processes".to_string()),
        };
        let scan_timeout = if scan_mode == "processes" {
            "1m"
        } else {
            // A full scan covers filesystem metadata, installed apps, IDE
            // extensions, packages, binaries, Skills, MCP/A2A configs, browser
            // extensions and AI artifacts. On large developer machines the
            // bounded 3% CPU scan can legitimately exceed ten minutes; cutting
            // it off discards the only complete inventory publish.
            "30m"
        };
        let output = tauri::async_runtime::spawn_blocking(|| {
            let mut command = std::process::Command::new("/usr/local/agenticguard/bin/guard");
            let current_temp = std::env::temp_dir();
            let temp_base = if is_usable_temp_base_dir(&current_temp) {
                current_temp
            } else if let Some(fallback) =
                usable_temp_base_dir_in(&credential_temp_base_candidates())
            {
                fallback
            } else {
                return Err(
                    "no writable temporary directory is available for user asset scan".to_string(),
                );
            };
            configure_child_temp_env(&mut command, &temp_base);
            let home = std::env::var_os("HOME")
                .map(std::path::PathBuf::from)
                .ok_or_else(|| "HOME is unavailable for user asset scan".to_string())?;
            let (scan_home, replace_prefix) = if desktop_has_full_disk_access() {
                (home.clone(), false)
            } else {
                (prepare_targeted_asset_home(&home)?, true)
            };
            command
                .args(["asset-scan", "--asset-home"])
                .arg(&scan_home)
                .args([
                    "--mode",
                    scan_mode,
                    "--cpu-budget",
                    "3",
                    "--timeout",
                    scan_timeout,
                ])
                .arg("--parent-pid")
                .arg(std::process::id().to_string());
            let output = run_command_with_bounded_file_output(&mut command, &temp_base, 64 << 20)
                .map_err(|error| format!("cannot run user asset scan: {error}"))?;
            let mut stdout = String::from_utf8(output.stdout)
                .map_err(|_| "asset scan returned non-UTF-8 data".to_string())?;
            if replace_prefix {
                stdout = stdout.replace(
                    scan_home
                        .to_str()
                        .ok_or_else(|| "asset scan home is not valid UTF-8".to_string())?,
                    home.to_str()
                        .ok_or_else(|| "HOME is not valid UTF-8".to_string())?,
                );
            }
            Ok::<_, String>((output.status, stdout, output.stderr))
        })
        .await
        .map_err(|error| format!("cannot join user asset scan: {error}"))??;
        let (status, stdout, stderr) = output;
        if !status.success() {
            let detail = String::from_utf8_lossy(&stderr);
            return Err(if detail.trim().is_empty() {
                "user asset scan failed without diagnostic output".to_string()
            } else {
                detail.trim().to_string()
            });
        }
        if stdout.len() > 64 << 20 {
            return Err("user asset scan exceeded the desktop transfer limit".to_string());
        }
        return Ok(stdout);
    }
    #[cfg(not(target_os = "macos"))]
    {
        Err("user-session asset scan is only available on macOS".to_string())
    }
}

fn watch_hash_file(path: &Path, hash: &mut u64, files: &mut usize) {
    if *files >= 50_000 {
        return;
    }
    let Ok(metadata) = std::fs::symlink_metadata(path) else {
        return;
    };
    if !metadata.is_file() {
        return;
    }
    *files += 1;
    let modified = metadata
        .modified()
        .ok()
        .and_then(|value| value.duration_since(UNIX_EPOCH).ok())
        .map(|value| value.as_nanos())
        .unwrap_or(0);
    let mut update = |bytes: &[u8]| {
        for byte in bytes {
            *hash ^= u64::from(*byte);
            *hash = hash.wrapping_mul(0x100000001b3);
        }
    };
    update(path.to_string_lossy().as_bytes());
    update(&metadata.len().to_be_bytes());
    update(&modified.to_be_bytes());
}

fn watch_walk_files(
    root: &Path,
    depth: usize,
    max_depth: usize,
    accept: &dyn Fn(&Path, &str) -> bool,
    hash: &mut u64,
    files: &mut usize,
) {
    if depth > max_depth || *files >= 50_000 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        if *files >= 50_000 {
            break;
        }
        let path = entry.path();
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_dir() {
            if file_type.is_symlink() {
                continue;
            }
            watch_walk_files(&path, depth + 1, max_depth, accept, hash, files);
            continue;
        }
        if file_type.is_file() && accept(&path, &entry.file_name().to_string_lossy()) {
            watch_hash_file(&path, hash, files);
        }
    }
}

fn watch_find_indexeddb(root: &Path, depth: usize, hash: &mut u64, files: &mut usize) {
    if depth > 8 || *files >= 50_000 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if !file_type.is_dir() || file_type.is_symlink() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if name.ends_with(".indexeddb.leveldb") || name.ends_with(".indexeddb.blob") {
            watch_walk_files(&path, 0, 3, &|_, _| true, hash, files);
        } else {
            watch_find_indexeddb(&path, depth + 1, hash, files);
        }
    }
}

#[cfg(test)]
fn local_conversation_watch_token_for_home(home: &Path) -> String {
    local_conversation_watch_token_for_home_access(home, true)
}

fn local_conversation_watch_token_for_home_access(
    home: &Path,
    include_protected_app_data: bool,
) -> String {
    let mut hash = 0xcbf29ce484222325_u64;
    let mut files = 0_usize;
    if include_protected_app_data {
        watch_find_indexeddb(
            &home
                .join("Library")
                .join("Containers")
                .join("com.bot.neotix.doubao")
                .join("Data")
                .join("Library")
                .join("Application Support")
                .join("Doubao"),
            0,
            &mut hash,
            &mut files,
        );
    }
    let accept_session = |_: &Path, name: &str| {
        let lower = name.to_ascii_lowercase();
        lower.ends_with(".jsonl")
            || lower.ends_with(".jsonl.zstd")
            || lower.ends_with(".jsonl.zst")
            || lower.ends_with(".ldb")
            || lower.ends_with(".log")
    };
    for root in [
        home.join(".workbuddy").join("projects"),
        home.join("Library")
            .join("Application Support")
            .join("WorkBuddy")
            .join("projects"),
        home.join(".dsh").join("sessions"),
    ] {
        watch_walk_files(&root, 0, 8, &accept_session, &mut hash, &mut files);
    }
    format!("{hash:016x}:{files}")
}

#[tauri::command]
async fn local_conversation_watch_state() -> Result<String, String> {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| "HOME is unavailable for local conversation watch".to_string())?;
    tauri::async_runtime::spawn_blocking(move || {
        // Attempt the protected-container walk unconditionally. Without Full
        // Disk Access the read fails closed and contributes nothing; gating on
        // a separate TCC probe made ad-hoc Desktop updates silently stop
        // watching Doubao even when the scan helper itself could read it.
        local_conversation_watch_token_for_home_access(&home, true)
    })
    .await
    .map_err(|error| format!("cannot join local conversation watch: {error}"))
}

// Asset inventory can be larger than an OS pipe buffer. Capturing it through
// a private temporary file prevents stdout backpressure from wedging either
// process and lets the parent enforce the transfer limit before reading.
#[cfg(any(target_os = "macos", test))]
fn run_command_with_bounded_file_output(
    command: &mut Command,
    temp_base: &Path,
    limit: usize,
) -> Result<std::process::Output, String> {
    let output_file = tempfile::Builder::new()
        .prefix("agenticguard-asset-scan-")
        .tempfile_in(temp_base)
        .map_err(|error| format!("create scan output file: {error}"))?;
    let child_stdout = output_file
        .as_file()
        .try_clone()
        .map_err(|error| format!("clone scan output file: {error}"))?;
    command.stdout(Stdio::from(child_stdout));
    let mut output = command
        .output()
        .map_err(|error| format!("start command: {error}"))?;
    let size = output_file
        .as_file()
        .metadata()
        .map_err(|error| format!("measure scan output: {error}"))?
        .len();
    if size > limit as u64 {
        return Err("asset scan output exceeded the desktop transfer limit".to_string());
    }
    output.stdout =
        fs::read(output_file.path()).map_err(|error| format!("read scan output: {error}"))?;
    Ok(output)
}

#[cfg(target_os = "macos")]
fn prepare_targeted_asset_home(home: &std::path::Path) -> Result<std::path::PathBuf, String> {
    let root = home
        .join("Library")
        .join("Caches")
        .join("AgenticGuard")
        .join("asset-scan-home");
    if root.exists() {
        fs::remove_dir_all(&root)
            .map_err(|error| format!("reset targeted asset scan home: {error}"))?;
    }
    fs::create_dir_all(root.join("Library"))
        .map_err(|error| format!("create targeted asset scan home: {error}"))?;

    for name in [
        ".codex",
        ".claude",
        ".cursor",
        ".continue",
        ".config",
        ".local",
        ".vscode",
        ".ollama",
        ".dsh",
        ".workbuddy",
        ".agents",
        ".gemini",
        ".aider",
        ".opencode",
        ".windsurf",
        "work",
        "Projects",
        "projects",
        "src",
        "code",
    ] {
        let source = home.join(name);
        if source.exists() {
            let target = root.join(name);
            std::os::unix::fs::symlink(&source, &target).map_err(|error| {
                format!("link targeted asset path {}: {error}", source.display())
            })?;
        }
    }
    let application_support = home.join("Library").join("Application Support");
    if application_support.is_dir() {
        std::os::unix::fs::symlink(
            &application_support,
            root.join("Library").join("Application Support"),
        )
        .map_err(|error| format!("link Application Support for asset scan: {error}"))?;
    }
    Ok(root)
}

fn alert_window_position(app: &AppHandle) -> (f64, f64) {
    if let Ok(Some(monitor)) = app.primary_monitor() {
        let scale = monitor.scale_factor();
        let area = monitor.work_area();
        let x = area.position.x as f64 / scale
            + area.size.width as f64 / scale
            - ALERT_WINDOW_WIDTH
            - 16.0;
        let y = area.position.y as f64 / scale
            + area.size.height as f64 / scale
            - ALERT_WINDOW_HEIGHT
            - 16.0;
        return (x.max(0.0), y.max(0.0));
    }
    (20.0, 20.0)
}

#[tauri::command]
fn show_alert_notification(
    app: AppHandle,
    state: tauri::State<'_, AlertNoticeState>,
    notice: AlertNotice,
) -> Result<(), String> {
    {
        let mut stored = state
            .0
            .lock()
            .map_err(|_| "alert notice state is unavailable".to_string())?;
        *stored = Some(notice.clone());
    }
    if let Some(window) = app.get_webview_window(ALERT_WINDOW_LABEL) {
        app.emit_to(ALERT_WINDOW_LABEL, "agenticguard:alert-notice", notice)
            .map_err(|error| format!("update background alert notice: {error}"))?;
        window
            .show()
            .map_err(|error| format!("show background alert notice: {error}"))?;
        return Ok(());
    }

    let (x, y) = alert_window_position(&app);
    let window = WebviewWindowBuilder::new(
        &app,
        ALERT_WINDOW_LABEL,
        WebviewUrl::App("index.html?alert-notice=1".into()),
    )
    .title("AgenticGuard 告警")
    .inner_size(ALERT_WINDOW_WIDTH, ALERT_WINDOW_HEIGHT)
    .position(x, y)
    .decorations(false)
    .resizable(false)
    .always_on_top(true)
    .visible_on_all_workspaces(true)
    .skip_taskbar(true)
    .transparent(true)
    .focused(false)
    .focusable(false)
    .accept_first_mouse(true)
    .shadow(false)
    .visible(false)
    .build()
    .map_err(|error| format!("create background alert notice: {error}"))?;
    window
        .show()
        .map_err(|error| format!("show background alert notice: {error}"))?;
    Ok(())
}

#[tauri::command]
fn get_alert_notification(
    state: tauri::State<'_, AlertNoticeState>,
) -> Result<Option<AlertNotice>, String> {
    let stored = state
        .0
        .lock()
        .map_err(|_| "alert notice state is unavailable".to_string())?;
    Ok(stored.clone())
}

#[tauri::command]
fn dismiss_alert_notification(app: AppHandle) -> Result<(), String> {
    if let Some(window) = app.get_webview_window(ALERT_WINDOW_LABEL) {
        window
            .hide()
            .map_err(|error| format!("hide background alert notice: {error}"))?;
    }
    Ok(())
}

#[tauri::command]
fn open_alert_from_notification(
    app: AppHandle,
    state: tauri::State<'_, AlertNoticeState>,
) -> Result<(), String> {
    let notice = state
        .0
        .lock()
        .map_err(|_| "alert notice state is unavailable".to_string())?
        .clone()
        .ok_or_else(|| "background alert notice is unavailable".to_string())?;
    if let Some(window) = app.get_webview_window(ALERT_WINDOW_LABEL) {
        let _ = window.hide();
    }
    app.emit_to("main", "agenticguard:open-alert", notice.alert_id)
        .map_err(|error| format!("open alert from background notice: {error}"))?;
    show_main_window(&app);
    Ok(())
}

#[tauri::command]
fn macos_access_state() -> MacOSAccessState {
    #[cfg(target_os = "macos")]
    {
        return MacOSAccessState {
            supported: true,
            pending: Path::new(MACOS_ACCESS_PENDING_FILE).exists()
                || !desktop_has_full_disk_access(),
            defer_scan: std::env::var("AGENTICGUARD_DEFER_USER_SCAN")
                .map(|value| value == "1")
                .unwrap_or(false),
        };
    }
    #[cfg(not(target_os = "macos"))]
    {
        MacOSAccessState {
            supported: false,
            pending: false,
            defer_scan: false,
        }
    }
}

#[tauri::command]
fn open_full_disk_access_settings() -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        let output = std::process::Command::new("/usr/bin/open")
            .arg(MACOS_FULL_DISK_ACCESS_URL)
            .output()
            .map_err(|error| format!("cannot open Full Disk Access settings: {error}"))?;
        if output.status.success() {
            return Ok(());
        }
        let detail = String::from_utf8_lossy(&output.stderr);
        return Err(if detail.trim().is_empty() {
            "macOS rejected the Full Disk Access settings URL".to_string()
        } else {
            detail.trim().to_string()
        });
    }
    #[cfg(not(target_os = "macos"))]
    {
        Err("Full Disk Access onboarding is only available on macOS".to_string())
    }
}

#[tauri::command]
fn complete_macos_access_onboarding() -> Result<(), String> {
    if !desktop_has_full_disk_access() {
        return Err(
            "Full Disk Access is not enabled for AgenticGuard.app; use the Full Disk Access setting instead of per-folder approval"
                .to_string(),
        );
    }
    lifecycle::complete_macos_access_onboarding(true)?;
    Ok(())
}

#[cfg(target_os = "macos")]
fn desktop_has_full_disk_access() -> bool {
    let Ok(mut database) = std::fs::File::open(MACOS_TCC_DATABASE) else {
        return false;
    };
    let mut probe = [0_u8; 1];
    database.read(&mut probe).is_ok()
}

#[cfg(not(target_os = "macos"))]
fn desktop_has_full_disk_access() -> bool {
    false
}

#[derive(Deserialize)]
struct CredentialManifest {
    gateway_address: String,
    gateway_server_name: String,
}

fn validate_credential_package(package_bytes: &[u8], password: &str) -> Result<(), String> {
    const LIMIT: usize = 4 * 1024 * 1024;
    if package_bytes.is_empty() {
        return Err("encrypted terminal credential package is required".to_string());
    }
    if package_bytes.len() > LIMIT {
        return Err("credential package exceeds the 4 MiB limit".to_string());
    }
    if !package_bytes.starts_with(b"AGCRED1\n") {
        return Err("file is not an AgenticGuard terminal credential package".to_string());
    }
    if password.chars().count() < 6 {
        return Err("distribution password must contain at least 6 characters".to_string());
    }
    Ok(())
}

fn unpack_credential_package(
    package_path: &std::path::Path,
    output_directory: &std::path::Path,
    password: &str,
) -> Result<(), String> {
    let guard = desktop_guard_executable();
    let mut command = Command::new(&guard);
    if let Some(staging_dir) = package_path.parent() {
        configure_child_temp_env(&mut command, staging_dir);
    }
    command
        .args(["credentials", "unpack", "--package"])
        .arg(package_path)
        .arg("--output-dir")
        .arg(output_directory)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x0800_0000);
    }
    let mut child = command
        .spawn()
        .map_err(|error| format!("start credential unpacker {}: {error}", guard.display()))?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| "credential unpacker stdin is unavailable".to_string())?;
    stdin
        .write_all(password.as_bytes())
        .map_err(|error| format!("write credential password: {error}"))?;
    stdin
        .write_all(b"\n")
        .map_err(|error| format!("terminate credential password input: {error}"))?;
    drop(stdin);
    let output = child
        .wait_with_output()
        .map_err(|error| format!("wait for credential unpacker: {error}"))?;
    if !output.status.success() {
        let detail = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "credential unpack failed: {}",
            if detail.trim().is_empty() {
                "no diagnostic"
            } else {
                detail.trim()
            }
        ));
    }
    Ok(())
}

fn desktop_guard_executable() -> std::path::PathBuf {
    #[cfg(target_os = "windows")]
    {
        std::path::PathBuf::from(r"C:\ProgramData\AgenticGuard\guard.exe")
    }
    #[cfg(not(target_os = "windows"))]
    {
        std::path::PathBuf::from("/usr/local/agenticguard/bin/guard")
    }
}

fn configure_child_temp_env(command: &mut Command, temp_dir: &std::path::Path) {
    #[cfg(unix)]
    {
        command.env("TMPDIR", temp_dir);
    }
    #[cfg(target_os = "windows")]
    {
        command.env("TEMP", temp_dir);
        command.env("TMP", temp_dir);
    }
}

struct StagingDirGuard(std::path::PathBuf);

impl StagingDirGuard {
    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for StagingDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn with_credential_staging_dir<T, F>(
    candidates: &[std::path::PathBuf],
    operation: F,
) -> Result<T, String>
where
    F: FnOnce(&std::path::Path) -> Result<T, String>,
{
    let guard = StagingDirGuard(credential_temp_directory_in(candidates)?);
    operation(guard.path())
}

fn credential_temp_base_candidates() -> Vec<std::path::PathBuf> {
    let mut candidates = Vec::new();
    let mut push_unique = |path: std::path::PathBuf| {
        if !path.as_os_str().is_empty() && !candidates.contains(&path) {
            candidates.push(path);
        }
    };
    push_unique(std::env::temp_dir());
    #[cfg(unix)]
    {
        // Only fall back to volatile /tmp; avoid /var/tmp so decrypted
        // credentials cannot persist across reboots if the process crashes.
        push_unique(std::path::PathBuf::from("/tmp"));
    }
    #[cfg(target_os = "windows")]
    {
        // Only fall back to per-user temp directories; never stage decrypted
        // credentials in machine-wide C:\Windows\Temp without an owner-only DACL.
        if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
            let trimmed = local_app_data.trim();
            if !trimmed.is_empty() {
                push_unique(std::path::PathBuf::from(trimmed).join("Temp"));
            }
        }
        if let Ok(profile) = std::env::var("USERPROFILE") {
            let trimmed = profile.trim();
            if !trimmed.is_empty() {
                push_unique(
                    std::path::PathBuf::from(trimmed)
                        .join("AppData")
                        .join("Local")
                        .join("Temp"),
                );
            }
        }
    }
    candidates
}

fn is_installer_sandbox_path(path: &std::path::Path) -> bool {
    path.to_string_lossy().contains("PKInstallSandbox")
}

#[cfg(any(target_os = "macos", test))]
fn is_usable_temp_base_dir(base: &std::path::Path) -> bool {
    static PROBE_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    if is_installer_sandbox_path(base)
        || !fs::metadata(base)
            .map(|meta| meta.is_dir())
            .unwrap_or(false)
    {
        return false;
    }
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    for _ in 0..4 {
        let seq = PROBE_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let probe = base.join(format!(
            ".agenticguard-temp-probe-{}-{stamp}-{seq}",
            std::process::id()
        ));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&probe) {
            Ok(file) => {
                drop(file);
                let _ = fs::remove_file(&probe);
                return true;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => return false,
        }
    }
    false
}

#[cfg(any(target_os = "macos", test))]
fn usable_temp_base_dir_in(candidates: &[std::path::PathBuf]) -> Option<std::path::PathBuf> {
    candidates
        .iter()
        .find(|base| is_usable_temp_base_dir(base))
        .cloned()
}

fn credential_temp_directory_in(
    candidates: &[std::path::PathBuf],
) -> Result<std::path::PathBuf, String> {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|error| format!("system clock error: {error}"))?
        .as_nanos();
    credential_temp_directory_in_with_stamp(candidates, stamp, &COUNTER)
}

fn create_staging_dir_in_base(
    base: &std::path::Path,
    stamp: u128,
    counter: &std::sync::atomic::AtomicU64,
) -> Result<std::path::PathBuf, std::io::Error> {
    const MAX_COLLISION_RETRIES: usize = 8;
    if is_installer_sandbox_path(base) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "installer sandbox temp directory is transient",
        ));
    }
    let meta = fs::metadata(base)?;
    if !meta.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "path is not a directory",
        ));
    }

    #[cfg(unix)]
    let builder = {
        use std::os::unix::fs::DirBuilderExt;
        let mut dir_builder = fs::DirBuilder::new();
        dir_builder.mode(0o700);
        dir_builder
    };
    #[cfg(not(unix))]
    let builder = fs::DirBuilder::new();

    for _ in 0..MAX_COLLISION_RETRIES {
        let seq = counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let directory = base.join(format!(
            "agenticguard-credentials-{}-{stamp}-{seq}",
            std::process::id()
        ));
        match builder.create(&directory) {
            Ok(()) => return Ok(directory),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "exhausted unique staging directory attempts",
    ))
}

fn credential_temp_directory_in_with_stamp(
    candidates: &[std::path::PathBuf],
    stamp: u128,
    counter: &std::sync::atomic::AtomicU64,
) -> Result<std::path::PathBuf, String> {
    let mut errors = Vec::new();
    for base in candidates {
        match create_staging_dir_in_base(base, stamp, counter) {
            Ok(directory) => return Ok(directory),
            Err(error) => errors.push(format!("{}: {error}", base.display())),
        }
    }
    if errors.is_empty() {
        Err("cannot create credential staging directory: no temporary directory candidates available".to_string())
    } else {
        Err(format!(
            "cannot create credential staging directory ({})",
            errors.join("; ")
        ))
    }
}

fn write_secret_file(path: &std::path::Path, bytes: &[u8]) -> Result<(), String> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .map_err(|error| format!("cannot create credential staging file: {error}"))?;
    file.write_all(bytes)
        .map_err(|error| format!("cannot write credential staging file: {error}"))?;
    file.sync_all()
        .map_err(|error| format!("cannot sync credential staging file: {error}"))
}

fn validate_upstream_configuration(gateway: &str, server_name: &str) -> Result<(), String> {
    let (host, port) = if gateway.starts_with('[') {
        let closing = gateway
            .find("]:")
            .ok_or_else(|| "Gateway IPv6 address must use [ADDRESS]:PORT".to_string())?;
        if gateway[closing + 2..].contains(':') || gateway[..closing + 1].len() <= 2 {
            return Err("Gateway address is invalid".to_string());
        }
        (&gateway[1..closing], &gateway[closing + 2..])
    } else {
        let (host, port) = gateway
            .rsplit_once(':')
            .ok_or_else(|| "Gateway must be HOST:PORT".to_string())?;
        if host.contains(':') {
            return Err("Gateway must be HOST:PORT or [IPv6]:PORT".to_string());
        }
        (host, port)
    };
    let ipv6_literal = gateway.starts_with('[');
    let valid_host = if ipv6_literal {
        !host.is_empty()
            && host
                .chars()
                .all(|value| value.is_ascii_hexdigit() || matches!(value, ':' | '.'))
    } else {
        !host.is_empty()
            && host
                .chars()
                .next()
                .is_some_and(|value| value.is_ascii_alphanumeric())
            && host
                .chars()
                .all(|value| value.is_ascii_alphanumeric() || matches!(value, '.' | '-' | '_'))
    };
    if !valid_host || host.len() > 253 {
        return Err("Gateway host is invalid".to_string());
    }
    let port = port
        .parse::<u16>()
        .map_err(|_| "Gateway port must be between 1 and 65535".to_string())?;
    if port == 0 {
        return Err("Gateway port must be between 1 and 65535".to_string());
    }
    if !server_name.is_empty()
        && (server_name.len() > 253
            || !server_name
                .chars()
                .next()
                .is_some_and(|value| value.is_ascii_alphanumeric())
            || !server_name
                .chars()
                .all(|value| value.is_ascii_alphanumeric() || matches!(value, '.' | '-' | '_')))
    {
        return Err("TLS ServerName is invalid".to_string());
    }
    Ok(())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    if !lifecycle::graphical_session_available() {
        if let Err(error) = lifecycle::start_runtime_blocking() {
            eprintln!("AgenticGuard headless runtime start failed: {error}");
            std::process::exit(1);
        }
        return;
    }

    let app = tauri::Builder::default()
        .manage(AlertNoticeState::default())
        .plugin(tauri_plugin_single_instance::init(
            |app, _arguments, _working_directory| {
                show_main_window(app);
            },
        ))
        .setup(|app| {
            setup_tray(app)?;
            lifecycle::start_guard_async();
            lifecycle::start_shutdown_watchdog();
            Ok(())
        })
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                // Closing the window moves the desktop into the menu-bar
                // background. Only an explicit Quit tears down network state.
                api.prevent_close();
                let _ = window.emit("agenticguard:foreground", false);
                let _ = window.hide();
            }
        })
        .invoke_handler(tauri::generate_handler![
            guard_request,
            configure_upstream,
            import_credentials,
            run_user_asset_scan,
            local_conversation_watch_state,
            macos_access_state,
            open_full_disk_access_settings,
            complete_macos_access_onboarding,
            show_alert_notification,
            get_alert_notification,
            dismiss_alert_notification,
            open_alert_from_notification,
        ])
        .build(tauri::generate_context!())
        .expect("error while building AgenticGuard desktop");
    app.run(|app_handle, event| {
        #[cfg(not(target_os = "macos"))]
        let _ = app_handle;
        match event {
            #[cfg(target_os = "macos")]
            tauri::RunEvent::Reopen { .. } => show_main_window(app_handle),
            tauri::RunEvent::ExitRequested { .. } | tauri::RunEvent::Exit => {
                lifecycle::stop_guard();
            }
            _ => {}
        }
    });
}

fn setup_tray(app: &mut tauri::App) -> tauri::Result<()> {
    let show = MenuItem::with_id(app, "show", "打开 AgenticGuard", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", "退出并停止保护", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&show, &quit])?;
    let mut builder = TrayIconBuilder::with_id("main")
        .menu(&menu)
        .tooltip("AgenticGuard")
        .show_menu_on_left_click(true)
        .on_menu_event(|app, event| match event.id().as_ref() {
            "show" => show_main_window(app),
            "quit" => request_quit(app),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::DoubleClick { .. } = event {
                show_main_window(tray.app_handle());
            }
        });
    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }
    builder.build(app)?;
    Ok(())
}

fn show_main_window(app: &AppHandle) {
    #[cfg(target_os = "macos")]
    let _ = app.set_activation_policy(tauri::ActivationPolicy::Regular);
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
        let _ = window.emit("agenticguard:foreground", true);
    }
}

fn request_quit(app: &AppHandle) {
    let app = app.clone();
    std::thread::spawn(move || {
        lifecycle::stop_guard();
        app.exit(0);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_conversation_watch_detects_database_growth() {
        let home = tempfile::tempdir().expect("temp home");
        let database = home
            .path()
            .join("Library/Containers/com.bot.neotix.doubao/Data/Library/Application Support/Doubao/Default/IndexedDB/chrome_doubao-chat_0.indexeddb.leveldb");
        fs::create_dir_all(&database).expect("create IndexedDB fixture");
        let log = database.join("000016.log");
        fs::write(&log, b"first").expect("write first record");
        let first = local_conversation_watch_token_for_home(home.path());
        fs::write(&log, b"first-and-second-message").expect("append second record");
        let second = local_conversation_watch_token_for_home(home.path());
        assert_ne!(first, second);
        assert!(second.ends_with(":1"));
    }

    #[test]
    fn local_conversation_watch_skips_protected_doubao_data_without_access() {
        let home = tempfile::tempdir().expect("temp home");
        let database = home
            .path()
            .join("Library/Containers/com.bot.neotix.doubao/Data/Library/Application Support/Doubao/Default/IndexedDB/chrome_doubao-chat_0.indexeddb.leveldb");
        fs::create_dir_all(&database).expect("create IndexedDB fixture");
        fs::write(database.join("000016.log"), b"message").expect("write fixture record");
        let without_access = local_conversation_watch_token_for_home_access(home.path(), false);
        let with_access = local_conversation_watch_token_for_home_access(home.path(), true);
        assert!(without_access.ends_with(":0"));
        assert!(with_access.ends_with(":1"));
        assert_ne!(without_access, with_access);
    }

    #[test]
    fn accepts_loopback_base() {
        assert!(validate_base_url("http://127.0.0.1:18081").is_ok());
        assert!(validate_base_url("http://localhost:18081").is_ok());
        assert!(validate_base_url("http://[::1]:18081").is_ok());
    }

    #[test]
    fn rejects_remote_and_credentials() {
        assert!(validate_base_url("http://192.168.1.10:18081").is_err());
        assert!(validate_base_url("https://127.0.0.1:18081").is_err());
        assert!(validate_base_url("http://user:pass@127.0.0.1:18081").is_err());
    }

    #[test]
    fn allows_only_guard_api_paths() {
        let base = validate_base_url("http://127.0.0.1:18081").unwrap();
        assert!(validate_request_path(&base, "/api/snapshot").is_ok());
        assert!(validate_request_path(&base, "/api/sessions?page=1").is_ok());
        assert!(validate_request_path(&base, "/api/skills?id").is_ok());
        assert!(validate_request_path(&base, "/api/reproxy").is_ok());
        assert!(validate_request_path(&base, "/api/external-access").is_ok());
        assert!(validate_request_path(&base, "/api/external-access/subpath").is_err());
        assert!(validate_request_path(&base, "/api/unknown").is_err());
        assert!(validate_request_path(&base, "https://example.com/api/snapshot").is_err());
        assert!(validate_request_path(&base, "/api/../admin").is_err());
    }

    #[test]
    fn extracts_control_token() {
        let html = r#"<meta name="guard-ui-token" content="abc123"></head>"#;
        assert_eq!(extract_control_token(html).as_deref(), Some("abc123"));
        assert!(extract_control_token("<html></html>").is_none());
    }

    #[test]
    fn validates_upstream_configuration() {
        assert!(validate_upstream_configuration("gateway.test:8443", "gateway.test").is_ok());
        assert!(validate_upstream_configuration("[::1]:8443", "").is_ok());
        assert!(validate_upstream_configuration("gateway.test", "gateway.test").is_err());
        assert!(validate_upstream_configuration("https://gateway.test:8443", "").is_err());
        assert!(validate_upstream_configuration("gateway.test:0", "").is_err());
        assert!(validate_upstream_configuration("gateway.test:8443", "bad/name").is_err());
    }

    #[test]
    fn validates_credential_package() {
        let package = b"AGCRED1\nvalid-package";
        assert!(validate_credential_package(package, "123456").is_ok());
        assert!(validate_credential_package(b"not-a-package", "123456").is_err());
        assert!(validate_credential_package(package, "short").is_err());
    }

    struct TestTempDir(std::path::PathBuf);

    impl TestTempDir {
        fn new(label: &str) -> Self {
            static TEST_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let seq = TEST_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "agenticguard-test-{label}-{}-{seq}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("create test root");
            Self(path)
        }

        fn path(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl Drop for TestTempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn credential_temp_directory_falls_back_from_deleted_candidate() {
        let root = TestTempDir::new("fallback");
        let fallback = root.path().join("fallback");
        fs::create_dir_all(&fallback).expect("create fallback base");
        let deleted_sandbox = root.path().join("PKInstallSandbox.deleted").join("tmp");

        let staging = credential_temp_directory_in(&[deleted_sandbox, fallback.clone()])
            .expect("fallback staging dir");
        assert!(staging.starts_with(&fallback));
        assert!(staging.is_dir());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&staging)
                .expect("stat staging")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o700);
        }

        let secret = staging.join("terminal.agcred");
        write_secret_file(&secret, b"AGCRED1\ntest").expect("write secret file");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&secret)
                .expect("stat secret")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn credential_temp_directory_retries_same_candidate_on_collision() {
        let root = TestTempDir::new("collision");
        let primary = root.path().join("primary");
        let fallback = root.path().join("fallback");
        fs::create_dir_all(&primary).expect("create primary");
        fs::create_dir_all(&fallback).expect("create fallback");

        let stamp = 1_700_000_000_u128;
        let precreated = primary.join(format!(
            "agenticguard-credentials-{}-{stamp}-0",
            std::process::id()
        ));
        fs::create_dir(&precreated).expect("precreate colliding directory");

        let counter = std::sync::atomic::AtomicU64::new(0);
        let staging =
            credential_temp_directory_in_with_stamp(&[primary.clone(), fallback], stamp, &counter)
                .expect("collision retry staging dir");
        assert!(staging.starts_with(&primary));
        assert!(staging.ends_with(format!(
            "agenticguard-credentials-{}-{stamp}-1",
            std::process::id()
        )));
    }

    #[test]
    fn credential_temp_directory_rejects_unusable_candidates_and_preserves_errors() {
        let root = TestTempDir::new("unusable");
        let not_a_dir = root.path().join("file-not-dir");
        fs::write(&not_a_dir, b"x").expect("create file");
        let missing = root.path().join("missing").join("tmp");

        let err = credential_temp_directory_in(&[not_a_dir.clone(), missing.clone()])
            .expect_err("expected failure when all candidates are unusable");
        assert!(err.contains("cannot create credential staging directory"));
        assert!(err.contains(&not_a_dir.display().to_string()));
        assert!(err.contains(&missing.display().to_string()));
    }

    #[test]
    fn with_credential_staging_dir_cleans_up_on_write_failure() {
        let root = TestTempDir::new("cleanup");
        let mut created_dir = None;
        let err = with_credential_staging_dir(&[root.path().to_path_buf()], |directory| {
            created_dir = Some(directory.to_path_buf());
            let colliding_file_path = directory.join("terminal.agcred");
            fs::create_dir(&colliding_file_path).expect("precreate directory at secret file path");
            write_secret_file(&colliding_file_path, b"AGCRED1\ntest")
        })
        .expect_err("expected write_secret_file failure");
        assert!(err.contains("cannot create credential staging file"));
        let staging = created_dir.expect("staging directory recorded");
        assert!(
            !staging.exists(),
            "staging directory must be removed after failure"
        );
    }

    #[test]
    fn with_credential_staging_dir_cleans_up_on_panic() {
        let root = TestTempDir::new("cleanup-panic");
        let created_dir = std::sync::Arc::new(std::sync::Mutex::new(None));
        let recorded = std::sync::Arc::clone(&created_dir);
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _: Result<(), String> =
                with_credential_staging_dir(&[root.path().to_path_buf()], |directory| {
                    *recorded.lock().expect("lock recorded dir") = Some(directory.to_path_buf());
                    write_secret_file(&directory.join("terminal.agcred"), b"AGCRED1\ntest")?;
                    panic!("simulated panic during credential import");
                });
        }));
        assert!(outcome.is_err(), "expected panic from staging closure");
        let staging = created_dir
            .lock()
            .expect("lock recorded dir")
            .clone()
            .expect("staging directory recorded");
        assert!(
            !staging.exists(),
            "staging directory must be removed when closure panics"
        );
    }

    #[test]
    fn configure_child_temp_env_sets_platform_temp_vars() {
        let staging = std::path::PathBuf::from("/tmp/agenticguard-staging-test");
        let mut command = Command::new("guard");
        configure_child_temp_env(&mut command, &staging);
        let envs: Vec<(String, Option<String>)> = command
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|val| val.to_string_lossy().into_owned()),
                )
            })
            .collect();
        let expected = Some(staging.to_string_lossy().into_owned());
        #[cfg(unix)]
        {
            assert!(
                envs.iter().any(|(k, v)| k == "TMPDIR" && *v == expected),
                "expected TMPDIR={expected:?}, got {envs:?}"
            );
        }
        #[cfg(target_os = "windows")]
        {
            assert!(
                envs.iter().any(|(k, v)| k == "TEMP" && *v == expected),
                "expected TEMP={expected:?}, got {envs:?}"
            );
            assert!(
                envs.iter().any(|(k, v)| k == "TMP" && *v == expected),
                "expected TMP={expected:?}, got {envs:?}"
            );
        }
    }

    #[test]
    fn usable_temp_base_dir_skips_deleted_sandbox_and_unwritable_candidates() {
        let root = TestTempDir::new("usable-base");
        let deleted = root.path().join("missing").join("tmp");
        let live_sandbox = root.path().join("PKInstallSandbox.live").join("tmp");
        fs::create_dir_all(&live_sandbox).expect("create live sandbox");
        let fallback = root.path().join("fallback");
        fs::create_dir_all(&fallback).expect("create fallback");

        let mut candidates = vec![deleted, live_sandbox];

        #[cfg(unix)]
        let unwritable = {
            use std::os::unix::fs::PermissionsExt;
            let dir = root.path().join("unwritable");
            fs::create_dir_all(&dir).expect("create unwritable");
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o500))
                .expect("chmod unwritable 0500");
            if is_usable_temp_base_dir(&dir) {
                // root can bypass mode bits, so use a regular file as a stable
                // unusable candidate when this test runs inside a root builder.
                let not_directory = root.path().join("not-a-directory");
                fs::write(&not_directory, b"not a directory").expect("create file candidate");
                candidates.push(not_directory);
            } else {
                candidates.push(dir.clone());
            }
            dir
        };

        candidates.push(fallback.clone());

        let chosen =
            usable_temp_base_dir_in(&candidates).expect("expected usable fallback directory");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&unwritable, fs::Permissions::from_mode(0o700));
        }

        assert_eq!(chosen, fallback);
    }

    #[test]
    fn credential_temp_base_candidates_stay_within_safe_boundaries() {
        let candidates = credential_temp_base_candidates();
        #[cfg(unix)]
        {
            assert!(candidates.contains(&std::path::PathBuf::from("/tmp")));
            assert!(!candidates.contains(&std::path::PathBuf::from("/var/tmp")));
        }
        #[cfg(target_os = "windows")]
        {
            assert!(!candidates.contains(&std::path::PathBuf::from(r"C:\Windows\Temp")));
        }
    }

    #[cfg(unix)]
    #[test]
    fn large_command_output_is_captured_without_pipe_backpressure() {
        let root = TestTempDir::new("large-command-output");
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "head -c 131072 /dev/zero"]);

        let output = run_command_with_bounded_file_output(&mut command, root.path(), 256 << 10)
            .expect("capture large command output");

        assert!(output.status.success());
        assert_eq!(output.stdout.len(), 131072);
        assert!(output.stderr.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn command_output_limit_is_checked_before_reading() {
        let root = TestTempDir::new("bounded-command-output");
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "printf 0123456789abcdef"]);

        let error = run_command_with_bounded_file_output(&mut command, root.path(), 8)
            .expect_err("reject output over the configured limit");

        assert!(error.contains("transfer limit"));
    }
}
