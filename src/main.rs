use axum::body::Body;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use clap::{Parser, Subcommand};
use futures_util::StreamExt;
use indicatif::{ProgressBar, ProgressStyle};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::HashMap;
use std::mem::MaybeUninit;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::sync::Mutex;
use uuid::Uuid;

const MULTICAST_GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 167);
const DEFAULT_PORT: u16 = 53317;
const PROTOCOL_VERSION: &str = "2.1";
const DEVICE_ALIAS: &str = "LocalSend-CLI";
const DEVICE_TYPE: &str = "HEADLESS";

fn fingerprint_from_cert(cert_der: &[u8]) -> String {
    let hash = Sha256::digest(cert_der);
    hex::encode(&hash[..16])
}

fn random_fingerprint() -> String {
    let hash = Sha256::digest(Uuid::new_v4().as_bytes());
    hex::encode(&hash[..16])
}

// --- Protocol types ---

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeviceInfo {
    alias: String,
    version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    device_model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    device_type: Option<String>,
    fingerprint: String,
    port: u16,
    protocol: String,
    download: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MulticastAnnouncement {
    alias: String,
    version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    device_model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    device_type: Option<String>,
    fingerprint: String,
    port: u16,
    protocol: String,
    download: bool,
    announce: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct FileInfo {
    id: String,
    file_name: String,
    size: u64,
    file_type: String,
}

#[derive(Debug, Clone, Serialize)]
struct PrepareUploadRequest {
    info: DeviceInfo,
    files: HashMap<String, FileInfo>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PrepareUploadResponse {
    session_id: String,
    files: HashMap<String, String>,
}

#[derive(Debug, Clone)]
struct Device {
    ip: String,
    port: u16,
    protocol: String,
    alias: String,
    #[allow(dead_code)]
    version: String,
    #[allow(dead_code)]
    device_type: String,
    #[allow(dead_code)]
    fingerprint: String,
}

// --- CLI ---

#[derive(Parser)]
#[command(name = "localsend-cli", about = "Send files over LAN via LocalSend protocol")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Discover LocalSend devices on the network
    Discover {
        /// Discovery timeout in seconds
        #[arg(short, long, default_value_t = 4)]
        timeout: u64,
    },
    /// Send a file to a device
    Send {
        /// File to send
        file: PathBuf,
        /// Target IP[:port] (skip discovery)
        #[arg(short = 'T', long)]
        target: Option<String>,
        /// Protocol: http or https
        #[arg(short, long, default_value = "https")]
        protocol: String,
        /// Discovery timeout in seconds
        #[arg(short, long, default_value_t = 4)]
        timeout: u64,
    },
    /// Receive files from other devices
    Receive {
        /// Directory to save received files
        #[arg(short, long, default_value = ".")]
        dir: PathBuf,
        /// Port to listen on
        #[arg(short, long, default_value_t = DEFAULT_PORT)]
        port: u16,
    },
}

// --- Discovery ---

fn get_local_ips() -> Vec<Ipv4Addr> {
    let mut ips = Vec::new();

    // Try connecting to various gateways to discover our IPs
    for target in &["10.0.0.1:80", "192.168.1.1:80", "172.16.0.1:80", "8.8.8.8:80"] {
        if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") {
            if sock.connect(target).is_ok() {
                if let Ok(addr) = sock.local_addr() {
                    if let std::net::SocketAddr::V4(v4) = addr {
                        let ip = *v4.ip();
                        if !ip.is_loopback() && !ips.contains(&ip) {
                            ips.push(ip);
                        }
                    }
                }
            }
        }
    }

    // Fallback: parse system command output
    if ips.is_empty() {
        let output = {
            #[cfg(unix)]
            { std::process::Command::new("ifconfig").output() }
            #[cfg(windows)]
            { std::process::Command::new("ipconfig").output() }
        };

        if let Ok(output) = output {
            let text = String::from_utf8_lossy(&output.stdout);
            for line in text.lines() {
                let trimmed = line.trim();
                #[cfg(unix)]
                let ip_str = {
                    if trimmed.starts_with("inet ") {
                        trimmed.split_whitespace().nth(1)
                    } else {
                        None
                    }
                };
                #[cfg(windows)]
                let ip_str = {
                    if trimmed.contains("IPv4") {
                        trimmed.rsplit(':').next().map(|s| s.trim())
                    } else {
                        None
                    }
                };

                if let Some(ip_str) = ip_str {
                    if let Ok(ip) = ip_str.parse::<Ipv4Addr>() {
                        if !ip.is_loopback()
                            && !ip.octets().starts_with(&[198, 18])
                            && !ips.contains(&ip)
                        {
                            ips.push(ip);
                        }
                    }
                }
            }
        }
    }

    if ips.is_empty() {
        ips.push(Ipv4Addr::new(10, 0, 0, 1));
    }
    ips
}

async fn discover_multicast(
    fp: &str,
    timeout_secs: u64,
    devices: Arc<Mutex<HashMap<String, Device>>>,
) {
    let socket = match Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("  Multicast unavailable ({e}), using HTTP scan...");
            return;
        }
    };

    socket.set_reuse_address(true).ok();
    #[cfg(unix)]
    socket.set_reuse_port(true).ok();

    let bind_addr = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, DEFAULT_PORT);
    if let Err(e) = socket.bind(&bind_addr.into()) {
        eprintln!("  Multicast bind failed ({e}), using HTTP scan...");
        return;
    }

    if let Err(e) = socket.join_multicast_v4(&MULTICAST_GROUP, &Ipv4Addr::UNSPECIFIED) {
        eprintln!("  Multicast join failed ({e}), using HTTP scan...");
        return;
    }

    socket.set_multicast_loop_v4(true).ok();
    socket
        .set_read_timeout(Some(Duration::from_millis(500)))
        .ok();

    // Send announcement
    let announcement = MulticastAnnouncement {
        alias: DEVICE_ALIAS.to_string(),
        version: PROTOCOL_VERSION.to_string(),
        device_model: Some("CLI".to_string()),
        device_type: Some(DEVICE_TYPE.to_string()),
        fingerprint: fp.to_string(),
        port: DEFAULT_PORT,
        protocol: "http".to_string(),
        download: false,
        announce: true,
    };

    if let Ok(data) = serde_json::to_vec(&announcement) {
        let dest = SocketAddrV4::new(MULTICAST_GROUP, DEFAULT_PORT);
        if let Ok(send_socket) = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)) {
            send_socket.set_multicast_ttl_v4(2).ok();
            let _ = send_socket.send_to(&data, &dest.into());
        }
    }

    let deadline = tokio::time::Instant::now() + Duration::from_secs(timeout_secs);
    let mut buf: Vec<MaybeUninit<u8>> = vec![MaybeUninit::uninit(); 4096];

    while tokio::time::Instant::now() < deadline {
        match socket.recv_from(buf.as_mut_slice()) {
            Ok((n, addr)) => {
                let received: Vec<u8> = buf[..n]
                    .iter()
                    .map(|b| unsafe { b.assume_init() })
                    .collect();

                let ip = match addr.as_socket_ipv4() {
                    Some(a) => a.ip().to_string(),
                    None => continue,
                };

                let msg: MulticastAnnouncement = match serde_json::from_slice(&received) {
                    Ok(m) => m,
                    Err(_) => continue,
                };

                if msg.fingerprint == fp {
                    continue;
                }

                let key = format!("{}:{}", ip, msg.port);
                let mut devs = devices.lock().await;
                if !devs.contains_key(&key) {
                    println!(
                        "  Found: {} ({}:{}) [{}]",
                        msg.alias,
                        ip,
                        msg.port,
                        msg.device_type.as_deref().unwrap_or("?")
                    );
                    devs.insert(
                        key,
                        Device {
                            ip,
                            port: msg.port,
                            protocol: msg.protocol,
                            alias: msg.alias,
                            version: msg.version,
                            device_type: msg.device_type.unwrap_or_default(),
                            fingerprint: msg.fingerprint,
                        },
                    );
                }
            }
            Err(_) => {
                tokio::task::yield_now().await;
            }
        }
    }
}

fn build_client(timeout_secs: u64) -> Client {
    Client::builder()
        .danger_accept_invalid_certs(true)
        .no_proxy()
        .timeout(Duration::from_secs(timeout_secs))
        .build()
        .expect("failed to build HTTP client")
}

async fn discover_http(
    client: &Client,
    local_ips: &[Ipv4Addr],
    devices: Arc<Mutex<HashMap<String, Device>>>,
) {
    let local_ip_set: std::collections::HashSet<Ipv4Addr> = local_ips.iter().copied().collect();

    let mut prefixes: Vec<[u8; 3]> = Vec::new();
    for ip in local_ips {
        let o = ip.octets();
        let prefix = [o[0], o[1], o[2]];
        if !prefixes.contains(&prefix) {
            prefixes.push(prefix);
        }
    }

    let prefix_strs: Vec<String> = prefixes
        .iter()
        .map(|p| format!("{}.{}.{}.0/24", p[0], p[1], p[2]))
        .collect();
    println!("  Scanning subnets: {}...", prefix_strs.join(", "));

    let semaphore = Arc::new(tokio::sync::Semaphore::new(50));
    let mut handles = Vec::new();

    for prefix in &prefixes {
        for i in 1..=254u8 {
            let target_ip = Ipv4Addr::new(prefix[0], prefix[1], prefix[2], i);
            if local_ip_set.contains(&target_ip) {
                continue;
            }

            let client = client.clone();
            let devices = devices.clone();
            let ip_str = target_ip.to_string();
            let permit = semaphore.clone();

            handles.push(tokio::spawn(async move {
                let _permit = permit.acquire().await.unwrap();
                let url = format!("https://{}:{}/api/localsend/v2/info", ip_str, DEFAULT_PORT);
                if let Ok(resp) = client.get(&url).send().await {
                    if resp.status().is_success() {
                        if let Ok(info) = resp.json::<DeviceInfo>().await {
                            let key = format!("{}:{}", ip_str, DEFAULT_PORT);
                            let mut devs = devices.lock().await;
                            if !devs.contains_key(&key) {
                                println!(
                                    "  Found: {} ({}:{}) [{}]",
                                    info.alias,
                                    ip_str,
                                    DEFAULT_PORT,
                                    info.device_type.as_deref().unwrap_or("?")
                                );
                                devs.insert(
                                    key,
                                    Device {
                                        ip: ip_str,
                                        port: DEFAULT_PORT,
                                        protocol: "https".to_string(),
                                        alias: info.alias,
                                        version: info.version,
                                        device_type: info.device_type.unwrap_or_default(),
                                        fingerprint: info.fingerprint,
                                    },
                                );
                            }
                        }
                    }
                }
            }));
        }
    }

    for handle in handles {
        handle.await.ok();
    }
}

async fn discover_devices(timeout_secs: u64) -> Vec<Device> {
    println!("Discovering devices on LAN (waiting {timeout_secs}s)...");
    let devices = Arc::new(Mutex::new(HashMap::new()));
    let fp = random_fingerprint();

    discover_multicast(&fp, timeout_secs, devices.clone()).await;

    if devices.lock().await.is_empty() {
        let local_ips = get_local_ips();
        let client = build_client(2);
        discover_http(&client, &local_ips, devices.clone()).await;
    }

    let devs = devices.lock().await;
    devs.values().cloned().collect()
}

// --- File sending ---

async fn send_file(device: &Device, file_path: &PathBuf) -> Result<(), String> {
    let fp = random_fingerprint();

    let metadata =
        std::fs::metadata(file_path).map_err(|e| format!("Cannot read file: {e}"))?;
    let file_name = file_path
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_string();
    let file_size = metadata.len();
    let file_id = Uuid::new_v4().to_string();
    let mime = mime_guess::from_path(file_path)
        .first_or_octet_stream()
        .to_string();

    println!(
        "\nSending '{}' ({} bytes) to {}...",
        file_name, file_size, device.alias
    );

    let base_url = format!("{}://{}:{}", device.protocol, device.ip, device.port);
    let api_prefix = format!("{}/api/localsend/v2", base_url);

    let client = build_client(120);

    // Step 1: prepare-upload
    let mut files = HashMap::new();
    files.insert(
        file_id.clone(),
        FileInfo {
            id: file_id.clone(),
            file_name: file_name.clone(),
            size: file_size,
            file_type: mime,
        },
    );

    let prepare = PrepareUploadRequest {
        info: DeviceInfo {
            alias: DEVICE_ALIAS.to_string(),
            version: PROTOCOL_VERSION.to_string(),
            device_model: Some("CLI".to_string()),
            device_type: Some(DEVICE_TYPE.to_string()),
            fingerprint: fp,
            port: DEFAULT_PORT,
            protocol: "http".to_string(),
            download: false,
        },
        files,
    };

    println!("  Requesting file transfer (accept on receiver)...");
    let resp = client
        .post(format!("{}/prepare-upload", api_prefix))
        .json(&prepare)
        .send()
        .await
        .map_err(|e| {
            if e.is_timeout() {
                "Timed out waiting for acceptance. Is the receiver running?".to_string()
            } else {
                format!("Cannot connect: {e}")
            }
        })?;

    let status = resp.status().as_u16();
    match status {
        200 | 202 => {}
        204 => return Err("Transfer rejected by receiver.".to_string()),
        403 => return Err("Transfer rejected (forbidden).".to_string()),
        409 => return Err("Device busy (another transfer in progress).".to_string()),
        _ => {
            let body = resp.text().await.unwrap_or_default();
            return Err(format!("Unexpected response: {status} {body}"));
        }
    }

    let result: PrepareUploadResponse = resp
        .json()
        .await
        .map_err(|e| format!("Invalid response: {e}"))?;

    let token = result
        .files
        .get(&file_id)
        .ok_or("Missing token in response")?;

    let session_prefix = if result.session_id.len() >= 8 {
        &result.session_id[..8]
    } else {
        &result.session_id
    };
    println!("  Transfer accepted! Session: {session_prefix}...");

    // Step 2: upload
    println!("  Uploading {file_name}...");
    let file_bytes = tokio::fs::read(file_path)
        .await
        .map_err(|e| format!("Cannot read file: {e}"))?;

    let upload_client = build_client(600);

    let resp = upload_client
        .post(format!("{}/upload", api_prefix))
        .query(&[
            ("sessionId", result.session_id.as_str()),
            ("fileId", file_id.as_str()),
            ("token", token.as_str()),
        ])
        .header("Content-Type", "application/octet-stream")
        .body(file_bytes)
        .send()
        .await
        .map_err(|e| format!("Upload failed: {e}"))?;

    if resp.status().is_success() {
        println!("  Upload complete!");
        Ok(())
    } else {
        let body = resp.text().await.unwrap_or_default();
        Err(format!("Upload failed: {body}"))
    }
}

// --- Receive server ---

#[derive(Clone)]
struct AppState {
    fingerprint: String,
    save_dir: PathBuf,
    port: u16,
    sessions: Arc<Mutex<HashMap<String, SessionState>>>,
}

struct SessionState {
    files: HashMap<String, PendingFile>,
    created_at: Instant,
}

struct PendingFile {
    file_name: String,
    token: String,
    size: u64,
    received: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct IncomingPrepareUpload {
    info: DeviceInfo,
    files: HashMap<String, IncomingFileInfo>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct IncomingFileInfo {
    #[allow(dead_code)]
    id: String,
    file_name: String,
    size: u64,
    #[allow(dead_code)]
    file_type: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PrepareUploadResponseBody {
    session_id: String,
    files: HashMap<String, String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UploadParams {
    session_id: String,
    file_id: String,
    token: String,
}

async fn handle_info(State(state): State<AppState>) -> Json<DeviceInfo> {
    Json(DeviceInfo {
        alias: DEVICE_ALIAS.to_string(),
        version: PROTOCOL_VERSION.to_string(),
        device_model: Some("CLI".to_string()),
        device_type: Some(DEVICE_TYPE.to_string()),
        fingerprint: state.fingerprint.clone(),
        port: state.port,
        protocol: "https".to_string(),
        download: false,
    })
}

async fn handle_prepare_upload(
    State(state): State<AppState>,
    Json(payload): Json<IncomingPrepareUpload>,
) -> Result<Json<PrepareUploadResponseBody>, StatusCode> {
    let session_id = Uuid::new_v4().to_string();
    let mut file_tokens = HashMap::new();
    let mut pending_files = HashMap::new();

    let total_size: u64 = payload.files.values().map(|f| f.size).sum();
    let file_count = payload.files.len();

    println!(
        "\nIncoming transfer from '{}': {} file(s), {} bytes total",
        payload.info.alias, file_count, total_size
    );

    for (file_id, file_info) in &payload.files {
        let token = Uuid::new_v4().to_string();
        println!("  - {} ({} bytes)", file_info.file_name, file_info.size);
        file_tokens.insert(file_id.clone(), token.clone());
        pending_files.insert(
            file_id.clone(),
            PendingFile {
                file_name: file_info.file_name.clone(),
                token,
                size: file_info.size,
                received: false,
            },
        );
    }

    println!("  Auto-accepting transfer...");

    state.sessions.lock().await.insert(
        session_id.clone(),
        SessionState {
            files: pending_files,
            created_at: Instant::now(),
        },
    );

    Ok(Json(PrepareUploadResponseBody {
        session_id,
        files: file_tokens,
    }))
}

async fn handle_upload(
    State(state): State<AppState>,
    Query(params): Query<UploadParams>,
    body: Body,
) -> Result<StatusCode, (StatusCode, String)> {
    let (file_name, expected_size) = {
        let sessions = state.sessions.lock().await;
        let session = sessions
            .get(&params.session_id)
            .ok_or((StatusCode::NOT_FOUND, "Unknown session".to_string()))?;

        let pending = session
            .files
            .get(&params.file_id)
            .ok_or((StatusCode::NOT_FOUND, "Unknown file ID".to_string()))?;

        if pending.token != params.token {
            return Err((StatusCode::FORBIDDEN, "Invalid token".to_string()));
        }

        if pending.received {
            return Err((StatusCode::CONFLICT, "File already received".to_string()));
        }

        (pending.file_name.clone(), pending.size)
    };
    // Lock is dropped here before writing to disk

    // Sanitize file name to prevent path traversal
    let safe_name = PathBuf::from(&file_name)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| format!("file_{}", params.file_id));

    // Choose final destination with collision avoidance
    let mut save_path = state.save_dir.join(&safe_name);
    if save_path.exists() {
        let stem = save_path
            .file_stem()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string();
        let ext = save_path
            .extension()
            .map(|e| format!(".{}", e.to_string_lossy()))
            .unwrap_or_default();
        let mut i = 1;
        loop {
            let candidate = state.save_dir.join(format!("{stem} ({i}){ext}"));
            if !candidate.exists() {
                save_path = candidate;
                break;
            }
            i += 1;
        }
    }

    // B4: Write to a unique temp file first, then atomically rename
    let temp_path = state.save_dir.join(format!(".localsend_tmp_{}", Uuid::new_v4()));

    // Stream body to disk, show progress bar for files >= 1 MB
    const PROGRESS_THRESHOLD: u64 = 1024 * 1024;
    let show_progress = expected_size >= PROGRESS_THRESHOLD;

    let pb = if show_progress {
        let pb = ProgressBar::new(expected_size);
        pb.set_style(
            ProgressStyle::default_bar()
                .template("  {spinner:.green} [{bar:30.cyan/dim}] {bytes}/{total_bytes} ({bytes_per_sec}, {eta})")
                .unwrap()
                .progress_chars("=> "),
        );
        Some(pb)
    } else {
        None
    };

    let cleanup_temp = |temp: &std::path::Path| {
        let _ = std::fs::remove_file(temp);
    };

    let mut file = tokio::fs::File::create(&temp_path)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Create file failed: {e}")))?;

    let mut stream = body.into_data_stream();
    let mut total_written: u64 = 0;

    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| {
            if let Some(pb) = &pb { pb.abandon(); }
            cleanup_temp(&temp_path);
            (StatusCode::INTERNAL_SERVER_ERROR, format!("Stream error: {e}"))
        })?;

        // B2: Cap reads at expected_size
        let remaining = expected_size.saturating_sub(total_written);
        if remaining == 0 {
            if let Some(pb) = &pb { pb.abandon(); }
            cleanup_temp(&temp_path);
            return Err((StatusCode::BAD_REQUEST, "Body exceeds declared size".to_string()));
        }
        let write_len = (chunk.len() as u64).min(remaining) as usize;

        file.write_all(&chunk[..write_len]).await.map_err(|e| {
            if let Some(pb) = &pb { pb.abandon(); }
            cleanup_temp(&temp_path);
            (StatusCode::INTERNAL_SERVER_ERROR, format!("Write failed: {e}"))
        })?;
        total_written += write_len as u64;
        if let Some(pb) = &pb { pb.set_position(total_written); }

        // If chunk was truncated, the sender is sending more than declared
        if write_len < chunk.len() {
            if let Some(pb) = &pb { pb.abandon(); }
            cleanup_temp(&temp_path);
            return Err((StatusCode::BAD_REQUEST, "Body exceeds declared size".to_string()));
        }
    }

    file.flush().await.map_err(|e| {
        if let Some(pb) = &pb { pb.abandon(); }
        cleanup_temp(&temp_path);
        (StatusCode::INTERNAL_SERVER_ERROR, format!("Flush failed: {e}"))
    })?;
    drop(file);

    // B2: Reject if total_written != expected_size
    if total_written != expected_size {
        if let Some(pb) = &pb { pb.abandon(); }
        cleanup_temp(&temp_path);
        return Err((
            StatusCode::BAD_REQUEST,
            format!("Size mismatch: expected {expected_size}, got {total_written}"),
        ));
    }

    // B4: Atomically rename temp file to final destination
    if let Err(e) = tokio::fs::rename(&temp_path, &save_path).await {
        cleanup_temp(&temp_path);
        return Err((StatusCode::INTERNAL_SERVER_ERROR, format!("Rename failed: {e}")));
    }

    if let Some(pb) = pb { pb.finish_and_clear(); }
    println!(
        "  Saved: {} -> {} ({})",
        file_name,
        save_path.display(),
        format_size(total_written)
    );

    // B1: Only mark as received AFTER successful write + rename
    let mut sessions = state.sessions.lock().await;
    if let Some(session) = sessions.get_mut(&params.session_id) {
        if let Some(pending) = session.files.get_mut(&params.file_id) {
            pending.received = true;
        }

        let all_done = session.files.values().all(|f| f.received);
        if all_done {
            println!("  Session complete. All files received.");
            sessions.remove(&params.session_id);
        }
    }

    Ok(StatusCode::OK)
}

async fn handle_register(
    State(_state): State<AppState>,
    Json(_payload): Json<DeviceInfo>,
) -> StatusCode {
    // Accept device registration; we don't need to track registered devices
    StatusCode::OK
}

fn format_size(bytes: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = 1024 * KB;
    const GB: u64 = 1024 * MB;
    if bytes >= GB {
        format!("{:.1} GB", bytes as f64 / GB as f64)
    } else if bytes >= MB {
        format!("{:.1} MB", bytes as f64 / MB as f64)
    } else if bytes >= KB {
        format!("{:.1} KB", bytes as f64 / KB as f64)
    } else {
        format!("{} B", bytes)
    }
}

fn generate_self_signed_cert() -> (Vec<u8>, Vec<u8>) {
    let cert = rcgen::generate_simple_self_signed(vec!["localsend".to_string()])
        .expect("Failed to generate certificate");
    let cert_der = cert.cert.der().to_vec();
    let key_der = cert.key_pair.serialize_der();
    (cert_der, key_der)
}

async fn announce_multicast_loop(fp: String, port: u16) {
    let announcement = MulticastAnnouncement {
        alias: DEVICE_ALIAS.to_string(),
        version: PROTOCOL_VERSION.to_string(),
        device_model: Some("CLI".to_string()),
        device_type: Some(DEVICE_TYPE.to_string()),
        fingerprint: fp,
        port,
        protocol: "https".to_string(),
        download: false,
        announce: true,
    };

    let data = match serde_json::to_vec(&announcement) {
        Ok(d) => d,
        Err(_) => return,
    };

    let dest = SocketAddrV4::new(MULTICAST_GROUP, DEFAULT_PORT);

    loop {
        if let Ok(socket) = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)) {
            socket.set_multicast_ttl_v4(2).ok();
            let _ = socket.send_to(&data, &dest.into());
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

async fn receive_files(dir: PathBuf, port: u16) -> Result<(), String> {
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .map_err(|_| "Failed to install crypto provider".to_string())?;

    let dir = std::fs::canonicalize(&dir).map_err(|e| format!("Invalid directory: {e}"))?;
    if !dir.is_dir() {
        return Err(format!("{} is not a directory", dir.display()));
    }

    // Generate self-signed TLS cert and derive fingerprint from it (Follow-up 2)
    let (cert_der, key_der) = generate_self_signed_cert();
    let fp = fingerprint_from_cert(&cert_der);

    let sessions = Arc::new(Mutex::new(HashMap::new()));
    let state = AppState {
        fingerprint: fp.clone(),
        save_dir: dir.clone(),
        port,
        sessions: sessions.clone(),
    };

    let app = Router::new()
        .route("/api/localsend/v2/info", get(handle_info))
        .route(
            "/api/localsend/v2/prepare-upload",
            post(handle_prepare_upload),
        )
        .route("/api/localsend/v2/upload", post(handle_upload))
        .route("/api/localsend/v2/register", post(handle_register))
        .with_state(state);

    let rustls_config = axum_server::tls_rustls::RustlsConfig::from_der(
        vec![cert_der],
        key_der,
    )
    .await
    .map_err(|e| format!("TLS config error: {e}"))?;

    // Start multicast announcements
    tokio::spawn(announce_multicast_loop(fp.clone(), port));

    // Listen on multicast for incoming announcements (respond to discovery) - B3
    tokio::spawn(respond_to_multicast(fp, port));

    // Follow-up 1: Spawn session cleanup task
    tokio::spawn(cleanup_stale_sessions(sessions));

    let local_ips = get_local_ips();
    println!("Receiving files into: {}", dir.display());
    println!("Listening on:");
    for ip in &local_ips {
        println!("  https://{}:{}", ip, port);
    }
    println!("Press Ctrl+C to stop.\n");

    let addr = std::net::SocketAddr::from(([0, 0, 0, 0], port));
    axum_server::bind_rustls(addr, rustls_config)
        .serve(app.into_make_service())
        .await
        .map_err(|e| format!("Server error: {e}"))
}

async fn respond_to_multicast(fp: String, port: u16) {
    let socket = match Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)) {
        Ok(s) => s,
        Err(_) => return,
    };

    socket.set_reuse_address(true).ok();
    #[cfg(unix)]
    socket.set_reuse_port(true).ok();

    // B3: Always bind to DEFAULT_PORT (53317), not the user-selected port
    let bind_addr = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, DEFAULT_PORT);
    if socket.bind(&bind_addr.into()).is_err() {
        return;
    }
    if socket
        .join_multicast_v4(&MULTICAST_GROUP, &Ipv4Addr::UNSPECIFIED)
        .is_err()
    {
        return;
    }
    socket
        .set_read_timeout(Some(Duration::from_millis(500)))
        .ok();

    // Our reply announcement
    let reply = MulticastAnnouncement {
        alias: DEVICE_ALIAS.to_string(),
        version: PROTOCOL_VERSION.to_string(),
        device_model: Some("CLI".to_string()),
        device_type: Some(DEVICE_TYPE.to_string()),
        fingerprint: fp.clone(),
        port,
        protocol: "https".to_string(),
        download: false,
        announce: false,
    };
    let reply_data = serde_json::to_vec(&reply).unwrap_or_default();

    let mut buf: Vec<MaybeUninit<u8>> = vec![MaybeUninit::uninit(); 4096];
    loop {
        match socket.recv_from(buf.as_mut_slice()) {
            Ok((n, addr)) => {
                let received: Vec<u8> = buf[..n]
                    .iter()
                    .map(|b| unsafe { b.assume_init() })
                    .collect();

                if let Ok(msg) = serde_json::from_slice::<MulticastAnnouncement>(&received) {
                    // Skip our own announcements
                    if msg.fingerprint == fp {
                        continue;
                    }
                    // B3: When receiving an announcement with announce=true, reply
                    if msg.announce {
                        if let Some(peer_addr) = addr.as_socket_ipv4() {
                            let dest = SocketAddrV4::new(*peer_addr.ip(), DEFAULT_PORT);
                            if let Ok(send_socket) = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)) {
                                let _ = send_socket.send_to(&reply_data, &dest.into());
                            }
                        }
                    }
                }
            }
            Err(_) => {}
        }
        tokio::task::yield_now().await;
    }
}

async fn cleanup_stale_sessions(sessions: Arc<Mutex<HashMap<String, SessionState>>>) {
    const SESSION_TTL: Duration = Duration::from_secs(300); // 5 minutes
    loop {
        tokio::time::sleep(Duration::from_secs(60)).await;
        let mut sessions = sessions.lock().await;
        let before = sessions.len();
        sessions.retain(|_, s| s.created_at.elapsed() < SESSION_TTL);
        let removed = before - sessions.len();
        if removed > 0 {
            println!("  Cleaned up {removed} stale session(s).");
        }
    }
}

// --- Main ---

#[tokio::main]
async fn main() {
    let cli = Cli::parse();

    match cli.command {
        Commands::Discover { timeout } => {
            let devices = discover_devices(timeout).await;
            if devices.is_empty() {
                println!("\nNo devices found. Make sure LocalSend is running on another device.");
            } else {
                println!("\nFound {} device(s).", devices.len());
            }
        }
        Commands::Send {
            file,
            target,
            protocol,
            timeout,
        } => {
            if !file.exists() {
                eprintln!("Error: file not found: {}", file.display());
                std::process::exit(1);
            }

            let device = if let Some(target) = target {
                let parts: Vec<&str> = target.split(':').collect();
                let host = parts[0];
                let port = parts
                    .get(1)
                    .and_then(|p| p.parse().ok())
                    .unwrap_or(DEFAULT_PORT);
                // Resolve hostname to IP if it's not already an IP address
                let ip = if host.parse::<std::net::IpAddr>().is_ok() {
                    host.to_string()
                } else {
                    match tokio::net::lookup_host(format!("{host}:{port}")).await {
                        Ok(mut addrs) => match addrs.next() {
                            Some(addr) => {
                                let resolved = addr.ip().to_string();
                                eprintln!("  Resolved {host} → {resolved}");
                                resolved
                            }
                            None => {
                                eprintln!("Error: could not resolve hostname: {host}");
                                std::process::exit(1);
                            }
                        },
                        Err(e) => {
                            eprintln!("Error: could not resolve hostname '{host}': {e}");
                            std::process::exit(1);
                        }
                    }
                };
                Device {
                    ip: ip.clone(),
                    port,
                    protocol,
                    alias: format!("{ip}:{port}"),
                    version: PROTOCOL_VERSION.to_string(),
                    device_type: String::new(),
                    fingerprint: String::new(),
                }
            } else {
                let devices = discover_devices(timeout).await;
                if devices.is_empty() {
                    eprintln!("\nNo devices found.");
                    std::process::exit(1);
                }

                if devices.len() == 1 {
                    println!("\nAuto-selecting: {}", devices[0].alias);
                    devices.into_iter().next().unwrap()
                } else {
                    println!("\nSelect a device:");
                    for (i, d) in devices.iter().enumerate() {
                        println!("  [{}] {} ({}:{})", i, d.alias, d.ip, d.port);
                    }
                    print!("Enter number: ");
                    use std::io::Write;
                    std::io::stdout().flush().ok();
                    let mut input = String::new();
                    std::io::stdin().read_line(&mut input).ok();
                    let idx: usize = input.trim().parse().unwrap_or(usize::MAX);
                    if idx >= devices.len() {
                        eprintln!("Invalid selection.");
                        std::process::exit(1);
                    }
                    devices.into_iter().nth(idx).unwrap()
                }
            };

            if let Err(e) = send_file(&device, &file).await {
                eprintln!("  Error: {e}");
                std::process::exit(1);
            }
        }
        Commands::Receive { dir, port } => {
            if let Err(e) = receive_files(dir, port).await {
                eprintln!("Error: {e}");
                std::process::exit(1);
            }
        }
    }
}
