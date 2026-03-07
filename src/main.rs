use clap::{Parser, Subcommand};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::HashMap;
use std::mem::MaybeUninit;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;
use uuid::Uuid;

const MULTICAST_GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 167);
const DEFAULT_PORT: u16 = 53317;
const PROTOCOL_VERSION: &str = "2.1";
const DEVICE_ALIAS: &str = "LocalSend-CLI";
const DEVICE_TYPE: &str = "HEADLESS";

fn fingerprint() -> String {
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
    version: String,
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
    let fp = fingerprint();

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
    let fp = fingerprint();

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
                let ip = parts[0].to_string();
                let port = parts
                    .get(1)
                    .and_then(|p| p.parse().ok())
                    .unwrap_or(DEFAULT_PORT);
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
    }
}
