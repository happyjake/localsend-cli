---
name: localsend-cli
license: MIT
description: >
  Send files over LAN using the LocalSend protocol v2.
  Use when the user wants to transfer files to nearby devices,
  discover LocalSend-compatible devices on the network,
  or work with the LocalSend CLI tool.
---

# localsend-cli

A Rust CLI for file transfer over LAN via the [LocalSend protocol v2](https://github.com/localsend/protocol).

## When to use

- User wants to send a file to a phone, tablet, or computer on the same network
- User wants to discover LocalSend devices on the LAN
- User needs help building, cross-compiling, or troubleshooting the tool

## Commands

### Discover devices

```bash
localsend-cli discover
localsend-cli discover -t 10   # custom timeout (seconds)
```

### Send a file

```bash
# Auto-discover, then select device interactively
localsend-cli send photo.jpg

# Direct target (skip discovery)
localsend-cli send photo.jpg -T 192.168.1.42
localsend-cli send photo.jpg -T 192.168.1.42:53317 -p http
```

### CLI flags

| Flag | Short | Description |
|------|-------|-------------|
| `--target` | `-T` | Target IP[:port], skips discovery |
| `--protocol` | `-p` | `http` or `https` (default: `https`) |
| `--timeout` | `-t` | Discovery timeout in seconds (default: 4) |

## Build

```bash
cargo build --release
# Binary: target/release/localsend-cli
```

### Cross-compile

```bash
# All platforms
./build-all.sh

# Windows
cargo build --release --target x86_64-pc-windows-gnu

# Android (requires ANDROID_NDK_HOME)
cargo ndk -t arm64-v8a build --release
```

## Protocol overview

1. **Discovery**: UDP multicast announcement on `224.0.0.167:53317`. Falls back to HTTP subnet scan via `GET /api/localsend/v2/info`.
2. **Transfer**: Two-step HTTP flow:
   - `POST /api/localsend/v2/prepare-upload` — send file metadata, wait for receiver to accept
   - `POST /api/localsend/v2/upload?sessionId=...&fileId=...&token=...` — stream file bytes

## Troubleshooting

| Problem | Cause | Fix |
|---------|-------|-----|
| Port 53317 in use | LocalSend desktop running locally | Close LocalSend or rely on SO_REUSEPORT |
| 409 "Blocked by another session" | Stale session on receiver | Restart LocalSend on the receiving device |
| Timeout on prepare-upload | Receiver waiting for manual accept | Enable "Quick Save" on receiver for auto-accept |
| No devices found via multicast | Firewall or network isolation | Tool falls back to HTTP subnet scan automatically |
| Proxy intercepting LAN requests | System proxy (e.g. Surge) active | Already handled: `no_proxy()` in reqwest client |

## Key implementation details

- Uses `rustls-tls` (pure Rust TLS) for easy cross-compilation — no OpenSSL dependency
- Accepts self-signed certificates (`danger_accept_invalid_certs`)
- Bypasses system proxy for LAN requests (`no_proxy()`)
- Multicast uses `socket2` with `SO_REUSEPORT` for coexistence with running LocalSend
- HTTP scan runs 50 concurrent probes via tokio semaphore
