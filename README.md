# localsend-cli

A lightweight CLI tool for sending files over LAN using the [LocalSend](https://localsend.org) protocol (v2).

Written in Rust. Cross-compiles to macOS, Windows, Linux, and Android (Termux).

## Features

- **Device discovery** via UDP multicast (`224.0.0.167:53317`) with HTTP subnet scan fallback
- **File transfer** using the LocalSend HTTP API (prepare-upload + upload)
- Works with self-signed certificates (like LocalSend uses)
- Bypasses system proxy for LAN requests
- **Receive files** with progress bar and transfer speed
- Small binary (~5-6 MB)

## Build

```
cargo build --release
```

The binary is at `target/release/localsend-cli`.

### Cross-compilation

```bash
# All platforms (macOS, Windows, Linux, Android)
./build-all.sh

# Windows only
cargo build --release --target x86_64-pc-windows-gnu

# Linux only (requires cargo-zigbuild)
cargo zigbuild --release --target x86_64-unknown-linux-gnu

# Android/Termux only (requires ANDROID_NDK_HOME)
cargo ndk -t arm64-v8a build --release
```

## Usage

### Discover devices

```
localsend-cli discover
localsend-cli discover -t 10   # 10s timeout
```

### Send a file

```
# Auto-discover and select device
localsend-cli send photo.jpg

# Send to a specific device (skip discovery)
localsend-cli send photo.jpg -T 192.168.1.42
localsend-cli send photo.jpg -T 192.168.1.42:53317 -p http
```

### Receive files

```
# Receive files (save to current directory)
localsend-cli receive

# Receive into specific directory on custom port
localsend-cli receive -d ~/Downloads -p 8080
```

## Protocol

Implements [LocalSend Protocol v2](https://github.com/localsend/protocol):

1. **Discovery**: Send UDP multicast announcement, listen for responses. Falls back to scanning the local subnet via HTTPS `/api/localsend/v2/info`.
2. **Transfer**: `POST /api/localsend/v2/prepare-upload` with file metadata, then `POST /api/localsend/v2/upload` with binary data.

## License

MIT
