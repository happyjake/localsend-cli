---
name: localsend-cli
description: >
  Send and receive files over LAN using the LocalSend protocol v2.
  Use when the user wants to transfer files between nearby devices,
  discover LocalSend-compatible devices on the network,
  or receive files from phones, tablets, or computers.
license: MIT
compatibility: Requires localsend-cli binary. Works on macOS, Linux, Windows, and Android (Termux).
---

# localsend-cli

CLI tool for LAN file transfer with any [LocalSend](https://localsend.org)-compatible device.

## Commands

### Discover devices on the network

```bash
localsend-cli discover            # 4s default timeout
localsend-cli discover -t 10      # custom timeout in seconds
```

Output: list of devices with alias, IP, port, and device model.

### Send a file

```bash
# Auto-discover devices, then pick one interactively
localsend-cli send photo.jpg

# Send directly to a known IP (skip discovery)
localsend-cli send photo.jpg -T 192.168.1.42

# Specify port and protocol
localsend-cli send photo.jpg -T 192.168.1.42:53317 -p http
```

### Receive files

```bash
# Start receiver, save to current directory
localsend-cli receive

# Save to specific directory, custom port
localsend-cli receive -d ~/Downloads -p 8080
```

The receiver announces itself on the network via multicast. Other LocalSend devices
(phones, desktops, other CLIs) can discover and send files to it.
Files >= 1 MB show a progress bar with transfer speed.

## Flags reference

| Flag | Short | Applies to | Description |
|------|-------|------------|-------------|
| `--target` | `-T` | send | Target IP[:port], skips discovery |
| `--protocol` | `-p` | send | `http` or `https` (default: `https`) |
| `--timeout` | `-t` | discover | Discovery timeout in seconds (default: 4) |
| `--dir` | `-d` | receive | Directory to save received files (default: `.`) |
| `--port` | `-p` | receive | Port to listen on (default: 53317) |

## Troubleshooting

| Problem | Fix |
|---------|-----|
| Port 53317 in use | Close LocalSend desktop app, or use `--port` to pick another port |
| No devices found | Check firewall allows UDP 53317; tool auto-falls back to subnet HTTP scan |
| 409 "Blocked by another session" | Restart LocalSend on the receiving device |
| Timeout on prepare-upload | Enable "Quick Save" on receiver for auto-accept |

## Build from source

```bash
cargo build --release
# Binary: target/release/localsend-cli

# Cross-compile all platforms
./build-all.sh
```
