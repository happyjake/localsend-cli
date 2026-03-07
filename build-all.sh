#!/bin/bash
set -e

echo "Building LocalSend CLI for all platforms..."

echo "=== macOS (aarch64) ==="
cargo build --release
echo "  -> target/release/localsend-cli"

echo "=== Windows (x86_64) ==="
cargo build --release --target x86_64-pc-windows-gnu
echo "  -> target/x86_64-pc-windows-gnu/release/localsend-cli.exe"

echo "=== Linux (x86_64) ==="
cargo zigbuild --release --target x86_64-unknown-linux-gnu
echo "  -> target/x86_64-unknown-linux-gnu/release/localsend-cli"

echo "=== Android/Termux (aarch64) ==="
if [ -z "$ANDROID_NDK_HOME" ]; then
    echo "  ANDROID_NDK_HOME not set. Install NDK via: sdkmanager --install 'ndk;27.2.12479018'"
    echo "  Then set ANDROID_NDK_HOME to the NDK path and re-run."
    exit 1
fi
cargo ndk -t arm64-v8a build --release
echo "  -> target/aarch64-linux-android/release/localsend-cli"

echo ""
echo "All builds complete!"
ls -lh target/release/localsend-cli \
       target/x86_64-pc-windows-gnu/release/localsend-cli.exe \
       target/x86_64-unknown-linux-gnu/release/localsend-cli \
       target/aarch64-linux-android/release/localsend-cli
