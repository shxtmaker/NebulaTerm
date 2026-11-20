#!/usr/bin/env bash
set -euo pipefail
export RUSTUP_HOME='H:/DevTools/Rust/rustup'
export CARGO_HOME='H:/DevTools/Rust/cargo'
export PATH="/h/DevTools/Rust/cargo/bin:$PATH"
script_dir="$(dirname "$(realpath "$0")")"
exec powershell.exe -NoProfile -File "$(cygpath -w "$script_dir/cargo.ps1")" "$@"
