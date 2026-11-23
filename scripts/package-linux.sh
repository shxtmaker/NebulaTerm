#!/usr/bin/env bash
set -euo pipefail

# Build and package Qshell Linux x86_64 release installers (.deb and .tar.gz).
#
# Usage:
#   scripts/package-linux.sh [--version 0.2.0] [--out-dir DIR] [--target-dir DIR] [--binary PATH] [--skip-build]

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

extract_workspace_version() {
    awk '
        /^\[workspace\.package\]/ { in_section = 1; next }
        /^\[/ { in_section = 0 }
        in_section && /^[[:space:]]*version[[:space:]]*=/ {
            gsub(/.*=[[:space:]]*"/, "")
            gsub(/".*/, "")
            print
            exit
        }
    ' "${REPO_ROOT}/Cargo.toml"
}

VERSION=""
if [[ -d "/mnt/h/AI/antigravity/Qshell" ]]; then
    OUT_DIR="/mnt/h/AI/antigravity/Qshell/dist"
else
    OUT_DIR="${REPO_ROOT}/dist"
fi
TARGET_DIR="/tmp/qshell-linux-target"
BINARY_PATH=""
SKIP_BUILD=0

usage() {
    cat <<'EOF'
Usage: scripts/package-linux.sh [OPTIONS]

Options:
  --version <ver>      Release version (default: workspace version from Cargo.toml)
  --out-dir <dir>      Output directory for .deb and .tar.gz
                       (default: /mnt/h/AI/antigravity/Qshell/dist on WSL2, else <repo>/dist)
  --target-dir <dir>   Cargo target directory (default: /tmp/qshell-linux-target)
  --binary <path>      Pre-built release binary path (default: <target-dir>/release/ai-ssh)
  --skip-build         Skip cargo build --release and package existing binary
  -h, --help           Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --version)
            VERSION="${2:-}"
            shift 2
            ;;
        --out-dir)
            OUT_DIR="${2:-}"
            shift 2
            ;;
        --target-dir)
            TARGET_DIR="${2:-}"
            shift 2
            ;;
        --binary)
            BINARY_PATH="${2:-}"
            shift 2
            ;;
        --skip-build)
            SKIP_BUILD=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "error: unknown argument: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

if [[ -z "${VERSION}" ]]; then
    VERSION="$(extract_workspace_version)"
fi
if [[ -z "${VERSION}" ]]; then
    echo "error: could not determine version from ${REPO_ROOT}/Cargo.toml" >&2
    exit 1
fi
if [[ ! "${VERSION}" =~ ^[0-9]+\.[0-9]+\.[0-9]+([-.][0-9A-Za-z.+~]+)?$ ]]; then
    echo "error: invalid version string: ${VERSION}" >&2
    exit 1
fi

for tool in dpkg-deb tar install sha256sum; do
    if ! command -v "${tool}" >/dev/null 2>&1; then
        echo "error: required tool not found in PATH: ${tool}" >&2
        exit 1
    fi
done

if [[ "${SKIP_BUILD}" -eq 0 ]]; then
    if ! command -v cargo >/dev/null 2>&1 && [[ -f "${HOME}/.cargo/env" ]]; then
        # shellcheck disable=SC1091
        source "${HOME}/.cargo/env"
    fi
    if ! command -v cargo >/dev/null 2>&1; then
        echo "error: cargo not found in PATH (install Rust via rustup first)" >&2
        exit 1
    fi
    echo "==> Building Qshell ${VERSION} release binary for Linux x86_64..."
    (
        cd "${REPO_ROOT}"
        cargo build --release --locked -p ai-ssh --target-dir "${TARGET_DIR}"
    )
fi

if [[ -z "${BINARY_PATH}" ]]; then
    BINARY_PATH="${TARGET_DIR}/release/ai-ssh"
fi
if [[ ! -f "${BINARY_PATH}" ]]; then
    echo "error: release binary not found: ${BINARY_PATH}" >&2
    exit 1
fi

# Verify ELF magic bytes (\x7fELF) before packaging.
ELF_MAGIC="$(head -c 4 "${BINARY_PATH}" | od -An -tx1 | tr -d ' \n')"
if [[ "${ELF_MAGIC}" != "7f454c46" ]]; then
    echo "error: ${BINARY_PATH} is not a valid ELF executable (magic=${ELF_MAGIC})" >&2
    exit 1
fi

mkdir -p "${OUT_DIR}"

WORK_TMP="$(mktemp -d /tmp/qshell-pkg-XXXXXX)"
cleanup() {
    rm -rf "${WORK_TMP}"
}
trap cleanup EXIT

DESKTOP_CONTENT='[Desktop Entry]
Version=1.0
Type=Application
Name=Qshell
GenericName=AI SSH Terminal Client
Comment=GPU-accelerated SSH, SFTP, Serial, Telnet & AI-assisted terminal client
Exec=/usr/bin/qshell
Icon=utilities-terminal
Terminal=false
Categories=System;TerminalEmulator;Network;Development;
Keywords=ssh;sftp;terminal;shell;telnet;serial;ai;
StartupNotify=true
StartupWMClass=Qshell
'

# ----------------------------------------------------------------------------
# 1. Build Debian package: Qshell-<Version>-linux-x86_64.deb
# ----------------------------------------------------------------------------
DEB_NAME="Qshell-${VERSION}-linux-x86_64.deb"
DEB_STAGE="${WORK_TMP}/deb-root"
DEB_OUT_TMP="${WORK_TMP}/${DEB_NAME}"
DEB_OUT="${OUT_DIR}/${DEB_NAME}"

mkdir -p \
    "${DEB_STAGE}/DEBIAN" \
    "${DEB_STAGE}/usr/bin" \
    "${DEB_STAGE}/usr/share/applications"

install -m 0755 "${BINARY_PATH}" "${DEB_STAGE}/usr/bin/qshell"
ln -s qshell "${DEB_STAGE}/usr/bin/ai-ssh"
printf '%s' "${DESKTOP_CONTENT}" > "${DEB_STAGE}/usr/share/applications/qshell.desktop"
chmod 0644 "${DEB_STAGE}/usr/share/applications/qshell.desktop"

INSTALLED_KB="$(du -sk "${DEB_STAGE}/usr" | awk '{print $1}')"

cat > "${DEB_STAGE}/DEBIAN/control" <<EOF
Package: qshell
Version: ${VERSION}
Section: net
Priority: optional
Architecture: amd64
Installed-Size: ${INSTALLED_KB}
Depends: libc6, libgcc-s1, libxcb1, libxkbcommon0, libxkbcommon-x11-0, libfontconfig1, libvulkan1, libwayland-client0
Recommends: openssh-client, curl, xdg-utils
Maintainer: Qshell Contributors <noreply@qshell.local>
Description: GPU-accelerated AI SSH, SFTP, Serial & Telnet desktop client
 Qshell is a fast native desktop terminal built with Rust and GPUI, featuring
 SSH/SFTP file management, ZMODEM, port forwarding, real-time resource
 monitoring, and multi-CLI AI assistant integration.
EOF
chmod 0644 "${DEB_STAGE}/DEBIAN/control"
chmod 0755 "${DEB_STAGE}/DEBIAN"

echo "==> Building ${DEB_NAME}..."
dpkg-deb --root-owner-group --build "${DEB_STAGE}" "${DEB_OUT_TMP}"
cp -f "${DEB_OUT_TMP}" "${DEB_OUT}"

echo "==> Verifying ${DEB_NAME} (dpkg-deb --info & --contents):"
dpkg-deb --info "${DEB_OUT_TMP}"
dpkg-deb --contents "${DEB_OUT_TMP}"

# ----------------------------------------------------------------------------
# 2. Build portable tarball: Qshell-<Version>-linux-x86_64.tar.gz
# ----------------------------------------------------------------------------
TAR_DIR_NAME="Qshell-${VERSION}-linux-x86_64"
TAR_NAME="${TAR_DIR_NAME}.tar.gz"
TAR_STAGE="${WORK_TMP}/tar-root"
TAR_PKG_DIR="${TAR_STAGE}/${TAR_DIR_NAME}"
TAR_OUT_TMP="${WORK_TMP}/${TAR_NAME}"
TAR_OUT="${OUT_DIR}/${TAR_NAME}"

mkdir -p "${TAR_PKG_DIR}"
install -m 0755 "${BINARY_PATH}" "${TAR_PKG_DIR}/qshell"
printf '%s' "${DESKTOP_CONTENT}" > "${TAR_PKG_DIR}/qshell.desktop"
chmod 0644 "${TAR_PKG_DIR}/qshell.desktop"

cat > "${TAR_PKG_DIR}/install.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail

# Install or uninstall Qshell from the portable Linux x86_64 tarball.
#
# Usage:
#   ./install.sh                  # User install into ~/.local (no root required)
#   ./install.sh --system         # System-wide install into /usr/local (requires root/sudo)
#   ./install.sh --prefix DIR     # Custom install prefix
#   ./install.sh --uninstall      # Remove Qshell from the selected prefix

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PREFIX="${HOME}/.local"
UNINSTALL=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --system)
            PREFIX="/usr/local"
            shift
            ;;
        --prefix)
            PREFIX="${2:-}"
            shift 2
            ;;
        --uninstall)
            UNINSTALL=1
            shift
            ;;
        -h|--help)
            sed -n '4,10p' "$0" | sed 's/^# \{0,1\}//'
            exit 0
            ;;
        *)
            echo "error: unknown option: $1" >&2
            exit 2
            ;;
    esac
done

BIN_DIR="${PREFIX}/bin"
APP_DIR="${PREFIX}/share/applications"

if [[ "${UNINSTALL}" -eq 1 ]]; then
    rm -f "${BIN_DIR}/qshell" "${BIN_DIR}/ai-ssh" "${APP_DIR}/qshell.desktop"
    if command -v update-desktop-database >/dev/null 2>&1 && [[ -d "${APP_DIR}" ]]; then
        update-desktop-database "${APP_DIR}" >/dev/null 2>&1 || true
    fi
    echo "Uninstalled Qshell from ${PREFIX}."
    exit 0
fi

if [[ ! -f "${SCRIPT_DIR}/qshell" ]]; then
    echo "error: qshell binary not found next to install.sh" >&2
    exit 1
fi

mkdir -p "${BIN_DIR}" "${APP_DIR}"
install -m 0755 "${SCRIPT_DIR}/qshell" "${BIN_DIR}/qshell"
ln -sf qshell "${BIN_DIR}/ai-ssh"

sed "s|^Exec=.*|Exec=${BIN_DIR}/qshell|" "${SCRIPT_DIR}/qshell.desktop" > "${APP_DIR}/qshell.desktop"
chmod 0644 "${APP_DIR}/qshell.desktop"

if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database "${APP_DIR}" >/dev/null 2>&1 || true
fi

echo "Installed Qshell into ${PREFIX}:"
echo "  Binary:  ${BIN_DIR}/qshell (alias: ${BIN_DIR}/ai-ssh)"
echo "  Desktop: ${APP_DIR}/qshell.desktop"
case ":${PATH}:" in
    *":${BIN_DIR}:"*) ;;
    *)
        echo "Note: add '${BIN_DIR}' to your PATH to launch 'qshell' from any shell."
        ;;
esac
EOF
chmod 0755 "${TAR_PKG_DIR}/install.sh"

cat > "${TAR_PKG_DIR}/README.txt" <<EOF
Qshell ${VERSION} (Linux x86_64)
================================

GPU-accelerated SSH, SFTP, Serial, Telnet, and AI-assisted terminal client.

Quick Install (User, no root required):
  ./install.sh
  ~/.local/bin/qshell

System-wide Install:
  sudo ./install.sh --system
  qshell

Uninstall:
  ./install.sh --uninstall
  # or: sudo ./install.sh --system --uninstall

Run Directly Without Installing:
  ./qshell

Runtime Requirements (Debian/Ubuntu):
  libxcb1, libxkbcommon0, libxkbcommon-x11-0, libfontconfig1,
  libvulkan1 (or Mesa Vulkan driver), libwayland-client0 (for Wayland),
  openssh-client, curl

Configuration & Data Directory:
  Default: \$HOME/AI-SSH (override with AI_SSH_DATA_DIR)
EOF
chmod 0644 "${TAR_PKG_DIR}/README.txt"

echo "==> Building ${TAR_NAME}..."
tar --owner=0 --group=0 -czf "${TAR_OUT_TMP}" -C "${TAR_STAGE}" "${TAR_DIR_NAME}"
cp -f "${TAR_OUT_TMP}" "${TAR_OUT}"

echo "==> Verifying ${TAR_NAME} (tar -tzf):"
tar -tzf "${TAR_OUT_TMP}"

echo ""
echo "==> Packaged Linux x86_64 release artifacts in ${OUT_DIR}:"
for artifact in "${DEB_OUT}" "${TAR_OUT}"; do
    size_bytes="$(stat -c%s "${artifact}")"
    sha="$(sha256sum "${artifact}" | awk '{print $1}')"
    printf '  %-40s %12s bytes  sha256:%s\n' "$(basename "${artifact}")" "${size_bytes}" "${sha}"
done
