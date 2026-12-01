#!/usr/bin/env bash
set -euo pipefail

# Build and package NebulaTerm Linux x86_64 release installers (.deb and .tar.gz).
#
# Usage:
#   scripts/package-linux.sh [--version 0.3.0] [--out-dir DIR] [--target-dir DIR] [--binary PATH] [--skip-build]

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
  --binary <path>      Pre-built release binary path (default: <target-dir>/release/nebulaterm)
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
    echo "==> Building NebulaTerm ${VERSION} release binary for Linux x86_64..."
    (
        cd "${REPO_ROOT}"
        cargo build --release --locked -p nebulaterm --target-dir "${TARGET_DIR}"
    )
fi

if [[ -z "${BINARY_PATH}" ]]; then
    BINARY_PATH="${TARGET_DIR}/release/nebulaterm"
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

WORK_TMP="$(mktemp -d /tmp/nebulaterm-pkg-XXXXXX)"
cleanup() {
    rm -rf "${WORK_TMP}"
}
trap cleanup EXIT

BRAND_DIR="${REPO_ROOT}/crates/app/assets/branding"

DESKTOP_CONTENT='[Desktop Entry]
Version=1.0
Type=Application
Name=NebulaTerm
Name[zh_CN]=星云终端 NebulaTerm
GenericName=AI SSH Terminal Workspace
GenericName[zh_CN]=AI 终端工作台
Comment=GPU-accelerated SSH, SFTP, Serial, Telnet & AI-assisted terminal client
Comment[zh_CN]=GPU 加速的 SSH、SFTP、串口、Telnet 与 AI 终端工作台
Exec=/usr/bin/nebulaterm
Icon=nebulaterm
Terminal=false
Categories=System;TerminalEmulator;Network;Development;
Keywords=ssh;sftp;terminal;shell;telnet;serial;ai;nebulaterm;
StartupNotify=true
StartupWMClass=NebulaTerm
'

# ----------------------------------------------------------------------------
# 1. Build Debian package: NebulaTerm-<Version>-linux-x86_64.deb
# ----------------------------------------------------------------------------
DEB_NAME="NebulaTerm-${VERSION}-linux-x86_64.deb"
DEB_STAGE="${WORK_TMP}/deb-root"
DEB_OUT_TMP="${WORK_TMP}/${DEB_NAME}"
DEB_OUT="${OUT_DIR}/${DEB_NAME}"

mkdir -p \
    "${DEB_STAGE}/DEBIAN" \
    "${DEB_STAGE}/usr/bin" \
    "${DEB_STAGE}/usr/share/applications" \
    "${DEB_STAGE}/usr/share/icons/hicolor/scalable/apps" \
    "${DEB_STAGE}/usr/share/icons/hicolor/128x128/apps" \
    "${DEB_STAGE}/usr/share/icons/hicolor/256x256/apps" \
    "${DEB_STAGE}/usr/share/icons/hicolor/512x512/apps"

install -m 0755 "${BINARY_PATH}" "${DEB_STAGE}/usr/bin/nebulaterm"
printf '%s' "${DESKTOP_CONTENT}" > "${DEB_STAGE}/usr/share/applications/nebulaterm.desktop"
chmod 0644 "${DEB_STAGE}/usr/share/applications/nebulaterm.desktop"
install -m 0644 "${BRAND_DIR}/nebulaterm.svg" "${DEB_STAGE}/usr/share/icons/hicolor/scalable/apps/nebulaterm.svg"
install -m 0644 "${BRAND_DIR}/nebulaterm-128.png" "${DEB_STAGE}/usr/share/icons/hicolor/128x128/apps/nebulaterm.png"
install -m 0644 "${BRAND_DIR}/nebulaterm-256.png" "${DEB_STAGE}/usr/share/icons/hicolor/256x256/apps/nebulaterm.png"
install -m 0644 "${BRAND_DIR}/nebulaterm-512.png" "${DEB_STAGE}/usr/share/icons/hicolor/512x512/apps/nebulaterm.png"

INSTALLED_KB="$(du -sk "${DEB_STAGE}/usr" | awk '{print $1}')"

cat > "${DEB_STAGE}/DEBIAN/control" <<EOF
Package: nebulaterm
Version: ${VERSION}
Section: net
Priority: optional
Architecture: amd64
Installed-Size: ${INSTALLED_KB}
Depends: libc6, libgcc-s1, libxcb1, libxkbcommon0, libxkbcommon-x11-0, libfontconfig1, libvulkan1, libwayland-client0
Recommends: openssh-client, curl, xdg-utils
Provides: qshell
Replaces: qshell
Conflicts: qshell
Maintainer: NebulaTerm Contributors <noreply@nebulaterm.local>
Description: GPU-accelerated AI SSH, SFTP, Serial & Telnet desktop workspace
 NebulaTerm is a fast native desktop terminal built with Rust and GPUI,
 featuring SSH/SFTP file management, ZMODEM, port forwarding, real-time
 resource monitoring, and multi-CLI AI assistant integration.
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
# 2. Build portable tarball: NebulaTerm-<Version>-linux-x86_64.tar.gz
# ----------------------------------------------------------------------------
TAR_DIR_NAME="NebulaTerm-${VERSION}-linux-x86_64"
TAR_NAME="${TAR_DIR_NAME}.tar.gz"
TAR_STAGE="${WORK_TMP}/tar-root"
TAR_PKG_DIR="${TAR_STAGE}/${TAR_DIR_NAME}"
TAR_OUT_TMP="${WORK_TMP}/${TAR_NAME}"
TAR_OUT="${OUT_DIR}/${TAR_NAME}"

mkdir -p "${TAR_PKG_DIR}/icons"
install -m 0755 "${BINARY_PATH}" "${TAR_PKG_DIR}/nebulaterm"
printf '%s' "${DESKTOP_CONTENT}" > "${TAR_PKG_DIR}/nebulaterm.desktop"
chmod 0644 "${TAR_PKG_DIR}/nebulaterm.desktop"
install -m 0644 "${BRAND_DIR}/nebulaterm.svg" "${TAR_PKG_DIR}/icons/nebulaterm.svg"
install -m 0644 "${BRAND_DIR}/nebulaterm-128.png" "${TAR_PKG_DIR}/icons/nebulaterm-128.png"
install -m 0644 "${BRAND_DIR}/nebulaterm-256.png" "${TAR_PKG_DIR}/icons/nebulaterm-256.png"
install -m 0644 "${BRAND_DIR}/nebulaterm-512.png" "${TAR_PKG_DIR}/icons/nebulaterm-512.png"

cat > "${TAR_PKG_DIR}/install.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail

# Install or uninstall NebulaTerm from the portable Linux x86_64 tarball.
#
# Usage:
#   ./install.sh                  # User install into ~/.local (no root required)
#   ./install.sh --interactive    # Guided prompt to customize install prefix
#   ./install.sh --system         # System-wide install into /usr/local (requires root/sudo)
#   ./install.sh --prefix DIR     # Custom install prefix
#   ./install.sh --uninstall      # Remove NebulaTerm from the selected prefix

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PREFIX="${HOME}/.local"
UNINSTALL=0
INTERACTIVE=0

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
        -i|--interactive)
            INTERACTIVE=1
            shift
            ;;
        --uninstall)
            UNINSTALL=1
            shift
            ;;
        -h|--help)
            sed -n '4,11p' "$0" | sed 's/^# \{0,1\}//'
            exit 0
            ;;
        *)
            echo "error: unknown option: $1" >&2
            exit 2
            ;;
    esac
done

if [[ "${INTERACTIVE}" -eq 1 && "${UNINSTALL}" -eq 0 ]]; then
    read -r -p "Install prefix [${PREFIX}]: " CUSTOM_PREFIX
    if [[ -n "${CUSTOM_PREFIX}" ]]; then
        PREFIX="${CUSTOM_PREFIX/#\~/$HOME}"
    fi
fi

BIN_DIR="${PREFIX}/bin"
APP_DIR="${PREFIX}/share/applications"
ICON_BASE="${PREFIX}/share/icons/hicolor"

if [[ "${UNINSTALL}" -eq 1 ]]; then
    rm -f \
        "${BIN_DIR}/nebulaterm" \
        "${APP_DIR}/nebulaterm.desktop" \
        "${ICON_BASE}/scalable/apps/nebulaterm.svg" \
        "${ICON_BASE}/128x128/apps/nebulaterm.png" \
        "${ICON_BASE}/256x256/apps/nebulaterm.png" \
        "${ICON_BASE}/512x512/apps/nebulaterm.png"
    if command -v update-desktop-database >/dev/null 2>&1 && [[ -d "${APP_DIR}" ]]; then
        update-desktop-database "${APP_DIR}" >/dev/null 2>&1 || true
    fi
    if command -v gtk-update-icon-cache >/dev/null 2>&1 && [[ -d "${ICON_BASE}" ]]; then
        gtk-update-icon-cache -f -t "${ICON_BASE}" >/dev/null 2>&1 || true
    fi
    echo "Uninstalled NebulaTerm from ${PREFIX}."
    exit 0
fi

if [[ ! -f "${SCRIPT_DIR}/nebulaterm" ]]; then
    echo "error: nebulaterm binary not found next to install.sh" >&2
    exit 1
fi

mkdir -p \
    "${BIN_DIR}" \
    "${APP_DIR}" \
    "${ICON_BASE}/scalable/apps" \
    "${ICON_BASE}/128x128/apps" \
    "${ICON_BASE}/256x256/apps" \
    "${ICON_BASE}/512x512/apps"

install -m 0755 "${SCRIPT_DIR}/nebulaterm" "${BIN_DIR}/nebulaterm"
if [[ -f "${SCRIPT_DIR}/icons/nebulaterm.svg" ]]; then
    install -m 0644 "${SCRIPT_DIR}/icons/nebulaterm.svg" "${ICON_BASE}/scalable/apps/nebulaterm.svg"
fi
if [[ -f "${SCRIPT_DIR}/icons/nebulaterm-128.png" ]]; then
    install -m 0644 "${SCRIPT_DIR}/icons/nebulaterm-128.png" "${ICON_BASE}/128x128/apps/nebulaterm.png"
fi
if [[ -f "${SCRIPT_DIR}/icons/nebulaterm-256.png" ]]; then
    install -m 0644 "${SCRIPT_DIR}/icons/nebulaterm-256.png" "${ICON_BASE}/256x256/apps/nebulaterm.png"
fi
if [[ -f "${SCRIPT_DIR}/icons/nebulaterm-512.png" ]]; then
    install -m 0644 "${SCRIPT_DIR}/icons/nebulaterm-512.png" "${ICON_BASE}/512x512/apps/nebulaterm.png"
fi

sed "s|^Exec=.*|Exec=${BIN_DIR}/nebulaterm|" "${SCRIPT_DIR}/nebulaterm.desktop" > "${APP_DIR}/nebulaterm.desktop"
chmod 0644 "${APP_DIR}/nebulaterm.desktop"

if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database "${APP_DIR}" >/dev/null 2>&1 || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -f -t "${ICON_BASE}" >/dev/null 2>&1 || true
fi

echo "Installed NebulaTerm into ${PREFIX}:"
echo "  Binary:  ${BIN_DIR}/nebulaterm"
echo "  Desktop: ${APP_DIR}/nebulaterm.desktop"
echo "  Icons:   ${ICON_BASE}/{scalable,128x128,256x256,512x512}/apps/nebulaterm.*"
case ":${PATH}:" in
    *":${BIN_DIR}:"*) ;;
    *)
        echo "Note: add '${BIN_DIR}' to your PATH to launch 'nebulaterm' from any shell."
        ;;
esac
EOF
chmod 0755 "${TAR_PKG_DIR}/install.sh"

cat > "${TAR_PKG_DIR}/README.txt" <<EOF
NebulaTerm ${VERSION} (Linux x86_64)
====================================

GPU-accelerated SSH, SFTP, Serial, Telnet, and AI-assisted terminal workspace.

Quick Install (User, no root required):
  ./install.sh
  ~/.local/bin/nebulaterm

Custom Install Directory:
  ./install.sh --interactive
  # or: ./install.sh --prefix /opt/nebulaterm

System-wide Install:
  sudo ./install.sh --system
  nebulaterm

Uninstall:
  ./install.sh --uninstall
  # or: sudo ./install.sh --system --uninstall

Run Directly Without Installing:
  ./nebulaterm

Runtime Requirements (Debian/Ubuntu):
  libxcb1, libxkbcommon0, libxkbcommon-x11-0, libfontconfig1,
  libvulkan1 (or Mesa Vulkan driver), libwayland-client0 (for Wayland),
  openssh-client, curl, and a Secret Service keyring (e.g. gnome-keyring / KWallet)
  for saving host passwords (fail-closed when no keyring is available)

Configuration & Data Directory:
  Default: \$HOME/NebulaTerm (auto-migrates legacy \$HOME/AI-SSH on first launch;
           override with NEBULATERM_DATA_DIR or legacy AI_SSH_DATA_DIR)

Repository & Releases:
  https://github.com/shxtmaker/NebulaTerm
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
