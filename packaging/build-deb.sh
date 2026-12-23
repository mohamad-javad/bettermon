#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEFAULT_VERSION="$(grep -m1 '^version' "${REPO_ROOT}/Cargo.toml" | cut -d'"' -f2)"
VERSION="${1:-${DEFAULT_VERSION}}"
OUT_DIR="${2:-${REPO_ROOT}/dist}"
BIN_PATH="${REPO_ROOT}/target/release/bettermon"

if [[ ! -f "${BIN_PATH}" ]]; then
    echo "error: ${BIN_PATH} not found. Run 'cargo build --release' first." >&2
    exit 1
fi

if command -v dpkg >/dev/null 2>&1; then
    ARCH="$(dpkg --print-architecture)"
else
    case "$(uname -m)" in
        x86_64)  ARCH="amd64" ;;
        aarch64) ARCH="arm64" ;;
        armv7l)  ARCH="armhf" ;;
        riscv64) ARCH="riscv64" ;;
        ppc64le) ARCH="ppc64el" ;;
        s390x)   ARCH="s390x" ;;
        *)       ARCH="$(uname -m)" ;;
    esac
fi

mkdir -p "${OUT_DIR}"
OUT_DIR="$(cd "${OUT_DIR}" && pwd)"
OUT_DEB="${OUT_DIR}/bettermon_${VERSION}_${ARCH}.deb"

STAGE="$(mktemp -d)"
TMP_AR_DIR=""
cleanup() {
    rm -rf "${STAGE}"
    if [[ -n "${TMP_AR_DIR}" ]]; then
        rm -rf "${TMP_AR_DIR}"
    fi
}
trap cleanup EXIT

mkdir -p -m 0755 "${STAGE}/DEBIAN" "${STAGE}/usr" "${STAGE}/usr/bin" "${STAGE}/usr/share" "${STAGE}/usr/share/doc" "${STAGE}/usr/share/doc/bettermon"
install -m 0755 "${BIN_PATH}" "${STAGE}/usr/bin/bettermon"
ln -s bettermon "${STAGE}/usr/bin/btrmon"
install -m 0644 "${REPO_ROOT}/README.md" "${STAGE}/usr/share/doc/bettermon/README.md"
install -m 0644 "${REPO_ROOT}/docs/ARCHITECTURE.md" "${STAGE}/usr/share/doc/bettermon/ARCHITECTURE.md"
install -m 0644 "${REPO_ROOT}/LICENSE-MIT" "${STAGE}/usr/share/doc/bettermon/LICENSE-MIT"
install -m 0644 "${REPO_ROOT}/LICENSE-APACHE" "${STAGE}/usr/share/doc/bettermon/LICENSE-APACHE"
if [[ -f "${REPO_ROOT}/packaging/debian/copyright" ]]; then
    install -m 0644 "${REPO_ROOT}/packaging/debian/copyright" "${STAGE}/usr/share/doc/bettermon/copyright"
fi

INSTALLED_SIZE="$(du -sk "${STAGE}/usr" | awk '{print $1}')"

cat > "${STAGE}/DEBIAN/control" <<EOF
Package: bettermon
Version: ${VERSION}
Section: net
Priority: optional
Architecture: ${ARCH}
Installed-Size: ${INSTALLED_SIZE}
Depends: libbpf1 (>= 0.7.0), libc6 (>= 2.39)
Recommends: ethtool, iproute2
Maintainer: Mohamad Javad <mohamad-javad@users.noreply.github.com>
Homepage: https://github.com/mohamad-javad/bettermon
Description: Three-level Linux network packet, PHY/MAC, error, and checksum monitor
 bettermon (alias: btrmon) monitors Linux network traffic across three
 architectural levels: pre-RAM physical/MAC hardware via ethtool Generic Netlink
 and SIOCETHTOOL ioctls, driver/ring entry via eBPF XDP, and kernel RAM
 (sk_buff) via eBPF TC and tp_btf tracepoints including dynamic BTF
 skb_drop_reason attribution and optional high-rate checksum verification and
 repair.
EOF

chmod 0755 "${STAGE}/DEBIAN"
chmod 0644 "${STAGE}/DEBIAN/control"
find "${STAGE}/usr" -type d -exec chmod 0755 {} +

(
    cd "${STAGE}"
    find usr -type f | LC_ALL=C sort | while read -r relpath; do
        md5sum "${relpath}"
    done > DEBIAN/md5sums
)
chmod 0644 "${STAGE}/DEBIAN/md5sums"

if command -v dpkg-deb >/dev/null 2>&1; then
    dpkg-deb --root-owner-group --build "${STAGE}" "${OUT_DEB}"
else
    # Fallback pure-tar + Debian ar writer for non-Debian build hosts (e.g. Fedora).
    TMP_AR_DIR="$(mktemp -d)"
    printf '2.0\n' > "${TMP_AR_DIR}/debian-binary"
    tar --format=gnu --owner=0 --group=0 --numeric-owner \
        -C "${STAGE}/DEBIAN" -czf "${TMP_AR_DIR}/control.tar.gz" .
    tar --format=gnu --owner=0 --group=0 --numeric-owner \
        -C "${STAGE}" --exclude='./DEBIAN' -cJf "${TMP_AR_DIR}/data.tar.xz" ./usr

    python3 - "${OUT_DEB}" "${TMP_AR_DIR}/debian-binary" "${TMP_AR_DIR}/control.tar.gz" "${TMP_AR_DIR}/data.tar.xz" <<'PY'
import os
import sys
import time

out_path = sys.argv[1]
member_paths = sys.argv[2:]
mtime = int(os.environ.get("SOURCE_DATE_EPOCH", time.time()))

with open(out_path, "wb") as out:
    out.write(b"!<arch>\n")
    for path in member_paths:
        name = os.path.basename(path).encode("ascii")
        data = open(path, "rb").read()
        # Standard Debian .deb ar header: no trailing '/' in member names.
        header = (
            f"{name.decode('ascii'):<16}"
            f"{mtime:<12}"
            f"{0:<6}"
            f"{0:<6}"
            f"{'100644':<8}"
            f"{len(data):<10}"
            "`\n"
        ).encode("ascii")
        if len(header) != 60:
            raise ValueError(f"invalid ar header length: {len(header)}")
        out.write(header)
        out.write(data)
        if len(data) % 2 == 1:
            out.write(b"\n")
PY
fi

echo "Built DEB package: ${OUT_DEB}"
