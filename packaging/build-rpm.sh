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

if ! command -v rpmbuild >/dev/null 2>&1; then
    echo "error: rpmbuild is required to build RPM packages." >&2
    exit 1
fi

mkdir -p "${OUT_DIR}"
OUT_DIR="$(cd "${OUT_DIR}" && pwd)"

TOPDIR="$(mktemp -d)"
cleanup() {
    rm -rf "${TOPDIR}"
}
trap cleanup EXIT

mkdir -p "${TOPDIR}"/{BUILD,BUILDROOT,RPMS,SOURCES,SPECS,SRPMS,tmp}

rpmbuild -bb \
    --define "_topdir ${TOPDIR}" \
    --define "_tmppath ${TOPDIR}/tmp" \
    --define "pkg_version ${VERSION}" \
    --define "src_root ${REPO_ROOT}" \
    "${REPO_ROOT}/packaging/bettermon-bin.spec"

cp -v "${TOPDIR}"/RPMS/*/*.rpm "${OUT_DIR}/"
echo "Built RPM package(s) in: ${OUT_DIR}"
