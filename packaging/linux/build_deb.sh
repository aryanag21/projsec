#!/usr/bin/env bash
set -euo pipefail

# Build a Debian (.deb) package for the Local-First Security Auditing Platform.
# Supports PACKAGING_PROFILE=wizard_default|open_distribution|oem_commercial

VERSION="${VERSION:-1.0.0}"
PACKAGING_PROFILE="${PACKAGING_PROFILE:-wizard_default}"
ARCH="$(dpkg --print-architecture 2>/dev/null || echo amd64)"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DIST_DIR="${REPO_ROOT}/dist/deb"
PKG_ROOT="${DIST_DIR}/secplatform-local_${VERSION}_${ARCH}"

rm -rf "${PKG_ROOT}"
mkdir -p "${PKG_ROOT}/DEBIAN"
mkdir -p "${PKG_ROOT}/opt/secplatform"
mkdir -p "${PKG_ROOT}/lib/systemd/system"
mkdir -p "${PKG_ROOT}/etc/secplatform"

cp -r "${REPO_ROOT}/backend" "${PKG_ROOT}/opt/secplatform/"
cp -r "${REPO_ROOT}/shared" "${PKG_ROOT}/opt/secplatform/"
cp -r "${REPO_ROOT}/scanners" "${PKG_ROOT}/opt/secplatform/"
cp -r "${REPO_ROOT}/collectors" "${PKG_ROOT}/opt/secplatform/"
cp -r "${REPO_ROOT}/worker" "${PKG_ROOT}/opt/secplatform/"
if [[ -d "${REPO_ROOT}/frontend/dist" ]]; then
  mkdir -p "${PKG_ROOT}/opt/secplatform/frontend"
  cp -r "${REPO_ROOT}/frontend/dist" "${PKG_ROOT}/opt/secplatform/frontend/"
fi
cp "${REPO_ROOT}/THIRD_PARTY_NOTICES.md" "${PKG_ROOT}/opt/secplatform/"
cp "${REPO_ROOT}/packaging/linux/systemd/secplatform.service" "${PKG_ROOT}/lib/systemd/system/"
cp "${REPO_ROOT}/packaging/linux/systemd/secplatform-worker.service" "${PKG_ROOT}/lib/systemd/system/"

cat > "${PKG_ROOT}/DEBIAN/control" <<EOF
Package: secplatform-local
Version: ${VERSION}
Section: admin
Priority: optional
Architecture: ${ARCH}
Maintainer: Local-First Security Platform Maintainers
Depends: python3 (>= 3.12), python3-venv, adduser
Description: Local-First Security Auditing and Assessment Platform (${PACKAGING_PROFILE})
 Local vulnerability assessment, SBOM, static firmware, traffic, and host
 configuration auditing platform with SQLite persistence.
EOF

cat > "${PKG_ROOT}/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if ! id secplatform >/dev/null 2>&1; then
  adduser --system --group --no-create-home secplatform
fi
mkdir -p /var/lib/secplatform/data /var/lib/secplatform/logs /var/lib/secplatform/artefacts /var/lib/secplatform/intel
chown -R secplatform:secplatform /var/lib/secplatform /opt/secplatform
echo "Run '/opt/secplatform/scripts/setup_linux.sh' or configure systemd to start secplatform.service."
EOF
chmod 0755 "${PKG_ROOT}/DEBIAN/postinst"

dpkg-deb --build "${PKG_ROOT}" "${DIST_DIR}/secplatform-local_${VERSION}_${ARCH}.deb"
echo "Built Debian package in ${DIST_DIR}/secplatform-local_${VERSION}_${ARCH}.deb"
