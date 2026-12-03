#!/usr/bin/env bash
set -euo pipefail

# Build an RPM package layout and .spec for the Local-First Security Auditing Platform.

VERSION="${VERSION:-1.0.0}"
RELEASE="${RELEASE:-1}"
PACKAGING_PROFILE="${PACKAGING_PROFILE:-wizard_default}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
RPM_TOP="${REPO_ROOT}/dist/rpmbuild"

mkdir -p "${RPM_TOP}"/{BUILD,RPMS,SOURCES,SPECS,SRPMS}

TARBALL="${RPM_TOP}/SOURCES/secplatform-local-${VERSION}.tar.gz"
tar -czf "${TARBALL}" -C "${REPO_ROOT}" \
  --exclude=".git" \
  --exclude=".venv" \
  --exclude="frontend/node_modules" \
  --exclude="dist" \
  --exclude="data" \
  backend shared scanners collectors worker frontend/dist packaging scripts THIRD_PARTY_NOTICES.md

cat > "${RPM_TOP}/SPECS/secplatform-local.spec" <<EOF
Name:           secplatform-local
Version:        ${VERSION}
Release:        ${RELEASE}%{?dist}
Summary:        Local-First Security Auditing Platform (${PACKAGING_PROFILE})
License:        Apache-2.0
Source0:        secplatform-local-%{version}.tar.gz
Requires:       python3 >= 3.12

%description
Local-first vulnerability assessment, correlation, reporting, and host auditing platform.

%prep
%setup -c -T -a 0

%install
mkdir -p %{buildroot}/opt/secplatform
cp -r backend shared scanners collectors worker THIRD_PARTY_NOTICES.md %{buildroot}/opt/secplatform/
mkdir -p %{buildroot}/opt/secplatform/frontend
cp -r frontend/dist %{buildroot}/opt/secplatform/frontend/
install -Dm644 packaging/linux/systemd/secplatform.service %{buildroot}%{_unitdir}/secplatform.service
install -Dm644 packaging/linux/systemd/secplatform-worker.service %{buildroot}%{_unitdir}/secplatform-worker.service

%files
/opt/secplatform
%{_unitdir}/secplatform.service
%{_unitdir}/secplatform-worker.service
EOF

if command -v rpmbuild >/dev/null 2>&1; then
  rpmbuild --define "_topdir ${RPM_TOP}" -bb "${RPM_TOP}/SPECS/secplatform-local.spec"
else
  echo "rpmbuild not installed; generated tarball and RPM spec under ${RPM_TOP}"
fi
