#!/usr/bin/env bash
# Scan the verified platform image without importing or starting it.
set -euo pipefail
umask 077
report="$1"
layout="$2"
arch="$3"
tmp="$4"
mkdir -p "$report" "$tmp"
digest=$(jq -er .manifest_digest "$report/image-identity.json")
[[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]
failed=0
# Fetch a pinned scanner binary from its official release, verify SHA256.
version=0.77.0
case "$arch" in
  amd64) platform=64bit; sha=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6 ;;
  arm64) platform=ARM64; sha=fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595 ;;
  *) exit 1 ;;
esac
curl --fail --silent --show-error --location --retry 3 \
  "https://github.com/aquasecurity/trivy/releases/download/v$version/trivy_${version}_Linux-$platform.tar.gz" \
  -o "$tmp/trivy.tar.gz"
printf '%s  %s\n' "$sha" "$tmp/trivy.tar.gz" | sha256sum -c -
tar -xzf "$tmp/trivy.tar.gz" -C "$tmp" trivy
scanner="$tmp/trivy"
# Scan the verified local OCI layout, not a mutable image name.
# Findings do not fail a diagnostic run, but scanner errors do.
if "$scanner" --cache-dir "$tmp/trivy-cache" image \
  --input "$layout@$digest" --scanners vuln --format json --exit-code 0 \
  --timeout 15m --output "$tmp/trivy.json" && \
  jq -e 'type == "object" and (.Results | type == "array") and (.Results | length > 0)' "$tmp/trivy.json" >/dev/null; then
  cp "$tmp/trivy.json" "$report/trivy.json"
  jq -c '[.Results[] | (.Vulnerabilities // [])[] | .Severity] | group_by(.) | map({severity: .[0], count: length})' "$report/trivy.json"
else
  echo "::error::Trivy did not return a valid scan"
  failed=1
fi
"$scanner" --cache-dir "$tmp/trivy-cache" --version > "$report/trivy-version.txt"
printf 'trivy_binary_sha256=%s\n' "$sha" >> "$report/trivy-version.txt"
exit "$failed"
