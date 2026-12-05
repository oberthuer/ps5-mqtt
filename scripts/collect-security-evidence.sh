#!/usr/bin/env bash
# Collect evidence from the verified platform image. Never launch the app.
set -euo pipefail
umask 077
report="$1"
layout="$2"
arch="$3"
tmp="$4"
mkdir -p "$report" "$tmp"
digest=$(jq -er .manifest_digest "$report/image-identity.json")
config=$(jq -er .config_digest "$report/image-identity.json")
[[ "$digest" =~ ^sha256:[0-9a-f]{64}$ && "$config" =~ ^sha256:[0-9a-f]{64}$ ]]
tag=local/ps5-mqtt-baseline:runtime
failed=0
# Import a single verified platform image locally; no registry write.
if ! command -v skopeo >/dev/null; then
  sudo apt-get update
  sudo apt-get install -y --no-install-recommends skopeo
fi
skopeo --version > "$report/skopeo-version.txt"
skopeo copy "oci:$layout:runtime" "docker-daemon:$tag"
trap 'docker image rm "$tag" >/dev/null 2>&1 || true' EXIT
test "$(docker image inspect --format '{{.Id}}' "$tag")" = "$config"
test "$(docker image inspect --format '{{.Architecture}}' "$tag")" = "$arch"
# No HA mounts, credentials, Docker socket, app startup or console access.
run_npm() {
  local network="$1"
  shift
  docker run --rm --pull never --network "$network" --read-only \
    --cap-drop ALL --security-opt no-new-privileges \
    --tmpfs /tmp:rw,nosuid,nodev,size=128m \
    -e HOME=/tmp -e npm_config_cache=/tmp/npm-cache \
    -e npm_config_registry=https://registry.npmjs.org/ \
    --workdir /app/ps5-mqtt/server --entrypoint npm "$tag" "$@"
}
collect() {
  local name="$1" network="$2" kind="$3" rc=0
  shift 3
  run_npm "$network" "$@" > "$tmp/$name" || rc=$?
  if [[ "$kind" = audit ]]; then
    # npm returns 1 for findings, but transport/registry failures can also
    # return 1. Require a real audit report and distinguish those cases.
    if [[ "$rc" -le 1 ]] && jq -e '(.metadata.vulnerabilities | type == "object") and (.vulnerabilities | type == "object") and (has("error") | not)' "$tmp/$name" >/dev/null; then
      cp "$tmp/$name" "$report/$name"
      jq -c .metadata.vulnerabilities "$report/$name"
    else
      echo "::error::NPM audit did not return a valid report (exit $rc)"
      failed=1
    fi
  else
    if [[ "$rc" -le 1 ]] && jq -e 'type == "object" and (.dependencies | type == "object")' "$tmp/$name" >/dev/null; then
      cp "$tmp/$name" "$report/$name"
      if [[ "$rc" != 0 ]]; then
        echo "::warning::NPM inventory $name reported dependency problems"
      fi
    else
      echo "::error::NPM inventory failed (exit $rc)"
      failed=1
    fi
  fi
  printf '%s exit=%s\n' "$name" "$rc" >> "$report/diagnostic-status.txt"
}
collect npm-tree.json none tree ls --omit=dev --omit=optional --all --json
collect npm-global-tree.json none tree ls --global --all --json
collect npm-audit.json bridge audit audit --omit=dev --omit=optional --json

exit "$failed"
