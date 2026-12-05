#!/usr/bin/env bash
# Exercise the real entrypoint with stubbed Supervisor calls and node.
set -euo pipefail
cd "$(dirname "$0")/.."

bash -n add-ons/common/run.sh
ruby -ryaml -e '
  ARGV.each do |path|
    config = YAML.safe_load(File.read(path))
    abort "#{path}: unexpected filesystem mount" if config.key?("map")
    abort "#{path}: PSN accounts must default to empty" unless config.dig("options", "psn_accounts") == []
    puts "#{path}: manifest checks passed"
  end
' add-ons/ps5-mqtt/config.yaml add-ons/ps5-mqtt-edge/config.yaml

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export HARDENING_TEST_DIR="$tmp"
mkdir "$tmp/bin"
cat > "$tmp/bin/node" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
test "$#" -eq 1
test "$1" = app/ps5-mqtt/server/dist/index.js
test "$CONFIG_PATH" = /data/options.json
test "$CREDENTIAL_STORAGE_PATH" = /data/credentials.json
test "$MQTT_HOST" = test-broker
test "$(umask)" = 0077
printf 'synthetic credentials\n' > "$HARDENING_TEST_DIR/credential-probe"
mkdir "$HARDENING_TEST_DIR/private-dir"
STUB
chmod +x "$tmp/bin/node"

# No real MQTT, Sony login, console access or writes to /data.
(
  export PATH="$tmp/bin:$PATH"
  bashio::config.is_empty() { return 0; }
  bashio::var.has_value() { test -n "$1"; }
  bashio::services() {
    case "$2" in
      host) printf 'test-broker' ;;
      port) printf '1883' ;;
      username|password) printf 'synthetic' ;;
      *) return 1 ;;
    esac
  }
  bashio::addon.ingress_port() { printf '8645'; }
  bashio::config() { printf 'null'; }
  bashio::log.fatal() { printf '%s\n' "$*" >&2; }
  bashio::exit.nok() { exit 1; }
  source add-ons/common/run.sh
)
test "$(stat -c %a "$tmp/credential-probe")" = 600
test "$(stat -c %a "$tmp/private-dir")" = 700
echo "Credential path, effective umask, file/directory permissions and manifests: PASS"
