#!/usr/bin/env bash
# Offline replay only. Run from the repository root.
set -euo pipefail
for tool in zeek suricata; do command -v "$tool" >/dev/null || { echo "Install $tool first" >&2; exit 2; }; done
pcap="$(realpath "${1:-out/smoke.pcap}")"
root="$(pwd)"
base="$root/out/sensors"
[[ -f "$pcap" ]] || { echo "Missing capture: $pcap" >&2; exit 2; }
mkdir -p "$base"
run="$(mktemp -d "$base/run.XXXXXX")"
mkdir "$run/zeek" "$run/suricata"
(cd "$run/zeek" && zeek -r "$pcap" LogAscii::use_json=T)
rules=()
if [[ "${2:-}" == "--smoke" ]]; then rules=(-S "$root/lab/smoke.rules"); fi
suricata -c "${SURICATA_CONFIG:-/etc/suricata/suricata.yaml}" -r "$pcap" -l "$run/suricata" "${rules[@]}"
test -s "$run/zeek/conn.log"
test -s "$run/suricata/eve.json"
printf 'Zeek: %s\nSuricata: %s\n' "$run/zeek/conn.log" "$run/suricata/eve.json"
if [[ "${2:-}" == "--smoke" ]]; then
  python -m b1.sensor_smoke "$run/zeek/conn.log" "$run/suricata/eve.json" --summary "$run/summary.json"
fi
