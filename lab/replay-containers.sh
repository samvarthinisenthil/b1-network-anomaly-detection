#!/usr/bin/env bash
# Reproducible, offline sensor smoke test. Input is always the benign generated fixture.
set -euo pipefail
[[ $# -eq 0 ]] || { echo 'This command accepts no external capture.' >&2; exit 2; }
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"
command -v docker >/dev/null || { echo 'Install Docker to run this integration check.' >&2; exit 2; }
# OCI index digests verified in the publishers' registry; never pull a floating tag.
zeek='zeek/zeek:8.0.8@sha256:cc06c95fa3214786f576aff720e91455160864fbc4ad855a348fa831c63f1653'
suricata='jasonish/suricata:8.0.8@sha256:d5a3a1785299ab40918d465e54fedf8e3afeeedba76bb64b0cc74dbc20bda2c3'
mkdir -p "$root/out/native-smoke"
run="$(mktemp -d "$root/out/native-smoke/run.XXXXXX")"
mkdir "$run/zeek" "$run/suricata"
python -m b1.smoke_pcap --out "$run/smoke.pcap"
# Pull before replay. The running engines have no network, no extra capabilities,
# no host interfaces, and only the generated capture/rule plus their output folders.
docker pull "$zeek"
docker pull "$suricata"
# The Suricata image ships a root-owned config directory. Copy its packaged
# defaults out of a stopped container so the actual replay runs as the host UID
# with the same minimal permissions. Do not start or elevate the config container.
mkdir "$run/suricata-config"
config_container="$(docker create --pull never --network none --cap-drop ALL --security-opt no-new-privileges --entrypoint suricata "$suricata" -V)"
trap 'docker rm "$config_container" >/dev/null 2>&1 || true' EXIT
docker cp "$config_container:/etc/suricata/." "$run/suricata-config"
chmod -R u+rX "$run/suricata-config"
docker rm "$config_container" >/dev/null
trap - EXIT
flags=(--rm --pull never --network none --cap-drop ALL --security-opt no-new-privileges --user "$(id -u):$(id -g)" -e HOME=/tmp)
{
  printf '%s\n' "$zeek" "$suricata"
  docker run "${flags[@]}" --entrypoint zeek "$zeek" --version
  docker run "${flags[@]}" --entrypoint suricata "$suricata" -V
} 2>&1 | tee "$run/sensor-versions.txt"
docker run "${flags[@]}" --mount "type=bind,source=$run/smoke.pcap,target=/input.pcap,readonly" \
  --mount "type=bind,source=$run/zeek,target=/out" --workdir /out \
  --entrypoint zeek "$zeek" -r /input.pcap LogAscii::use_json=T
docker run "${flags[@]}" --mount "type=bind,source=$run/smoke.pcap,target=/input.pcap,readonly" \
  --mount "type=bind,source=$root/lab/smoke.rules,target=/smoke.rules,readonly" \
  --mount "type=bind,source=$run/suricata-config,target=/etc/suricata,readonly" \
  --mount "type=bind,source=$run/suricata,target=/out" --workdir /out \
  --entrypoint suricata "$suricata" -c /etc/suricata/suricata.yaml -r /input.pcap -S /smoke.rules -l /out \
  --runmode single --set unix-command.enabled=no
python -m b1.sensor_smoke "$run/zeek/conn.log" "$run/suricata/eve.json" --summary "$run/summary.json"
printf 'PASS: native offline sensor evidence: %s\n' "$run/summary.json"
