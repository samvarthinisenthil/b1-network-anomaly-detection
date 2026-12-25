# B1 lab runbook

## 1. Isolate and set up

Use a dedicated Linux VM or WSL environment and a restricted workspace. Only consume synthetic captures or captures you are authorized to analyze. The demo generates files, never sends packets, and never monitors a live interface. No commercial key is needed for the Python packages or the features used in this lab. Follow the upstream terms for the sensor packages and Elastic images.

- Install Python 3.12, create and activate the virtual environment, and install `requirements.txt`.
- Install [Zeek](https://docs.zeek.org/en/lts/install.html) and [Suricata](https://docs.suricata.io/en/suricata-8.0.8/install.html) in the VM for packet replay. In Suricata, enable the EVE JSON output with its alert event type. Set `SURICATA_CONFIG` if the configuration is not at `/etc/suricata/suricata.yaml`.
- Install Docker Compose only if using Elastic and Kibana.

## 2. Sensor smoke test

Run from the root with the Python environment activated:

```bash
python -m b1.smoke_pcap
bash lab/replay.sh out/smoke.pcap --smoke
```

For a reproducible alternative using Docker, run `bash lab/replay-containers.sh`.
This uses version- and digest-pinned Zeek 8.0.8 and the Suricata 8.0.8 image
maintained by the upstream contributor Jason Ish. Both engines process only the
generated benign capture with no network connection, extra capabilities or live
interface. It writes `summary.json` and `sensor-versions.txt` under a fresh
`out/native-smoke/run.*` directory; the GitHub Actions `native-sensors` job
retains those two files on success. No external capture is accepted by this command.

The capture contains one benign DNS request and its response. The smoke command checks for one Zeek source-host window and the exact correlated Suricata marker alert (SID 1000001), including the expected source, destination and minute. The local smoke rule is for the marker only and is not a security signature. Without `--smoke`, replay an authorized capture with your sensor's normal configured rules: `bash lab/replay.sh path/to/capture.pcap`. Nothing is transmitted.

## 3. Baseline, score and tune

Start with `bash lab/demo.sh`. To replace synthetic input, supply **separate, earlier, representative normal** Zeek JSON connection logs for baseline and calibration; pass later Zeek JSON logs to `--input` and matching Suricata EVE JSON to `--eve`. Supply `--truth` when you have a JSONL file with one record per scored window: `window_start` (UTC epoch seconds floored to the minute), `source_ip` and integer `label` (0 normal, 1 anomaly). Without labels the tool scores without printing evaluation metrics.

The input files need synchronized sensor clocks. The EVE correlation is by alert source IP and minute; alerts initiated from the responder side or logged in a later minute may not join. Only windows that contain Zeek connections are scored. Exact duplicate Zeek UIDs are counted once per input, and conflicting records with the same UID are rejected. Investigate false positives such as backups or maintenance before adjusting the threshold. Tune only on development data, then rerun on a new held-out set.

## 4. View findings in Kibana

For the isolated lab only, the Compose files expose unauthenticated Elasticsearch and Kibana on loopback. Use synthetic data and do not change the bind address or publish these ports.

```bash
docker compose up -d
# When Elasticsearch is healthy:
bash lab/demo.sh --elastic
curl -fsS 'http://127.0.0.1:9200/b1-anomalies/_count'
```

Open `http://127.0.0.1:5601`. Create the `b1-anomalies` data view with `@timestamp` as the time field. In Discover, use an absolute range **January 1, 2025, 00:00–04:00 UTC** for the synthetic dataset, then filter `is_anomaly: true`. Add columns for `source_ip`, `anomaly_score`, `threshold`, `deviations`, and `suricata_alerts`. Use Lens to chart flagged counts over time and break down counts by source IP if useful. The Elastic bulk writer uses stable IDs so reruns of the same backend and host-window update the stored record rather than duplicating it. JSONL remains available if indexing fails.

`docker compose down` removes the lab containers and their unpersisted data. Copy results you need first.

## 5. Handoff and troubleshooting

- **Empty or malformed logs:** make sure Zeek produced JSON, not TSV, and that EVE timestamps have time zones. The CLI reports the offending record.
- **Nothing in Discover:** check the index count and the absolute time range.
- **Too many alerts:** review baseline representativeness, separate distinct traffic populations and recalibrate before trusting the model.
- **Sensor outputs disagree:** inspect sensor time zones/clock alignment and correlation direction; keep the capture local.
- **Verification status:** see [VALIDATION.md](VALIDATION.md).
