# B1 · ML-Based Network Anomaly Detection

A defensive SOC lab that flags unusual **source-host / 60-second windows** in Zeek connection logs. Suricata alerts add investigation context; they are not model inputs. The lab runs entirely on synthetic data, with optional offline packet replay and an Elasticsearch/Kibana investigation view.

```text
Zeek conn.log → host-window features → Isolation Forest → scored JSONL → Elasticsearch → Kibana
                                                          ↑
Suricata eve.json → matched alert counts (context only) ────┘
```

## Quick start

Use Python 3.12 on Linux, macOS or WSL. Docker and the sensors are not needed for the synthetic demo.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
bash lab/demo.sh
bash lab/demo.sh --backend pyod --out out/pyod-findings.jsonl
python -m unittest discover -s tests -v
```

The demo regenerates seeded JSONL logs locally. The CLI writes one scored record per host-window, including its score, threshold, anomaly flag, the three largest feature deviations from baseline, and a matched Suricata alert count. The deviations explain what was unusual relative to baseline; they are **not causal model attributions**.

## Native sensor acceptance check

With Docker and the Python environment active, run `bash lab/replay-containers.sh`.
The same isolated check is part of the GitHub Actions workflow. It replays a
benign generated DNS capture through digest-pinned Zeek and Suricata images,
verifies the expected source-host window and exact lab marker, and retains a
small JSON evidence report. No live traffic is captured or sent. This proves
sensor integration only, not real-world detection accuracy.

## Model and validation

- **Features:** connection count, unique destinations, unique destination ports, sent bytes, received bytes, mean connection duration and fraction of connections in selected failed states. Missing byte or duration fields are treated as zero.
- **Split:** 300 baseline windows train the forest; the next 135 normal windows calibrate the threshold; 156 later labeled windows evaluate it. The CLI rejects overlapping splits. Ground truth is used only after scoring.
- **Model:** scikit-learn Isolation Forest by default; PyOD Isolation Forest is an alternate interface to the same algorithm, not a separate model family. Both report higher scores for more unusual data. The default threshold is the 98th percentile of normal calibration scores.
- **Metric interpretation:** the seeded anomalies are intentionally distinct. Thresholded precision is lower than average precision because some unusual but normal windows are flagged. Treat an alert as a lead, not a finding of compromise. Evaluate on representative traffic before using these settings elsewhere.

## Lab handoff

See [RUNBOOK.md](RUNBOOK.md) for Zeek/Suricata setup, Elastic/Kibana, confirmed test results and troubleshooting. Keep packet captures, real sensor output and secrets out of Git.
