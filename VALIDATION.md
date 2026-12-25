# Validation

Verified locally with Python 3.12.16, NumPy 2.5.5, scikit-learn 1.9.1 and PyOD 3.6.9.

| Held-out synthetic metric | scikit-learn | PyOD |
| --- | ---: | ---: |
| Windows scored | 156 | 156 |
| True positives | 12 | 12 |
| False positives | 9 | 9 |
| True negatives | 135 | 135 |
| False negatives | 0 | 0 |
| Precision | 57.1% | 57.1% |
| Recall | 100% | 100% |
| F1 | 72.7% | 72.7% |
| Average precision | 1.00 | 1.00 |

All eight tests passed: both complete synthetic CLI runs, signature context isolation, duplicate and conflicting Zeek records, chronological split enforcement, malformed JSONL, generated PCAP structure, and mocked Elastic bulk request/partial failure handling.

**Native sensor acceptance:** the separate GitHub Actions `native-sensors` job
runs the digest-pinned offline replay. Check the workflow run's conclusion and
`native-sensor-smoke` artifact for evidence of one Zeek connection, one Suricata
marker, and their correlated source-host minute; a workflow definition alone is
not proof of a successful run. Running Elasticsearch/Kibana remains unverified. Results above are synthetic-only, not estimates of production detection accuracy.
