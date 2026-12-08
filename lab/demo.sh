#!/usr/bin/env bash
# Run from the repository root. All data is synthetic.
set -euo pipefail
python -m b1.fixtures
python -m b1.detector \
  --baseline out/data/baseline.conn.jsonl \
  --calibration out/data/calibration.conn.jsonl \
  --input out/data/evaluation.conn.jsonl \
  --eve out/data/evaluation.eve.jsonl \
  --truth out/data/truth.jsonl "$@"
