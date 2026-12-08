"""Generate synthetic sensor-shaped logs. No network traffic is sent."""
import argparse
from datetime import datetime, timezone
from pathlib import Path

import numpy as np

from b1.detector import write_jsonl

START = 1735689600


def fixture(root):
    rng = np.random.default_rng(42)
    for split, start, count in [('baseline', 0, 100), ('calibration', 100, 45), ('evaluation', 145, 52)]:
        logs, labels, eve = [], [], []
        for i in range(count):
            for h in range(1, 4):
                ts = START + (start + i) * 60
                host = f'192.0.2.{h}'
                odd = split == 'evaluation' and (i + h * 3) % 13 == 0
                labels.append(dict(window_start=ts, source_ip=host, label=int(odd)))
                if odd and i % 2 == 0:
                    eve.append(dict(timestamp=datetime.fromtimestamp(ts + 2, timezone.utc).isoformat(),
                                    src_ip=host, event_type='alert'))
                count_flows = int(rng.integers(21, 36) if odd else rng.integers(4, 15))
                for j in range(count_flows):
                    logs.append({'ts': ts + (j + 1) / (count_flows + 1) * 58,
                                 'uid': f'fixture-{ts}-{h}-{j}',
                                 'id.orig_h': host,
                                 'id.resp_h': f'198.51.100.{(j + 1 if odd else j % (2 + h) + 1)}',
                                 'id.resp_p': j + 8000 if odd else (53, 80, 443)[j % 3],
                                 'orig_bytes': int(rng.integers(8500, 25000) if odd else rng.integers(50, 1800)),
                                 'resp_bytes': int(rng.integers(0, 80) if odd else rng.integers(200, 3900)),
                                 'duration': float(rng.uniform(5, 12) if odd else rng.uniform(.01, 4)),
                                 'conn_state': 'S0' if rng.random() < (.87 if odd else .12) else 'SF'})
        write_jsonl(root / (split + '.conn.jsonl'), logs)
        if split == 'evaluation':
            write_jsonl(root / 'evaluation.eve.jsonl', eve)
            write_jsonl(root / 'truth.jsonl', labels)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, default=Path('out/data'))
    fixture(parser.parse_args().out)
