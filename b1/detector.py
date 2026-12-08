"""Offline, host-window network anomaly detector."""
import argparse
import ipaddress
import json
import math
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.metrics import average_precision_score, confusion_matrix, precision_recall_fscore_support

WINDOW = 60
FEATURES = ('connections', 'destinations', 'destination_ports', 'orig_bytes',
            'resp_bytes', 'mean_duration', 'failed_fraction')
FAILED = {'S0', 'REJ', 'RSTOS0', 'SH', 'SHR'}


def jsonl(path):
    with open(path, encoding='utf-8') as stream:
        for number, line in enumerate(stream, 1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
                if not isinstance(row, dict):
                    raise ValueError('expected a JSON object')
                yield row
            except ValueError as exc:
                raise ValueError(f'{path}:{number}: {exc}') from exc


def key(ts, host):
    return int(float(ts) // WINDOW) * WINDOW, str(ipaddress.ip_address(host))


def windows(conn, eve=None):
    flows = defaultdict(list)
    alerts = defaultdict(int)
    seen_uids = {}
    for n, row in enumerate(jsonl(conn), 1):
        try:
            ident = key(row['ts'], row['id.orig_h'])
            destination = str(ipaddress.ip_address(row['id.resp_h']))
            port = int(row['id.resp_p'])
            values = tuple(float(row.get(name) or 0) for name in ('orig_bytes', 'resp_bytes', 'duration'))
            if not 0 <= port <= 65535 or not all(math.isfinite(v) and v >= 0 for v in values):
                raise ValueError('invalid port or measurement')
            record = (destination, port, *values, row.get('conn_state') in FAILED)
            uid = row.get('uid')
            if uid is not None:
                identity = (str(row['ts']), ident, record)
                if uid in seen_uids:
                    if seen_uids[uid] != identity:
                        raise ValueError('conflicting records share a Zeek uid')
                    continue
                seen_uids[uid] = identity
            flows[ident].append(record)
        except (KeyError, TypeError, ValueError, OverflowError) as exc:
            raise ValueError(f'{conn}: record {n}: {exc}') from exc
    if eve:
        for n, row in enumerate(jsonl(eve), 1):
            if row.get('event_type') != 'alert':
                continue
            try:
                timestamp = datetime.fromisoformat(row['timestamp'])
                if timestamp.tzinfo is None:
                    raise ValueError('alert timestamps must include timezone')
                alerts[key(timestamp.timestamp(), row['src_ip'])] += 1
            except (KeyError, TypeError, ValueError, OverflowError) as exc:
                raise ValueError(f'{eve}: record {n}: {exc}') from exc
    output = []
    for (start, host), records in sorted(flows.items()):
        dst, port, sent, received, duration, failed = zip(*records)
        values = (len(records), len(set(dst)), len(set(port)), sum(sent), sum(received),
                  sum(duration) / len(records), sum(failed) / len(records))
        output.append(dict(window_start=start, source_ip=host, suricata_alerts=alerts[start, host],
                           **dict(zip(FEATURES, values))))
    if not output:
        raise ValueError(f'{conn}: no Zeek connections found')
    return output


def matrix(rows):
    return np.asarray([[r[f] for f in FEATURES] for r in rows], dtype=float)


def score(train, calibration, incoming, backend, quantile):
    if len(train) < 40 or len(calibration) < 20:
        raise ValueError('need at least 40 baseline and 20 calibration host-windows')
    bounds = [(min(r['window_start'] for r in rows), max(r['window_start'] for r in rows))
              for rows in (train, calibration, incoming)]
    if not bounds[0][1] < bounds[1][0] or not bounds[1][1] < bounds[2][0]:
        raise ValueError('baseline, calibration and scored windows must be chronological and non-overlapping')
    if not 0 < quantile < 1:
        raise ValueError('quantile must be between 0 and 1')
    x = matrix(train)
    if backend == 'pyod':
        from pyod.models.iforest import IForest
        model = IForest(n_estimators=256, random_state=42, n_jobs=1).fit(x)
        raw_score = model.decision_function
    else:
        model = IsolationForest(n_estimators=256, random_state=42, n_jobs=1).fit(x)

        def raw_score(values):
            return -model.score_samples(values)
    threshold = float(np.quantile(raw_score(matrix(calibration)), quantile))
    median = np.median(x, axis=0)
    span = np.subtract(*np.percentile(x, [75, 25], axis=0))
    scale = np.where(span > 0, span, np.maximum(abs(median), 1))
    findings = []
    for row, anomaly_score in zip(incoming, raw_score(matrix(incoming))):
        distance = abs((matrix([row])[0] - median) / scale)
        deviations = [FEATURES[i] for i in np.argsort(-distance, kind='stable')[:3] if distance[i] > 0]
        findings.append(dict(row, anomaly_score=float(anomaly_score), threshold=threshold,
                             is_anomaly=bool(anomaly_score > threshold), deviations=deviations,
                             model=backend + '-isolation-forest',
                             **{'@timestamp': datetime.fromtimestamp(row['window_start'], timezone.utc).isoformat()}))
    return findings


def evaluate(rows, label_file):
    expected = {}
    for row in jsonl(label_file):
        ident = key(row['window_start'], row['source_ip'])
        if ident in expected or type(row['label']) is not int or row['label'] not in (0, 1):
            raise ValueError('ground truth requires unique host-windows and integer labels 0 or 1')
        expected[ident] = row['label']
    observed = {(r['window_start'], r['source_ip']) for r in rows}
    if observed != set(expected):
        raise ValueError('ground truth and scored host-windows differ')
    truth = [expected[r['window_start'], r['source_ip']] for r in rows]
    if set(truth) != {0, 1}:
        raise ValueError('evaluation requires both classes')
    pred = [r['is_anomaly'] for r in rows]
    p, r, f, _ = precision_recall_fscore_support(truth, pred, average='binary', zero_division=0)
    tn, fp, fn, tp = confusion_matrix(truth, pred, labels=[0, 1]).ravel()
    return dict(windows=len(rows), precision=float(p), recall=float(r), f1=float(f),
                average_precision=float(average_precision_score(truth, [r['anomaly_score'] for r in rows])),
                true_negative=int(tn), false_positive=int(fp), false_negative=int(fn), true_positive=int(tp))


def write_jsonl(path, records):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('w', encoding='utf-8') as stream:
        for row in records:
            stream.write(json.dumps(row, allow_nan=False) + '\n')


def publish(rows, endpoint):
    url = urlsplit(endpoint)
    if (url.scheme, url.hostname, url.port, url.path, url.query, url.fragment, url.username) not in {
            ('http', '127.0.0.1', 9200, '', '', '', None), ('http', 'localhost', 9200, '', '', '', None)}:
        raise ValueError('only the local lab Elasticsearch endpoint on port 9200 is supported')
    for offset in range(0, len(rows), 1000):
        payload = []
        for row in rows[offset:offset + 1000]:
            doc_id = f"{row['model']}:{row['window_start']}:{row['source_ip']}"
            payload.extend(({'index': {'_id': doc_id}}, row))
        body = ''.join(json.dumps(item, allow_nan=False) + '\n' for item in payload).encode()
        req = Request(endpoint + '/b1-anomalies/_bulk?refresh=wait_for', data=body,
                      headers={'Content-Type': 'application/x-ndjson'}, method='POST')
        with urlopen(req, timeout=30) as response:
            result = json.load(response)
        if result.get('errors') is not False or len(result.get('items', [])) * 2 != len(payload):
            raise RuntimeError('Elasticsearch did not acknowledge all documents; check the bulk response')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('baseline', 'calibration', 'input'):
        parser.add_argument('--' + name, required=True, type=Path)
    parser.add_argument('--eve', type=Path)
    parser.add_argument('--truth', type=Path)
    parser.add_argument('--backend', choices=('sklearn', 'pyod'), default='sklearn')
    parser.add_argument('--quantile', type=float, default=.98)
    parser.add_argument('--out', type=Path, default=Path('out/findings.jsonl'))
    parser.add_argument('--elastic', action='store_true', help='also index to local Elasticsearch')
    args = parser.parse_args()
    try:
        findings = score(windows(args.baseline), windows(args.calibration), windows(args.input, args.eve),
                         args.backend, args.quantile)
        result = evaluate(findings, args.truth) if args.truth else {}
        write_jsonl(args.out, findings)
        if args.elastic:
            publish(findings, 'http://127.0.0.1:9200')
        print(json.dumps(dict(result, output=str(args.out), scored=len(findings),
                              flagged=sum(r['is_anomaly'] for r in findings), indexed=args.elastic)))
    except (OSError, ValueError, RuntimeError, ImportError, KeyError) as exc:
        parser.exit(2, f'B1: {exc}\n')


if __name__ == '__main__':
    main()
