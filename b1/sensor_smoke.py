"""Validate the known benign DNS replay across native Zeek and Suricata logs."""
import argparse
import json
from pathlib import Path

from b1.detector import jsonl, windows
from b1.fixtures import START

MARKER_SID = 1000001
SOURCE = '192.0.2.1'
DESTINATION = '198.51.100.1'


def verify(conn, eve):
    connections = list(jsonl(conn))
    if len(connections) != 1:
        raise ValueError('expected exactly one native Zeek connection')
    flow = connections[0]
    if (flow.get('id.orig_h'), flow.get('id.resp_h'), flow.get('id.resp_p'), flow.get('proto')) != (SOURCE, DESTINATION, 53, 'udp'):
        raise ValueError('Zeek connection does not match the benign DNS fixture')
    alerts = [r for r in jsonl(eve) if r.get('event_type') == 'alert']
    if len(alerts) != 1 or alerts[0].get('alert', {}).get('signature_id') != MARKER_SID:
        raise ValueError('expected exactly one Suricata lab marker (SID 1000001)')
    marker = alerts[0]
    if (marker.get('src_ip'), marker.get('dest_ip'), marker.get('dest_port')) != (SOURCE, DESTINATION, 53):
        raise ValueError('Suricata marker does not match the benign DNS fixture')
    rows = windows(conn, eve)
    if len(rows) != 1:
        raise ValueError('expected exactly one correlated host-window')
    row = rows[0]
    if (row['source_ip'], row['window_start'], row['connections'], row['suricata_alerts']) != (SOURCE, START, 1, 1):
        raise ValueError('native outputs did not correlate to the expected host-window')
    return {
        'scope': 'synthetic benign offline DNS replay; not a detection-accuracy metric',
        'window_start': row['window_start'], 'source_ip': row['source_ip'],
        'zeek_connections': row['connections'], 'suricata_marker_alerts': row['suricata_alerts'],
        'marker_sid': MARKER_SID,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('conn', type=Path)
    parser.add_argument('eve', type=Path)
    parser.add_argument('--summary', type=Path)
    args = parser.parse_args()
    try:
        if args.summary:
            args.summary.unlink(missing_ok=True)
        result = verify(args.conn, args.eve)
        payload = json.dumps(result, indent=2) + '\n'
        if args.summary:
            args.summary.parent.mkdir(parents=True, exist_ok=True)
            args.summary.write_text(payload, encoding='utf-8')
        print(payload, end='')
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        parser.exit(2, f'B1 sensor smoke check failed: {exc}\n')


if __name__ == '__main__':
    main()
