"""Test the native-smoke evidence gate with synthetic sensor-shaped records."""
import json
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from b1.detector import write_jsonl
from b1.fixtures import START
from b1.sensor_smoke import verify, MARKER_SID


class SensorSmokeTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.conn = self.root / 'conn.log'
        self.eve = self.root / 'eve.json'
        self.flow = {'ts': START, 'uid': 'fixture', 'id.orig_h': '192.0.2.1',
                     'id.resp_h': '198.51.100.1', 'id.resp_p': 53, 'proto': 'udp'}
        self.marker = {'timestamp': datetime.fromtimestamp(START, timezone.utc).isoformat(),
                       'event_type': 'alert', 'src_ip': '192.0.2.1', 'dest_ip': '198.51.100.1',
                       'dest_port': 53, 'alert': {'signature_id': MARKER_SID}}
        write_jsonl(self.conn, [self.flow])
        write_jsonl(self.eve, [{'event_type': 'stats'}, self.marker])

    def test_exact_marker_and_host_window(self):
        result = verify(self.conn, self.eve)
        self.assertEqual(result['zeek_connections'], 1)
        self.assertEqual(result['suricata_marker_alerts'], 1)
        self.assertEqual(result['marker_sid'], MARKER_SID)
        self.assertEqual(result['window_start'], START)

    def test_wrong_marker_is_not_a_valid_smoke_result(self):
        write_jsonl(self.eve, [dict(self.marker, alert={'signature_id': 99})])
        with self.assertRaisesRegex(ValueError, 'lab marker'):
            verify(self.conn, self.eve)

    def test_wrong_direction_or_unmatched_minute_rejected(self):
        write_jsonl(self.eve, [dict(self.marker, src_ip='198.51.100.1')])
        with self.assertRaisesRegex(ValueError, 'match the benign DNS'):
            verify(self.conn, self.eve)
        write_jsonl(self.eve, [dict(self.marker, timestamp=datetime.fromtimestamp(START + 60, timezone.utc).isoformat())])
        with self.assertRaisesRegex(ValueError, 'correlate'):
            verify(self.conn, self.eve)

    def test_extra_connection_or_alert_rejected(self):
        write_jsonl(self.conn, [self.flow, dict(self.flow, uid='extra')])
        with self.assertRaisesRegex(ValueError, 'exactly one native Zeek'):
            verify(self.conn, self.eve)
        write_jsonl(self.conn, [self.flow])
        write_jsonl(self.eve, [self.marker, self.marker])
        with self.assertRaisesRegex(ValueError, 'exactly one Suricata'):
            verify(self.conn, self.eve)

    def test_cli_writes_evidence_only_for_a_pass(self):
        summary = self.root / 'summary.json'
        cmd = [sys.executable, '-m', 'b1.sensor_smoke', str(self.conn), str(self.eve), '--summary', str(summary)]
        run = subprocess.run(cmd, check=True, capture_output=True, text=True)
        self.assertEqual(json.loads(run.stdout), json.loads(summary.read_text()))
        write_jsonl(self.eve, [])
        failed = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(failed.returncode, 2)
        self.assertFalse(summary.exists())


if __name__ == '__main__':
    unittest.main()
