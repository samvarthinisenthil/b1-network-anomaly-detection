"""Unit and end-to-end regressions against deterministic synthetic data."""
import io
import json
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from b1 import detector as d
from b1.fixtures import fixture, START
from b1.smoke_pcap import ip_checksum, write_pcap


class LabTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.directory.cleanup)
        cls.data = Path(cls.directory.name)
        fixture(cls.data)

    def cli(self, backend):
        result = self.data / (backend + '.jsonl')
        cmd = [sys.executable, '-m', 'b1.detector',
               '--baseline', str(self.data / 'baseline.conn.jsonl'),
               '--calibration', str(self.data / 'calibration.conn.jsonl'),
               '--input', str(self.data / 'evaluation.conn.jsonl'),
               '--eve', str(self.data / 'evaluation.eve.jsonl'),
               '--truth', str(self.data / 'truth.jsonl'),
               '--backend', backend, '--out', str(result)]
        run = subprocess.run(cmd, check=True, capture_output=True, text=True)
        return json.loads(run.stdout), list(d.jsonl(result))

    def validate_cli(self, backend):
        result, findings = self.cli(backend)
        self.assertEqual(result['scored'], 156)
        self.assertEqual(result['true_positive'], 12)
        self.assertGreaterEqual(result['precision'], .45)
        self.assertGreaterEqual(result['average_precision'], .95)
        self.assertEqual({r['model'] for r in findings}, {backend + '-isolation-forest'})
        self.assertFalse(result['indexed'])
        self.assertTrue(any(r['is_anomaly'] and r['suricata_alerts'] == 0 for r in findings))
        self.assertTrue(any(r['suricata_alerts'] > 0 for r in findings))
        labels = {(r['window_start'], r['source_ip']): r['label'] for r in d.jsonl(self.data / 'truth.jsonl')}
        self.assertTrue(any(r['is_anomaly'] and labels[r['window_start'], r['source_ip']] == 0 for r in findings))

    def test_sklearn_cli(self):
        self.validate_cli('sklearn')

    def test_pyod_cli(self):
        self.validate_cli('pyod')

    def test_alert_context_is_not_a_model_feature(self):
        file = self.data / 'evaluation.conn.jsonl'
        alerts = self.data / 'evaluation.eve.jsonl'
        left = d.windows(file)
        right = d.windows(file, alerts)
        self.assertEqual(d.matrix(left).tolist(), d.matrix(right).tolist())
        self.assertNotEqual([r['suricata_alerts'] for r in left], [r['suricata_alerts'] for r in right])

    def test_duplicate_zeek_uid_is_not_double_counted(self):
        row = next(d.jsonl(self.data / 'baseline.conn.jsonl'))
        p = self.data / 'duplicates.jsonl'
        d.write_jsonl(p, [row, row])
        self.assertEqual(d.windows(p)[0]['connections'], 1)
        d.write_jsonl(p, [row, dict(row, orig_bytes=1234567)])
        with self.assertRaisesRegex(ValueError, 'conflicting'):
            d.windows(p)

    def test_reject_time_overlap(self):
        rows = d.windows(self.data / 'baseline.conn.jsonl')
        with self.assertRaisesRegex(ValueError, 'non-overlapping'):
            d.score(rows, rows, rows, 'sklearn', .98)

    def test_malformed_input_reports_file_and_line(self):
        file = self.data / 'invalid.jsonl'
        file.write_text('{}\nnot JSON\n')
        with self.assertRaisesRegex(ValueError, 'invalid.jsonl:2'):
            list(d.jsonl(file))

    def test_pcap_contains_two_offline_ipv4_dns_frames(self):
        p = self.data / 'generated.pcap'
        write_pcap(p)
        with p.open('rb') as capture:
            self.assertEqual(struct.unpack('<IHHIIII', capture.read(24)), (0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
            for is_response in (False, True):
                seconds, _, captured, original = struct.unpack('<IIII', capture.read(16))
                self.assertEqual(seconds, START)
                packet = capture.read(captured)
                self.assertEqual(len(packet), original)
                self.assertEqual(packet[12:14], b'\x08\x00')
                self.assertEqual(ip_checksum(packet[14:34]), 0)
                self.assertIn(b'health\x07example', packet)
                self.assertEqual(bool(packet[44] & 0x80), is_response)
            self.assertEqual(capture.read(), b'')

    def test_elastic_bulk_wire_payload_and_partial_failure(self):
        rows = [dict(model='sklearn-isolation-forest', window_start=START,
                     source_ip='192.0.2.1', is_anomaly=True)]
        with patch('b1.detector.urlopen', return_value=io.BytesIO(b'{"errors":false,"items":[{}]}')) as mock:
            d.publish(rows, 'http://127.0.0.1:9200')
        req = mock.call_args.args[0]
        self.assertEqual(req.full_url, 'http://127.0.0.1:9200/b1-anomalies/_bulk?refresh=wait_for')
        self.assertTrue(req.data.endswith(b'\n'))
        self.assertEqual(json.loads(req.data.splitlines()[1]), rows[0])
        with patch('b1.detector.urlopen', return_value=io.BytesIO(b'{"errors":true,"items":[{}]}')):
            with self.assertRaisesRegex(RuntimeError, 'did not acknowledge'):
                d.publish(rows, 'http://127.0.0.1:9200')
        with self.assertRaisesRegex(ValueError, 'only the local'):
            d.publish(rows, 'http://example.com:9200')


if __name__ == '__main__':
    unittest.main()
