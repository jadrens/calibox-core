import json
import pathlib
import pickle
import subprocess
import sys
import tempfile
import unittest

import quic_compare


class CaptureTests(unittest.TestCase):
    def test_missing_resumption_is_an_error_without_strict(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "incomplete.jsonl"
            row = {"t": 0, "d": ">", "p": 443, "b": "d000000001000014" + "00" * 20}
            path.write_text((json.dumps(row) + "\n") * 4)
            result = subprocess.run(
                [sys.executable, quic_compare.__file__, path], capture_output=True, text=True
            )
            self.assertEqual(result.returncode, 2)
            self.assertIn("missing resumed sample", result.stderr)

    def test_capture_records_are_plain_values(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "sample.pk"
            records = [(0.0, ">", 443, b"hello")]
            path.write_bytes(pickle.dumps(records))
            self.assertEqual(quic_compare.load_capture(path), records)
            path.write_bytes(pickle.dumps(range(3)))
            with self.assertRaises(pickle.UnpicklingError):
                quic_compare.load_capture(path)


if __name__ == "__main__":
    unittest.main()
