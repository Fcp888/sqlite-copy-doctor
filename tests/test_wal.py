from __future__ import annotations

from io import StringIO
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from sqlite_copy_doctor.cli import main
from sqlite_copy_doctor.inspector import audit_copy, create_demo_pair


class SqliteCopyDoctorTests(unittest.TestCase):
    def test_demo_pair_catches_silent_row_loss_in_wal_and_unknown_without_wal(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pair = create_demo_pair(root)
            full = audit_copy(Path(pair["full_db"]))
            self.assertEqual(full["verdict"], "WARN")
            self.assertTrue(full["wal"]["header_ok"])
            self.assertTrue(full["wal"]["page_size_match"])
            self.assertGreaterEqual(full["wal"]["commit_frames"], 1)
            self.assertEqual(full["recovery_drill"]["wal_row_deltas"], {"orders": 3})
            self.assertEqual(full["recovery_drill"]["without_wal"]["table_counts"]["orders"], 5)
            self.assertEqual(full["recovery_drill"]["with_wal"]["table_counts"]["orders"], 8)

            naive = audit_copy(Path(pair["naive_db"]))
            self.assertEqual(naive["verdict"], "UNKNOWN")
            self.assertEqual(naive["recovery_drill"]["without_wal"]["table_counts"]["orders"], 5)
            self.assertIn("wal_mode_without_wal", {f["code"] for f in naive["findings"]})

    def test_clean_delete_mode_db_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "clean.db"
            conn = sqlite3.connect(str(db))
            conn.execute("PRAGMA journal_mode=DELETE")
            conn.execute("CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)")
            conn.execute("INSERT INTO notes (body) VALUES ('secret-never-printed')")
            conn.commit()
            conn.close()
            buf = StringIO()
            with patch("sys.stdout", buf):
                code = main(["check", str(db), "--json"])
            self.assertEqual(code, 0)
            raw = buf.getvalue()
            self.assertNotIn("secret-never-printed", raw)
            parsed = json.loads(raw)
            self.assertEqual(parsed["verdict"], "PASS")
            self.assertEqual(parsed["recovery_drill"]["without_wal"]["table_counts"], {"notes": 1})

    def test_corrupted_wal_checksum_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pair = create_demo_pair(root)
            wal_path = Path(pair["full_wal"])
            wal_bytes = bytearray(wal_path.read_bytes())
            # Flip a bit inside the first WAL frame payload
            wal_bytes[32 + 24 + 4] ^= 0xFF
            wal_path.write_bytes(bytes(wal_bytes))
            res = audit_copy(Path(pair["full_db"]))
            self.assertEqual(res["verdict"], "FAIL")
            self.assertIn("wal_frame_checksum", {f["code"] for f in res["findings"]})

    def test_truncated_main_header_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "bad.db"
            db.write_bytes(b"not sqlite")
            res = audit_copy(db)
            self.assertEqual(res["verdict"], "FAIL")
            self.assertEqual(res["findings"][0]["code"], "invalid_main")


if __name__ == "__main__":
    unittest.main()
