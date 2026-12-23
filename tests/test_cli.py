"""CLI UX, help epilog, actionable errors, and console next-step summaries."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from sqlite_copy_doctor import inspector, wal
from sqlite_copy_doctor.cli import main


class CliUxTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def run_cli(self, *args):
        stdout, stderr = StringIO(), StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            try:
                code = main(list(args))
            except SystemExit as exc:
                code = exc.code
        return code, stdout.getvalue(), stderr.getvalue()

    def test_wal_module_and_inspector_reexports_match(self):
        self.assertIs(inspector.parse_main_header, wal.parse_main_header)
        self.assertIs(inspector.parse_wal, wal.parse_wal)
        self.assertIs(inspector.wal_checksum, wal.wal_checksum)

    def test_help_epilog_includes_real_world_examples(self):
        code, out, err = self.run_cli("--help")
        self.assertEqual((code, err), (0, ""))
        for snippet in (
            "sqlite-copy-doctor check ./backup/app.db",
            "sqlite-copy-doctor demo ./demo-sqlite",
            "--report audit.html --force",
            "--json",
        ):
            self.assertIn(snippet, out)

        code, out, err = self.run_cli("check", "--help")
        self.assertEqual((code, err), (0, ""))
        self.assertIn("Exit codes:", out)

    def test_missing_file_and_directory_errors_are_actionable(self):
        missing = self.root / "missing.db"
        code, out, err = self.run_cli("check", str(missing))
        self.assertEqual((code, out), (2, ""))
        self.assertIn("database file not found", err)
        self.assertIn("Hint:", err)
        self.assertNotIn("Traceback", err)

        code, out, err = self.run_cli("check", str(missing), "--json")
        self.assertEqual((code, err), (2, ""))
        self.assertIn("database file not found", json.loads(out)["error"])

        code, out, err = self.run_cli("check", str(self.root))
        self.assertEqual((code, out), (2, ""))
        self.assertIn("got a directory", err)
        self.assertIn("Hint:", err)

    def test_permission_and_locked_errors_are_friendly(self):
        db = self.root / "locked.db"
        db.write_bytes(b"placeholder")
        with patch("sqlite_copy_doctor.cli.audit_copy", side_effect=PermissionError(13, "denied", str(db))):
            code, out, err = self.run_cli("check", str(db))
        self.assertEqual((code, out), (2, ""))
        self.assertIn("permission denied", err)
        self.assertIn("Hint:", err)
        self.assertNotIn("Traceback", err)

        locked = PermissionError(13, "in use", str(db))
        locked.winerror = 32
        with patch("sqlite_copy_doctor.cli.audit_copy", side_effect=locked):
            code, out, err = self.run_cli("check", str(db))
        self.assertEqual((code, out), (2, ""))
        self.assertIn("locked or in use", err)
        self.assertIn(".backup", err)

    def test_next_step_summaries_for_pass_warn_unknown_and_fail(self):
        pair = inspector.create_demo_pair(self.root)

        code, out, err = self.run_cli("check", pair["full_db"])
        self.assertEqual((code, err), (1, ""))
        self.assertIn("Copying .db alone: UNSAFE", out)
        self.assertIn("orders: +3", out)
        self.assertIn('sqlite3 "full_with_wal.db" ".backup \'full_with_wal.backup.db\'"', out)
        self.assertIn("s.backup(d)", out)

        code, out, err = self.run_cli("check", pair["naive_db"])
        self.assertEqual((code, err), (1, ""))
        self.assertIn("Copying .db alone: NOT PROVEN SAFE", out)
        self.assertIn(".backup", out)

        clean = self.root / "clean.db"
        conn = sqlite3.connect(str(clean))
        try:
            conn.execute("CREATE TABLE t(id INTEGER PRIMARY KEY)")
            conn.commit()
        finally:
            conn.close()
        code, out, err = self.run_cli("check", str(clean))
        self.assertEqual((code, err), (0, ""))
        self.assertIn("Copying .db alone: SAFE for this stopped copy", out)

        corrupt = self.root / "corrupt.db"
        corrupt.write_bytes(b"not sqlite")
        code, out, err = self.run_cli("check", str(corrupt))
        self.assertEqual((code, err), (2, ""))
        self.assertIn("Copying .db alone: DO NOT USE THIS COPY", out)

    def test_truncated_main_header_reports_expected_size(self):
        db = self.root / "trunc.db"
        conn = sqlite3.connect(str(db))
        try:
            conn.execute("CREATE TABLE t(x TEXT)")
            conn.execute("INSERT INTO t VALUES ('hello')")
            conn.commit()
        finally:
            conn.close()
        raw = db.read_bytes()
        db.write_bytes(raw[:-100])
        header = wal.parse_main_header(db)
        self.assertFalse(header["ok"])
        self.assertIn("truncated", header["error"])

    def test_demo_prints_followup_check_commands(self):
        demo_dir = self.root / "demo_out"
        code, out, err = self.run_cli("demo", str(demo_dir))
        self.assertEqual((code, err), (0, ""))
        self.assertIn("sqlite-copy-doctor check", out)
        self.assertIn("full_with_wal.db", out)
        self.assertIn("naive_db_only.db", out)

    def test_json_stdout_remains_pure_on_warn(self):
        pair = inspector.create_demo_pair(self.root)
        code, out, err = self.run_cli("check", pair["full_db"], "--json")
        self.assertEqual((code, err), (1, ""))
        parsed = json.loads(out)
        self.assertEqual(parsed["verdict"], "WARN")
        self.assertNotIn("Next step:", out)

    def test_unexpected_wal_sidecar_is_warned(self):
        pair = inspector.create_demo_pair(self.root)
        db = self.root / "delete_mode.db"
        wal_path = Path(str(db) + "-wal")
        conn = sqlite3.connect(str(db))
        try:
            conn.execute("PRAGMA journal_mode=DELETE")
            conn.execute("CREATE TABLE t(x INT)")
            conn.commit()
        finally:
            conn.close()
        wal_path.write_bytes(Path(pair["full_wal"]).read_bytes())
        result = inspector.audit_copy(db)
        self.assertEqual(result["verdict"], "WARN")
        self.assertIn("unexpected_wal_sidecar", {f["code"] for f in result["findings"]})


if __name__ == "__main__":
    unittest.main()
