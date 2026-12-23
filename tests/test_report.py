from contextlib import closing, redirect_stderr, redirect_stdout
from html import escape
from io import StringIO
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from sqlite_copy_doctor.cli import main
from sqlite_copy_doctor.inspector import audit_copy, create_demo_pair
from sqlite_copy_doctor.report import render_report


class ReportTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.report = self.root / "audit.html"

    def check(self, db, *args):
        stdout, stderr = StringIO(), StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = main(["check", str(db), "--report", str(self.report), *args])
        return code, stdout.getvalue(), stderr.getvalue()

    def test_demo_offline_report_and_json_share_one_verdict(self):
        pair = create_demo_pair(self.root)
        code, out, err = self.check(pair["full_db"], "--json")
        self.assertEqual(code, 1)
        self.assertEqual(err, "")
        self.assertEqual(json.loads(out)["verdict"], "WARN")
        html = self.report.read_text(encoding="utf-8")
        for text in ('class="badge WARN"', "-wal", "-shm", "-journal", "File headers",
                     "WAL frame strip", '<span class="commit"', "without_wal", "with_wal",
                     "orders</th><td>5</td><td>8</td><td><strong>+3"):
            self.assertIn(text, html)
        for secret in ("paid", "shipped", str(self.root)):
            self.assertNotIn(secret, html)

    def test_escapes_hostile_names_and_excludes_diagnostics(self):
        db = self.root / "a&b's.db"
        name = """</style><script>alert("x")</script>&'"""
        with closing(sqlite3.connect(db)) as conn:
            quoted = '"' + name.replace('"', '""') + '"'
            conn.execute(f"CREATE TABLE {quoted}(value TEXT)")
            conn.execute(f"INSERT INTO {quoted} VALUES (?)", ("private-row-value",))
            conn.commit()
        result = audit_copy(db)
        html = render_report(result)
        self.assertIn(escape(name), html)
        self.assertIn("a&amp;b&#x27;s.db", html)
        self.assertIn("""<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">""", html)
        self.assertNotRegex(html.lower(), r"<(script|link|img|iframe|form)\b|url\(|@import")
        self.assertNotIn("private-row-value", html)
        result["findings"].append({"code": "integrity_main_only", "detail": "private-row-value"})
        result["recovery_drill"]["without_wal"]["integrity"] = ["private-row-value"]
        self.assertNotIn("private-row-value", render_report(result))

    def test_refuse_overwrite_then_force(self):
        pair = create_demo_pair(self.root)
        self.report.write_bytes(b"existing report")
        code, _, err = self.check(pair["naive_db"])
        self.assertEqual(code, 2)
        self.assertIn("--force", err)
        self.assertEqual(self.report.read_bytes(), b"existing report")
        code, _, err = self.check(pair["naive_db"], "--force")
        self.assertEqual((code, err), (1, ""))
        html = self.report.read_text(encoding="utf-8")
        self.assertIn("UNKNOWN", html)
        self.assertIn("Not run", html)
        self.assertNotIn("<strong>-5</strong>", html)

    def test_failed_drill_does_not_invent_a_negative_delta(self):
        db = Path(create_demo_pair(self.root)["full_db"])
        result = audit_copy(db)
        result["recovery_drill"]["with_wal"] = {"ok": False, "table_counts": {}}
        html = render_report(result)
        self.assertIn("Failed", html)
        self.assertIn("orders</th><td>5</td><td>—</td><td><strong>—", html)

    def test_force_refuses_hard_link_to_database(self):
        db = Path(create_demo_pair(self.root)["full_db"])
        try:
            self.report.hardlink_to(db)
        except OSError as exc:
            self.skipTest(f"hard links unavailable: {exc}")
        code, out, _ = self.check(db, "--json", "--force")
        self.assertEqual(code, 2)
        self.assertIn("cannot replace", json.loads(out)["error"])
        self.assertTrue(self.report.samefile(db))

    def test_force_replace_failure_cleans_up_temporary_file(self):
        db = Path(create_demo_pair(self.root)["full_db"])
        self.report.mkdir()
        before = set(self.root.iterdir())
        code, _, _ = self.check(db, "--force")
        self.assertEqual(code, 2)
        self.assertEqual(set(self.root.iterdir()), before)
        self.assertTrue(self.report.is_dir())

    def test_force_cannot_overwrite_database_or_sidecars(self):
        db = create_demo_pair(self.root)["full_db"]
        for suffix in ("", "-wal", "-shm", "-journal"):
            with self.subTest(suffix=suffix):
                self.report = Path(db + suffix)
                before = self.report.read_bytes() if self.report.exists() else None
                code, _, err = self.check(db, "--force")
                self.assertEqual(code, 2)
                self.assertIn("cannot replace", err)
                self.assertEqual(self.report.read_bytes() if self.report.exists() else None, before)

    def test_stop_frame_is_visible_and_not_shown_as_valid(self):
        pair = create_demo_pair(self.root)
        path = Path(pair["full_wal"])
        original = path.read_bytes()
        for offset, status in [(8, "stale_salt"), (24, "bad_checksum")]:
            with self.subTest(status=status):
                wal = bytearray(original)
                wal[32 + offset] ^= 1
                path.write_bytes(wal)
                html = render_report(audit_copy(Path(pair["full_db"])))
                self.assertIn(f'<span class="{status}"', html)
                self.assertNotIn('<span class="commit"', html)

    def test_invalid_main_empty_and_invalid_wal_render(self):
        pair = create_demo_pair(self.root)
        db = Path(pair["full_db"])
        wal = Path(pair["full_wal"])
        wal.write_bytes(b"")
        self.assertIn("WAL file is empty", render_report(audit_copy(db)))
        wal.write_bytes(b"short")
        self.assertIn("Invalid WAL header", render_report(audit_copy(db)))
        db.write_bytes(b"bad")
        self.assertEqual(self.check(db)[0], 2)
        self.assertIn('class="badge FAIL"', self.report.read_text(encoding="utf-8"))
