"""Synthetic WAL frame chains and recovery drills against real SQLite files."""

from pathlib import Path
import sqlite3
import struct
import tempfile
import unittest

from sqlite_copy_doctor.inspector import audit_copy, create_demo_pair, parse_wal
from sqlite_copy_doctor.report import render_report


def checksum(data, state=(0, 0), order=">"):
    # Independent fixture encoder. Only the input words change byte order.
    a, b = state
    for x, y in struct.iter_unpack(order + "II", data):
        a += x + b
        b += y + a
    return a % 2**32, b % 2**32


def big_endian_wal(sizes):
    header = struct.pack(">6I", 0x377F0683, 3007000, 512, 4, 100, 200)
    state = checksum(header)
    wal = bytearray(header + struct.pack(">2I", *state))
    for i, pages in enumerate(sizes, start=1):
        frame = struct.pack(">2I", i, pages)
        payload = struct.pack(">I", i) * 128
        state = checksum(frame + payload, state)
        wal.extend(frame + header[16:24] + struct.pack(">2I", *state) + payload)
    return wal


class FrameTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.wal = self.root / "sample.db-wal"

    def test_big_endian_rolling_checksum_and_commit_boundary(self):
        self.wal.write_bytes(big_endian_wal([0, 4, 0, 0]))
        result = parse_wal(self.wal, 512)
        self.assertTrue(result["header_ok"])
        self.assertEqual(result["checksum_endian"], "big")
        self.assertEqual(result["valid_frames"], 4)
        self.assertEqual(result["commit_frames"], 1)
        self.assertEqual(result["last_commit_frame"], 2)
        self.assertEqual(result["uncommitted_tail_frames"], 2)
        frames = result["frame_summaries"]
        self.assertEqual([f["status"] for f in frames],
                         ["data", "commit", "uncommitted_tail", "uncommitted_tail"])
        self.assertEqual(frames[1], {
            "index": 2, "page_number": 2, "db_size_after_commit": 4, "status": "commit",
        })

    def test_stale_salt_stops_before_later_valid_commit(self):
        for offset in (8, 12):
            with self.subTest(salt_offset=offset):
                data = big_endian_wal([1, 2, 3])
                data[32 + 536 + offset] ^= 1
                self.wal.write_bytes(data)
                wal = parse_wal(self.wal)
                self.assertEqual(wal["valid_frames"], 1)
                self.assertEqual(wal["last_commit_frame"], 1)
                self.assertEqual(wal["stale_salt_frames"], 1)
                self.assertIsNone(wal["bad_checksum_frame"])
                self.assertEqual(wal["uninspected_frames"], 1)
                self.assertEqual([f["status"] for f in wal["frame_summaries"]], ["commit", "stale_salt"])

    def test_bounded_summary_retains_failure_and_counts_omitted_middle(self):
        data = big_endian_wal([0] * 79 + [80, 81, 82])
        data[32 + 80 * 536 + 24] ^= 1
        self.wal.write_bytes(data)
        wal = parse_wal(self.wal)
        self.assertEqual(wal["bad_checksum_frame"], 81)
        self.assertEqual(wal["valid_frames"], 80)
        self.assertEqual(wal["total_frames"], 82)
        self.assertEqual(wal["uninspected_frames"], 1)
        self.assertEqual(wal["omitted_frames"], 17)
        sample = wal["frame_summaries"]
        self.assertEqual([f["index"] for f in sample], [*range(1, 33), *range(50, 82)])
        self.assertEqual(sample[0]["status"], "data")
        self.assertEqual(sample[-1]["status"], "bad_checksum")
        result = audit_copy(Path(create_demo_pair(self.root)["full_db"]))
        result["wal"] = wal
        html = render_report(result)
        self.assertIn("17 omitted", html)
        self.assertIn("Inspection stopped at frame 81", html)
        self.assertEqual(html.count('role="img"'), 64)

    def test_bad_header_checksum_prevents_frame_validation(self):
        data = big_endian_wal([1])
        data[24] ^= 1
        self.wal.write_bytes(data)
        wal = parse_wal(self.wal)
        self.assertFalse(wal["header_ok"])
        self.assertEqual(wal["valid_frames"], 0)
        self.assertEqual(wal["frame_summaries"], [])

    def test_uncommitted_tail_does_not_change_recovered_counts(self):
        pair = create_demo_pair(self.root)
        path = Path(pair["full_wal"])
        wal = path.read_bytes()
        stride = 24 + int.from_bytes(wal[8:12], "big")
        last = wal[-stride:]
        state = struct.unpack(">II", last[16:24])
        order = "<" if wal[:4] == bytes.fromhex("377f0682") else ">"
        frame = last[:4] + bytes(4)
        check = checksum(frame + last[24:], state, order)
        path.write_bytes(wal + frame + last[8:16] + struct.pack(">2I", *check) + last[24:])
        result = audit_copy(Path(pair["full_db"]))
        self.assertIn("wal_uncommitted_tail", {f["code"] for f in result["findings"]})
        self.assertEqual(result["wal"]["uncommitted_tail_frames"], 1)
        self.assertEqual(result["recovery_drill"]["wal_row_deltas"], {"orders": 3})
        self.assertIn('<span class="uncommitted_tail"', render_report(result))

    def test_partial_last_frame_is_not_a_commit(self):
        pair = create_demo_pair(self.root)
        path = Path(pair["full_wal"])
        path.write_bytes(path.read_bytes()[:-1])
        result = audit_copy(Path(pair["full_db"]))
        self.assertEqual(result["verdict"], "WARN")
        self.assertIn("wal_truncated_tail", {f["code"] for f in result["findings"]})
        self.assertTrue(result["wal"]["truncated_tail"])
        self.assertEqual(result["wal"]["commit_frames"], 0)
        self.assertIn("Truncated tail", render_report(result))

    def test_nonempty_rollback_journal_warns(self):
        db = self.root / "sample.db"
        conn = sqlite3.connect(db)
        try:
            conn.execute("CREATE TABLE t(x)")
        finally:
            conn.close()
        journal = self.root / "sample.db-journal"
        journal.touch()
        self.assertEqual(audit_copy(db)["verdict"], "PASS")
        journal.write_bytes(b"nonempty")
        result = audit_copy(db)
        self.assertEqual(result["verdict"], "WARN")
        self.assertTrue(result["sidecars"]["journal"])
        self.assertIn("hot_journal", {f["code"] for f in result["findings"]})
        self.assertEqual(journal.read_bytes(), b"nonempty")
