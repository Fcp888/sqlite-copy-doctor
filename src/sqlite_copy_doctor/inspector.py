"""Binary SQLite header & WAL checksum parser + isolated temp-copy drill."""

from __future__ import annotations

from collections import deque
from pathlib import Path
import shutil
import sqlite3
import struct
import tempfile
from typing import BinaryIO

SQLITE_MAGIC = b"SQLite format 3\x00"
WAL_MAGIC_LE = 0x377F0682
WAL_MAGIC_BE = 0x377F0683
MASK32 = 0xFFFFFFFF
FRAME_WINDOW = 32  # Keep this many summaries at each end of the scan.


def wal_checksum(data: bytes, s0: int, s1: int, endian: str) -> tuple[int, int]:
    """SQLite rolling cumulative WAL checksum over an even number of 32-bit words."""
    if len(data) % 8 != 0:
        raise ValueError("WAL checksum input length must be a multiple of 8 bytes")
    fmt = endian + "I"
    for offset in range(0, len(data), 8):
        w0, w1 = struct.unpack_from(fmt + "I", data, offset)
        s0 = (s0 + w0 + s1) & MASK32
        s1 = (s1 + w1 + s0) & MASK32
    return s0, s1


def parse_main_header(db_path: Path) -> dict:
    size = db_path.stat().st_size
    if size < 100:
        return {"ok": False, "error": f"file smaller than 100-byte SQLite header ({size} B)", "size_bytes": size}
    with db_path.open("rb") as fh:
        hdr = fh.read(100)
    if hdr[:16] != SQLITE_MAGIC:
        return {"ok": False, "error": "invalid SQLite header magic", "size_bytes": size}
    raw_page_size = struct.unpack_from(">H", hdr, 16)[0]
    page_size = 65536 if raw_page_size == 1 else raw_page_size
    if page_size < 512 or (page_size & (page_size - 1)) != 0:
        return {"ok": False, "error": f"invalid SQLite page size: {page_size}", "size_bytes": size}
    write_ver, read_ver = hdr[18], hdr[19]
    change_counter = struct.unpack_from(">I", hdr, 24)[0]
    db_size_pages = struct.unpack_from(">I", hdr, 28)[0]
    freelist_pages = struct.unpack_from(">I", hdr, 36)[0]
    user_version = struct.unpack_from(">I", hdr, 60)[0]
    wal_mode = write_ver == 2 or read_ver == 2
    expected_bytes = db_size_pages * page_size if db_size_pages else None
    size_mismatch = bool(expected_bytes and size < expected_bytes)
    return {
        "ok": not size_mismatch,
        "size_bytes": size,
        "page_size": page_size,
        "write_version": write_ver,
        "read_version": read_ver,
        "wal_mode": wal_mode,
        "change_counter": change_counter,
        "header_pages": db_size_pages,
        "expected_bytes": expected_bytes,
        "truncated_main": size_mismatch,
        "freelist_pages": freelist_pages,
        "user_version": user_version,
    }


def parse_wal(wal_path: Path, expected_page_size: int | None = None) -> dict:
    """Scan the valid prefix, retaining a bounded sample including any stop frame."""
    size = wal_path.stat().st_size
    info = {
        "present": True, "empty": size == 0, "size_bytes": size,
        "valid_frames": 0, "commit_frames": 0, "frame_summaries": [],
        "omitted_frames": 0,
    }
    if not size:
        return info
    with wal_path.open("rb") as fh:
        header = fh.read(32)
        if len(header) < 32:
            return {**info, "header_ok": False, "error": f"truncated WAL header ({len(header)} B < 32 B)"}
        return _scan_wal(fh, header, info, expected_page_size)


def _scan_wal(fh: BinaryIO, header: bytes, info: dict, expected_page_size: int | None) -> dict:
    magic, fmt_ver, page_size, ckpt_seq, salt1, salt2, ck1, ck2 = struct.unpack(">8I", header)
    info["magic"] = f"0x{magic:08x}"
    if magic == WAL_MAGIC_LE:
        endian = "<"
    elif magic == WAL_MAGIC_BE:
        endian = ">"
    else:
        return {**info, "header_ok": False, "error": f"invalid WAL magic 0x{magic:08x}"}
    s0, s1 = wal_checksum(header[:24], 0, 0, endian)
    header_ck_ok = (s0, s1) == (ck1, ck2)
    page_size_match = (expected_page_size is None) or (page_size == expected_page_size)
    info.update({
        "header_ok": header_ck_ok,
        "checksum_endian": "little" if endian == "<" else "big",
        "format_version": fmt_ver,
        "page_size": page_size,
        "page_size_match": page_size_match,
        "checkpoint_seq": ckpt_seq,
        "salt1": f"0x{salt1:08x}",
        "salt2": f"0x{salt2:08x}",
    })
    if not 512 <= page_size <= 65536 or page_size & (page_size - 1):
        return {**info, "header_ok": False, "error": f"invalid WAL page size: {page_size}"}
    if not header_ck_ok:
        return info

    frame_stride = 24 + page_size
    total_frames, tail_bytes = divmod(info["size_bytes"] - 32, frame_stride)
    first = []
    last = deque(maxlen=FRAME_WINDOW)
    valid_frames = 0
    commit_frames = 0
    stale_salt_frames = 0
    bad_checksum_frame = None
    last_commit_frame = 0

    frame_idx = 0
    for frame_idx in range(1, total_frames + 1):
        data = fh.read(frame_stride)
        if len(data) != frame_stride:
            raise ValueError("WAL changed during inspection")
        pgno, db_size_after, fs1, fs2, fck1, fck2 = struct.unpack_from(">6I", data)
        frame = {
            "index": frame_idx, "page_number": pgno,
            "db_size_after_commit": db_size_after,
            "status": "commit" if db_size_after else "data",
        }
        (first if frame_idx <= FRAME_WINDOW else last).append(frame)
        if (fs1, fs2) != (salt1, salt2):
            frame["status"] = "stale_salt"
            stale_salt_frames += 1
            break
        # Checksum covers frame header bytes 0..7 followed by page payload bytes.
        s0, s1 = wal_checksum(data[:8], s0, s1, endian)
        s0, s1 = wal_checksum(data[24:], s0, s1, endian)
        if (s0, s1) != (fck1, fck2):
            frame["status"] = "bad_checksum"
            bad_checksum_frame = frame_idx
            break
        valid_frames += 1
        if db_size_after > 0:
            commit_frames += 1
            last_commit_frame = frame_idx

    # A data frame belongs to a committed transaction if a later commit covers it.
    summaries = first + list(last)
    for frame in summaries:
        if frame["status"] == "data" and frame["index"] > last_commit_frame:
            frame["status"] = "uncommitted_tail"
    return {
        **info,
        "total_frames": total_frames,
        "frame_summaries": summaries,
        "omitted_frames": frame_idx - len(summaries),
        "uninspected_frames": total_frames - frame_idx,
        "valid_frames": valid_frames,
        "commit_frames": commit_frames,
        "last_commit_frame": last_commit_frame,
        "uncommitted_tail_frames": valid_frames - last_commit_frame,
        "stale_salt_frames": stale_salt_frames,
        "bad_checksum_frame": bad_checksum_frame,
        "truncated_tail": bool(tail_bytes),
        "tail_bytes": tail_bytes,
    }


def _inspect_temp_db(target_db: Path) -> dict:
    """Run read-only integrity_check and table row counts ONLY on an isolated temp copy."""
    try:
        conn = sqlite3.connect(str(target_db))
        try:
            integrity = [row[0] for row in conn.execute("PRAGMA integrity_check").fetchall()]
            tables = [
                row[0]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
                ).fetchall()
            ]
            counts: dict[str, int] = {}
            for tbl in tables:
                safe_name = '"' + tbl.replace('"', '""') + '"'
                counts[tbl] = int(conn.execute(f"SELECT COUNT(*) FROM {safe_name}").fetchone()[0])
            return {
                "ok": integrity == ["ok"],
                "integrity": integrity[:10],
                "table_counts": counts,
            }
        finally:
            conn.close()
    except sqlite3.Error as exc:
        return {"ok": False, "integrity": [f"sqlite error: {exc}"], "table_counts": {}}


def audit_copy(db_path: Path) -> dict:
    db_path = Path(db_path).resolve()
    if not db_path.is_file():
        raise ValueError(f"database file not found: {db_path}")

    wal_path = Path(str(db_path) + "-wal")
    shm_path = Path(str(db_path) + "-shm")
    journal_path = Path(str(db_path) + "-journal")

    header = parse_main_header(db_path)
    findings: list[dict] = []

    if not header["ok"]:
        findings.append({"level": "FAIL", "code": "invalid_main", "detail": header.get("error") or "main DB file appears truncated"})
        return {
            "database": str(db_path),
            "verdict": "FAIL",
            "header": header,
            "sidecars": {"wal": wal_path.exists(), "shm": shm_path.exists(), "journal": journal_path.exists()},
            "wal": None,
            "recovery_drill": None,
            "findings": findings,
        }

    wal_info = parse_wal(wal_path, header["page_size"]) if wal_path.is_file() else None
    if journal_path.is_file() and journal_path.stat().st_size > 0:
        findings.append({"level": "WARN", "code": "hot_journal", "detail": "Non-empty rollback -journal file present; database may not have been cleanly closed."})

    if header["wal_mode"]:
        if wal_info is None:
            findings.append({
                "level": "UNKNOWN",
                "code": "wal_mode_without_wal",
                "detail": "Database header enables WAL mode, but no -wal sidecar is present. Cannot prove whether committed transactions were left behind in an uncopied -wal file.",
            })
        elif not wal_info.get("empty"):
            if not wal_info.get("header_ok"):
                findings.append({"level": "FAIL", "code": "wal_header_checksum", "detail": wal_info.get("error") or "WAL header checksum mismatch."})
            if not wal_info.get("page_size_match", True):
                findings.append({"level": "FAIL", "code": "wal_page_size_mismatch", "detail": f"WAL page_size {wal_info['page_size']} != DB page_size {header['page_size']}."})
            if wal_info.get("bad_checksum_frame") is not None:
                findings.append({"level": "FAIL", "code": "wal_frame_checksum", "detail": f"Checksum failed at WAL frame {wal_info['bad_checksum_frame']}."})
            if wal_info.get("truncated_tail"):
                findings.append({"level": "WARN", "code": "wal_truncated_tail", "detail": "WAL file ends mid-frame (truncated tail)."})
            if wal_info.get("uncommitted_tail_frames"):
                findings.append({"level": "WARN", "code": "wal_uncommitted_tail", "detail": f"{wal_info['uncommitted_tail_frames']} trailing WAL frame(s) have no commit boundary."})
            if wal_info.get("commit_frames"):
                findings.append({"level": "WARN", "code": "wal_contains_commits", "detail": f"WAL holds {wal_info['commit_frames']} commit frame(s); copying only the main .db file would silently lose committed changes."})
    elif wal_info and not wal_info.get("empty"):
        findings.append({
            "level": "WARN",
            "code": "unexpected_wal_sidecar",
            "detail": "Main database header is not in WAL mode, yet a non-empty -wal sidecar is present. Verify backup pairing.",
        })

    # Isolated zero-write recovery drill (never touches source files)
    drill: dict = {}
    with tempfile.TemporaryDirectory(prefix="sqlite-copy-doctor-") as tmp:
        tmp_root = Path(tmp)
        main_only = tmp_root / "main_only.db"
        # Use copyfile so read-only backup attributes never break replay or Windows cleanup.
        shutil.copyfile(db_path, main_only)
        drill["without_wal"] = _inspect_temp_db(main_only)

        if wal_info and not wal_info.get("empty") and wal_info.get("header_ok") and wal_info.get("page_size_match", True):
            with_wal = tmp_root / "with_wal.db"
            shutil.copyfile(db_path, with_wal)
            shutil.copyfile(wal_path, Path(str(with_wal) + "-wal"))
            drill["with_wal"] = _inspect_temp_db(with_wal)
            deltas: dict[str, int] = {}
            if drill["without_wal"]["ok"] and drill["with_wal"]["ok"]:
                all_tables = sorted(set(drill["without_wal"]["table_counts"]) | set(drill["with_wal"]["table_counts"]))
                for tbl in all_tables:
                    before = drill["without_wal"]["table_counts"].get(tbl, 0)
                    after = drill["with_wal"]["table_counts"].get(tbl, 0)
                    if before != after:
                        deltas[tbl] = after - before
            drill["wal_row_deltas"] = deltas
            if deltas:
                delta_str = ", ".join(f"{k}: {v:+d}" for k, v in deltas.items())
                findings.append({
                    "level": "WARN",
                    "code": "wal_row_delta",
                    "detail": f"Committed rows present ONLY in -wal ({delta_str}). Never copy the .db alone without checkpointing or using SQLite backup API.",
                })
            if not drill["with_wal"]["ok"]:
                findings.append({"level": "FAIL", "code": "integrity_with_wal", "detail": "; ".join(drill["with_wal"]["integrity"])})
        if not drill["without_wal"]["ok"]:
            findings.append({"level": "FAIL", "code": "integrity_main_only", "detail": "; ".join(drill["without_wal"]["integrity"])})

    levels = {f["level"] for f in findings}
    if "FAIL" in levels:
        verdict = "FAIL"
    elif "WARN" in levels:
        verdict = "WARN"
    elif "UNKNOWN" in levels:
        verdict = "UNKNOWN"
    else:
        verdict = "PASS"

    return {
        "database": str(db_path),
        "verdict": verdict,
        "header": header,
        "sidecars": {"wal": wal_path.exists(), "shm": shm_path.exists(), "journal": journal_path.exists()},
        "wal": wal_info,
        "recovery_drill": drill,
        "findings": findings,
    }


def create_demo_pair(target_dir: Path) -> dict:
    """Create a reproducible WAL demo where naive .db-only copy silently drops 3 committed rows."""
    target_dir.mkdir(parents=True, exist_ok=True)
    full_db = target_dir / "full_with_wal.db"
    full_wal = Path(str(full_db) + "-wal")
    naive_db = target_dir / "naive_db_only.db"
    for p in (full_db, full_wal, Path(str(full_db) + "-shm"), naive_db):
        if p.exists():
            p.unlink()

    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp) / "work.db"
        work_wal = Path(str(work) + "-wal")
        conn = sqlite3.connect(str(work))
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA wal_autocheckpoint=0")
            conn.execute("CREATE TABLE orders (id INTEGER PRIMARY KEY, status TEXT)")
            conn.executemany("INSERT INTO orders (status) VALUES (?)", [("paid",) for _ in range(5)])
            conn.commit()
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            # Add 3 committed rows living ONLY inside work.db-wal!
            conn.executemany("INSERT INTO orders (status) VALUES (?)", [("shipped",) for _ in range(3)])
            conn.commit()
            # Snapshot BEFORE conn.close() checkpoints and deletes the WAL sidecar.
            shutil.copy2(work, full_db)
            shutil.copy2(work_wal, full_wal)
            shutil.copy2(work, naive_db)
        finally:
            conn.close()
    return {"full_db": str(full_db), "full_wal": str(full_wal), "naive_db": str(naive_db)}
