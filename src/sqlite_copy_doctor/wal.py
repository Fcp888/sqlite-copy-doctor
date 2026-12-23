"""Low-level binary SQLite main header and WAL checksum/frame parser."""

from __future__ import annotations

from collections import deque
from pathlib import Path
import struct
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
    """Parse and validate the 100-byte SQLite database header."""
    size = db_path.stat().st_size
    if size < 100:
        return {
            "ok": False,
            "error": f"file smaller than 100-byte SQLite header ({size} B)",
            "size_bytes": size,
        }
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
    result = {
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
    if size_mismatch:
        result["error"] = (
            f"main DB file appears truncated ({size:,} B < expected {expected_bytes:,} B)"
        )
    return result


def parse_wal(wal_path: Path, expected_page_size: int | None = None) -> dict:
    """Scan the valid prefix, retaining a bounded sample including any stop frame."""
    size = wal_path.stat().st_size
    info = {
        "present": True,
        "empty": size == 0,
        "size_bytes": size,
        "valid_frames": 0,
        "commit_frames": 0,
        "frame_summaries": [],
        "omitted_frames": 0,
    }
    if not size:
        return info
    with wal_path.open("rb") as fh:
        header = fh.read(32)
        if len(header) < 32:
            return {
                **info,
                "header_ok": False,
                "error": f"truncated WAL header ({len(header)} B < 32 B)",
            }
        return _scan_wal(fh, header, info, expected_page_size)


def _scan_wal(
    fh: BinaryIO, header: bytes, info: dict, expected_page_size: int | None
) -> dict:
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
            "index": frame_idx,
            "page_number": pgno,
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
