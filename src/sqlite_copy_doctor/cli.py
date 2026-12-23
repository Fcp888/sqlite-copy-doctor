"""CLI entrypoint for sqlite-copy-doctor."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from . import __version__
from .inspector import audit_copy, create_demo_pair
from .report import write_report


_MAIN_EPILOG = """Examples:
  1. Audit a stopped copy of an app database (keep any -wal beside it):
       sqlite-copy-doctor check ./backup/app.db

  2. Run the built-in WAL recovery drill demo to see silent row loss:
       sqlite-copy-doctor demo ./demo-sqlite
       sqlite-copy-doctor check ./demo-sqlite/full_with_wal.db

  3. Generate a standalone offline HTML report:
       sqlite-copy-doctor check ./backup/app.db --report audit.html --force

  4. Check in CI / scripts with JSON output (exit 0=PASS, 1=WARN/UNKNOWN, 2=FAIL):
       sqlite-copy-doctor check ./backup/app.db --json

Tip: always audit a stopped copy, not an actively written database file.
"""

_CHECK_EPILOG = """Examples:
  sqlite-copy-doctor check ./backup/app.db
  sqlite-copy-doctor check ./backup/app.db --report audit.html --force
  sqlite-copy-doctor check ./backup/app.db --json

Exit codes:
  0  PASS     No structural issues or pending WAL commits found
  1  WARN     WAL commits, row deltas, tail issues, or non-empty -journal
  1  UNKNOWN  WAL mode enabled, but no -wal sidecar present to verify
  2  FAIL     Corrupt/truncated header, checksum error, integrity failure, or CLI error
"""

_WAL_RISK_CODES = {
    "wal_mode_without_wal",
    "wal_contains_commits",
    "wal_row_delta",
    "wal_truncated_tail",
    "wal_uncommitted_tail",
    "wal_header_checksum",
    "wal_page_size_mismatch",
    "wal_frame_checksum",
    "integrity_with_wal",
    "unexpected_wal_sidecar",
}


def _safe_backup_commands(db_path: str) -> list[str]:
    name = Path(db_path).name
    stem = Path(db_path).stem or "database"
    if any(ch in name for ch in ('"', "'", "`", "$", "\\", "\n", "\r")):
        src_name, bak_name = "src.db", "bak.db"
    else:
        src_name, bak_name = name, f"{stem}.backup.db"
    return [
        f'    sqlite3 "{src_name}" ".backup \'{bak_name}\'"',
        (
            '    python -c "import sqlite3; '
            f"s=sqlite3.connect({src_name!r}); d=sqlite3.connect({bak_name!r}); "
            's.backup(d); d.close(); s.close()"'
        ),
    ]


def _build_next_steps(result: dict) -> list[str]:
    verdict = result["verdict"]
    codes = {f["code"] for f in result["findings"]}
    header = result.get("header") or {}
    wal = result.get("wal") or {}
    deltas = (result.get("recovery_drill") or {}).get("wal_row_deltas") or {}
    has_wal_risk = bool(codes & _WAL_RISK_CODES)

    lines = ["", "Next step:"]
    if verdict == "PASS":
        if header.get("wal_mode") and wal.get("empty"):
            lines.append("  Copying .db alone: SAFE for this stopped copy (the -wal file is empty).")
            lines.append("  Note: while the app runs, new writes go into -wal. Stop it or use .backup before copying again.")
        else:
            lines.append("  Copying .db alone: SAFE for this stopped copy (no pending WAL commits found).")
        return lines

    if codes & {"invalid_main", "integrity_main_only"}:
        lines.append("  Copying .db alone: DO NOT USE THIS COPY (header or integrity check failed).")
        lines.append("  The file may be truncated, corrupted in transit, or encrypted (e.g. SQLCipher). Keep your original and restore from another backup.")
        if has_wal_risk:
            lines.append("  To take a fresh safe backup from a healthy source database:")
            lines.extend(_safe_backup_commands(result["database"]))
        return lines

    if codes & {"wal_header_checksum", "wal_page_size_mismatch", "wal_frame_checksum", "integrity_with_wal"}:
        lines.append("  Copying .db alone: DO NOT TRUST THIS PAIR (WAL validation or recovery drill failed).")
        lines.append("  Re-copy both .db and -wal from a stopped source, or create a fresh consistent snapshot:")
    elif "wal_row_delta" in codes or "wal_contains_commits" in codes:
        lines.append("  Copying .db alone: UNSAFE (committed changes live inside -wal).")
        if deltas:
            summary = ", ".join(f"{tbl}: {diff:+d}" for tbl, diff in deltas.items())
            lines.append(f"  Copying only .db would silently lose rows ({summary}).")
        lines.append("  Keep .db and -wal together, or create a single self-contained backup with:")
    elif "wal_mode_without_wal" in codes:
        lines.append("  Copying .db alone: NOT PROVEN SAFE (WAL mode is on, but -wal is missing).")
        lines.append("  Recent commits may sit in an uncopied -wal file. Locate it beside the source DB, or re-backup from the original source DB:")
    elif codes & {"wal_truncated_tail", "wal_uncommitted_tail"}:
        lines.append("  Copying .db alone: UNSAFE (-wal has incomplete or uncommitted tail frames).")
        lines.append("  Keep .db and -wal together until reviewed, or take a fresh backup from the source DB:")
    elif "unexpected_wal_sidecar" in codes:
        lines.append("  Copying .db alone: UNVERIFIED (a non-empty -wal sits next to a non-WAL .db).")
        lines.append("  Verify these files belong together before deleting either one, or make a fresh backup:")
    elif "hot_journal" in codes:
        lines.append("  Copying .db alone: UNSAFE (a non-empty rollback -journal is present).")
        lines.append("  Keep .db and -journal together and close/recover the database cleanly before copying only .db.")
        return lines
    else:
        lines.append("  Copying .db alone: REVIEW REQUIRED before trusting this backup.")
        lines.append("  For a single self-contained backup from a source database, use:")

    lines.extend(_safe_backup_commands(result["database"]))
    return lines


def _format_terminal(result: dict) -> str:
    h = result["header"]
    lines = [
        f"SQLITE COPY DOCTOR   verdict: {result['verdict']}",
        f"  DB   : {result['database']}  ({h.get('size_bytes', 0):,} B, page={h.get('page_size', '?')}, wal_mode={h.get('wal_mode', '?')})",
    ]
    sc = result["sidecars"]
    lines.append(f"  Sidecars: -wal={sc['wal']}  -shm={sc['shm']}  -journal={sc['journal']}")
    wal = result.get("wal")
    if wal and not wal.get("empty"):
        lines.append(
            f"  WAL  : {wal.get('size_bytes', 0):,} B, header_ok={wal.get('header_ok')}, "
            f"valid_frames={wal.get('valid_frames', 0)}, commits={wal.get('commit_frames', 0)}, "
            f"uncommitted_tail={wal.get('uncommitted_tail_frames', 0)}"
        )
    drill = result.get("recovery_drill") or {}
    if "without_wal" in drill:
        lines.append(f"  Drill (main only): integrity={'ok' if drill['without_wal']['ok'] else 'FAIL'}  tables={drill['without_wal']['table_counts']}")
    if "with_wal" in drill:
        lines.append(f"  Drill (with -wal): integrity={'ok' if drill['with_wal']['ok'] else 'FAIL'}  tables={drill['with_wal']['table_counts']}")
    if drill.get("wal_row_deltas"):
        lines.append(f"  ROW DELTA IN WAL ONLY: {drill['wal_row_deltas']}")
    for f in result["findings"]:
        lines.append(f"  [{f['level']}] {f['code']}: {f['detail']}")
    lines.extend(_build_next_steps(result))
    return "\n".join(lines)


def _format_error(exc: Exception) -> str:
    msg = str(exc)
    if isinstance(exc, PermissionError):
        target = exc.filename or msg
        if getattr(exc, "winerror", None) in (32, 33):
            return (
                f"file is locked or in use by another process: {target}\n"
                "Hint: close the app writing to it, or create a safe copy with "
                'sqlite3 "src.db" ".backup \'bak.db\'" first.'
            )
        return (
            f"permission denied: {target}\n"
            "Hint: check read/write permissions, or close any app holding a lock on this file."
        )
    if isinstance(exc, IsADirectoryError):
        return (
            f"expected a file, not a directory: {exc.filename or msg}\n"
            "Hint: pass the path to a specific .db file (for example: app.db)."
        )
    if isinstance(exc, FileNotFoundError):
        return (
            f"file not found: {exc.filename or msg}\n"
            "Hint: verify the path exists and keep any matching -wal file in the same folder."
        )
    if "got a directory" in msg:
        return f"{msg}\nHint: pass the path to a specific .db file inside that folder."
    if "database file not found" in msg:
        return f"{msg}\nHint: verify the .db path exists and keep any matching -wal file beside it."
    return msg


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="sqlite-copy-doctor",
        description="Read-only SQLite copy/backup integrity and WAL boundary auditor.",
        epilog=_MAIN_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    check = sub.add_parser(
        "check",
        help="Inspect a stopped SQLite DB copy and optional -wal sidecar",
        epilog=_CHECK_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    check.add_argument("database", type=Path, help="Path to the stopped .db file copy")
    check.add_argument("--json", action="store_true", help="Print machine-readable JSON to stdout")
    check.add_argument("--report", type=Path, metavar="FILE", help="Write a standalone offline HTML report")
    check.add_argument("--force", action="store_true", help="Replace an existing report")

    demo = sub.add_parser("demo", help="Create a reproducible WAL demo pair (full vs naive .db-only copy)")
    demo.add_argument("directory", type=Path, help="Output folder for demo SQLite files")

    args = parser.parse_args(argv)
    try:
        if args.command == "demo":
            out = create_demo_pair(args.directory)
            print(f"Created demo pair in {args.directory}:")
            print(f"  1. {out['full_db']} (+ .db-wal holding 3 extra committed rows)")
            print(f"  2. {out['naive_db']} (main .db copied alone)")
            print("\nNext step — compare both copies:")
            print(f'  sqlite-copy-doctor check "{out["full_db"]}"')
            print(f'  sqlite-copy-doctor check "{out["naive_db"]}"')
            return 0
        if args.force and not args.report:
            parser.error("--force requires --report")
        result = audit_copy(args.database)
        if args.report:
            write_report(args.report, result, force=args.force)
        if args.json:
            print(json.dumps(result, ensure_ascii=False, indent=2))
        else:
            print(_format_terminal(result))
        return {"PASS": 0, "WARN": 1, "UNKNOWN": 1, "FAIL": 2}[result["verdict"]]
    except (ValueError, OSError) as exc:
        if getattr(args, "json", False):
            print(json.dumps({"error": str(exc)}, ensure_ascii=False))
        else:
            print(f"error: {_format_error(exc)}", file=sys.stderr)
        return 2
