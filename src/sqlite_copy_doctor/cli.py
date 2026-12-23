"""CLI entrypoint for sqlite-copy-doctor."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from . import __version__
from .inspector import audit_copy, create_demo_pair
from .report import write_report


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
    if result["verdict"] == "PASS":
        lines.append("  No structural issues or pending WAL commits found in this copy.")
    else:
        lines.append("  Tip: for live SQLite databases, use `sqlite3 source.db \".backup dest.db\"` or VACUUM INTO.")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="sqlite-copy-doctor",
        description="Read-only SQLite copy/backup integrity and WAL boundary auditor.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    check = sub.add_parser("check", help="Inspect a stopped SQLite DB copy and optional -wal sidecar")
    check.add_argument("database", type=Path)
    check.add_argument("--json", action="store_true")
    check.add_argument("--report", type=Path, metavar="FILE", help="Write a standalone offline HTML report")
    check.add_argument("--force", action="store_true", help="Replace an existing report")

    demo = sub.add_parser("demo", help="Create a reproducible WAL demo pair (full vs naive .db-only copy)")
    demo.add_argument("directory", type=Path)

    args = parser.parse_args(argv)
    try:
        if args.command == "demo":
            out = create_demo_pair(args.directory)
            print(f"Created demo pair in {args.directory}:")
            print(f"  1. {out['full_db']} (+ .db-wal holding 3 extra committed rows)")
            print(f"  2. {out['naive_db']} (main .db copied alone)")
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
            print(f"error: {exc}", file=sys.stderr)
        return 2
