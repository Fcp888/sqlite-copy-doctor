"""Copy-safety audit orchestration, isolated temp-copy drill, and demo pair builder."""

from __future__ import annotations

from pathlib import Path
import shutil
import sqlite3
import tempfile

from .wal import parse_main_header, parse_wal, wal_checksum

__all__ = [
    "audit_copy",
    "create_demo_pair",
    "parse_main_header",
    "parse_wal",
    "wal_checksum",
]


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


def _evaluate_findings(header: dict, wal_info: dict | None, journal_path: Path) -> list[dict]:
    """Build structural findings from parsed header, sidecar journal, and WAL scan."""
    findings: list[dict] = []
    if journal_path.is_file() and journal_path.stat().st_size > 0:
        findings.append({
            "level": "WARN",
            "code": "hot_journal",
            "detail": "Non-empty rollback -journal file present; database may not have been cleanly closed.",
        })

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
    return findings


def audit_copy(db_path: Path) -> dict:
    db_path = Path(db_path).resolve()
    if db_path.is_dir():
        raise ValueError(f"expected a SQLite database file, got a directory: {db_path}")
    if not db_path.exists():
        raise ValueError(f"database file not found: {db_path}")
    if not db_path.is_file():
        raise ValueError(f"path is not a regular file: {db_path}")

    wal_path = Path(str(db_path) + "-wal")
    shm_path = Path(str(db_path) + "-shm")
    journal_path = Path(str(db_path) + "-journal")
    sidecars = {"wal": wal_path.exists(), "shm": shm_path.exists(), "journal": journal_path.exists()}

    header = parse_main_header(db_path)
    if not header["ok"]:
        return {
            "database": str(db_path),
            "verdict": "FAIL",
            "header": header,
            "sidecars": sidecars,
            "wal": None,
            "recovery_drill": None,
            "findings": [{
                "level": "FAIL",
                "code": "invalid_main",
                "detail": header.get("error") or "main DB file appears truncated",
            }],
        }

    wal_info = parse_wal(wal_path, header["page_size"]) if wal_path.is_file() else None
    findings = _evaluate_findings(header, wal_info, journal_path)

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
        "sidecars": sidecars,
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
    targets = (full_db, full_wal, Path(str(full_db) + "-shm"), naive_db)
    existing = [p for p in targets if p.exists()]
    if existing:
        names = ", ".join(p.name for p in existing)
        raise FileExistsError(
            f"Refusing to overwrite existing file(s) in {target_dir}: {names}. "
            "Choose an empty directory or remove those files before running demo."
        )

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
