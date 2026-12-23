"""Standalone HTML audit report. Render only structural metadata and counts."""

from __future__ import annotations

from html import escape
from pathlib import Path
from tempfile import NamedTemporaryFile

from . import __version__

_CSP = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"
_STATES = {
    "data": "Committed data",
    "commit": "Valid commit",
    "uncommitted_tail": "Uncommitted tail",
    "stale_salt": "Stale salt",
    "bad_checksum": "Bad checksum",
}
# SQLite diagnostics can include data. Never embed raw finding details or integrity output.
_MESSAGES = {
    "invalid_main": "The database header is invalid or the main file is truncated.",
    "hot_journal": "A non-empty rollback journal may indicate an interrupted transaction.",
    "wal_mode_without_wal": "WAL mode is enabled. A missing WAL leaves recent commits unverified.",
    "wal_header_checksum": "The WAL header failed validation. Frame inspection was skipped.",
    "wal_page_size_mismatch": "The database and WAL use different page sizes.",
    "wal_frame_checksum": "A WAL frame failed its rolling checksum. Inspection stopped there.",
    "wal_truncated_tail": "The WAL ends in a partial frame.",
    "wal_uncommitted_tail": "Trailing frames have no commit marker.",
    "wal_contains_commits": "The WAL contains commits. Copying the database alone may lose changes.",
    "wal_row_delta": "Table counts differ between the two copies.",
    "unexpected_wal_sidecar": "A non-empty -wal file exists alongside a non-WAL database header.",
    "integrity_with_wal": "The integrity check with the WAL failed.",
    "integrity_main_only": "The main database failed its integrity check.",
}


def _text(value) -> str:
    if value is None:
        return "—"
    if isinstance(value, bool):
        return "Yes" if value else "No"
    return escape(str(value), quote=True)


def _headers(db: dict, wal: dict) -> str:
    fields = [
        ("Header valid", db.get("ok"), wal.get("header_ok")),
        ("File size (B)", db.get("size_bytes"), wal.get("size_bytes")),
        ("Page size (B)", db.get("page_size"), wal.get("page_size")),
        ("WAL mode", db.get("wal_mode"), None),
        ("Database pages", db.get("header_pages"), None),
        ("Magic", None, wal.get("magic")),
        ("Checksum order", None, wal.get("checksum_endian")),
        ("Checkpoint sequence", None, wal.get("checkpoint_seq")),
        ("Salt 1", None, wal.get("salt1")),
        ("Salt 2", None, wal.get("salt2")),
    ]
    rows = "".join(
        f"<tr><th scope=row>{label}</th><td>{_text(a)}</td><td>{_text(b)}</td></tr>"
        for label, a, b in fields
    )
    return f"""<table><thead><tr><th>Field</th><th>Database</th><th>WAL</th></tr></thead>
<tbody>{rows}</tbody></table>"""


def _frames(wal: dict) -> str:
    if not wal:
        return "<p>No WAL inspected.</p>"
    if wal.get("empty"):
        return "<p>The WAL file is empty.</p>"
    if not wal.get("header_ok"):
        return "<p>Invalid WAL header. Frames were not inspected.</p>"
    tiles = []
    notes = []
    previous = 0
    for frame in wal["frame_summaries"]:
        index = frame["index"]
        if index != previous + 1:
            tiles.append(f'<span class="gap">{wal["omitted_frames"]:,} omitted</span>')
        previous = index
        status = frame["status"]
        label = f'Frame {index} · {_STATES[status]} · Page {frame["page_number"]}'
        if status == "commit":
            label += f' · {frame["db_size_after_commit"]} pages after commit'
        elif status in ("stale_salt", "bad_checksum"):
            notes.append(f'Inspection stopped at frame {index} · {_STATES[status]}')
        tiles.append(
            f'<span class="{_text(status)}" role="img" aria-label="{_text(label)}" '
            f'title="{_text(label)}">{_text(index)}</span>'
        )
    if wal["uninspected_frames"]:
        notes.append(f'{wal["uninspected_frames"]:,} complete frames after the stop were not inspected.')
    if wal["tail_bytes"]:
        notes.append(f'Truncated tail · {wal["tail_bytes"]:,} bytes of a partial frame.')
    strip = f'<div class="strip">{"".join(tiles)}</div>' if tiles else "<p>No complete frames.</p>"
    legend = "".join(
        f'<span><i class="{key}"></i>{label}</span>' for key, label in _STATES.items()
    )
    return f"""<div class="metrics">
<span>Valid frames <b>{wal["valid_frames"]:,}</b></span>
<span>Commits <b>{wal["commit_frames"]:,}</b></span>
<span>Uncommitted <b>{wal["uncommitted_tail_frames"]:,}</b></span>
<span>Last commit <b>{_text(wal["last_commit_frame"] or None)}</b></span></div>
{strip}<div class="legend">{legend}</div>""" + "".join(f"<p>{_text(n)}</p>" for n in notes)


def _counts(drill: dict) -> str:
    runs = [drill.get(key) for key in ("without_wal", "with_wal")]
    states = ["Not run" if not run else "OK" if run["ok"] else "Failed" for run in runs]
    before, after = [run["table_counts"] if run and run["ok"] else None for run in runs]
    rows = []
    for name in sorted(set(before or {}) | set(after or {})):
        a, b = (before or {}).get(name), (after or {}).get(name)
        delta = "—"
        if before is not None and after is not None:
            change = (b or 0) - (a or 0)
            delta = f"{change:+d}" if change else "0"
        rows.append(
            f'<tr><th scope=row>{_text(name)}</th><td>{_text(a)}</td>'
            f'<td>{_text(b)}</td><td><strong>{delta}</strong></td></tr>'
        )
    return f"""<div class="scroll"><table><thead>
<tr><th>Table</th><th>without_wal</th><th>with_wal</th><th>Δ rows</th></tr></thead>
<tbody>{"".join(rows) or '<tr><td colspan="4">No table counts available</td></tr>'}</tbody>
<tfoot><tr><th>Integrity</th><td>{states[0]}</td><td>{states[1]}</td><td></td></tr></tfoot>
</table></div>"""


def render_report(result: dict) -> str:
    wal = result["wal"] or {}
    verdict = _text(result["verdict"])
    sidecars = []
    for name in ("wal", "shm", "journal"):
        present = result["sidecars"][name]
        state = "Present" if present else "Absent"
        if name == "wal" and wal.get("empty"):
            state = "Empty"
        sidecars.append(f'<span><b>-{name}</b> {state}</span>')
    findings = "".join(
        f'<li>{_MESSAGES.get(f["code"], "Review the audit result.")}</li>'
        for f in result["findings"]
    )
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{_CSP}">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SQLite Copy Doctor · {verdict}</title><style>{_CSS}</style></head>
<body><main>
<header><div class="brand"><i></i> SQLite Copy Doctor <small>v{__version__}</small></div>
<div class="headline"><h1>{_text(Path(result["database"]).name)}</h1>
<span class="badge {verdict}">{verdict}</span></div>
<div class="sidecars">Sidecars {"".join(sidecars)}</div></header>
<section><h2>WAL frame strip</h2>{_frames(wal)}</section>
<div class="columns"><div>
<section><h2>Recovery drill</h2>{_counts(result["recovery_drill"] or {})}</section>
<section><h2>Findings</h2><ul>{findings or "<li>No issues detected in this copy.</li>"}</ul></section>
</div><section><h2>File headers</h2>{_headers(result["header"], wal)}</section></div>
<footer>Offline audit · Table names and counts only · No row values</footer>
</main></body></html>
"""


def write_report(path: Path, result: dict, *, force: bool = False) -> None:
    """Protect the input set even when replacing a report through an alias."""
    db = result["database"]
    target = path.resolve()
    for suffix in ("", "-wal", "-shm", "-journal"):
        source = Path(db + suffix)
        if target == source.resolve() or (source.exists() and target.exists() and target.samefile(source)):
            raise ValueError("report cannot replace the database or a sidecar")
    html = render_report(result).encode("utf-8", errors="replace")
    path.parent.mkdir(parents=True, exist_ok=True)
    if not force:
        try:
            with path.open("xb") as report:
                report.write(html)
        except FileExistsError:
            raise ValueError(f"report already exists: {path} (use --force to replace)") from None
        return
    # Replace the directory entry atomically without truncating a linked file.
    tmp = NamedTemporaryFile(dir=path.parent, delete=False)
    staging = Path(tmp.name)
    try:
        with tmp:
            tmp.write(html)
        staging.replace(path)
    finally:
        staging.unlink(missing_ok=True)


_CSS = """
*{box-sizing:border-box}
body{background:#f1f5f8;color:#192d40;margin:0;font:15px/1.45 system-ui,sans-serif}
main{max-width:1100px;margin:auto;padding:28px 20px}
header,section{border-radius:15px;padding:22px 26px;margin-bottom:16px}
header{background:#11273b;color:white;border-top:4px solid #36c3b2}
.brand,.headline,.sidecars,.metrics,.legend,.legend span{display:flex;align-items:center;flex-wrap:wrap;gap:8px}
.brand{font-weight:650;letter-spacing:.3px;color:#bff6ed}
.brand i{width:17px;height:18px;border-block:4px solid #5bdbc9;background:linear-gradient(#5bdbc9,#5bdbc9) center/100% 4px no-repeat}
small{color:#bdcede;font-weight:400;margin-left:auto}
.headline{justify-content:space-between;margin:12px 0 18px}
h1{font-size:clamp(22px,4vw,34px);line-height:1.2;letter-spacing:-.7px;overflow-wrap:anywhere;margin:0}
.badge{border-radius:6px;font-weight:800;letter-spacing:1px;padding:6px 15px;color:#182c3c;background:#cbe1fe}
.WARN{background:#ffd37b}.FAIL{background:#ffacaa}.PASS{background:#83eed0}
.sidecars{font-size:14px;color:#bdcede;gap:10px 24px;border-top:1px solid #395065;padding-top:14px}
.sidecars b{color:white;margin-right:4px}
section{background:white;border:1px solid #d8e2e9;break-inside:avoid;min-width:0}
h2{margin:0 0 12px;font-size:18px}
.columns{display:grid;grid-template-columns:1.22fr 1fr;gap:16px}
.columns>div{min-width:0}
.metrics,.legend{color:#485e74;gap:6px 22px;font-size:14px}
.metrics b{color:#142f45;font-size:16px}
.strip{display:flex;flex-wrap:wrap;gap:4px;padding:8px;background:#eef3f7;border-radius:8px;margin:12px 0}
.strip span{flex:1 0 24px;text-align:center;color:white;font:bold 13px/30px monospace;padding:0 4px;border-radius:4px}
.strip .gap{color:#485e74;white-space:nowrap}
.legend i{width:11px;height:11px;border-radius:3px}
.data{background:#3666a1}.commit{background:#097565}.uncommitted_tail{background:#a45203}
.stale_salt{background:#77539e}.bad_checksum{background:#bd3044}
.scroll{overflow-x:auto}
table{width:100%;border-collapse:collapse;font-size:14px;font-variant-numeric:tabular-nums}
th,td{text-align:right;border-bottom:1px solid #e4ebf1;padding:7px 6px;overflow-wrap:anywhere}
th{text-align:left;font-weight:500}
thead th,tfoot td,tfoot th{font-size:13px;font-weight:600;color:#50677b;background:#f3f7fa;white-space:nowrap}
thead th:not(:first-child){text-align:right}
strong{color:#087364}
ul{padding-left:18px;margin:0}
li+li{margin-top:9px}
li::marker{color:#087b70}
footer{font-size:13px;text-align:center;color:#50677b}
@media(max-width:850px){.columns{display:block}main{padding:12px}header,section{padding:16px}th,td{padding:7px 4px}}
@media print{body{background:white}*{-webkit-print-color-adjust:exact;print-color-adjust:exact}main{padding:0}}
"""
