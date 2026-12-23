# sqlite-copy-doctor 0.2.0

[![CI](https://github.com/Fcp888/sqlite-copy-doctor/actions/workflows/ci.yml/badge.svg)](https://github.com/Fcp888/sqlite-copy-doctor/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](pyproject.toml)

**Catch silent row loss when someone copies an SQLite `.db` without its `-wal` sidecar.** Verifies SQLite headers, WAL magic/salts/rolling checksums, and commit boundaries — then runs an isolated temp-copy `integrity_check` and table row-count diff (never touches your original files, never prints row data). Zero runtime dependencies.

**查出「只拷了 `.db`、漏了 `-wal`」导致的 SQLite 静默丢数据。** 纯标准库校验主库头、WAL 魔数/salt/累计校验和与提交边界，并在临时副本里演练 `integrity_check` 与表行数差（绝不改原库、绝不输出行内容）。

[English](#english) · [中文说明](#中文说明) · [MIT](LICENSE)

![sqlite-copy-doctor offline HTML audit report](docs/report.png)

## English

### Quick start

```sh
python -m pip install .
sqlite-copy-doctor demo ./demo-sqlite
sqlite-copy-doctor check ./demo-sqlite/full_with_wal.db --report audit.html
sqlite-copy-doctor check ./demo-sqlite/naive_db_only.db
sqlite-copy-doctor check ./backup.db --json
```

Open `audit.html` directly in a browser. Both demo copies pass SQLite's integrity check. Including the WAL changes the `orders` count from **5 to 8 (+3)**. The full copy returns `WARN` (exit 1). The main-only copy returns `UNKNOWN` because its missing WAL cannot be inspected.

### Offline HTML report

```sh
sqlite-copy-doctor check ./backup.db --report audit.html --force --json
```

- `--report FILE` writes a standalone UTF-8 report alongside normal terminal or JSON output. The audit exit code stays the same. Existing files are refused (exit 2) unless you pass `--force`. The input database and its sidecars are protected even with `--force`.
- The report shows the verdict, file headers, sidecars, a numbered WAL strip and per-table counts. Hover over a frame to see its page and commit details. Data frames covered by a later commit are distinct from the uncommitted tail. Inspection stops at the first stale salt or bad checksum. A partial frame is reported separately.
- The parser streams the WAL. JSON `wal.frame_summaries` and the strip retain up to 64 inspected frames (first 32 and last 32). `omitted_frames` counts inspected frames hidden in the middle. `uninspected_frames` counts complete frames after a stop.
- No scripts, external assets, row values or raw SQLite errors are embedded. The database filename, table names, counts and header metadata are visible. Review them before sharing. A dash means unavailable or absent. If both checks succeed, a missing table counts as zero for the delta.

### Verdicts and exit codes

- **`PASS` (`0`)**: Header/WAL valid, `integrity_check` OK, no pending WAL commits.
- **`WARN` (`1`)**: WAL commits, count differences, a truncated or uncommitted tail, or a non-empty rollback journal.
- **`UNKNOWN` (`1`)**: Header enables WAL mode, but no `-wal` sidecar exists — cannot prove whether recent commits were left behind in an uncopied `-wal` file.
- **`FAIL` (`2`)**: Invalid/truncated main header, WAL checksum mismatch, page-size mismatch, or failed `integrity_check`.

### Limits

- Inspect **stopped copies** only. Never claim a WAL-mode `.db` copied without `-wal` is "safe".
- For live databases, always use `sqlite3 source.db ".backup dest.db"` or `VACUUM INTO 'dest.db'`.
- Equal counts cannot rule out updates or offsetting inserts and deletes. A non-empty journal alone does not prove recovery is necessary.

## 中文说明

```powershell
python -m pip install .
sqlite-copy-doctor demo .\demo-sqlite
sqlite-copy-doctor check .\demo-sqlite\full_with_wal.db --report audit.html
sqlite-copy-doctor check .\demo-sqlite\naive_db_only.db
sqlite-copy-doctor check .\backup.db --report audit.html --force --json
```

直接用浏览器打开 `audit.html`。两份示例库都能通过 `integrity_check`。带上 WAL 后，`orders` 从 **5 行增加到 8 行（+3）**，结果为 `WARN`。只拷主库的副本缺少 WAL，无法判断遗漏了哪些提交，结果为 `UNKNOWN`。

### 离线 HTML 报告

- `--report 文件名` 生成独立的 UTF-8 报告，保留终端输出和审计退出码，可与 `--json` 同用。目标已存在时拒绝覆盖并返回 2。加 `--force` 可替换报告，仍会保护源库及其伴随文件。
- 报告展示审计结论、主库与 WAL 文件头、伴随文件状态、WAL 帧条和各表行数差。悬停查看页号和提交信息。帧条区分已提交的数据帧、提交标记和未提交尾帧。遇到首个 salt 不匹配或校验和错误即停止，末尾残缺帧单独标注。
- 流式扫描 WAL。JSON 的 `wal.frame_summaries` 和帧条最多保留已检查的前后各 32 帧。`omitted_frames` 表示已检查但省略展示的帧数，`uninspected_frames` 表示停止后未检查的完整帧数。
- 报告无脚本、无外部资源，不含行内容或 SQLite 原始报错。分享前请检查文件名、表名、行数和文件头信息。横线表示缺表或结果不可用。两次检查均成功时，缺表按零行计算差值。

### 退出码与使用限制

- `PASS`（0）表示未发现问题。`WARN`（1）提示 WAL 含提交、行数变化、尾帧异常或回滚日志非空。`UNKNOWN`（1）表示 WAL 模式下缺少 WAL 文件。`FAIL`（2）表示文件头、校验和、页大小或完整性检查异常。
- 只检查已停止写入的副本。所有恢复演练均在临时副本中进行。在线备份请用 `sqlite3 source.db ".backup dest.db"` 或 `VACUUM INTO 'dest.db'`。行数相同无法排除更新或等量增删，回滚日志非空也不能单独证明需要恢复。

## Development / 测试

```sh
python -m pip install -e .
python -m unittest discover -s tests -v
python -m unittest -v
```

[MIT](LICENSE) © Fcp888
