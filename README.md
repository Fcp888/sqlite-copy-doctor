# sqlite-copy-doctor

[![CI](https://github.com/Fcp888/sqlite-copy-doctor/actions/workflows/ci.yml/badge.svg)](https://github.com/Fcp888/sqlite-copy-doctor/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](pyproject.toml)

**Catch silent row loss when someone copies an SQLite `.db` without its `-wal` sidecar.** Verifies SQLite headers, WAL magic/salts/rolling checksums, and commit boundaries — then runs an isolated temp-copy `integrity_check` and table row-count diff (never touches your original files, never prints row data). Zero runtime dependencies.

**查出「只拷了 `.db`、漏了 `-wal`」导致的 SQLite 静默丢数据。** 纯标准库校验主库头、WAL 魔数/salt/累计校验和与提交边界，并在临时副本里演练 `integrity_check` 与表行数差（绝不改原库、绝不输出行内容）。

[English](#english) · [中文说明](#中文说明) · [MIT](LICENSE)

## English

### Quick start

```sh
python -m pip install .
sqlite-copy-doctor demo ./demo-sqlite
sqlite-copy-doctor check ./demo-sqlite/full_with_wal.db
sqlite-copy-doctor check ./demo-sqlite/naive_db_only.db
sqlite-copy-doctor check ./backup.db --json
```

Verdicts & exit codes:
- **`PASS` (`0`)**: Header/WAL valid, `integrity_check` OK, no pending WAL commits.
- **`WARN` (`1`)**: WAL holds committed rows not checkpointed into `.db`, truncated/uncommitted tail, or hot rollback journal present.
- **`UNKNOWN` (`1`)**: Header enables WAL mode, but no `-wal` sidecar exists — cannot prove whether recent commits were left behind in an uncopied `-wal` file.
- **`FAIL` (`2`)**: Invalid/truncated main header, WAL checksum mismatch, page-size mismatch, or failed `integrity_check`.

### Limits

- Inspect **stopped copies** only. Never claim a WAL-mode `.db` copied without `-wal` is "safe".
- For live databases, always use `sqlite3 source.db ".backup dest.db"` or `VACUUM INTO 'dest.db'`.
- Table row counts are reported without ever printing row values.

## 中文说明

```powershell
python -m pip install .
sqlite-copy-doctor demo .\demo-sqlite
sqlite-copy-doctor check .\demo-sqlite\full_with_wal.db
sqlite-copy-doctor check .\demo-sqlite\naive_db_only.db
```

- 实测示例会生成一个包含 `5` 行主库数据 + `3` 行仅在 `-wal` 中已提交数据的演示库，以及一份只拷主库的 `naive_db_only.db`——两份都能通过普通 `integrity_check`，但本工具会立刻指出 `orders: +3` 差异，并对缺少 `-wal` 的主库给出诚实的 `UNKNOWN`。
- **只读与隐私**：仅在临时目录复制后演练检查，绝不写入源数据库，也绝不输出任何数据行内容。

## Development / 测试

```sh
python -m unittest discover -s tests -v
```

[MIT](LICENSE) © Fcp888
