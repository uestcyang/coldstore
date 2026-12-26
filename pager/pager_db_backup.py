#!/usr/bin/env python3
"""Back up pager state without copying its rebuildable search index by default.

Slim dumps contain SQL rows for the three authority tables. Restore into an
existing compatible schema, sync manifests and verify search coverage before
using it. Full backups use SQLite's online backup API to include committed WAL
changes. Treat both forms as private and use trusted restore inputs only.
"""
from __future__ import annotations

import argparse
import gzip
import io
import os
import sqlite3
import sys
import tempfile
import time
from contextlib import closing, contextmanager
from pathlib import Path

DB = Path.home() / ".coldstore/state/workspace_pages.db"
BACKUP_DIR = Path.home() / ".coldstore/cron/pager_backups"
# Authority = rows a human decision or an irreversible delete depends on.
# asset_file_sources is small and carries the manifest mtime/size fingerprints,
# so keeping it lets the rebuild skip unchanged manifests instead of redoing all.
AUTHORITY_TABLES = ("pages", "pager_meta", "asset_file_sources")
SQLITE_SIDECARS = ("-wal", "-shm", "-journal")


def _literal(value) -> str:
    if value is None:
        return "NULL"
    if isinstance(value, (int, float)):
        return repr(value)
    if isinstance(value, bytes):
        return "X'" + value.hex() + "'"
    if "\0" in value:
        return "CAST(X'" + value.encode("utf-8").hex() + "' AS TEXT)"
    return "'" + str(value).replace("'", "''") + "'"


def _check_destination(source: Path, target: Path) -> None:
    # A missing WAL or journal can appear as soon as a writer starts.
    reserved = [source] + [Path(str(source) + suffix) for suffix in SQLITE_SIDECARS]
    if target.is_symlink() or target in reserved:
        raise ValueError("REFUSE_UNSAFE_BACKUP_TARGET")
    if target.exists() and (not target.is_file() or any(
            path.exists() and target.samefile(path) for path in reserved)):
        raise ValueError("REFUSE_UNSAFE_BACKUP_TARGET")
    if any(Path(str(target) + suffix).exists() for suffix in SQLITE_SIDECARS):
        raise ValueError("REFUSE_BACKUP_TARGET_HAS_SQLITE_SIDECARS")


@contextmanager
def _staged_backup(db: Path, out: Path):
    """Keep the published generation intact until every writer has closed."""
    source = db.resolve(strict=True)
    target = out.parent.resolve(strict=True) / out.name
    _check_destination(source, target)
    raw = tempfile.NamedTemporaryFile(dir=target.parent, prefix=".pager-", delete=False)
    staged = Path(raw.name)
    try:
        with raw:
            with closing(sqlite3.connect(source.as_uri() + "?mode=ro", uri=True)) as conn:
                conn.execute("BEGIN")
                yield conn, raw
            raw.flush()
            os.fsync(raw.fileno())
        _check_destination(source, target)
        os.replace(staged, target)
    except BaseException:
        staged.unlink(missing_ok=True)
        raise


def dump_slim(db: Path, out: Path) -> dict:
    """Stream all authority rows from one read transaction to a private gzip."""
    counts, started = {}, time.monotonic()
    with _staged_backup(db, out) as (conn, raw):
        # Suppress the staging filename in the gzip header. Filenames must
        # never be interpolated into executable SQL, even inside comments.
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw) as compressed:
            with io.TextIOWrapper(compressed, encoding="utf-8") as fh:
                fh.write(f"-- pager slim backup generated {time.time():.0f}\nBEGIN;\n")
                for table in AUTHORITY_TABLES:
                    rows = conn.execute(f"SELECT * FROM {table}")
                    fh.write(f"DELETE FROM {table};\n")
                    n = 0
                    for row in rows:
                        values = ",".join(_literal(v) for v in row)
                        fh.write(f"INSERT INTO {table} VALUES({values});\n")
                        n += 1
                    counts[table] = n
                fh.write("COMMIT;\n")
        size = raw.tell()
    return {"tables": counts, "bytes": size,
            "seconds": round(time.monotonic() - started, 2)}


def dump_full(db: Path, out: Path) -> int:
    """Include the index and committed changes still in the source WAL."""
    with _staged_backup(db, out) as (conn, raw):
        with closing(sqlite3.connect(raw.name)) as dest:
            conn.backup(dest)
        size = os.fstat(raw.fileno()).st_size
    return size


def restore_slim(db: Path, script: Path) -> dict:
    """Load a slim dump into an existing database file.

    The target must already exist: the dump carries rows, not schema, because a
    schema snapshot would silently reintroduce whatever migrations the live file
    has since applied.
    """
    if not db.is_file():
        raise SystemExit(f"REFUSE_RESTORE_TARGET_MISSING {db}")
    opener = gzip.open if script.suffix == ".gz" else open
    with opener(script, "rt", encoding="utf-8") as fh:
        sql = fh.read()
    conn = sqlite3.connect(db, timeout=600)
    conn.executescript(sql)
    conn.commit()
    counts = {t: conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
              for t in AUTHORITY_TABLES}
    conn.close()
    return counts


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", type=Path, default=DB)
    ap.add_argument("--label", default="manual")
    ap.add_argument("--full", action="store_true",
                    help="copy the whole file including the rebuildable index")
    ap.add_argument("--restore", type=Path, help="load a slim dump into --db")
    args = ap.parse_args()

    if args.restore:
        counts = restore_slim(args.db, args.restore)
        print("RESTORED " + " ".join(f"{k}={v}" for k, v in counts.items()))
        print("NEXT rebuild the search index:  ws page sync")
        return 0

    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    if args.full:
        out = BACKUP_DIR / f"workspace_pages.db.bak-{args.label}-{stamp}"
        size = dump_full(args.db, out)
        print(f"FULL {out} bytes={size}")
        return 0
    out = BACKUP_DIR / f"pages-slim-{args.label}-{stamp}.sql.gz"
    info = dump_slim(args.db, out)
    saved = args.db.stat().st_size - info["bytes"]
    print(f"SLIM {out} bytes={info['bytes']} seconds={info['seconds']} "
          + " ".join(f"{k}={v}" for k, v in info["tables"].items())
          + f" saved_vs_full={saved}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
