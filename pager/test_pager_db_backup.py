#!/usr/bin/env python3
"""Round-trip tests for the slim page-table backup."""
from __future__ import annotations

import gzip
import os
import sqlite3
from contextlib import closing
from unittest import mock
import tempfile
import unittest
from pathlib import Path

import pager_db_backup as b


SCHEMA = """
CREATE TABLE pages(workspace_key TEXT PRIMARY KEY, host TEXT, path TEXT,
                   state TEXT, pinned INTEGER, local_present INTEGER, note TEXT);
CREATE TABLE pager_meta(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE asset_file_sources(source_path TEXT PRIMARY KEY, mtime_ns INTEGER,
                                size_bytes INTEGER);
CREATE TABLE asset_files(source_path TEXT, relative_path TEXT);
"""


class SlimBackupTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.db = self.root / "pages.db"
        conn = sqlite3.connect(self.db)
        conn.executescript(SCHEMA)
        conn.execute("INSERT INTO pages VALUES(?,?,?,?,?,?,?)",
                     ("hostb|/home/user/x", "hostb", "/home/user/x",
                      "WARM", 0, 1, "it's \"quoted\""))
        conn.execute("INSERT INTO pages VALUES(?,?,?,?,?,?,?)",
                     ("mac|/Users/user/y", "mac", "/Users/user/y",
                      "COLD", 1, 0, None))
        conn.execute("INSERT INTO pager_meta VALUES('schema','7')")
        conn.execute("INSERT INTO asset_file_sources VALUES('/m/a.jsonl.gz',123,456)")
        # index rows deliberately excluded from the slim dump
        conn.executemany("INSERT INTO asset_files VALUES(?,?)",
                         [("/m/a.jsonl.gz", f"f{i}") for i in range(500)])
        conn.commit(); conn.close()

    def tearDown(self):
        self.tmp.cleanup()

    def _rows(self, table):
        conn = sqlite3.connect(self.db)
        out = list(conn.execute(f"SELECT * FROM {table} ORDER BY 1"))
        conn.close()
        return out

    def test_roundtrip_restores_authority_rows_exactly(self):
        before = self._rows("pages")
        out = self.root / "dump.sql.gz"
        b.dump_slim(self.db, out)
        conn = sqlite3.connect(self.db)
        conn.execute("DELETE FROM pages"); conn.commit(); conn.close()
        self.assertEqual(self._rows("pages"), [])
        b.restore_slim(self.db, out)
        self.assertEqual(self._rows("pages"), before)

    def test_quotes_and_nulls_survive(self):
        out = self.root / "dump.sql.gz"
        b.dump_slim(self.db, out)
        b.restore_slim(self.db, out)
        rows = {r[0]: r for r in self._rows("pages")}
        self.assertEqual(rows["hostb|/home/user/x"][6], "it's \"quoted\"")
        self.assertIsNone(rows["mac|/Users/user/y"][6])

    def test_index_table_is_not_dumped(self):
        out = self.root / "dump.sql.gz"
        info = b.dump_slim(self.db, out)
        self.assertNotIn("asset_files", info["tables"])
        with gzip.open(out, "rt", encoding="utf-8") as fh:
            text = fh.read()
        self.assertNotIn("INSERT INTO asset_files ", text)
        self.assertIn("INSERT INTO pages", text)

    def test_restore_is_idempotent(self):
        out = self.root / "dump.sql.gz"
        b.dump_slim(self.db, out)
        b.restore_slim(self.db, out)
        first = self._rows("pages")
        b.restore_slim(self.db, out)
        self.assertEqual(self._rows("pages"), first, "二次恢复不得产生重复行")

    def test_restore_refuses_missing_target(self):
        out = self.root / "dump.sql.gz"
        b.dump_slim(self.db, out)
        with self.assertRaises(SystemExit):
            b.restore_slim(self.root / "absent.db", out)

    def test_slim_dump_is_far_smaller_than_the_file(self):
        out = self.root / "dump.sql.gz"
        info = b.dump_slim(self.db, out)
        self.assertLess(info["bytes"], self.db.stat().st_size,
                        "slim dump 必须显著小于整库")

    def test_wal_commit_mid_dump_does_not_mix_generations(self):
        out = self.root / "dump.sql.gz"
        expected = {table: self._rows(table) for table in b.AUTHORITY_TABLES}
        with closing(sqlite3.connect(self.db, timeout=1)) as writer:
            self.assertEqual(writer.execute("PRAGMA journal_mode=WAL").fetchone()[0], "wal")
            literal = b._literal
            committed = False

            def commit_while_streaming(value):
                nonlocal committed
                if not committed:
                    with writer:
                        writer.execute("UPDATE pages SET note='later'")
                        writer.execute("UPDATE pager_meta SET value='later'")
                        writer.execute("UPDATE asset_file_sources SET size_bytes=999")
                    committed = True
                return literal(value)

            with mock.patch.object(b, "_literal", side_effect=commit_while_streaming):
                b.dump_slim(self.db, out)
            self.assertTrue(committed)
            self.assertEqual(self._rows("pager_meta"), [("schema", "later")])
        b.restore_slim(self.db, out)
        for table, rows in expected.items():
            self.assertEqual(self._rows(table), rows)

    def test_full_includes_committed_wal_and_index(self):
        out = self.root / "whole.db"
        with closing(sqlite3.connect(self.db)) as writer:
            writer.execute("PRAGMA journal_mode=WAL")
            writer.execute("PRAGMA wal_autocheckpoint=0")
            writer.execute("UPDATE pager_meta SET value='committed'")
            writer.commit()
            self.assertGreater(Path(str(self.db) + "-wal").stat().st_size, 0)
            self.assertEqual(b.dump_full(self.db, out), out.stat().st_size)
            self.assertEqual(out.stat().st_mode & 0o777, 0o600)
            with closing(sqlite3.connect(out)) as copied:
                self.assertEqual(copied.execute("PRAGMA integrity_check").fetchone(), ("ok",))
                self.assertEqual(copied.execute("SELECT value FROM pager_meta").fetchone(),
                                 ("committed",))
                self.assertEqual(copied.execute("SELECT count(*) FROM asset_files").fetchone(),
                                 (500,))

    def test_old_generation_visible_until_complete_private_gzip_is_synced(self):
        out = self.root / "dump.sql.gz"
        out.write_bytes(b"previous")
        replace = os.replace
        fsync = os.fsync
        events = []

        def synced(fd):
            fsync(fd)
            events.append("synced")

        def publish(temp, target):
            self.assertEqual(events, ["synced"])
            self.assertEqual(Path(temp).parent, out.parent.resolve())
            self.assertEqual(Path(temp).stat().st_mode & 0o777, 0o600)
            self.assertEqual(out.read_bytes(), b"previous")
            self.assertTrue(gzip.decompress(Path(temp).read_bytes()).endswith(b"COMMIT;\n"))
            replace(temp, target)
            events.append("published")

        with mock.patch.object(b.os, "replace", side_effect=publish), \
                mock.patch.object(b.os, "fsync", side_effect=synced):
            info = b.dump_slim(self.db, out)
        self.assertEqual(events, ["synced", "published"])
        self.assertEqual(info["bytes"], out.stat().st_size)
        self.assertEqual(out.stat().st_mode & 0o777, 0o600)
        self.assertEqual(info["tables"], {"pages": 2, "pager_meta": 1, "asset_file_sources": 1})

    def test_stage_failure_keeps_previous_dump_and_removes_partial_files(self):
        for dump, obj, attr in (
                (b.dump_slim, b, "_literal"),
                (b.dump_slim, b.os, "fsync"),
                (b.dump_slim, b.os, "replace"),
                (b.dump_full, b.os, "fsync"),
                (b.dump_full, b.os, "replace")):
            with self.subTest(dump=dump.__name__, failure=attr):
                out = self.root / "previous"
                out.write_bytes(b"last good generation")
                before = set(self.root.iterdir())
                with mock.patch.object(obj, attr, side_effect=OSError("injected failure")):
                    with self.assertRaisesRegex(OSError, "injected failure"):
                        dump(self.db, out)
                self.assertEqual(out.read_bytes(), b"last good generation")
                self.assertEqual(set(self.root.iterdir()), before)

    def test_missing_table_does_not_publish_incomplete_authority(self):
        with closing(sqlite3.connect(self.db)) as conn:
            conn.execute("DROP TABLE asset_file_sources")
        out = self.root / "dump.sql.gz"
        out.write_bytes(b"previous")
        with self.assertRaises(sqlite3.OperationalError):
            b.dump_slim(self.db, out)
        self.assertEqual(out.read_bytes(), b"previous")
        self.assertEqual(list(self.root.glob(".pager-*")), [])

    def test_source_aliases_and_sidecars_refused(self):
        hardlink = self.root / "hardlink"
        symlink = self.root / "symlink"
        os.link(self.db, hardlink)
        symlink.symlink_to(self.db)
        original = self.db.read_bytes()
        for dump in (b.dump_slim, b.dump_full):
            for target in (self.db, hardlink, symlink, Path(str(self.db) + "-wal"),
                           Path(str(self.db) + "-shm"), Path(str(self.db) + "-journal")):
                with self.subTest(target=target.name, dump=dump.__name__):
                    with self.assertRaisesRegex(ValueError, "REFUSE_UNSAFE_BACKUP_TARGET"):
                        dump(self.db, target)
        self.assertEqual(self.db.read_bytes(), original)
        self.assertTrue(symlink.is_symlink())
        self.assertTrue(hardlink.samefile(self.db))

    def test_uri_characters_do_not_redirect_source_or_inject_sql(self):
        source = self.root / "file?#%\nDROP TABLE pages; --"
        self.db.rename(source)
        with closing(sqlite3.connect(source)) as conn:
            conn.execute("UPDATE pager_meta SET value=?", ("a\0b",))
            conn.commit()
        out = self.root / "dump.sql.gz"
        b.dump_slim(source, out)
        self.assertNotIn(b"DROP TABLE", gzip.decompress(out.read_bytes()))
        b.restore_slim(source, out)
        with closing(sqlite3.connect(source)) as conn:
            self.assertEqual(conn.execute("SELECT value FROM pager_meta").fetchone(), ("a\0b",))

    def test_missing_database_is_never_created(self):
        missing = self.root / "absent.db"
        out = self.root / "dump.sql.gz"
        for dump in (b.dump_slim, b.dump_full):
            with self.assertRaises(FileNotFoundError):
                dump(missing, out)
        self.assertFalse(missing.exists())
        self.assertFalse(out.exists())


if __name__ == "__main__":
    unittest.main()
