import gzip
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from vault_v2_versions import VersionRefused, VersionStore, version_id_for_rows


class InventoryTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.store = VersionStore(self.base)
        part = ["date", "/work", "demo", "1", "512", "a"*64, "600", "b"*64,
                "c"*64, "blobs/example", "gpg", "CLOUD_CONFIRMED"]
        self.version = version_id_for_rows([part])
        self.head = dict(asset_id="demo", version_id=self.version, root="/work",
                         part_count=1, plaintext_bytes=512, encrypted_bytes=600)
        self.store.heads_path.write_text(json.dumps(
            {"schema_version": 1, "heads": {"demo": self.head}}))
        self.store.parts_dir.mkdir()
        (self.store.parts_dir / (self.version + ".json")).write_text(
            json.dumps({"parts": [part]}))
        self.dir = self.base / "manifests"
        self.dir.mkdir()
        self.ledger = self.base / "cloud_asset_version_manifests.tsv"
        self.item = dict(asset_id="demo", relative_path="folder/a", size=9)
        self.bind([self.item])

    def bind(self, items, count=None, size=9):
        data = gzip.compress("".join(json.dumps(i)+"\n" for i in items).encode())
        dg = hashlib.sha256(data).hexdigest()
        name = hashlib.sha256(f"demo|{self.version}|jsonl.gz|{dg}".encode()).hexdigest()
        self.path = self.dir / f"verified-{name}.jsonl.gz"
        self.path.write_bytes(data)
        self.ledger.write_text("\t".join(["demo", "date", self.version, "d"*64,
                                        dg, str(len(items) if count is None else count), str(size)])+"\n")

    def test_current_only_and_no_write(self):
        (self.dir / "demo.jsonl.gz").write_bytes(b"old index")
        row = self.ledger.read_text()
        self.ledger.write_text(row + row + row.replace(self.version, "f"*64))
        def snapshot():
            return {p: p.read_bytes() for p in self.base.rglob("*") if p.is_file()}
        before = snapshot()
        result = self.store.inventory("demo")
        self.assertEqual((result["file_count"], result["file_bytes"],
                          result["archive_plaintext_bytes"], result["encrypted_bytes"]),
                         (1, 9, 512, 600))
        self.assertEqual(before, snapshot())
        self.assertNotIn("folder/a", json.dumps(result))

    def test_missing_or_conflicting_binding(self):
        row = self.ledger.read_text()
        for text in ("", row.replace(self.version, "e"*64), row + row.replace("d"*64, "a"*64)):
            self.ledger.write_text(text)
            with self.assertRaises(VersionRefused):
                self.store.inventory("demo")

    def test_missing_or_corrupt_manifest(self):
        self.path.write_bytes(b"changed")
        with self.assertRaisesRegex(VersionRefused, "DIGEST"):
            self.store.inventory("demo")
        self.path.unlink()
        with self.assertRaises(VersionRefused):
            self.store.inventory("demo")

    def test_bad_members(self):
        for values in (dict(asset_id="other"), dict(size=-1), dict(size=True),
                       dict(relative_path="/root"), dict(relative_path="../old")):
            self.bind([{**self.item, **values}])
            with self.assertRaisesRegex(VersionRefused, "MEMBER"):
                self.store.inventory("demo")
        self.bind([self.item, self.item], size=18)
        with self.assertRaisesRegex(VersionRefused, "MEMBER"):
            self.store.inventory("demo")

    def test_bad_totals(self):
        for count, size in ((2, 9), (1, 100)):
            self.bind([self.item], count, size)
            with self.assertRaisesRegex(VersionRefused, "TOTALS"):
                self.store.inventory("demo")

    def test_moved_or_missing_head(self):
        with self.assertRaises(VersionRefused):
            self.store.inventory("unknown")
        with patch.object(self.store, "head", side_effect=[
                self.head, self.head, {**self.head, "version_id": "d"*64}]):
            with self.assertRaisesRegex(VersionRefused, "HEAD_CHANGED"):
                self.store.inventory("demo")

    def test_no_usable_receipt(self):
        (self.store.parts_dir / (self.version + ".json")).unlink()
        with self.assertRaises(VersionRefused):
            self.store.inventory("demo")
