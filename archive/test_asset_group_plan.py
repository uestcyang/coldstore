import json
import tempfile
import unittest
from pathlib import Path

from asset_group_plan import WEEK, plan, pressure, unique_fields
from vault_v2_versions import VersionStore
import test_version_inventory as manifests


NOW = 10 * WEEK


def member(path):
    return dict(root=path, volume="one", last_business_use=NOW-WEEK,
                busy=False, pinned=False, local=True, restore=False, transfer="idle",
                version=None, snapshot_sha256="f"*64)


class GroupsTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.store = VersionStore(directory.name)
        self.a = member("/work")
        self.groups = {"project": {"assets": {"demo": self.a}, "requires": []}}
        self.volumes = {"one": dict(total_bytes=100, free_bytes=14, pressure=False),
                        "two": dict(total_bytes=100, free_bytes=20, pressure=False)}
        self.sample = dict(observed_at=NOW, volumes=self.volumes, groups=self.groups,
                           protected_paths=[], foreground_io=False)

    def result(self):
        return plan(self.sample, self.store, NOW)

    def committed(self):
        # Reuse the real part and compressed manifest formats from the inventory tests.
        example = manifests.InventoryTest()
        self.addCleanup(example.doCleanups)
        example.setUp()
        self.store = example.store
        self.store.roots.write_text("t\t/work\tdemo\t1\t512\tROOT_CLOUD_CONFIRMED\n")
        self.a["version"] = example.version
        return example

    def test_volume_pressure_is_independent_and_sticky(self):
        self.assertEqual(self.result()["pressure"], {"one": True, "two": False})
        volume = self.volumes["one"]
        for free, prior, expected in [(15, False, False), (15, True, True),
                                      (24, True, True), (25, True, False)]:
            self.assertIs(pressure(dict(volume, free_bytes=free, pressure=prior)), expected)
        with self.assertRaises(ValueError):
            pressure(dict(volume, free_bytes=-1))

    def test_unknown_or_recent_business_use_protects_the_whole_group(self):
        self.groups["project"]["assets"]["other"] = member("/more")
        for last in (None, 0, NOW-WEEK+1, NOW+1, True):
            self.a["last_business_use"] = last
            self.assertIsNone(self.result()["next_transfer"])
        del self.a["last_business_use"]
        self.assertIsNone(self.result()["next_transfer"])

    def test_pin_or_running_job_protects_ancestors_and_dependencies(self):
        self.groups["dependency"] = {"assets": {"lib": member("/lib")}, "requires": []}
        self.groups["project"]["requires"] = ["dependency"]
        child = member("/work/part")
        self.groups["child"] = {"assets": {"data": child}, "requires": []}
        child["busy"] = True
        self.assertEqual(set(self.result()["holds"]), set(self.groups))
        child["busy"] = False
        self.sample["protected_paths"] = ["/work/part/subdir"]
        self.assertEqual(set(self.result()["holds"]), set(self.groups))
        self.sample["protected_paths"] = ["/workshop"]
        self.assertFalse(self.result()["holds"])
        self.groups["project"]["requires"] = ["missing"]
        with self.assertRaises(ValueError):
            self.result()

    def test_copy_first_when_idle_and_resume_only_matching_input(self):
        self.volumes["one"]["free_bytes"] = 80
        original = self.result()["next_transfer"]
        self.assertEqual(original["direction"], "upload")
        self.assertEqual(original, self.result()["next_transfer"])
        self.a.update(transfer="paused", operation_id=original["operation_id"])
        self.assertTrue(self.result()["next_transfer"]["resume"])
        self.a["snapshot_sha256"] = "e"*64
        self.assertIsNone(self.result()["next_transfer"])
        self.assertEqual(list(Path(self.store.root).iterdir()), [])

    def test_download_precedes_upload_and_foreground_owns_both(self):
        self.committed()
        self.groups["other"] = {"assets": {"b": member("/b")}, "requires": []}
        self.a.update(local=False, restore=True)
        self.assertEqual(self.result()["next_transfer"]["direction"], "download")
        for flag in (None, True):
            self.sample["foreground_io"] = flag
            self.assertIsNone(self.result()["next_transfer"])
        self.sample["foreground_io"] = False
        for state in ("running", None, "unknown"):
            self.a["transfer"] = state
            self.assertIsNone(self.result()["next_transfer"])

    def test_review_requires_current_cloud_root_parts_and_manifest(self):
        example = self.committed()
        review, = self.result()["eviction_reviews"]
        self.assertEqual(review["inventories"]["demo"]["version_id"], example.version)
        self.assertIsNone(self.result()["next_transfer"])
        self.a["volume"] = "two"
        self.assertEqual(self.result()["eviction_reviews"], [])
        self.a["volume"] = "one"
        self.a["version"] = "9"*64
        self.assertEqual(self.result()["eviction_reviews"], [])
        self.a["version"] = example.version
        example.path.write_bytes(b"changed")
        self.assertEqual(self.result()["eviction_reviews"], [])
        example.bind([example.item])
        self.store.roots.unlink()
        self.assertEqual(self.result()["eviction_reviews"], [])

    def test_pending_head_blocks_review_and_reupload(self):
        self.committed()
        record = {"schema_version": 1, "pending": {"demo\0/work": {"generation": 2}}}
        self.store.pending_path.write_text(json.dumps(record))
        result = self.result()
        self.assertIsNone(result["next_transfer"])
        self.assertFalse(result["eviction_reviews"])

    def test_invalid_and_stale_inputs(self):
        with self.assertRaises(ValueError):
            json.loads('{"groups":{}, "groups":{}}', object_pairs_hook=unique_fields)
        for timestamp in (NOW+301, NOW-1):
            with self.assertRaises(ValueError):
                plan(self.sample, self.store, timestamp)
        for path in ("/", "/a/../b", "//work", "work"):
            self.a["root"] = path
            with self.assertRaises(ValueError):
                self.result()
