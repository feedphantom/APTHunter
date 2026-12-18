import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from apt_hunter.dataset import (
    dataset_status,
    object_counts,
    read_download_metadata,
    record_download_metadata,
    spec_version,
    update_summary,
)


def _bundle(spec="3.2.0", extra=()):
    objects = [
        {"type": "x-mitre-matrix", "id": "x-mitre-matrix--1",
         "name": "Enterprise", "x_mitre_attack_spec_version": spec},
        {"type": "intrusion-set", "id": "intrusion-set--1", "name": "Group A"},
        {"type": "attack-pattern", "id": "attack-pattern--1",
         "name": "Technique A"},
        {"type": "attack-pattern", "id": "attack-pattern--old",
         "name": "Old Technique", "x_mitre_deprecated": True},
        {"type": "malware", "id": "malware--1", "name": "Malware A",
         "revoked": True},
        *extra,
    ]
    objects.extend({"type": "attack-pattern",
                    "id": f"attack-pattern--fixture-{index}",
                    "name": f"Fixture {index}"} for index in range(110))
    return {"type": "bundle", "version": "1.0", "objects": objects}


class DatasetStatusTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.data_file = Path(directory.name) / "enterprise-attack.json"
        self.data = _bundle()
        self.data_file.write_text(json.dumps(self.data), encoding="utf-8")

    def test_spec_version_and_counts(self):
        self.assertEqual(spec_version(self.data), "3.2.0")
        counts = object_counts(self.data)
        self.assertEqual(counts["by_type"]["groups"], 1)
        self.assertEqual(counts["by_type"]["techniques"], 111)
        self.assertEqual(counts["by_type"]["malware"], 0)  # revoked
        self.assertEqual(counts["revoked"], 1)
        self.assertEqual(counts["deprecated"], 1)

    def test_status_without_sidecar_labels_file_mtime(self):
        status = dataset_status("Enterprise", self.data_file, self.data)
        self.assertTrue(status["present"])
        self.assertEqual(status["spec_version"], "3.2.0")
        self.assertEqual(status["date_source"], "file_mtime")
        self.assertEqual(status["age_days"], 0)
        self.assertFalse(status["stale"])
        self.assertFalse(status["previous"]["present"])
        self.assertIsNone(status["diff_totals"])

    def test_download_record_drives_date_and_staleness(self):
        downloaded = datetime.now(timezone.utc) - timedelta(days=120)
        record_download_metadata(
            self.data_file, "Enterprise", "https://example.test/bundle.json",
            self.data,
            downloaded_at=downloaded.isoformat().replace("+00:00", "Z"))
        self.assertIsNotNone(read_download_metadata(self.data_file))
        status = dataset_status("Enterprise", self.data_file, self.data)
        self.assertEqual(status["date_source"], "download_record")
        self.assertEqual(status["age_days"], 120)
        self.assertTrue(status["stale"])

    def test_stale_sidecar_for_other_bundle_is_ignored(self):
        record_download_metadata(
            self.data_file, "Enterprise", "https://example.test/x",
            _bundle(spec="9.9.9"),
            downloaded_at="2020-01-01T00:00:00Z")
        status = dataset_status("Enterprise", self.data_file, self.data)
        self.assertEqual(status["date_source"], "file_mtime")

    def test_previous_snapshot_diff_totals(self):
        previous = _bundle(spec="3.1.0")
        current = _bundle(extra=[{"type": "campaign", "id": "campaign--1",
                                  "name": "Campaign A"}])
        previous_file = self.data_file.with_name(
            "enterprise-attack.previous.json")
        previous_file.write_text(json.dumps(previous), encoding="utf-8")
        status = dataset_status("Enterprise", self.data_file, current,
                                previous, previous_file)
        self.assertTrue(status["previous"]["present"])
        self.assertEqual(status["previous"]["spec_version"], "3.1.0")
        self.assertEqual(status["diff_totals"]["added"], 1)

    def test_update_summary_preview(self):
        remote = _bundle(spec="3.3.0", extra=[
            {"type": "tool", "id": "tool--1", "name": "Tool A"}])
        summary = update_summary(self.data, remote)
        self.assertTrue(summary["changed"])
        self.assertEqual(summary["current_spec"], "3.2.0")
        self.assertEqual(summary["remote_spec"], "3.3.0")
        self.assertEqual(summary["totals"]["added"], 1)
        self.assertEqual(summary["by_type"]["tool"]["added"], 1)
        same = update_summary(self.data, _bundle())
        self.assertFalse(same["changed"])


if __name__ == "__main__":
    unittest.main()
