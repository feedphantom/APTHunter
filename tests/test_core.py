import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from apt_hunter.core import (
    ATTACK_DATASETS,
    ATTACK_DIFF_TYPES,
    ATTACK_URLS,
    attack_datasets,
    attack_external_id,
    attack_snapshot_diff,
    build_attack_index,
    bundle_fingerprint,
    compare_attack_bundles,
    load_attack_bundle,
    validate_attack_bundle,
)
from apt_hunter.filters import filter_by_country, filter_by_sector, filter_groups, find_group_by_alias
from apt_hunter.output import CSV_FIELDS, csv_rows, html_report


def sample_bundle():
    objects = [
        {"type": "x-mitre-matrix", "id": "matrix", "x_mitre_attack_spec_version": "3.2"},
        {"type": "intrusion-set", "id": "group-1", "name": "Example Group",
         "aliases": ["Example Alias"], "country": ["Spain"],
         "x_mitre_targeted_sector": ["Energy"], "description": "A **test** group.",
         "external_references": [{"url": "https://attack.mitre.org/groups/G0001/"}]},
        {"type": "attack-pattern", "id": "tech-1", "name": "Example Technique",
         "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "execution"}]},
        {"type": "malware", "id": "malware-1", "name": "Example Malware"},
        {"type": "tool", "id": "tool-1", "name": "Example Tool"},
        {"type": "campaign", "id": "campaign-1", "name": "Example Campaign"},
        {"type": "course-of-action", "id": "mitigation-1", "name": "Example Mitigation"},
        {"type": "relationship", "id": "rel-1", "relationship_type": "uses", "source_ref": "group-1", "target_ref": "tech-1"},
        {"type": "relationship", "id": "rel-2", "relationship_type": "uses", "source_ref": "group-1", "target_ref": "malware-1"},
        {"type": "relationship", "id": "rel-3", "relationship_type": "uses", "source_ref": "group-1", "target_ref": "tool-1"},
        {"type": "relationship", "id": "rel-4", "relationship_type": "attributed-to", "source_ref": "campaign-1", "target_ref": "group-1"},
        {"type": "relationship", "id": "rel-5", "relationship_type": "mitigates", "source_ref": "mitigation-1", "target_ref": "tech-1"},
    ]
    objects.extend({"type": "x-test", "id": f"filler-{i}"} for i in range(100))
    return {"type": "bundle", "objects": objects}


class CoreTests(unittest.TestCase):
    def test_bundle_requires_enterprise_markers(self):
        with self.assertRaises(ValueError):
            validate_attack_bundle({"objects": []})

    def test_normalization_builds_shared_relationships(self):
        index = build_attack_index(sample_bundle())
        group = index["groups"][0]
        self.assertEqual(group["techniques"], ["Example Technique"])
        self.assertEqual(group["tactics"], ["execution"])
        self.assertEqual(group["malware"], ["Example Malware"])
        self.assertEqual(group["tools"], ["Example Tool"])
        self.assertEqual(group["campaigns"], ["Example Campaign"])
        self.assertEqual(index["mitigations_by_technique"]["tech-1"], {"mitigation-1"})

    def test_identical_bundle_fingerprint_is_stable(self):
        bundle = sample_bundle()
        self.assertEqual(bundle_fingerprint(bundle), bundle_fingerprint(bundle))

    def test_filters_match_names_aliases_and_fields_case_insensitively(self):
        groups = build_attack_index(sample_bundle())["groups"]
        self.assertEqual(len(find_group_by_alias(groups, "example group")), 1)
        self.assertEqual(len(find_group_by_alias(groups, "alias")), 1)
        self.assertEqual(len(filter_by_country(groups, "spain")), 1)
        self.assertEqual(len(filter_by_sector(groups, "energy")), 1)

    def test_csv_has_a_shared_complete_schema(self):
        group = build_attack_index(sample_bundle())["groups"][0]
        rows = csv_rows([group])
        self.assertEqual(list(rows[0]), [label for label, _ in CSV_FIELDS])
        self.assertEqual(rows[0]["Campañas"], "Example Campaign")
        self.assertEqual(rows[0]["Países"], "Spain")

    def test_combined_filters_require_each_selected_category(self):
        groups = build_attack_index(sample_bundle())["groups"]
        self.assertEqual(len(filter_groups(groups, countries=["Spain"], sectors=["Energy"],
                                           techniques=["Example Technique"], group_id="group-1")), 1)
        self.assertEqual(filter_groups(groups, countries=["Spain"], group_id="G9999"), [])

    def test_bundle_diff_reports_added_removed_and_modified_objects(self):
        old = {"objects": [{"id": "one", "type": "tool", "name": "Old"},
                           {"id": "gone", "type": "malware", "name": "Gone"}]}
        new = {"objects": [{"id": "one", "type": "tool", "name": "New"},
                           {"id": "added", "type": "campaign", "name": "Added"}]}
        diff = compare_attack_bundles(old, new)
        self.assertEqual([item["id"] for item in diff["added"]], ["added"])
        self.assertEqual([item["id"] for item in diff["removed"]], ["gone"])
        self.assertEqual([item["id"] for item in diff["changed"]], ["one"])

    def test_html_report_escapes_dataset_content(self):
        report = html_report([{"name": "<script>alert(1)</script>", "description": "<b>unsafe</b>"}])
        self.assertNotIn("<script>", report)
        self.assertIn("&lt;script&gt;", report)

    def test_all_official_attack_domains_are_configured(self):
        self.assertEqual(set(ATTACK_DATASETS), {"Enterprise", "Mobile", "ICS"})
        self.assertEqual(set(ATTACK_URLS), set(ATTACK_DATASETS))


def diff_object(object_type, suffix, name, attack_id=None, **extra):
    obj = {"type": object_type, "id": f"{object_type}--{suffix}", "name": name}
    if attack_id:
        obj["external_references"] = [{
            "source_name": "mitre-attack", "external_id": attack_id,
            "url": f"https://attack.mitre.org/example/{attack_id}/",
        }]
    obj.update(extra)
    return obj


def snapshot_pair():
    """Synthetic previous/current bundles with one change of each kind per type."""
    prefixes = {
        "intrusion-set": "G", "attack-pattern": "T", "malware": "S",
        "tool": "S", "campaign": "C",
    }
    previous_objects, current_objects = [], []
    for object_type in ATTACK_DIFF_TYPES:
        prefix = prefixes[object_type]
        base = 1000 if object_type == "tool" else 0
        previous_objects.extend([
            diff_object(object_type, "modified", f"Old {object_type}",
                        f"{prefix}{base + 1:04d}", description="Old text.",
                        modified="2026-01-01T00:00:00.000Z"),
            diff_object(object_type, "removed", f"Removed {object_type}",
                        f"{prefix}{base + 3:04d}"),
            diff_object(object_type, "same", f"Same {object_type}",
                        f"{prefix}{base + 4:04d}",
                        modified="2026-01-01T00:00:00.000Z"),
        ])
        current_objects.extend([
            diff_object(object_type, "modified", f"New {object_type}",
                        f"{prefix}{base + 1:04d}", description="New text.",
                        modified="2026-02-01T00:00:00.000Z"),
            diff_object(object_type, "added", f"Added {object_type}",
                        f"{prefix}{base + 2:04d}"),
            diff_object(object_type, "same", f"Same {object_type}",
                        f"{prefix}{base + 4:04d}",
                        modified="2026-02-01T00:00:00.000Z"),
        ])
    # Other STIX types change too, but stay out of the snapshot diff view.
    previous_objects.append(
        {"type": "course-of-action", "id": "mitigation--gone", "name": "Gone"})
    current_objects.append(
        {"type": "relationship", "id": "relationship--new",
         "relationship_type": "uses", "source_ref": "a", "target_ref": "b"})
    return ({"type": "bundle", "objects": previous_objects},
            {"type": "bundle", "objects": current_objects})


class SnapshotDiffTests(unittest.TestCase):
    def test_counts_and_detail_per_type(self):
        previous, current = snapshot_pair()
        diff = attack_snapshot_diff(previous, current)
        self.assertTrue(diff["has_previous"])
        self.assertEqual(diff["totals"], {"added": 5, "removed": 5, "changed": 5})
        self.assertEqual(list(diff["types"]), list(ATTACK_DIFF_TYPES))
        for object_type in ATTACK_DIFF_TYPES:
            bucket = diff["types"][object_type]
            self.assertEqual(
                {kind: len(entries) for kind, entries in bucket.items()},
                {"added": 1, "removed": 1, "changed": 1}, object_type)
            added = bucket["added"][0]
            self.assertEqual(added["name"], f"Added {object_type}")
            self.assertRegex(added["attack_id"], r"^[GTSC]\d{4}$")
            removed = bucket["removed"][0]
            self.assertEqual(removed["name"], f"Removed {object_type}")
            changed = bucket["changed"][0]
            self.assertEqual(changed["name"], f"New {object_type}")
            self.assertEqual(changed["previous_name"], f"Old {object_type}")
            # The bumped "modified" timestamp alone is not a content field.
            self.assertEqual(changed["changed_fields"], ["description", "name"])

    def test_other_stix_types_are_excluded_but_still_compared(self):
        previous, current = snapshot_pair()
        diff = attack_snapshot_diff(previous, current)
        shown_ids = {
            entry["id"]
            for bucket in diff["types"].values()
            for entries in bucket.values() for entry in entries
        }
        self.assertNotIn("mitigation--gone", shown_ids)
        self.assertNotIn("relationship--new", shown_ids)
        unfiltered = compare_attack_bundles(previous, current)
        self.assertIn("mitigation--gone", [e["id"] for e in unfiltered["removed"]])
        self.assertIn("relationship--new", [e["id"] for e in unfiltered["added"]])

    def test_without_previous_snapshot_nothing_is_reported_as_added(self):
        _, current = snapshot_pair()
        diff = attack_snapshot_diff(None, current)
        self.assertFalse(diff["has_previous"])
        self.assertEqual(diff["totals"], {"added": 0, "removed": 0, "changed": 0})
        for bucket in diff["types"].values():
            self.assertEqual(bucket, {"added": [], "removed": [], "changed": []})

    def test_empty_previous_bundle_reports_current_objects_as_added(self):
        _, current = snapshot_pair()
        diff = attack_snapshot_diff({"type": "bundle", "objects": []}, current)
        self.assertTrue(diff["has_previous"])
        self.assertEqual(diff["totals"], {"added": 15, "removed": 0, "changed": 0})

    def test_timestamp_only_change_is_not_a_modification(self):
        previous = {"objects": [diff_object(
            "malware", "one", "Example", "S0001",
            modified="2026-01-01T00:00:00.000Z")]}
        current = {"objects": [diff_object(
            "malware", "one", "Example", "S0001",
            modified="2026-02-01T00:00:00.000Z")]}
        diff = attack_snapshot_diff(previous, current)
        self.assertEqual(diff["totals"], {"added": 0, "removed": 0, "changed": 0})

    def test_entries_are_sorted_by_name_within_each_type(self):
        current = {"objects": [
            diff_object("intrusion-set", "z", "Zeta Group", "G0002"),
            diff_object("intrusion-set", "a", "alpha Group", "G0001"),
        ]}
        diff = attack_snapshot_diff({"objects": []}, current)
        names = [e["name"] for e in diff["types"]["intrusion-set"]["added"]]
        self.assertEqual(names, ["alpha Group", "Zeta Group"])

    def test_attack_id_extraction(self):
        self.assertEqual(attack_external_id(diff_object(
            "attack-pattern", "sub", "Sub", "T1059.001")), "T1059.001")
        # external_id wins over a different ID in the URL.
        obj = diff_object("intrusion-set", "g", "Group", "G0016")
        obj["external_references"][0]["url"] = "https://attack.mitre.org/groups/G9999/"
        self.assertEqual(attack_external_id(obj), "G0016")
        # URL path segment is the fallback when external_id is absent.
        self.assertEqual(attack_external_id({"external_references": [
            {"url": "https://attack.mitre.org/groups/G0001/"}]}), "G0001")
        self.assertEqual(attack_external_id({"name": "No refs"}), "")
        self.assertEqual(attack_external_id({"external_references": "broken"}), "")
        self.assertEqual(attack_external_id({"external_references": [
            {"source_name": "other", "external_id": "not-an-attack-id",
             "url": "https://example.org/reports/2026/"}]}), "")

    def test_diff_loads_snapshots_from_data_dir_fixture(self):
        current = sample_bundle()
        previous = json.loads(json.dumps(current))
        for obj in previous["objects"]:
            if obj["id"] == "group-1":
                obj["name"] = "Previous Group Name"
        previous["objects"] = [
            obj for obj in previous["objects"] if obj["id"] != "campaign-1"]
        with tempfile.TemporaryDirectory() as directory:
            with patch.dict(os.environ, {"APTHUNTER_DATA_DIR": directory}):
                data_file = attack_datasets()["Enterprise"]
                previous_file = data_file.with_name(
                    data_file.stem + ".previous.json")
                Path(data_file).write_text(json.dumps(current), encoding="utf-8")
                Path(previous_file).write_text(
                    json.dumps(previous), encoding="utf-8")
                diff = attack_snapshot_diff(
                    load_attack_bundle(previous_file),
                    load_attack_bundle(data_file))
        self.assertTrue(diff["has_previous"])
        group_change = diff["types"]["intrusion-set"]["changed"][0]
        self.assertEqual(group_change["name"], "Example Group")
        self.assertEqual(group_change["previous_name"], "Previous Group Name")
        self.assertEqual(group_change["changed_fields"], ["name"])
        # The sample group only carries its ATT&CK ID in the reference URL.
        self.assertEqual(group_change["attack_id"], "G0001")
        campaign_added = diff["types"]["campaign"]["added"][0]
        self.assertEqual(campaign_added["name"], "Example Campaign")
        self.assertEqual(campaign_added["attack_id"], "")


if __name__ == "__main__":
    unittest.main()
