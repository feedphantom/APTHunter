import unittest

from apt_hunter.core import ATTACK_DATASETS, ATTACK_URLS, build_attack_index, bundle_fingerprint, compare_attack_bundles, validate_attack_bundle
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


if __name__ == "__main__":
    unittest.main()
