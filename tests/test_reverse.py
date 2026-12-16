import json
import unittest

from apt_hunter.core import build_attack_index
from apt_hunter.reverse import (
    groups_for_techniques,
    parse_bundle_techniques,
    parse_technique_ids,
)
from tests.test_core import sample_bundle


def bundle_with_techniques():
    data = sample_bundle()
    for obj in data["objects"]:
        if obj["id"] == "tech-1":
            obj["external_references"] = [{
                "source_name": "mitre-attack", "external_id": "T1055",
                "url": "https://attack.mitre.org/techniques/T1055/",
            }]
        if obj["id"] == "group-1":
            obj["external_references"] = [{
                "source_name": "mitre-attack", "external_id": "G0001",
                "url": "https://attack.mitre.org/groups/G0001/",
            }]
    return data


class ReverseTests(unittest.TestCase):
    def test_parse_text_and_bundle(self):
        self.assertEqual(parse_technique_ids("t1055, T1547.001 junk"),
                         ["T1055", "T1547.001"])
        bundle = {"findings": [
            {"title": "Capability lead: injection (T1055)",
             "evidence": {"technique": "T1055"}},
            {"evidence": {"techniques": ["T1071.001"]}},
        ]}
        self.assertEqual(parse_bundle_techniques(json.dumps(bundle)),
                         ["T1055", "T1071.001"])
        self.assertEqual(parse_bundle_techniques(b"not json"), [])

    def test_groups_for_techniques_exact_and_parent(self):
        index = build_attack_index(bundle_with_techniques())
        rows = groups_for_techniques(index, ["T1055.001", "T9999"])
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["group"], "Example Group")
        self.assertEqual(rows[0]["group_attack_id"], "G0001")
        self.assertEqual(rows[0]["matched"], 1)
        self.assertEqual(rows[0]["matched_techniques"],
                         [{"technique": "T1055.001", "match": "parent"}])
        exact = groups_for_techniques(index, ["T1055"])
        self.assertEqual(exact[0]["matched_techniques"][0]["match"], "exact")
        self.assertEqual(groups_for_techniques(index, ["T9999"]), [])
        self.assertEqual(groups_for_techniques(index, []), [])


if __name__ == "__main__":
    unittest.main()
