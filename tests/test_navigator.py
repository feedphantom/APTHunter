import copy
import json
import re
import unittest
from datetime import date

from apt_hunter.core import build_attack_index
from apt_hunter.navigator import (
    COVERED,
    GAP,
    PARTIAL,
    comparison_layer,
    coverage_layer,
    coverage_report,
    group_layer,
    group_technique_ids,
    dataset_attack_version,
    navigator_domain,
    parse_sigma_rules,
    technique_catalog,
    techniques_layer,
    validate_navigator_layer,
)
from tests.test_core import sample_bundle

SIGMA = """title: Synthetic PowerShell Rule
id: 11111111-2222-3333-4444-555555555555
status: test
logsource:
    product: windows
detection:
    selection:
        Image|endswith: '\\powershell.exe'
    condition: selection
tags:
    - attack.execution
    - attack.t1059.001
---
title: Synthetic Injection Rule
status: experimental
tags:
    - attack.defense-evasion
    - attack.t1055
---
title: Tactic Only Rule
tags:
    - attack.discovery
"""


def synthetic_index():
    """Sample bundle plus a second group/technique, all synthetic."""
    data = sample_bundle()
    for obj in data["objects"]:
        if obj["id"] == "tech-1":
            obj["external_references"] = [{
                "source_name": "mitre-attack", "external_id": "T1059.001",
                "url": "https://attack.mitre.org/techniques/T1059/001/",
            }]
        if obj["id"] == "group-1":
            obj["external_references"] = [{
                "source_name": "mitre-attack", "external_id": "G0001",
                "url": "https://attack.mitre.org/groups/G0001/",
            }]
    data["objects"].extend([
        {"type": "x-mitre-collection", "id": "collection-1",
         "name": "Enterprise ATT&CK", "x_mitre_version": "16.1"},
        {"type": "intrusion-set", "id": "group-2", "name": "Second Group",
         "external_references": [{"source_name": "mitre-attack",
                                  "external_id": "G0002"}]},
        {"type": "attack-pattern", "id": "tech-2", "name": "Injection",
         "kill_chain_phases": [
             {"kill_chain_name": "mitre-attack",
              "phase_name": "defense-evasion"},
             {"kill_chain_name": "mitre-attack",
              "phase_name": "privilege-escalation"}],
         "external_references": [{"source_name": "mitre-attack",
                                  "external_id": "T1055"}]},
        {"type": "attack-pattern", "id": "tech-3", "name": "Discovery Tech",
         "kill_chain_phases": [{"kill_chain_name": "mitre-attack",
                                "phase_name": "discovery"}],
         "external_references": [{"source_name": "mitre-attack",
                                  "external_id": "T1083"}]},
        {"type": "relationship", "id": "rel-g1-t2",
         "relationship_type": "uses", "source_ref": "group-1",
         "target_ref": "tech-2"},
        {"type": "relationship", "id": "rel-g1-t3",
         "relationship_type": "uses", "source_ref": "group-1",
         "target_ref": "tech-3"},
        {"type": "relationship", "id": "rel-g2-t2",
         "relationship_type": "uses", "source_ref": "group-2",
         "target_ref": "tech-2"},
    ])
    return build_attack_index(data)


class NavigatorLayerTests(unittest.TestCase):
    def setUp(self):
        self.index = synthetic_index()

    def test_catalog_and_group_techniques(self):
        catalog = technique_catalog(self.index)
        self.assertEqual(catalog["T1055"]["tactics"],
                         ["defense-evasion", "privilege-escalation"])
        self.assertEqual(group_technique_ids(self.index, "group-1"),
                         ["T1055", "T1059.001", "T1083"])
        self.assertEqual(group_technique_ids(self.index, "missing"), [])

    def test_group_layer_is_navigator_format(self):
        layer = group_layer(self.index, "group-1", attack_version="16.1",
                            exported_at="2026-12-18")
        self.assertEqual(layer["domain"], "enterprise-attack")
        self.assertEqual(layer["versions"],
                         {"attack": "16.1", "navigator": "5.1.0",
                          "layer": "4.5"})
        by_id = {}
        for entry in layer["techniques"]:
            by_id.setdefault(entry["techniqueID"], []).append(entry)
        self.assertEqual(set(by_id), {"T1055", "T1059.001", "T1083"})
        # One cell per tactic for the multi-tactic technique.
        self.assertEqual(
            sorted(e["tactic"] for e in by_id["T1055"]),
            ["defense-evasion", "privilege-escalation"])
        self.assertIn("no es atribución", layer["description"])
        self.assertIn("Origen:", layer["description"])
        self.assertIn("Exportado el 2026-12-18", layer["description"])
        self.assertEqual(
            {item["name"]: item["value"] for item in layer["metadata"]},
            {"source": "APTHunter",
             "origin": "grupo Example Group (G0001) del dataset local "
                       "de MITRE ATT&CK",
             "exported_at": "2026-12-18"})
        for entry in layer["techniques"]:
            self.assertIn("Documentada para Example Group (G0001)",
                          entry["comment"])
            self.assertIn("Exportado el 2026-12-18", entry["comment"])
            metadata = {item["name"]: item["value"]
                        for item in entry["metadata"]}
            self.assertEqual(metadata["exported_at"], "2026-12-18")
            self.assertIn("grupo Example Group", metadata["origin"])
        self.assertEqual(validate_navigator_layer(layer), [])
        json.dumps(layer)  # must stay JSON-serializable

    def test_comparison_layer_scores_shared_techniques(self):
        layer = comparison_layer(self.index, ["group-1", "group-2"])
        scores = {e["techniqueID"]: e["score"] for e in layer["techniques"]}
        self.assertEqual(scores["T1055"], 2)
        self.assertEqual(scores["T1083"], 1)
        self.assertEqual(layer["gradient"]["maxValue"], 2)
        shared = next(e for e in layer["techniques"]
                      if e["techniqueID"] == "T1055")
        self.assertIn("Usada por 2/2 grupos comparados", shared["comment"])
        self.assertIn("Origen: comparación de grupos en APTHunter",
                      shared["comment"])
        self.assertRegex(shared["comment"],
                         r"Exportado el \d{4}-\d{2}-\d{2}\.")
        self.assertEqual(layer["legendItems"][0]["label"],
                         "Puntuación: grupos que usan la técnica")
        self.assertEqual(validate_navigator_layer(layer), [])

    def test_techniques_layer_keeps_unknown_leads(self):
        layer = techniques_layer(
            self.index, ["T1055", "t9999", "junk"],
            name="ReverseHunter leads", domain="Mobile")
        self.assertEqual(layer["domain"], "mobile-attack")
        entries = {e["techniqueID"]: e for e in layer["techniques"]}
        self.assertIn("T9999", entries)
        self.assertNotIn("tactic", entries["T9999"])
        self.assertEqual(navigator_domain("ICS"), "ics-attack")
        self.assertEqual(navigator_domain("???"), "enterprise-attack")
        self.assertEqual(validate_navigator_layer(layer), [])
        for entry in layer["techniques"]:
            self.assertIn("Origen: técnicas indicadas manualmente",
                          entry["comment"])



class NavigatorProvenanceAndValidationTests(unittest.TestCase):
    def setUp(self):
        self.index = synthetic_index()

    def test_attack_version_comes_from_collection_not_spec_version(self):
        self.assertEqual(dataset_attack_version(self.index), "16.1")
        layer = group_layer(self.index, "group-1",
                            exported_at="2026-12-18")
        self.assertEqual(layer["versions"]["attack"], "16.1")
        # An explicit version wins over the bundle's collection.
        layer = group_layer(self.index, "group-1", attack_version="15.1",
                            exported_at="2026-12-18")
        self.assertEqual(layer["versions"]["attack"], "15.1")
        # Without a collection object the release is omitted, never
        # guessed from x_mitre_attack_spec_version (3.2 in the fixture).
        data = sample_bundle()
        index = build_attack_index(data)
        self.assertIsNone(dataset_attack_version(index))
        layer = group_layer(index, "group-1", exported_at="2026-12-18")
        self.assertNotIn("attack", layer["versions"])
        self.assertEqual(validate_navigator_layer(layer), [])

    def test_english_layer_text_and_custom_origin(self):
        layer = comparison_layer(
            self.index, ["group-1", "group-2"], language="en",
            origin="synthetic comparison fixture",
            exported_at="2026-12-18")
        self.assertEqual(layer["name"], "APTHunter · group comparison")
        shared = next(e for e in layer["techniques"]
                      if e["techniqueID"] == "T1055")
        self.assertIn("Used by 2/2 compared groups", shared["comment"])
        self.assertIn("Source: synthetic comparison fixture. "
                      "Exported on 2026-12-18.", shared["comment"])
        self.assertIn("Source: synthetic comparison fixture",
                      layer["description"])
        self.assertEqual(layer["legendItems"][0]["label"],
                         "Score: groups using the technique")
        self.assertEqual(validate_navigator_layer(layer), [])

        coverage = coverage_layer(
            self.index,
            coverage_report(self.index, ["T1055", "T1083"],
                            parse_sigma_rules(SIGMA)),
            name="Coverage", language="en", exported_at="2026-12-18")
        gap = next(e for e in coverage["techniques"]
                   if e["techniqueID"] == "T1083")
        self.assertTrue(gap["comment"].startswith("Gap:"))
        self.assertIn("Exported on 2026-12-18.", gap["comment"])
        self.assertIn("does not prove the rule fires",
                      coverage["description"])
        self.assertEqual(validate_navigator_layer(coverage), [])

    def test_empty_layer_still_carries_provenance_and_validates(self):
        layer = techniques_layer(
            self.index, [], name="Vacía", exported_at="2026-12-18")
        self.assertEqual(layer["techniques"], [])
        self.assertIn("Exportado el 2026-12-18", layer["description"])
        self.assertEqual(validate_navigator_layer(layer), [])

    def test_default_export_date_is_a_real_iso_date(self):
        layer = group_layer(self.index, "group-1")
        exported = {item["name"]: item["value"]
                    for item in layer["metadata"]}["exported_at"]
        self.assertRegex(exported, r"^\d{4}-\d{2}-\d{2}$")
        self.assertGreaterEqual(date.fromisoformat(exported).year, 2026)

    def test_validator_rejects_structurally_invalid_layers(self):
        valid = group_layer(self.index, "group-1",
                            exported_at="2026-12-18")
        self.assertEqual(validate_navigator_layer(valid), [])
        cases = []
        broken = copy.deepcopy(valid); broken["name"] = ""; cases.append(broken)
        broken = copy.deepcopy(valid); broken["domain"] = "mitre-enterprise"
        cases.append(broken)
        broken = copy.deepcopy(valid); del broken["versions"]["layer"]
        cases.append(broken)
        broken = copy.deepcopy(valid)
        broken["techniques"][0]["techniqueID"] = "1055"; cases.append(broken)
        broken = copy.deepcopy(valid)
        broken["techniques"][0]["score"] = "high"; cases.append(broken)
        broken = copy.deepcopy(valid)
        broken["techniques"][0]["color"] = "red"; cases.append(broken)
        broken = copy.deepcopy(valid)
        broken["gradient"] = {"colors": ["#ffffff"], "minValue": 0,
                              "maxValue": 1}; cases.append(broken)
        broken = copy.deepcopy(valid)
        broken["gradient"]["maxValue"] = broken["gradient"]["minValue"]
        cases.append(broken)
        broken = copy.deepcopy(valid)
        broken["legendItems"] = [{"label": "x"}]; cases.append(broken)
        broken = copy.deepcopy(valid)
        broken["metadata"] = [{"name": "origin"}]; cases.append(broken)
        for broken in cases:
            self.assertNotEqual(validate_navigator_layer(broken), [])
        self.assertNotEqual(validate_navigator_layer([]), [])
        self.assertNotEqual(validate_navigator_layer(None), [])


class SigmaCoverageTests(unittest.TestCase):
    def setUp(self):
        self.index = synthetic_index()
        self.rules = parse_sigma_rules(SIGMA, source="synthetic.yml")

    def test_parse_multi_document_sigma(self):
        self.assertEqual(len(self.rules), 3)
        first = self.rules[0]
        self.assertEqual(first["title"], "Synthetic PowerShell Rule")
        self.assertEqual(first["techniques"], ["T1059.001"])
        self.assertEqual(first["tactics"], ["execution"])
        self.assertEqual(first["source"], "synthetic.yml")
        self.assertEqual(self.rules[2]["techniques"], [])
        self.assertEqual(self.rules[2]["tactics"], ["discovery"])

    def test_parse_json_export_and_reject_prose(self):
        rules = parse_sigma_rules(json.dumps([
            {"title": "JSON Rule", "tags": ["attack.t1071.001",
                                            "attack.command-and-control"]},
        ]))
        self.assertEqual(rules[0]["techniques"], ["T1071.001"])
        self.assertEqual(rules[0]["tactics"], ["command-and-control"])
        self.assertEqual(parse_sigma_rules("just some prose"), [])
        self.assertEqual(parse_sigma_rules(b""), [])

    def test_coverage_marks_covered_partial_and_gaps(self):
        targets = group_technique_ids(self.index, "group-1") + ["T1059"]
        report = coverage_report(self.index, targets, self.rules)
        status = {row["technique"]: row["status"] for row in report["rows"]}
        self.assertEqual(status["T1059.001"], COVERED)   # exact tag
        self.assertEqual(status["T1055"], COVERED)       # exact tag
        self.assertEqual(status["T1059"], PARTIAL)       # sub-tag only
        self.assertEqual(status["T1083"], GAP)           # tactic tag only
        self.assertEqual(report["summary"]["total"], 4)
        self.assertEqual(report["summary"]["coverage_percent"], 50.0)
        # Gaps sort first so the analyst sees them immediately.
        self.assertEqual(report["rows"][0]["technique"], "T1083")
        self.assertEqual(report["by_tactic"]["discovery"][GAP], 1)
        self.assertEqual(report["rules_without_technique_tag"], 1)
        self.assertEqual(report["rules_tactic_only"], 1)
        gap_row = report["rows"][0]
        self.assertEqual(gap_row["rules"], [])
        covered = next(r for r in report["rows"]
                       if r["technique"] == "T1055")
        self.assertEqual(covered["rules"], ["Synthetic Injection Rule"])

    def test_parent_tag_covers_subtechnique_target(self):
        rules = parse_sigma_rules(
            "title: Parent Rule\ntags:\n    - attack.t1059\n")
        report = coverage_report(self.index, ["T1059.001"], rules)
        self.assertEqual(report["rows"][0]["status"], COVERED)
        self.assertEqual(report["tagged_outside_target"], [])

    def test_coverage_layer_colours_and_honest_limits(self):
        targets = group_technique_ids(self.index, "group-1")
        report = coverage_report(self.index, targets, self.rules)
        layer = coverage_layer(self.index, report, name="Cobertura")
        colours = {e["techniqueID"]: e["color"] for e in layer["techniques"]}
        self.assertEqual(colours["T1055"], "#8fd18b")
        self.assertEqual(colours["T1083"], "#ff6666")
        gap = next(e for e in layer["techniques"]
                   if e["techniqueID"] == "T1083")
        self.assertTrue(gap["comment"].startswith("Hueco:"))
        self.assertIn("Origen: cobertura Sigma por etiquetas",
                      gap["comment"])
        self.assertIn("no prueba que la regla dispare",
                      layer["description"])
        self.assertEqual(len(layer["legendItems"]), 3)
        self.assertEqual(validate_navigator_layer(layer), [])

    def test_empty_targets_and_rules(self):
        report = coverage_report(self.index, [], [])
        self.assertEqual(report["summary"]["total"], 0)
        self.assertEqual(report["summary"]["coverage_percent"], 0.0)
        report = coverage_report(self.index, ["T1055"], [])
        self.assertEqual(report["rows"][0]["status"], GAP)


if __name__ == "__main__":
    unittest.main()
