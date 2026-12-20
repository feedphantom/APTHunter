"""ATT&CK/KEV -> shared search index projection (tanda 3 cobertura)."""
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from apt_hunter.search_index import (
    attack_findings,
    enumerate_local,
    kev_findings,
    save_kev_cache,
    sync_search_index,
)


def attack_obj(kind, stix_id, name, external, **extra):
    return {"type": kind, "id": stix_id, "name": name,
            "description": f"{name} fixture description",
            "modified": "2026-02-03T08:30:00.000Z",
            "external_references": [{
                "source_name": "mitre-attack", "external_id": external,
                "url": f"https://attack.mitre.org/{external}/"}],
            **extra}


ATTACK = {"type": "bundle", "objects": [
    attack_obj("intrusion-set", "intrusion-set--g1", "Fixture Group",
               "G9999", aliases=["Fixture Alias"]),
    attack_obj("attack-pattern", "attack-pattern--t1",
               "Fixture Technique", "T9999.001",
               x_mitre_is_subtechnique=True,
               kill_chain_phases=[{"phase_name": "execution"}],
               x_mitre_platforms=["Windows"]),
    attack_obj("malware", "malware--s1", "Fixture Malware", "S9998"),
    attack_obj("tool", "tool--s2", "Fixture Tool", "S9997"),
    attack_obj("attack-pattern", "attack-pattern--old",
               "Revoked Technique", "T9998", revoked=True),
    attack_obj("campaign", "campaign--c1", "Fixture Campaign", "C9999"),
]}

KEV = {"catalogVersion": "2026.12.20", "dateReleased": "2026-12-20",
       "vulnerabilities": [{
           "cveID": "CVE-2026-12345", "vendorProject": "FixtureVendor",
           "product": "FixtureProduct",
           "vulnerabilityName": "Fixture RCE",
           "dateAdded": "2026-12-01", "dueDate": "2026-12-22",
           "shortDescription": "Fixture remote code execution.",
           "requiredAction": "Apply mitigations.",
           "knownRansomwareCampaignUse": "Known"}]}


class SearchIndexTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.data = self.root / "data"
        self.data.mkdir()
        env = patch.dict(os.environ,
                         {"HUNTER_SUITE_DIR": str(self.root / "suite")})
        env.start()
        self.addCleanup(env.stop)

    def test_attack_namespaces_and_revoked_excluded(self):
        findings = attack_findings(ATTACK, "2026-12-20T00:00:00Z")
        by_id = {f["id"]: f for f in findings}
        self.assertEqual(set(by_id), {
            "attack-group:intrusion-set--g1",
            "attack-technique:attack-pattern--t1",
            "attack-software:malware--s1",
            "attack-software:tool--s2"})
        technique = by_id["attack-technique:attack-pattern--t1"]
        self.assertEqual(technique["kind"], "technique-reference")
        self.assertIn("T9999.001", technique["entity_values"])
        self.assertEqual(technique["evidence"]["tactics"], ["execution"])
        self.assertTrue(technique["evidence"]["is_subtechnique"])
        self.assertEqual(
            by_id["attack-software:tool--s2"]["evidence"]["object_type"],
            "tool")

    def test_kev_finding_shape(self):
        findings = kev_findings(KEV)
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding["id"], "kev:CVE-2026-12345")
        self.assertEqual(finding["severity"], "high")
        self.assertEqual(finding["event_at"], "2026-12-01")
        self.assertIn("CVE-2026-12345", finding["entity_values"])

    def test_absent_sources_skip_and_never_prune(self):
        sources = enumerate_local(self.data)
        self.assertIsNone(sources["attack"][0])
        self.assertIsNone(sources["kev"][0])
        report = sync_search_index(data_dir=self.data)
        self.assertEqual(report["indexed"], 0)
        self.assertEqual(report["removed"], 0)
        self.assertEqual(report["sources"]["kev"]["status"], "skipped")

    def test_sync_indexes_prunes_ghosts_and_caches_kev(self):
        from hunter_bridge import index_bundle, search_index
        from hunter_common import make_bundle
        index_bundle(make_bundle("APTHunter", [{
            "id": "public-intel:fixture", "title": "Public fixture",
            "summary": "Referencia pública", "source": "Fixture",
            "observed_at": "2026-12-01T00:00:00Z",
            "kind": "public-report", "entity_values": [],
            "severity": "info", "evidence": {}}]))
        report = sync_search_index(attack_data=ATTACK, kev_catalog=KEV,
                                   data_dir=self.data)
        self.assertEqual(report["indexed"], 5)
        self.assertTrue((self.data / "cisa-kev.json").is_file())
        self.assertEqual(
            len(search_index("T9999.001", ["APTHunter"])), 1)
        self.assertEqual(
            len(search_index("CVE-2026-12345", ["APTHunter"])), 1)
        # Technique disappears from the dataset: ghost pruned, the
        # public-intel row and KEV rows survive an ATT&CK-only sync
        # only if KEV enumeration is also complete (cache exists).
        smaller = {"objects": [o for o in ATTACK["objects"]
                               if o["id"] != "attack-pattern--t1"]}
        (self.data / "enterprise-attack.json").write_text(
            json.dumps(smaller), encoding="utf-8")
        report = sync_search_index(data_dir=self.data)
        self.assertEqual(report["removed"], 1)
        self.assertEqual(search_index("T9999.001", ["APTHunter"]), [])
        self.assertEqual(
            len(search_index("Public fixture", ["APTHunter"])), 1)
        self.assertEqual(
            len(search_index("CVE-2026-12345", ["APTHunter"])), 1)

    def test_corrupt_kev_cache_blocks_kev_prune(self):
        save_kev_cache(KEV, self.data)
        sync_search_index(data_dir=self.data)
        (self.data / "cisa-kev.json").write_text("{broken",
                                                 encoding="utf-8")
        report = sync_search_index(data_dir=self.data)
        self.assertEqual(report["sources"]["kev"]["status"], "partial")
        self.assertEqual(report["removed"], 0)
        from hunter_bridge import search_index
        self.assertEqual(
            len(search_index("CVE-2026-12345", ["APTHunter"])), 1)


if __name__ == "__main__":
    unittest.main()
