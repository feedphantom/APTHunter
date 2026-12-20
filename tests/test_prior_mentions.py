"""«Ya visto en la suite» panel tests: synthetic local index, no network."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from apt_hunter.prior_mentions import (
    MAX_ENTITIES,
    collect_prior_mentions,
    cve_entity,
    cve_exclude,
    group_entities,
    group_exclude,
)
from hunter_bridge import index_bundle
from hunter_common import make_bundle

GROUP = {"id": "intrusion-set--g1", "name": "Fixture Group",
         "aliases": ["FixtureAlias", "fixture group", "FG", "Alias Two",
                     "Alias Three", "Alias Four", "Alias Five"]}


def seed(producer, finding_id, title, summary="", entity_values=(),
         case_id="", case_label=""):
    bundle = make_bundle(producer, [{
        "id": finding_id, "title": title, "summary": summary,
        "source": "Fixture", "entity_values": list(entity_values),
        "observed_at": "2026-12-01T00:00:00Z",
    }])
    index_bundle(bundle, case_id=case_id, case_label=case_label)


class PriorMentionsTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="apt-xref-")
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        env = patch.dict(os.environ, {"HUNTER_SUITE_DIR": directory.name})
        env.start()
        self.addCleanup(env.stop)

    def test_group_entities_capped_deduped_and_short_aliases_dropped(self):
        entities = group_entities(GROUP)
        self.assertEqual(entities[0], "Fixture Group")
        self.assertNotIn("fixture group", entities)  # same normalized form
        self.assertNotIn("FG", entities)  # too short to match safely
        self.assertLessEqual(len(entities), MAX_ENTITIES)

    def test_group_name_entity_match_and_alias_text_mention(self):
        seed("APTHunter", "attack-group:intrusion-set--g1", "Fixture Group",
             entity_values=["Fixture Group", "FixtureAlias"])
        seed("WatchHunter", "w1", "Actor watch",
             entity_values=["Fixture Group"],
             case_id="case-1", case_label="Caso fixture")
        seed("CaseHunter", "c1", "Note",
             summary="Report mentions FixtureAlias in passing")
        collected = dict(collect_prior_mentions(
            group_entities(GROUP), exclude=group_exclude(GROUP)))
        by_producer = {row["producer"]: row
                       for row in collected["Fixture Group"]}
        # Own indexed group row excluded; exact entity match elsewhere.
        self.assertEqual(set(by_producer), {"WatchHunter"})
        self.assertEqual(by_producer["WatchHunter"]["match"], "entity")
        self.assertEqual(by_producer["WatchHunter"]["case_label"],
                         "Caso fixture")
        alias_mentions = collected["FixtureAlias"]
        self.assertEqual([row["producer"] for row in alias_mentions],
                         ["CaseHunter"])
        self.assertEqual(alias_mentions[0]["match"], "mention")

    def test_cve_entity_match_mention_and_own_kev_row_excluded(self):
        self.assertEqual(cve_entity("cve-2026-12345"), "CVE-2026-12345")
        self.assertEqual(cve_entity("not a cve"), "")
        seed("APTHunter", "kev:CVE-2026-12345", "CVE-2026-12345 · Fixture",
             entity_values=["CVE-2026-12345"])
        seed("DetectionHunter", "d1", "Exploit attempt",
             entity_values=["cve-2026-12345"])
        seed("CaseHunter", "c1", "Note",
             summary="Patch CVE-2026-12345 before Friday")
        collected = dict(collect_prior_mentions(
            ["CVE-2026-12345"], exclude=cve_exclude("CVE-2026-12345")))
        mentions = collected["CVE-2026-12345"]
        self.assertEqual({row["producer"]: row["match"] for row in mentions},
                         {"DetectionHunter": "entity",
                          "CaseHunter": "mention"})

    def test_absent_index_is_empty_and_not_created(self):
        missing = self.directory / "not-created"
        with patch.dict(os.environ, {"HUNTER_SUITE_DIR": str(missing)}):
            collected = collect_prior_mentions(group_entities(GROUP))
        self.assertTrue(all(mentions == [] for _e, mentions in collected))
        self.assertFalse(missing.exists())


if __name__ == "__main__":
    unittest.main()
