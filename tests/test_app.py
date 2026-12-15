import json
import unittest
import os
import tempfile
from unittest.mock import patch

from streamlit.testing.v1 import AppTest


class AppInterfaceTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="hunter-apt-ui-tests-")
        self.addCleanup(directory.cleanup)
        data_directory = tempfile.TemporaryDirectory(prefix="hunter-apt-data-tests-")
        self.addCleanup(data_directory.cleanup)
        objects = [
            {"type": "x-mitre-matrix", "id": "x-mitre-matrix--1", "name": "Enterprise"},
            {"type": "intrusion-set", "id": "intrusion-set--1", "name": "APT29", "aliases": ["APT29", "Cozy Bear"], "description": "Fixture group.", "external_references": [{"url": "https://attack.mitre.org/groups/G0016/"}]},
            {"type": "attack-pattern", "id": "attack-pattern--1", "name": "Fixture Technique", "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "execution"}]},
            {"type": "relationship", "id": "relationship--1", "relationship_type": "uses", "source_ref": "intrusion-set--1", "target_ref": "attack-pattern--1"},
        ]
        objects.extend(
            {"type": "attack-pattern", "id": f"attack-pattern--fixture-{index}", "name": f"Fixture {index}"}
            for index in range(110)
        )
        with open(os.path.join(data_directory.name, "enterprise-attack.json"), "w", encoding="utf-8") as handle:
            json.dump({"type": "bundle", "objects": objects}, handle)
        env = patch.dict(os.environ, {"HUNTER_SUITE_DIR": directory.name, "APTHUNTER_DATA_DIR": data_directory.name})
        env.start()
        self.addCleanup(env.stop)

    @patch("apt_hunter.public_sources._read")
    def test_public_sources_section_is_on_demand(self, read):
        app = AppTest.from_file("app.py", default_timeout=45)
        app.session_state["active_section"] = "📡 Fuentes"
        app.run()
        self.assertEqual(len(app.exception), 0)
        read.assert_not_called()
        self.assertIn("Consultar fuentes seleccionadas", [button.label for button in app.button])

    def test_loaded_source_offers_case_handoff_without_fetching(self):
        app = AppTest.from_file("app.py", default_timeout=45)
        app.session_state["active_section"] = "📡 Fuentes"
        app.session_state["public_intel_results"] = {"Fixture": {"status": "success", "observed_at": "2026-12-02T00:00:00Z", "items": [{"id": "fixture", "title": "Example", "source": "Fixture", "source_url": "https://example.org", "kind": "public-report"}]}}
        app.run()
        self.assertEqual(len(app.exception), 0)
        self.assertIn("Añadir al expediente", [expander.label for expander in app.expander])

    def test_app_renders_all_feature_tabs_without_exceptions(self):
        app = AppTest.from_file("app.py", default_timeout=45)
        app.session_state["active_section"] = "🔎 Grupos"
        app.run()
        self.assertEqual(len(app.exception), 0)
        self.assertEqual(len(app.tabs), 0)
        self.assertEqual(app.sidebar.radio[0].label, "Sección")
        self.assertIn("🗺️ Mapa mundial", app.sidebar.radio[0].options)
        self.assertIn("📅 Actividad APT", app.sidebar.radio[0].options)
        labels = {item.label for item in app.multiselect}
        self.assertTrue({"Países", "Sectores", "Técnicas documentadas"}.issubset(labels))

    def test_search_filter_reruns_and_keeps_query(self):
        app = AppTest.from_file("app.py", default_timeout=45).run()
        app.text_input[0].set_value("APT29").run()
        self.assertEqual(len(app.exception), 0)
        self.assertEqual(app.session_state["group_query"], "APT29")
        self.assertIn("1 resultado(s)", [item.value for item in app.caption])

    def test_mobile_domain_selection_offers_download_without_crashing(self):
        app = AppTest.from_file("app.py", default_timeout=45).run()
        app.sidebar.selectbox[0].select("Mobile").run()
        self.assertEqual(len(app.exception), 0)
        if app.error:
            self.assertTrue(any("ATT&CK Mobile" in item.value for item in app.error))
        else:
            self.assertTrue(any("Dominio seleccionado:" in item.value and "Mobile" in item.value for item in app.caption))

    def test_map_renders_country_attributions(self):
        app = AppTest.from_file("app.py", default_timeout=45)
        app.session_state["active_section"] = "🗺️ Mapa mundial"
        app.session_state["misp_map_rows"] = [{
            "iso3": "CHN", "country": "China", "group_id": "intrusion-set--1",
            "group": "Example APT", "misp_actor": "Example Actor", "confidence": 50.0,
            "references": ["https://example.org/report"],
        }]
        app.run()
        self.assertEqual(len(app.exception), 0)
        self.assertIn("Países con atribuciones", [item.label for item in app.metric])

    def test_activity_page_renders_timeline_and_target_country_map(self):
        app = AppTest.from_file("app.py", default_timeout=45)
        app.session_state["active_section"] = "📅 Actividad APT"
        app.session_state["eurepoc_events"] = []
        app.session_state["eurepoc_matched_events"] = [{
            "incident_id": "42", "title": "APT29 activity against Example", "description": "Incident description",
            "start_date": "2024-12-19", "target_names": ["Example Corp"],
            "target_countries": ["United States"], "initiator_names": ["APT29"],
            "initiator_countries": ["Russia"], "attribution_type": "Official report",
            "attribution_basis": "Public attribution", "source_disclosure": "Public",
            "incident_type": "Espionage", "source_urls": ["https://example.org/report"],
            "attribution_urls": [], "license": "CC BY-NC 4.0",
            "matched_group_ids": ["intrusion-set--1"], "matched_group_names": ["APT29"],
        }]
        app.run()
        self.assertEqual(len(app.exception), 0)
        self.assertIn("Incidentes enlazados", [item.label for item in app.metric])


if __name__ == "__main__":
    unittest.main()
