import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from streamlit.testing.v1 import AppTest

APP_PATH = str(Path(__file__).resolve().parents[1] / "app.py")


class AppInterfaceTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="hunter-apt-ui-tests-")
        self.addCleanup(directory.cleanup)
        data_directory = tempfile.TemporaryDirectory(prefix="hunter-apt-data-tests-")
        self.addCleanup(data_directory.cleanup)
        self.data_directory = data_directory.name
        objects = [
            {"type": "x-mitre-matrix", "id": "x-mitre-matrix--1", "name": "Enterprise"},
            {"type": "intrusion-set", "id": "intrusion-set--1", "name": "APT29", "aliases": ["APT29", "Cozy Bear"], "description": "Fixture group.", "external_references": [{"url": "https://attack.mitre.org/groups/G0016/"}]},
            {"type": "attack-pattern", "id": "attack-pattern--1", "name": "Fixture Technique", "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "execution"}], "external_references": [{"source_name": "mitre-attack", "external_id": "T1059.001", "url": "https://attack.mitre.org/techniques/T1059/001/"}]},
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
        app = AppTest.from_file(APP_PATH, default_timeout=45)
        app.session_state["active_section"] = "📡 Fuentes"
        app.run()
        self.assertEqual(len(app.exception), 0)
        read.assert_not_called()
        self.assertIn("Consultar fuentes seleccionadas", [button.label for button in app.button])

    def test_loaded_source_offers_case_handoff_without_fetching(self):
        app = AppTest.from_file(APP_PATH, default_timeout=45)
        app.session_state["active_section"] = "📡 Fuentes"
        app.session_state["public_intel_results"] = {"Fixture": {"status": "success", "observed_at": "2026-12-02T00:00:00Z", "items": [{"id": "fixture", "title": "Example", "source": "Fixture", "source_url": "https://example.org", "kind": "public-report"}]}}
        app.run()
        self.assertEqual(len(app.exception), 0)
        self.assertIn("Añadir al expediente", [expander.label for expander in app.expander])

    def test_app_renders_all_feature_tabs_without_exceptions(self):
        app = AppTest.from_file(APP_PATH, default_timeout=45)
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
        app = AppTest.from_file(APP_PATH, default_timeout=45).run()
        app.text_input[0].set_value("APT29").run()
        self.assertEqual(len(app.exception), 0)
        self.assertEqual(app.session_state["group_query"], "APT29")
        self.assertIn("1 resultado(s)", [item.value for item in app.caption])

    def test_navigator_coverage_view_renders_group_layer(self):
        app = AppTest.from_file(APP_PATH, default_timeout=45)
        app.session_state["active_section"] = "🧭 Navigator y cobertura"
        app.run()
        self.assertEqual(len(app.exception), 0)
        self.assertIn("🧭 Navigator y cobertura",
                      app.sidebar.radio[0].options)
        self.assertTrue(any(
            "1 técnica(s) objetivo: T1059.001" in item.value
            for item in app.caption))
        self.assertIn(
            "Descargar capa ATT&CK Navigator (JSON)",
            [item.label for item in app.download_button])
        self.assertTrue(any(
            "origen y la fecha de exportación" in item.value
            for item in app.caption))

    def test_mobile_domain_selection_offers_download_without_crashing(self):
        app = AppTest.from_file(APP_PATH, default_timeout=45).run()
        domain_select = next(
            item for item in app.sidebar.selectbox
            if item.label == "Dataset ATT&CK")
        domain_select.select("Mobile").run()
        self.assertEqual(len(app.exception), 0)
        if any("ATT&CK Mobile" in item.value for item in app.markdown):
            pass  # download offer shown as an actionable error state
        else:
            self.assertTrue(any("Dominio seleccionado:" in item.value and "Mobile" in item.value for item in app.caption))

    def test_map_renders_country_attributions(self):
        app = AppTest.from_file(APP_PATH, default_timeout=45)
        app.session_state["active_section"] = "🗺️ Mapa mundial"
        app.session_state["misp_map_rows"] = [{
            "iso3": "CHN", "country": "China", "group_id": "intrusion-set--1",
            "group": "Example APT", "misp_actor": "Example Actor", "confidence": 50.0,
            "references": ["https://example.org/report"],
        }]
        app.run()
        self.assertEqual(len(app.exception), 0)
        self.assertIn("Países con atribuciones", [item.label for item in app.metric])

    def test_dataset_view_shows_status_without_network(self):
        app = AppTest.from_file(APP_PATH, default_timeout=45)
        app.session_state["active_section"] = "💾 Dataset"
        app.run()
        self.assertEqual(len(app.exception), 0)
        self.assertIn("💾 Dataset", app.sidebar.radio[0].options)
        self.assertTrue(any(
            "Estado del dataset MITRE ATT&CK" in item.value
            for item in app.subheader))
        self.assertTrue(any(
            "sin registro de descarga" in item.value
            for item in app.caption))
        self.assertIn(
            "Comprobar y descargar actualización (con vista previa)",
            [button.label for button in app.button])

    def test_changes_view_without_previous_snapshot_explains_first_update(self):
        app = AppTest.from_file(APP_PATH, default_timeout=45)
        app.session_state["active_section"] = "🗂️ Cambios"
        app.run()
        self.assertEqual(len(app.exception), 0)
        self.assertTrue(any(
            "Todavía no hay un snapshot anterior" in item.value
            for item in app.info))

    def test_changes_view_diffs_previous_and_current_snapshots(self):
        fillers = [
            {"type": "attack-pattern", "id": f"attack-pattern--fixture-{index}",
             "name": f"Fixture {index}"}
            for index in range(110)
        ]
        matrix = {"type": "x-mitre-matrix", "id": "x-mitre-matrix--1",
                  "name": "Enterprise"}
        technique = {"type": "attack-pattern", "id": "attack-pattern--1",
                     "name": "Fixture Technique",
                     "kill_chain_phases": [{"kill_chain_name": "mitre-attack",
                                            "phase_name": "execution"}]}
        current = [matrix, technique, *fillers,
                   {"type": "intrusion-set", "id": "intrusion-set--1",
                    "name": "APT29", "aliases": ["APT29"],
                    "description": "Current fixture group.",
                    "external_references": [
                        {"url": "https://attack.mitre.org/groups/G0016/"}]},
                   {"type": "malware", "id": "malware--new", "name": "New Malware",
                    "external_references": [{"source_name": "mitre-attack",
                                             "external_id": "S9999"}]},
                   {"type": "tool", "id": "tool--1", "name": "Tool New",
                    "external_references": [{"source_name": "mitre-attack",
                                             "external_id": "S8888"}]},
                   {"type": "campaign", "id": "campaign--1",
                    "name": "Fixture Campaign",
                    "external_references": [{"source_name": "mitre-attack",
                                             "external_id": "C0001"}]}]
        previous = [matrix, technique, *fillers,
                    {"type": "intrusion-set", "id": "intrusion-set--1",
                     "name": "APT29", "aliases": ["APT29"],
                     "description": "Previous fixture group.",
                     "external_references": [
                         {"url": "https://attack.mitre.org/groups/G0016/"}]},
                    {"type": "tool", "id": "tool--1", "name": "Tool Old",
                     "external_references": [{"source_name": "mitre-attack",
                                              "external_id": "S8888"}]},
                    {"type": "campaign", "id": "campaign--gone",
                     "name": "Gone Campaign",
                     "external_references": [{"source_name": "mitre-attack",
                                              "external_id": "C0002"}]}]
        for filename, objects in (("enterprise-attack.json", current),
                                  ("enterprise-attack.previous.json", previous)):
            with open(os.path.join(self.data_directory, filename),
                      "w", encoding="utf-8") as handle:
                json.dump({"type": "bundle", "objects": objects}, handle)

        app = AppTest.from_file(APP_PATH, default_timeout=45)
        app.session_state["active_section"] = "🗂️ Cambios"
        app.run()
        self.assertEqual(len(app.exception), 0)
        metrics = {item.label: item.value for item in app.metric}
        # Added: malware + campaign. Removed: old campaign.
        # Modified: group description + tool name.
        self.assertEqual(metrics["Añadidos"], "2")
        self.assertEqual(metrics["Eliminados"], "1")
        self.assertEqual(metrics["Modificados"], "2")
        counts = app.dataframe[0].value
        counts_by_type = {
            row["Tipo"]: (row["Añadidos"], row["Eliminados"], row["Modificados"])
            for _, row in counts.iterrows()
        }
        self.assertEqual(counts_by_type["Grupos"], (0, 0, 1))
        self.assertEqual(counts_by_type["Técnicas"], (0, 0, 0))
        self.assertEqual(counts_by_type["Malware"], (1, 0, 0))
        self.assertEqual(counts_by_type["Herramientas"], (0, 0, 1))
        self.assertEqual(counts_by_type["Campañas"], (1, 1, 0))
        added_detail = app.dataframe[1].value
        self.assertEqual(list(added_detail["Nombre"]),
                         ["New Malware", "Fixture Campaign"])
        self.assertEqual(list(added_detail["ID ATT&CK"]), ["S9999", "C0001"])

        change_radio = next(
            item for item in app.radio if item.label == "Tipo de cambio")
        change_radio.set_value("Modificados").run()
        self.assertEqual(len(app.exception), 0)
        changed_detail = app.dataframe[1].value
        changed_by_name = {
            row["Nombre"]: row for _, row in changed_detail.iterrows()}
        self.assertEqual(changed_by_name["APT29"]["ID ATT&CK"], "G0016")
        self.assertEqual(
            changed_by_name["APT29"]["Campos cambiados"], "description")
        self.assertEqual(
            changed_by_name["Tool New"]["Nombre anterior"], "Tool Old")
        self.assertEqual(
            changed_by_name["Tool New"]["Campos cambiados"], "name")

        type_select = next(
            item for item in app.selectbox if item.label == "Tipo de objeto")
        type_select.set_value("Herramientas").run()
        self.assertEqual(len(app.exception), 0)
        filtered_detail = app.dataframe[1].value
        self.assertEqual(list(filtered_detail["Nombre"]), ["Tool New"])

    def test_activity_page_renders_timeline_and_target_country_map(self):
        app = AppTest.from_file(APP_PATH, default_timeout=45)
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


    def test_language_selector_switches_interface_between_spanish_and_english(self):
        app = AppTest.from_file(APP_PATH, default_timeout=45).run()
        self.assertEqual(len(app.exception), 0)
        language_select = app.sidebar.selectbox[0]
        self.assertEqual(language_select.label, "🌐 Idioma / Language")
        self.assertEqual(language_select.value, "es")
        self.assertIn("Buscar grupos", [item.value for item in app.subheader])
        self.assertEqual(app.sidebar.radio[0].label, "Sección")
        self.assertIn("🗺️ Mapa mundial", app.sidebar.radio[0].options)

        language_select.set_value("en").run()
        self.assertEqual(len(app.exception), 0)
        self.assertIn("Search groups", [item.value for item in app.subheader])
        self.assertEqual(app.sidebar.radio[0].label, "Section")
        self.assertIn("🗺️ World map", app.sidebar.radio[0].options)
        self.assertIn("🧬 Techniques → groups", app.sidebar.radio[0].options)
        # The internal view value is language-independent.
        self.assertEqual(app.sidebar.radio[0].value, "🔎 Grupos")
        self.assertTrue(
            {"Groups", "Techniques", "Campaigns"}.issubset(
                {item.label for item in app.metric}))
        self.assertTrue(
            {"Countries", "Sectors", "Documented techniques"}.issubset(
                {item.label for item in app.multiselect}))
        self.assertIn("Add to case", [item.label for item in app.expander])
        self.assertTrue(any(
            "result(s)" in item.value for item in app.caption))

        # A fresh session defaults back to Spanish. (AppTest cannot
        # re-run the same tree after format_func labels change language,
        # even though the widget values are stable in a real session.)
        spanish = AppTest.from_file(APP_PATH, default_timeout=45).run()
        self.assertEqual(len(spanish.exception), 0)
        self.assertIn("Buscar grupos",
                      [item.value for item in spanish.subheader])
        self.assertIn("Añadir al expediente",
                      [item.label for item in spanish.expander])

    def test_english_techniques_to_groups_and_navigator_coverage(self):
        app = AppTest.from_file(APP_PATH, default_timeout=45)
        app.session_state["ui_language"] = "en"
        app.session_state["active_section"] = "🧬 Técnicas → grupos"
        app.session_state["reverse_techniques"] = "T1059.001"
        app.run()
        self.assertEqual(len(app.exception), 0)
        self.assertIn("Which groups use these techniques",
                      [item.value for item in app.subheader])
        self.assertTrue(any(
            "group(s) documented with any of: T1059.001" in item.value
            for item in app.caption))
        self.assertTrue(any(
            "never automatic attribution" in item.value
            for item in app.caption))
        columns = list(app.dataframe[0].value.columns)
        self.assertTrue({"Group", "Matches", "Matching techniques"}
                        .issubset(columns))

        app = AppTest.from_file(APP_PATH, default_timeout=45)
        app.session_state["ui_language"] = "en"
        app.session_state["active_section"] = "🧭 Navigator y cobertura"
        app.run()
        self.assertEqual(len(app.exception), 0)
        self.assertIn("ATT&CK Navigator layer and Sigma coverage",
                      [item.value for item in app.subheader])
        source_radio = next(
            item for item in app.radio if item.label == "Target techniques")
        self.assertIn("Group comparison", source_radio.options)
        self.assertTrue(any(
            "target technique(s): T1059.001" in item.value
            for item in app.caption))
        self.assertIn(
            "Download ATT&CK Navigator layer (JSON)",
            [item.label for item in app.download_button])
        self.assertTrue(any(
            "origin and export date" in item.value
            for item in app.caption))

    def test_english_changes_view_and_public_sources(self):
        with open(os.path.join(self.data_directory,
                               "enterprise-attack.json"),
                  encoding="utf-8") as handle:
            current = json.load(handle)
        previous = json.loads(json.dumps(current))
        for obj in previous["objects"]:
            if obj["type"] == "intrusion-set":
                obj["description"] = "Previous fixture description."
        with open(os.path.join(self.data_directory,
                               "enterprise-attack.previous.json"),
                  "w", encoding="utf-8") as handle:
            json.dump(previous, handle)

        app = AppTest.from_file(APP_PATH, default_timeout=45)
        app.session_state["ui_language"] = "en"
        app.session_state["active_section"] = "🗂️ Cambios"
        app.run()
        self.assertEqual(len(app.exception), 0)
        self.assertIn("Changes between versions",
                      [item.value for item in app.subheader])
        metrics = {item.label: item.value for item in app.metric}
        self.assertEqual(metrics["Added"], "0")
        self.assertEqual(metrics["Removed"], "0")
        self.assertEqual(metrics["Changed"], "1")
        counts = app.dataframe[0].value
        self.assertEqual(
            {row["Type"] for _, row in counts.iterrows()},
            {"Groups", "Techniques", "Malware", "Tools", "Campaigns"})
        change_radio = next(
            item for item in app.radio if item.label == "Change type")
        self.assertEqual(list(change_radio.options),
                         ["Added", "Removed", "Changed"])
        type_select = next(
            item for item in app.selectbox if item.label == "Object type")
        self.assertIn("All", type_select.options)

        app = AppTest.from_file(APP_PATH, default_timeout=45)
        app.session_state["ui_language"] = "en"
        app.session_state["active_section"] = "📡 Fuentes"
        app.session_state["public_intel_results"] = {
            "Fixture": {"status": "success",
                        "observed_at": "2026-12-02T00:00:00Z",
                        "items": [{"id": "fixture", "title": "Example",
                                   "source": "Fixture",
                                   "source_url": "https://example.org",
                                   "kind": "public-report"}]}}
        app.run()
        self.assertEqual(len(app.exception), 0)
        self.assertIn("Query selected sources",
                      [button.label for button in app.button])
        self.assertIn("Add to case", [item.label for item in app.expander])



if __name__ == "__main__":
    unittest.main()
