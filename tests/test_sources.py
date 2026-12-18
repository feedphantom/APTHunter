import json
import unittest
from unittest.mock import Mock, patch

from apt_hunter.sources import (
    lookup_cve_record,
    lookup_epss,
    match_eurepoc_events_to_groups,
    misp_country_attributions,
    nvd_summary,
    parse_custom_file,
    parse_eurepoc_events,
    search_malpedia,
)


class SourceAdapterTests(unittest.TestCase):
    def test_imports_user_csv_and_json_as_custom_source(self):
        csv_rows = parse_custom_file("intel.csv", b"name,alias\nGroup A,Alias A\n")
        json_rows = parse_custom_file("intel.json", b'{"records":[{"name":"Group B"}]}')
        self.assertEqual(csv_rows[0]["_source"], "custom")
        self.assertEqual(csv_rows[0]["name"], "Group A")
        self.assertEqual(json_rows[0]["name"], "Group B")

    def test_custom_file_rejects_oversized_and_non_object_records(self):
        with self.assertRaises(ValueError):
            parse_custom_file("intel.json", b"[]", max_bytes=1)
        with self.assertRaises(ValueError):
            parse_custom_file("intel.json", b"[1,2]")

    def test_nvd_summary_extracts_cvss_weakness_and_links(self):
        response = {"vulnerabilities": [{"cve": {
            "id": "CVE-2025-12345", "descriptions": [{"lang": "en", "value": "Example"}],
            "metrics": {"cvssMetricV31": [{"cvssData": {"version": "3.1", "baseScore": 8.2, "baseSeverity": "HIGH"}}]},
            "weaknesses": [{"description": [{"lang": "en", "value": "CWE-79"}]}],
            "published": "2025-01-01", "lastModified": "2025-01-02", "references": [],
        }}]}
        summary = nvd_summary(response)
        self.assertEqual(summary["cvss"]["score"], 8.2)
        self.assertEqual(summary["weaknesses"], ["CWE-79"])
        self.assertIn("CVE-2025-12345", summary["cve_url"])

    @patch("apt_hunter.sources.requests.get")
    def test_official_cve_record_path_and_id_are_checked(self, request_get):
        response = Mock()
        response.status_code = 200
        response.json.return_value = {"cveMetadata": {"cveId": "CVE-2021-44228"}}
        request_get.return_value = response
        self.assertEqual(lookup_cve_record("CVE-2021-44228")["cveMetadata"]["cveId"], "CVE-2021-44228")
        self.assertIn("/2021/44xxx/CVE-2021-44228.json", request_get.call_args.args[0])

    def test_malpedia_needs_token_before_network_call(self):
        with patch("apt_hunter.sources.requests.get") as request_get:
            with self.assertRaises(ValueError):
                search_malpedia("PlugX", "")
            request_get.assert_not_called()

    def test_misp_country_attribution_matches_attack_id_and_iso_country(self):
        groups = [{"id": "intrusion-set--1", "name": "Example APT", "aliases": [],
                   "url": "https://attack.mitre.org/groups/G0006"}]
        galaxy = {"values": [{"value": "APT1", "meta": {
            "country": "CN", "attribution-confidence": "50",
            "name-attribution": ["G0006:some-uuid"], "refs": ["https://example.org/report"],
        }}]}
        rows = misp_country_attributions(groups, galaxy)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["iso3"], "CHN")
        self.assertEqual(rows[0]["group"], "Example APT")
        self.assertEqual(rows[0]["confidence"], 50.0)

    def test_misp_mapping_ignores_unknown_country_and_unmatched_actor(self):
        groups = [{"id": "intrusion-set--1", "name": "Example", "aliases": [], "url": ""}]
        galaxy = {"values": [{"value": "Unknown", "meta": {"country": "ZZ"}}]}
        self.assertEqual(misp_country_attributions(groups, galaxy), [])

    def test_eurepoc_csv_keeps_target_and_initiator_countries_separate(self):
        csv_text = (
            "incident_id,name,description,start_date,end_date,receiver_name,receiver_country,"
            "initiator_name,initiator_country,settled_initiator,initiator_country,attribution_basis,source_url\n"
            "42,APT29 intrusion,APT29 targeted Example Corp,19.12.2024,19.12.2024,Example Corp,Ukraine,APT29,Russia,True,Russia,Official attribution,https://example.org/report\n"
        )
        events = parse_eurepoc_events(csv_text.encode())
        self.assertEqual(events[0]["start_date"], "2024-12-19")
        self.assertEqual(events[0]["target_countries"], ["Ukraine"])
        self.assertEqual(events[0]["initiator_countries"], ["Russia"])
        self.assertEqual(events[0]["settled_initiator_countries"], ["Russia"])
        self.assertEqual(events[0]["license"], "CC BY-NC 4.0")

    def test_eurepoc_matches_only_unambiguous_complete_apt_aliases(self):
        groups = [
            {"id": "group-apt29", "name": "APT29", "aliases": ["Cozy Bear"]},
            {"id": "group-bear", "name": "Other Group", "aliases": ["Cozy Bear"]},
        ]
        events = [
            {"incident_id": "1", "title": "APT29 activity against victim", "description": "", "initiator_names": []},
            {"incident_id": "2", "title": "Cozy Bear activity", "description": "", "initiator_names": []},
            {"incident_id": "3", "title": "APT290 unrelated", "description": "", "initiator_names": []},
        ]
        matches = match_eurepoc_events_to_groups(events, groups)
        self.assertEqual([(row["incident_id"], row["matched_group_ids"]) for row in matches], [("1", ["group-apt29"])])

    @patch("apt_hunter.sources.urlopen")
    def test_epss_lookup_uses_single_cve_and_returns_daily_score(self, urlopen_mock):
        response = Mock()
        response.__enter__ = Mock(return_value=response)
        response.__exit__ = Mock(return_value=None)
        response.read.return_value = json.dumps({"data": [{"cve": "CVE-2021-44228", "epss": "0.97", "percentile": "0.99", "date": "2026-12-01"}]}).encode()
        urlopen_mock.return_value = response
        self.assertEqual(lookup_epss("CVE-2021-44228")["epss"], "0.97")
        self.assertIn("cve=CVE-2021-44228", urlopen_mock.call_args.args[0].full_url)
        self.assertIsNotNone(urlopen_mock.call_args.kwargs["context"])


if __name__ == "__main__":
    unittest.main()
