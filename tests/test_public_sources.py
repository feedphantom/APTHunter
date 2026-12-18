import json
import unittest
from unittest.mock import Mock, patch

from apt_hunter.bundles import groups_bundle, public_source_bundle
from apt_hunter.public_sources import (
    _read,
    load_public_source,
    parse_cert_eu_intelligence,
    parse_misp_ransomware,
)


class PublicIntelligenceTests(unittest.TestCase):
    def test_galaxy_preserves_references_and_rejects_unsafe_urls(self):
        raw = json.dumps({"version": 2, "values": [{"value": "Example", "uuid": "fixed-id", "description": "Reference",
             "meta": {"refs": ["https://example.org/report", "javascript:alert(1)", "https://user:pass@example.org"], "synonyms": ["Alias"]}}, None]}).encode()
        rows = parse_misp_ransomware(raw)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["references"], ["https://example.org/report"])
        self.assertEqual(rows[0]["aliases"], ["Alias"])
        bundle = public_source_bundle(rows, "2026-12-02T00:00:00Z")
        self.assertEqual(bundle["findings"][0]["source"], "MISP Galaxy · Ransomware")
        self.assertEqual(bundle["findings"][0]["kind"], "malware-reference")

    def test_feed_handles_dates_duplicates_html_and_missing_links(self):
        raw = b'''<rss><channel><item><title>Report</title><link>https://cert.europa.eu/report</link>
        <description>&lt;b&gt;Example&lt;/b&gt; &amp;amp; context</description><pubDate>Tue, 01 Dec 2026 10:00:00 +0100</pubDate></item>
        <item><title>Duplicate</title><link>https://cert.europa.eu/report</link></item><item><title>Invalid</title><link>file:///C:/bad</link></item></channel></rss>'''
        rows = parse_cert_eu_intelligence(raw)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["summary"], "Example & context")
        self.assertEqual(rows[0]["event_at"], "2026-12-01T09:00:00+00:00")

    def test_xml_entities_and_invalid_galaxy_are_rejected(self):
        for raw in (b'<!DOCTYPE rss [<!ENTITY x "bad">]><rss/>', b'<html/>'):
            with self.assertRaises(ValueError):
                parse_cert_eu_intelligence(raw)
        with self.assertRaises(ValueError):
            parse_misp_ransomware(b'{"values": {}}')

    @patch("apt_hunter.public_sources.requests.get")
    def test_stream_is_bounded_and_redirects_are_rejected(self, get):
        response = Mock(status_code=200)
        response.iter_content.return_value = [b"12345", b"67890"]
        get.return_value.__enter__.return_value = response
        with self.assertRaises(ValueError):
            _read("https://example.org", 6)
        self.assertFalse(get.call_args.kwargs["allow_redirects"])
        self.assertNotEqual(get.call_args.kwargs.get("verify"), False)
        response.status_code = 302
        with self.assertRaises(ValueError):
            _read("https://example.org", 6)

    @patch("apt_hunter.public_sources._read", side_effect=ValueError("private-detail"))
    def test_failed_source_isolated_without_leaking_error_details(self, read):
        result = load_public_source("MISP Galaxy · Ransomware")
        self.assertEqual(result["status"], "error")
        self.assertEqual(result["items"], [])
        self.assertNotIn("private-detail", result["error"])

    def test_group_export_keeps_source_without_inventing_attribution(self):
        bundle = groups_bundle([{"id": "intrusion-set--1", "name": "Example", "url": "https://attack.mitre.org/groups/G0001", "countries": ["Somewhere"], "aliases": ["Alias"]}], "2026-12-02T00:00:00Z")
        finding = bundle["findings"][0]
        self.assertEqual(finding["source"], "MITRE ATT&CK")
        self.assertEqual(finding.get("event_at"), "")
        self.assertNotIn("countries", finding["evidence"])
        self.assertEqual(finding["entity_values"], ["Example", "G0001", "Alias"])
