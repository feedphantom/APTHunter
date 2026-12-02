"""Suite handoff for visible ATT&CK groups and explicitly loaded public reports."""
from __future__ import annotations

import re
from urllib.parse import urlsplit


def groups_bundle(groups: list[dict], observed_at: str | None = None) -> dict:
    from hunter_common import make_bundle, safe_web_url, utc_now
    observed_at = observed_at or utc_now()
    findings = []
    for group in groups[:2000]:
        name = str(group.get("name") or "Grupo ATT&CK")
        source_url = safe_web_url(group.get("url"))
        attack_id = next((part for part in urlsplit(source_url).path.split("/") if re.fullmatch(r"G\d{4,}", part)), "")
        aliases = group.get("aliases", [])
        aliases = aliases if isinstance(aliases, list) else []
        entity_values = list(dict.fromkeys([name, *([attack_id] if attack_id else []), *[alias for alias in aliases if isinstance(alias, str) and alias]]))
        findings.append({
            "id": "attack-group:" + str(group.get("id") or name), "title": name,
            "summary": str(group.get("description") or "Referencia de grupo publicada en MITRE ATT&CK.")[:6000],
            "source": "MITRE ATT&CK", "source_url": source_url,
            "observed_at": observed_at, "event_at": "", "severity": "info", "kind": "threat-group-reference",
            "entity_values": entity_values,
            "evidence": {key: group.get(key, []) for key in ("id", "aliases", "techniques", "malware", "tools", "campaigns")},
        })
    entities = [{"type": "threat-actor", "value": finding["title"], "label": finding["title"]} for finding in findings]
    return make_bundle("APTHunter", findings, entities=entities)


def public_source_bundle(rows: list[dict], observed_at: str | None = None) -> dict:
    from hunter_common import make_bundle, safe_web_url, utc_now
    observed_at = observed_at or utc_now()
    findings = [{
        "id": "public-intel:" + str(row["id"]), "title": row["title"], "summary": row.get("summary", ""),
        "source": row["source"], "source_url": safe_web_url(row.get("source_url")),
        "observed_at": row.get("observed_at") or observed_at, "event_at": row.get("event_at") or "",
        "entity_values": [row["title"]] if row.get("kind") == "malware-reference" else [],
        "severity": "info", "kind": row.get("kind", "public-report"),
        "evidence": {"references": row.get("references", []), "aliases": row.get("aliases", []),
                     "context": "Referencia pública; no implica atribución ni confirma un incidente."},
    } for row in rows[:2000]]
    entities = [{"type": "malware", "value": finding["title"], "label": finding["title"]} for finding in findings if finding["kind"] == "malware-reference"]
    return make_bundle("APTHunter", findings, entities=entities)
