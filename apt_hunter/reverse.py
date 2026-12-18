"""Reverse lookup: which known groups use a set of ATT&CK techniques?

Input comes from ReverseHunter capability leads (deep link or
``hunter.bundle/v1`` export) or manual entry. The result is context for
an analyst, never an attribution: many groups share common techniques.
"""
from __future__ import annotations

import json
import re
from typing import Any

from apt_hunter.core import attack_external_id

_TECHNIQUE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.IGNORECASE)


def parse_technique_ids(value: Any) -> list[str]:
    """Extract sorted, de-duplicated technique IDs from text or a bundle.

    Accepts free text (``"T1055, t1547.001"``), a list, or a
    ``hunter.bundle/v1`` dict whose findings carry ``evidence.technique``
    or ``evidence.techniques`` (ReverseHunter static/sandbox bundles).
    """
    found: set[str] = set()
    if isinstance(value, dict):
        for finding in value.get("findings", []) if isinstance(value.get("findings"), list) else []:
            if not isinstance(finding, dict):
                continue
            evidence = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
            for key in ("technique", "techniques"):
                found.update(parse_technique_ids(evidence.get(key)))
            found.update(_TECHNIQUE.findall(str(finding.get("title", ""))))
    elif isinstance(value, (list, tuple, set)):
        for item in value:
            found.update(parse_technique_ids(item))
    elif isinstance(value, str):
        found.update(match.upper() for match in _TECHNIQUE.findall(value))
    return sorted(found)


def parse_bundle_techniques(raw: bytes | str) -> list[str]:
    """Technique IDs from a hunter.bundle/v1 JSON payload; [] if invalid."""
    try:
        data = json.loads(raw)
    except (ValueError, TypeError):
        return []
    return parse_technique_ids(data) if isinstance(data, dict) else []


def _matches(query_id: str, technique_id: str) -> str:
    """'exact', 'parent' (query is a sub-technique of the used technique
    or vice versa) or ''."""
    if query_id == technique_id:
        return "exact"
    if query_id.split(".")[0] == technique_id.split(".")[0]:
        return "parent"
    return ""


def groups_for_techniques(index: dict, technique_ids) -> list[dict]:
    """Groups documented as using any of *technique_ids*, best overlap first.

    *index* is the dict from :func:`apt_hunter.core.build_attack_index`.
    Each row: group name/aliases/ATT&CK ID/URL, matched query IDs with
    match kind, and ``matched``/``queried`` counts. No attribution is
    implied; ordering is only by overlap size.
    """
    queried = parse_technique_ids(list(technique_ids or []))
    if not queried:
        return []
    by_id = index.get("by_id", {})
    techniques_by_group = index.get("techniques_by_group", {})
    rows = []
    for group in index.get("groups", []):
        group_id = group.get("id")
        used = []
        for stix_id in techniques_by_group.get(group_id, set()):
            obj = by_id.get(stix_id, {})
            attack_id = attack_external_id(obj)
            if attack_id:
                used.append((attack_id, obj.get("name", "")))
        matched = []
        for query_id in queried:
            kinds = [_matches(query_id, attack_id) for attack_id, _ in used]
            if "exact" in kinds:
                matched.append({"technique": query_id, "match": "exact"})
            elif "parent" in kinds:
                matched.append({"technique": query_id, "match": "parent"})
        if not matched:
            continue
        group_obj = by_id.get(group_id, {})
        rows.append({
            "group": group.get("name", ""),
            "group_attack_id": attack_external_id(group_obj),
            "aliases": group.get("aliases", []),
            "url": group.get("url", ""),
            "matched": len(matched),
            "queried": len(queried),
            "matched_techniques": matched,
            "used_techniques": sorted({f"{tid} {name}".strip() for tid, name in used}),
        })
    rows.sort(key=lambda r: (-r["matched"], r["group"].casefold()))
    return rows
