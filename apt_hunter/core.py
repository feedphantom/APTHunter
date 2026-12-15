"""Load and normalize MITRE ATT&CK Enterprise data for both interfaces."""

from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any

import requests

DATA_DIR = Path(__file__).resolve().parent.parent / "data"


def attack_datasets() -> dict[str, Path]:
    """Return dataset paths, allowing tests/deployments to override the data dir."""
    data_dir = Path(os.getenv("APTHUNTER_DATA_DIR", DATA_DIR))
    return {
        "Enterprise": data_dir / "enterprise-attack.json",
        "Mobile": data_dir / "mobile-attack.json",
        "ICS": data_dir / "ics-attack.json",
    }


ATTACK_DATASETS = attack_datasets()
ATTACK_URLS = {
    "Enterprise": "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json",
    "Mobile": "https://raw.githubusercontent.com/mitre/cti/master/mobile-attack/mobile-attack.json",
    "ICS": "https://raw.githubusercontent.com/mitre/cti/master/ics-attack/ics-attack.json",
}
DATA_FILE = ATTACK_DATASETS["Enterprise"]
MITRE_URL = ATTACK_URLS["Enterprise"]


def validate_attack_bundle(data: Any) -> dict:
    """Reject malformed or clearly incomplete ATT&CK bundles."""
    if not isinstance(data, dict) or not isinstance(data.get("objects"), list):
        raise ValueError("El archivo no contiene un bundle STIX válido: falta objects.")
    objects = data["objects"]
    if len(objects) < 100 or not any(
        isinstance(obj, dict) and obj.get("type") == "x-mitre-matrix"
        for obj in objects
    ):
        raise ValueError("El bundle no parece contener ATT&CK Enterprise completo.")
    if not any(
        isinstance(obj, dict) and obj.get("type") == "intrusion-set"
        for obj in objects
    ):
        raise ValueError("El bundle no contiene grupos de ATT&CK.")
    return data


def load_attack_bundle(path: Path = DATA_FILE) -> dict:
    with path.open("r", encoding="utf-8") as handle:
        return validate_attack_bundle(json.load(handle))


def bundle_fingerprint(data: dict) -> str:
    payload = json.dumps(data, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


# Object types shown in the snapshot diff view, in display order.
ATTACK_DIFF_TYPES = ("intrusion-set", "attack-pattern", "malware", "tool", "campaign")

_ATTACK_ID_PATTERN = re.compile(r"[A-Za-z]{1,3}\d{3,}(?:\.\d+)?")


def attack_external_id(obj: dict) -> str:
    """Return the ATT&CK ID (G0016, T1059.001, S0154, C0022, ...) or "".

    Prefers the ``external_id`` of the ``mitre-attack`` external reference,
    then any other matching ``external_id``, then an ATT&CK ID appearing as
    a path segment of a reference URL.
    """
    references = obj.get("external_references")
    if not isinstance(references, list):
        return ""
    refs = [ref for ref in references if isinstance(ref, dict)]
    for ref in refs:
        external_id = ref.get("external_id")
        if (
            ref.get("source_name") == "mitre-attack"
            and isinstance(external_id, str)
            and _ATTACK_ID_PATTERN.fullmatch(external_id)
        ):
            return external_id
    for ref in refs:
        external_id = ref.get("external_id")
        if isinstance(external_id, str) and _ATTACK_ID_PATTERN.fullmatch(external_id):
            return external_id
    for ref in refs:
        url = ref.get("url")
        if isinstance(url, str):
            for segment in url.split("/"):
                if _ATTACK_ID_PATTERN.fullmatch(segment):
                    return segment
    return ""


def _changed_fields(previous_obj: dict, current_obj: dict) -> list[str]:
    """Top-level fields whose values differ, ignoring the ``modified`` stamp.

    A snapshot that only bumps ``modified`` timestamps carries no content
    change, so it is not reported as a modification.
    """
    missing = object()
    return sorted(
        key
        for key in set(previous_obj) | set(current_obj)
        if key != "modified"
        and previous_obj.get(key, missing) != current_obj.get(key, missing)
    )


def compare_attack_bundles(previous: dict, current: dict) -> dict:
    """Summarize object additions, removals, and changes between two bundles.

    Objects are matched by STIX ID. Each entry carries the STIX ``id``, the
    object ``type``, its ``name`` and its ATT&CK ID as ``attack_id`` (""
    when the object has none). Changed entries also carry
    ``changed_fields`` (see :func:`_changed_fields`) and ``previous_name``.
    """
    old_objects = {
        obj["id"]: obj for obj in previous.get("objects", [])
        if isinstance(obj, dict) and isinstance(obj.get("id"), str)
    }
    new_objects = {
        obj["id"]: obj for obj in current.get("objects", [])
        if isinstance(obj, dict) and isinstance(obj.get("id"), str)
    }

    def summary(object_id: str, obj: dict) -> dict:
        return {
            "id": object_id,
            "type": obj.get("type", "unknown"),
            "name": obj.get("name") or obj.get("relationship_type") or object_id,
            "attack_id": attack_external_id(obj),
        }

    old_ids, new_ids = set(old_objects), set(new_objects)
    added = [summary(item, new_objects[item]) for item in sorted(new_ids - old_ids)]
    removed = [summary(item, old_objects[item]) for item in sorted(old_ids - new_ids)]
    changed = []
    for item in sorted(old_ids & new_ids):
        fields = _changed_fields(old_objects[item], new_objects[item])
        if not fields:
            continue
        entry = summary(item, new_objects[item])
        if not entry["attack_id"]:
            entry["attack_id"] = attack_external_id(old_objects[item])
        entry["previous_name"] = old_objects[item].get("name") or item
        entry["changed_fields"] = fields
        changed.append(entry)
    return {"added": added, "removed": removed, "changed": changed}


def attack_snapshot_diff(previous: dict | None, current: dict) -> dict:
    """Diff two ATT&CK snapshots for the entity types shown in the UI.

    Returns ``{"has_previous": bool, "types": {...}, "totals": {...}}``
    where ``types`` maps each type in :data:`ATTACK_DIFF_TYPES` (groups,
    techniques, malware, tools, campaigns) to its ``added`` / ``removed`` /
    ``changed`` entries from :func:`compare_attack_bundles`, sorted by
    name, and ``totals`` sums those counts across the five types. Other
    STIX objects (relationships, mitigations, ...) are excluded here; use
    :func:`compare_attack_bundles` for the unfiltered comparison. An object
    whose STIX type changed is reported under its current type.

    ``previous=None`` means no previous snapshot has been retained yet:
    the result has ``has_previous`` set to ``False`` and empty lists, so
    callers can show a "first comparison pending" message instead of
    reporting every current object as added. No network access is used.
    """
    types = {
        object_type: {"added": [], "removed": [], "changed": []}
        for object_type in ATTACK_DIFF_TYPES
    }
    if previous is None:
        return {
            "has_previous": False,
            "types": types,
            "totals": {"added": 0, "removed": 0, "changed": 0},
        }
    diff = compare_attack_bundles(previous, current)
    for change_kind in ("added", "removed", "changed"):
        for entry in diff[change_kind]:
            bucket = types.get(entry["type"])
            if bucket is not None:
                bucket[change_kind].append(entry)
    for bucket in types.values():
        for entries in bucket.values():
            entries.sort(
                key=lambda entry: (
                    str(entry["name"]).casefold(),
                    entry["attack_id"],
                    entry["id"],
                )
            )
    totals = {
        change_kind: sum(len(bucket[change_kind]) for bucket in types.values())
        for change_kind in ("added", "removed", "changed")
    }
    return {"has_previous": True, "types": types, "totals": totals}


def download_attack_bundle(domain: str = "Enterprise") -> dict:
    if domain not in ATTACK_URLS:
        raise ValueError(f"Dominio ATT&CK desconocido: {domain}")
    response = requests.get(ATTACK_URLS[domain], timeout=30)
    response.raise_for_status()
    return validate_attack_bundle(response.json())


def _values(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value] if value else []
    if isinstance(value, (list, tuple, set)):
        return [item for item in value if isinstance(item, str) and item]
    return []


def _active(obj: dict) -> bool:
    return not obj.get("revoked", False) and not obj.get("x_mitre_deprecated", False)


def _mitre_url(obj: dict) -> str:
    for ref in obj.get("external_references", []):
        url = ref.get("url", "")
        if isinstance(url, str) and url.startswith("https://attack.mitre.org/"):
            return url
    return ""


def _plain_description(value: Any) -> str:
    description = value if isinstance(value, str) else ""
    description = re.sub(r"\[(.*?)\]\((.*?)\)", r"\1", description)
    description = re.sub(r"\*\*([^*]+)\*\*", r"\1", description)
    description = re.sub(r"\*([^*]+)\*", r"\1", description)
    description = re.sub(r"__([^_]+)__", r"\1", description)
    description = re.sub(r"_([^_]+)_", r"\1", description)
    return re.sub(r"\s+", " ", description).strip()


def build_attack_index(data: dict) -> dict:
    """Build shared object indexes and normalized group records."""
    validate_attack_bundle(data)
    objects = [obj for obj in data["objects"] if isinstance(obj, dict) and _active(obj)]
    by_id = {obj["id"]: obj for obj in objects if isinstance(obj.get("id"), str)}
    by_type: dict[str, list[dict]] = {}
    for obj in objects:
        by_type.setdefault(obj.get("type", ""), []).append(obj)

    relationships = [
        rel for rel in by_type.get("relationship", [])
        if rel.get("source_ref") in by_id and rel.get("target_ref") in by_id
    ]
    techniques_by_group: dict[str, set[str]] = {}
    malware_by_group: dict[str, set[str]] = {}
    tools_by_group: dict[str, set[str]] = {}
    campaigns_by_group: dict[str, set[str]] = {}
    techniques_by_software: dict[str, set[str]] = {}
    mitigations_by_technique: dict[str, set[str]] = {}

    for rel in relationships:
        relation_type = rel.get("relationship_type")
        source_id, target_id = rel["source_ref"], rel["target_ref"]
        source_type = by_id[source_id].get("type")
        target_type = by_id[target_id].get("type")
        if relation_type == "uses":
            if source_type == "intrusion-set":
                target_map = {
                    "attack-pattern": techniques_by_group,
                    "malware": malware_by_group,
                    "tool": tools_by_group,
                }.get(target_type)
                if target_map is not None:
                    target_map.setdefault(source_id, set()).add(target_id)
            elif source_type in {"malware", "tool"} and target_type == "attack-pattern":
                techniques_by_software.setdefault(source_id, set()).add(target_id)
        elif relation_type == "mitigates" and source_type == "course-of-action" and target_type == "attack-pattern":
            mitigations_by_technique.setdefault(target_id, set()).add(source_id)
        elif relation_type == "attributed-to" and source_type == "campaign" and target_type == "intrusion-set":
            campaigns_by_group.setdefault(target_id, set()).add(source_id)

    groups = []
    for group in by_type.get("intrusion-set", []):
        group_id = group.get("id")
        technique_objects = [
            by_id[item] for item in techniques_by_group.get(group_id, set())
            if item in by_id and by_id[item].get("type") == "attack-pattern"
        ]
        tactics = {
            phase.get("phase_name")
            for technique in technique_objects
            for phase in technique.get("kill_chain_phases", [])
            if str(phase.get("kill_chain_name", "")).startswith("mitre-") and phase.get("phase_name")
        }
        def names(ids: set[str]) -> list[str]:
            return sorted({by_id[item].get("name", "") for item in ids if item in by_id and by_id[item].get("name")})
        groups.append({
            "id": group_id,
            "name": group.get("name", "N/A"),
            "aliases": _values(group.get("aliases")),
            "description": _plain_description(group.get("description")),
            "url": _mitre_url(group),
            "tactics": sorted(tactics),
            "techniques": sorted({obj.get("name", "") for obj in technique_objects if obj.get("name")}),
            "sectors": _values(group.get("x_mitre_targeted_sector")),
            "countries": _values(group.get("country")) or _values(group.get("x_mitre_countries")),
            "malware": names(malware_by_group.get(group_id, set())),
            "tools": names(tools_by_group.get(group_id, set())),
            "campaigns": names(campaigns_by_group.get(group_id, set())),
        })

    return {
        "objects": objects, "by_id": by_id, "by_type": by_type,
        "relationships": relationships, "groups": groups,
        "techniques_by_group": techniques_by_group,
        "malware_by_group": malware_by_group,
        "tools_by_group": tools_by_group,
        "campaigns_by_group": campaigns_by_group,
        "techniques_by_software": techniques_by_software,
        "mitigations_by_technique": mitigations_by_technique,
    }


def load_apt_groups(domain: str = "Enterprise") -> list[dict]:
    """Load the local dataset, downloading a validated bundle if it is absent."""
    try:
        data_file = attack_datasets()[domain]
        if data_file.exists():
            data = load_attack_bundle(data_file)
        else:
            data = download_attack_bundle(domain)
            data_file.parent.mkdir(parents=True, exist_ok=True)
            temporary = data_file.with_suffix(".json.tmp")
            temporary.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
            temporary.replace(data_file)
        return build_attack_index(data)["groups"]
    except (OSError, ValueError, requests.RequestException) as error:
        print(f"❌ No se pudieron cargar los datos de MITRE ATT&CK: {error}")
        return []
