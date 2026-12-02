<<<<<<< HEAD
from attackcti import attack_client
from pathlib import Path
import json
import re
import requests

DATA_FILE = Path(__file__).resolve().parent.parent / "data" / "enterprise-attack.json"
MITRE_URL = "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"


def _string_values(value):
=======
"""Load and normalize MITRE ATT&CK Enterprise data for both interfaces."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

import requests

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
ATTACK_DATASETS = {
    "Enterprise": DATA_DIR / "enterprise-attack.json",
    "Mobile": DATA_DIR / "mobile-attack.json",
    "ICS": DATA_DIR / "ics-attack.json",
}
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


def compare_attack_bundles(previous: dict, current: dict) -> dict:
    """Summarize object additions, removals, and changes between two bundles."""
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
        }

    old_ids, new_ids = set(old_objects), set(new_objects)
    added = [summary(item, new_objects[item]) for item in sorted(new_ids - old_ids)]
    removed = [summary(item, old_objects[item]) for item in sorted(old_ids - new_ids)]
    changed = [
        {"id": item, "type": new_objects[item].get("type", "unknown"),
         "name": new_objects[item].get("name") or item}
        for item in sorted(old_ids & new_ids)
        if old_objects[item] != new_objects[item]
    ]
    return {"added": added, "removed": removed, "changed": changed}


def download_attack_bundle(domain: str = "Enterprise") -> dict:
    if domain not in ATTACK_URLS:
        raise ValueError(f"Dominio ATT&CK desconocido: {domain}")
    response = requests.get(ATTACK_URLS[domain], timeout=30)
    response.raise_for_status()
    return validate_attack_bundle(response.json())


def _values(value: Any) -> list[str]:
>>>>>>> origin/main
    if isinstance(value, str):
        return [value] if value else []
    if isinstance(value, (list, tuple, set)):
        return [item for item in value if isinstance(item, str) and item]
    return []


<<<<<<< HEAD
def _is_active(obj):
    return not obj.get("revoked", False) and not obj.get("x_mitre_deprecated", False)


def _mitre_url(obj):
    for ref in obj.get("external_references", []):
        url = ref.get("url", "")
        if url.startswith("https://attack.mitre.org/"):
=======
def _active(obj: dict) -> bool:
    return not obj.get("revoked", False) and not obj.get("x_mitre_deprecated", False)


def _mitre_url(obj: dict) -> str:
    for ref in obj.get("external_references", []):
        url = ref.get("url", "")
        if isinstance(url, str) and url.startswith("https://attack.mitre.org/"):
>>>>>>> origin/main
            return url
    return ""


<<<<<<< HEAD
def find_group_by_alias(alias):
    client = attack_client()
    group = client.get_group_by_alias(alias)
    if not group:
        return []
    return [{
        "id": group.get("id"),
        "name": group.get("name"),
        "aliases": _string_values(group.get("aliases")),
        "description": group.get("description", ""),
        "url": _mitre_url(group),
    }]


def _download_attack_data():
    response = requests.get(MITRE_URL, timeout=20)
    response.raise_for_status()
    data = response.json()
    if not isinstance(data, dict) or not isinstance(data.get("objects"), list):
        raise ValueError("MITRE returned an invalid ATT&CK data bundle")
    return data


def load_apt_groups():
    try:
        if DATA_FILE.exists():
            with DATA_FILE.open("r", encoding="utf-8") as handle:
                data = json.load(handle)
        else:
            data = _download_attack_data()
            DATA_FILE.parent.mkdir(parents=True, exist_ok=True)
            temporary_file = DATA_FILE.with_suffix(".json.tmp")
            temporary_file.write_text(
                json.dumps(data, ensure_ascii=False), encoding="utf-8"
            )
            temporary_file.replace(DATA_FILE)
    except (OSError, ValueError, requests.RequestException) as error:
        print(f"❌ No se pudieron cargar los datos de MITRE ATT&CK: {error}")
        return []

    objects = data.get("objects", []) if isinstance(data, dict) else []
    active_objects = [
        obj for obj in objects if isinstance(obj, dict) and _is_active(obj)
    ]
    objects_by_id = {
        obj["id"]: obj for obj in active_objects if isinstance(obj.get("id"), str)
    }
    attack_patterns = {
        object_id: obj
        for object_id, obj in objects_by_id.items()
        if obj.get("type") == "attack-pattern"
    }

    techniques_by_group = {}
    malware_by_group = {}
    tools_by_group = {}
    campaigns_by_group = {}

    for relation in active_objects:
        if relation.get("type") != "relationship":
            continue

        relation_type = relation.get("relationship_type")
        source_id = relation.get("source_ref")
        target_id = relation.get("target_ref")
        if not source_id or not target_id:
            continue

        if relation_type == "uses" and source_id in objects_by_id:
            source = objects_by_id[source_id]
            target = objects_by_id.get(target_id)
            if not target:
                continue
            source_type = source.get("type")
            target_type = target.get("type")
            if source_type == "intrusion-set":
                if target_type == "attack-pattern":
                    techniques_by_group.setdefault(source_id, set()).add(target_id)
                elif target_type == "malware":
                    malware_by_group.setdefault(source_id, set()).add(target_id)
                elif target_type == "tool":
                    tools_by_group.setdefault(source_id, set()).add(target_id)

        elif relation_type == "attributed-to":
            campaign = objects_by_id.get(source_id)
            group = objects_by_id.get(target_id)
            if campaign and campaign.get("type") == "campaign" and group and group.get("type") == "intrusion-set":
                campaigns_by_group.setdefault(target_id, set()).add(source_id)

    groups = []
    for group in active_objects:
        if group.get("type") != "intrusion-set":
            continue

        group_id = group.get("id")
        technique_ids = techniques_by_group.get(group_id, set())
        techniques = [
            attack_patterns[tech_id]
            for tech_id in technique_ids
            if tech_id in attack_patterns
        ]
        tactic_names = {
            phase.get("phase_name")
            for technique in techniques
            for phase in technique.get("kill_chain_phases", [])
            if phase.get("kill_chain_name") == "mitre-attack"
            and phase.get("phase_name")
        }

        sectors = _string_values(group.get("x_mitre_targeted_sector"))
        countries = _string_values(group.get("country")) or _string_values(
            group.get("x_mitre_countries")
        )
        description = group.get("description", "")
        description = re.sub(r"\[(.*?)\]\((.*?)\)", r"\1", description)
        description = re.sub(r"\*\*([^*]+)\*\*", r"\1", description)
        description = re.sub(r"\*([^*]+)\*", r"\1", description)
        description = re.sub(r"__([^_]+)__", r"\1", description)
        description = re.sub(r"_([^_]+)_", r"\1", description)
        description = re.sub(r"\s+", " ", description).strip()

        malware_ids = malware_by_group.get(group_id, set())
        tool_ids = tools_by_group.get(group_id, set())
        campaign_ids = campaigns_by_group.get(group_id, set())

        groups.append({
            "id": group_id,
            "name": group.get("name", "N/A"),
            "aliases": _string_values(group.get("aliases")),
            "description": description,
            "url": _mitre_url(group),
            "tactics": sorted(tactic_names),
            "techniques": sorted({
                technique.get("name", "")
                for technique in techniques
                if technique.get("name")
            }),
            "sectors": sectors,
            "countries": countries,
            "malware": sorted({
                objects_by_id[item_id].get("name", "")
                for item_id in malware_ids
                if item_id in objects_by_id and objects_by_id[item_id].get("name")
            }),
            "tools": sorted({
                objects_by_id[item_id].get("name", "")
                for item_id in tool_ids
                if item_id in objects_by_id and objects_by_id[item_id].get("name")
            }),
            "campaigns": sorted({
                objects_by_id[item_id].get("name", "")
                for item_id in campaign_ids
                if item_id in objects_by_id and objects_by_id[item_id].get("name")
            }),
        })

    return groups
=======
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
        data_file = ATTACK_DATASETS[domain]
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
>>>>>>> origin/main
