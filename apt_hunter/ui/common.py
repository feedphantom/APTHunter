"""Shared helpers and cached loaders for APTHunter views.

Moved verbatim from app.py so the view modules stay importable without
executing the Streamlit script. Cached loaders only fetch when a view
calls them (on demand, as before).
"""

from __future__ import annotations

import json
import os
import tempfile
from collections import Counter
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from apt_hunter.core import (
    ATTACK_URLS,
    attack_datasets,
    build_attack_index,
    download_attack_bundle,
    load_attack_bundle,
    validate_attack_bundle,
)
from apt_hunter.dataset import record_download_metadata
from apt_hunter.sources import (
    load_cisa_kev,
    load_eurepoc_events,
    load_misp_threat_actors,
    lookup_cve_record,
    lookup_epss,
    lookup_nvd_cve,
    search_malpedia,
)

ATTACK_BASE_URL = "https://attack.mitre.org"


def _suite_url(variable: str, default: str) -> str:
    candidate = os.getenv(variable, default).strip().rstrip("/")
    try:
        parsed = urlsplit(candidate)
        if (
            parsed.scheme.lower() in {"http", "https"}
            and parsed.hostname
            and parsed.username is None
            and parsed.password is None
            and not any(character.isspace() or character == "\\" for character in candidate)
        ):
            _ = parsed.port  # Reject malformed or out-of-range ports.
            return candidate
    except ValueError:
        pass
    return default


INFOHUNTER_URL = _suite_url("INFOHUNTER_URL", "http://127.0.0.1:8504")


def _values(value) -> list[str]:
    if isinstance(value, str):
        return [value] if value else []
    if isinstance(value, (list, tuple, set)):
        return [item for item in value if isinstance(item, str) and item]
    return []


def _infohunter_news_url(group: dict) -> str:
    labels = list(
        dict.fromkeys(
            label.strip().replace('"', "")
            for label in [group.get("name", ""), *_values(group.get("aliases"))]
            if label.strip()
        )
    )
    terms = []
    for label in labels:
        candidate = terms + [label]
        query_candidate = "(" + " OR ".join('"' + term + '"' for term in candidate) + ")"
        if len(query_candidate) > 170:
            break
        terms = candidate
    query = "(" + " OR ".join('"' + term + '"' for term in terms) + ")"
    base = urlsplit(INFOHUNTER_URL)
    parameters = [(key, value) for key, value in parse_qsl(base.query) if key != "news_query"]
    parameters.append(("news_query", query))
    return urlunsplit((base.scheme, base.netloc, base.path.rstrip("/") + "/", urlencode(parameters), base.fragment))


def load_choices(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def fetch_remote_attack_data(domain: str) -> dict:
    return download_attack_bundle(domain)


def get_cisa_kev() -> dict:
    return load_cisa_kev()


def get_misp_threat_actors() -> dict:
    return load_misp_threat_actors()


def get_eurepoc_events() -> list[dict]:
    return load_eurepoc_events()


def get_nvd_cve(cve_id: str, api_key: str) -> dict:
    return lookup_nvd_cve(cve_id, api_key or None)


def get_cve_record(cve_id: str) -> dict:
    return lookup_cve_record(cve_id)


def get_epss_score(cve_id: str) -> dict | None:
    return lookup_epss(cve_id)


def get_malpedia_matches(query: str, token: str, entity_type: str):
    return search_malpedia(query, token, entity_type)


def get_attack_index(_data: dict, fingerprint: tuple[str, int, int]) -> dict:
    del fingerprint
    return build_attack_index(_data)


def _mitre_link(obj: dict) -> str:
    for ref in obj.get("external_references", []):
        url = ref.get("url", "")
        if isinstance(url, str) and url.startswith(ATTACK_BASE_URL + "/"):
            return url
    return ""


def _spec_version(data: dict) -> str | None:
    for obj in data.get("objects", []):
        if obj.get("type") == "x-mitre-matrix":
            version = obj.get("x_mitre_attack_spec_version")
            if version:
                return str(version)
    return None


def _save_bundle(data: dict, data_file: Path) -> None:
    validate_attack_bundle(data)
    data_file.parent.mkdir(parents=True, exist_ok=True)
    previous_file = data_file.with_name(data_file.stem + ".previous.json")
    if data_file.exists():
        try:
            previous = load_attack_bundle(data_file)
            previous_path = previous_file.with_suffix(".json.tmp")
            previous_path.write_text(json.dumps(previous, ensure_ascii=False), encoding="utf-8")
            previous_path.replace(previous_file)
        except (OSError, ValueError, json.JSONDecodeError):
            pass
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=data_file.parent, delete=False) as handle:
        temporary_path = Path(handle.name)
        json.dump(data, handle, ensure_ascii=False)
        handle.flush()
        os.fsync(handle.fileno())
    temporary_path.replace(data_file)
    domain = next((name for name, path in attack_datasets().items()
                   if path.name == data_file.name), "")
    try:
        record_download_metadata(data_file, domain,
                                 ATTACK_URLS.get(domain, ""), data)
    except OSError:
        pass  # The bundle is saved; a missing sidecar only loses the date.


def _count_values(groups: list[dict], field: str) -> Counter:
    counts = Counter()
    for group in groups:
        counts.update(set(_values(group.get(field))))
    return counts
