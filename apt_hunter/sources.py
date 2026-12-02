"""Adapters for optional public threat and vulnerability data sources."""

from __future__ import annotations

import csv
import datetime as dt
import io
import json
import re
import ssl
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode
from urllib.request import Request, urlopen

import requests

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_CVE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CVE_LIST_BASE_URL = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves"
EPSS_API_URL = "https://api.first.org/data/v1/epss"
MALPEDIA_BASE_URL = "https://malpedia.caad.fkie.fraunhofer.de/api"
MISP_THREAT_ACTORS_URL = "https://raw.githubusercontent.com/MISP/misp-galaxy/main/clusters/threat-actor.json"
EUREPOC_GLOBAL_URL = "https://zenodo.org/records/14965395/files/eurepoc_global_dataset_1_3.csv?download=1"
EUREPOC_MAX_BYTES = 25_000_000
CVE_ID_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


def load_cisa_kev() -> dict:
    response = requests.get(CISA_KEV_URL, timeout=30)
    response.raise_for_status()
    data = response.json()
    if not isinstance(data, dict) or not isinstance(data.get("vulnerabilities"), list):
        raise ValueError("La respuesta de CISA KEV no tiene el formato esperado.")
    return data


def load_misp_threat_actors() -> dict:
    """Fetch and validate MISP's public threat actor attribution cluster."""
    response = requests.get(MISP_THREAT_ACTORS_URL, timeout=30)
    response.raise_for_status()
    data = response.json()
    if not isinstance(data, dict) or not isinstance(data.get("values"), list):
        raise ValueError("La galaxia Threat Actor de MISP no tiene el formato esperado.")
    return data


def load_eurepoc_events() -> list[dict]:
    """Fetch EuRepoC's public snapshot in memory; never write the dataset to disk."""
    request = Request(
        EUREPOC_GLOBAL_URL,
        headers={"Accept": "text/csv", "User-Agent": "APTHunter/1.0"},
    )
    try:
        with urlopen(request, timeout=60, context=ssl.create_default_context()) as response:
            content = response.read(EUREPOC_MAX_BYTES + 1)
    except HTTPError as error:
        raise ValueError(f"EuRepoC respondió HTTP {error.code}.") from error
    except URLError as error:
        raise ValueError(f"No se pudo consultar EuRepoC: {error.reason}") from error
    return parse_eurepoc_events(content)


def parse_eurepoc_events(content: bytes, max_bytes: int = EUREPOC_MAX_BYTES) -> list[dict]:
    """Normalize the EuRepoC CSV while preserving its attribution and source fields."""
    if len(content) > max_bytes:
        raise ValueError("El dataset de EuRepoC supera el límite de descarga permitido.")
    try:
        reader = csv.reader(io.StringIO(content.decode("utf-8-sig", errors="strict")))
        headers = next(reader)
    except (UnicodeDecodeError, StopIteration) as error:
        raise ValueError("El archivo de EuRepoC no contiene una cabecera CSV válida.") from error

    positions: dict[str, list[int]] = {}
    for index, header in enumerate(headers):
        positions.setdefault(header.strip(), []).append(index)
    required = {"incident_id", "name", "start_date", "receiver_country", "source_url"}
    if not required.issubset(positions):
        raise ValueError("El CSV de EuRepoC no contiene los campos esperados.")

    def field(values: list[str], name: str, occurrence: int = 0) -> str:
        indices = positions.get(name, [])
        if occurrence >= len(indices) or indices[occurrence] >= len(values):
            return ""
        return values[indices[occurrence]].strip()

    def split_values(value: str) -> list[str]:
        return sorted({part.strip() for part in value.split(";") if part.strip() and part.strip().casefold() not in {"not available", "unknown"}}, key=str.casefold)

    def parse_date(value: str) -> str | None:
        for date_format in ("%d.%m.%Y", "%Y-%m-%d", "%Y/%m/%d"):
            try:
                return dt.datetime.strptime(value.strip(), date_format).date().isoformat()
            except ValueError:
                pass
        return None

    events = []
    for values in reader:
        if len(events) >= 20_000:
            raise ValueError("El dataset de EuRepoC supera el límite de 20 000 incidentes.")
        incident_id = field(values, "incident_id")
        title = field(values, "name")
        if not incident_id or not title:
            continue
        raw_links = split_values(field(values, "source_url"))
        attribution_links = split_values(field(values, "attribution_source_url"))
        events.append({
            "incident_id": incident_id,
            "title": title,
            "description": field(values, "description"),
            "start_date": parse_date(field(values, "start_date")),
            "end_date": parse_date(field(values, "end_date")),
            "target_names": split_values(field(values, "receiver_name")),
            "target_countries": split_values(field(values, "receiver_country")),
            "target_country_codes": split_values(field(values, "receiver_country_alpha_2_code")),
            "initiator_names": split_values(field(values, "initiator_name")),
            "initiator_countries": split_values(field(values, "initiator_country", 0)),
            "settled_initiator_countries": split_values(field(values, "initiator_country", 1)),
            "attribution_type": field(values, "attribution_type"),
            "attribution_basis": field(values, "attribution_basis"),
            "source_disclosure": field(values, "source_disclosure"),
            "incident_type": field(values, "incident_type"),
            "source_urls": raw_links,
            "attribution_urls": attribution_links,
            "license": "CC BY-NC 4.0",
        })
    if not events:
        raise ValueError("El CSV de EuRepoC no contiene incidentes válidos.")
    return events


def match_eurepoc_events_to_groups(events: list[dict], groups: list[dict]) -> list[dict]:
    """Match exact unambiguous group names/aliases; this is a text match, not validation."""
    alias_groups: dict[str, set[str]] = {}
    group_names: dict[str, str] = {}
    for group in groups:
        group_id = group.get("id")
        if not group_id:
            continue
        group_names[group_id] = group.get("name", group_id)
        for alias in [group.get("name", ""), *group.get("aliases", [])]:
            normalized = str(alias).strip().casefold()
            if len(normalized) >= 4:
                alias_groups.setdefault(normalized, set()).add(group_id)
    exact_aliases = {alias: next(iter(ids)) for alias, ids in alias_groups.items() if len(ids) == 1}
    if not exact_aliases:
        return []
    matcher = re.compile(
        r"(?<!\w)(?:" + "|".join(re.escape(alias) for alias in sorted(exact_aliases, key=len, reverse=True)) + r")(?!\w)",
        re.IGNORECASE,
    )
    matched_events = []
    for event in events:
        text = " ".join([
            str(event.get("title", "")), str(event.get("description", "")),
            " ".join(
                name for name in event.get("initiator_names", [])
                if isinstance(name, str)
            ) if isinstance(event.get("initiator_names", []), (list, tuple, set)) else "",
        ])
        matches = {exact_aliases[match.group(0).casefold()] for match in matcher.finditer(text)}
        if matches:
            row = dict(event)
            row["matched_group_ids"] = sorted(matches)
            row["matched_group_names"] = sorted({group_names[group_id] for group_id in matches}, key=str.casefold)
            matched_events.append(row)
    return sorted(matched_events, key=lambda row: row.get("start_date") or "", reverse=True)


def misp_country_attributions(groups: list[dict], galaxy: dict) -> list[dict]:
    """Link MISP country attributions to ATT&CK groups by ID, then exact alias."""
    import pycountry

    groups_by_attack_id = {}
    groups_by_alias = {}
    for group in groups:
        match = re.search(r"/groups/(G\d{4,})(?:/|$)", group.get("url", ""))
        if match:
            groups_by_attack_id[match.group(1).casefold()] = group
        for label in [group.get("name", ""), *group.get("aliases", [])]:
            if label:
                groups_by_alias.setdefault(label.casefold(), []).append(group)

    results = {}
    for actor in galaxy.get("values", []):
        if not isinstance(actor, dict):
            continue
        meta = actor.get("meta", {})
        if not isinstance(meta, dict):
            continue
        country_code = meta.get("country")
        country = pycountry.countries.get(alpha_2=country_code) if isinstance(country_code, str) else None
        if country is None:
            continue

        matched_groups = {}
        for attribution in meta.get("name-attribution", []):
            if isinstance(attribution, str):
                match = re.search(r"\b(G\d{4,})\b", attribution, re.IGNORECASE)
                if match and match.group(1).casefold() in groups_by_attack_id:
                    group = groups_by_attack_id[match.group(1).casefold()]
                    matched_groups[group["id"]] = group
        if not matched_groups:
            synonyms = meta.get("synonyms", [])
            if not isinstance(synonyms, list):
                synonyms = []
            for label in [actor.get("value", ""), *synonyms]:
                candidates = groups_by_alias.get(label.casefold(), []) if isinstance(label, str) else []
                if len(candidates) == 1:
                    group = candidates[0]
                    matched_groups[group["id"]] = group

        try:
            confidence = float(meta.get("attribution-confidence"))
        except (TypeError, ValueError):
            confidence = None
        for group in matched_groups.values():
            key = (country.alpha_3, group["id"])
            record = {
                "iso3": country.alpha_3, "country": country.name,
                "group_id": group["id"], "group": group["name"],
                "misp_actor": actor.get("value", ""),
                "confidence": confidence,
                "references": meta.get("refs", []) if isinstance(meta.get("refs"), list) else [],
            }
            current = results.get(key)
            if current is None or (confidence or -1) > (current["confidence"] or -1):
                results[key] = record
    return sorted(results.values(), key=lambda row: (row["country"].casefold(), row["group"].casefold()))


def lookup_nvd_cve(cve_id: str, api_key: str | None = None) -> dict:
    cve_id = cve_id.strip().upper()
    if not CVE_ID_PATTERN.fullmatch(cve_id):
        raise ValueError("Introduce un identificador CVE válido, por ejemplo CVE-2024-1234.")
    headers = {"apiKey": api_key} if api_key else None
    response = requests.get(NVD_CVE_URL, params={"cveId": cve_id}, headers=headers, timeout=25)
    response.raise_for_status()
    data = response.json()
    if not isinstance(data, dict):
        raise ValueError("La respuesta de NVD no tiene el formato esperado.")
    return data


def lookup_cve_record(cve_id: str) -> dict:
    cve_id = cve_id.strip().upper()
    if not CVE_ID_PATTERN.fullmatch(cve_id):
        raise ValueError("Introduce un identificador CVE válido, por ejemplo CVE-2024-1234.")
    year, number = cve_id.split("-")[1:]
    folder = number[:-3] + "xxx"
    url = f"{CVE_LIST_BASE_URL}/{year}/{folder}/{cve_id}.json"
    response = requests.get(url, timeout=25)
    if response.status_code == 404:
        raise ValueError("El registro CVE aún no aparece en la copia pública del CVE List.")
    response.raise_for_status()
    record = response.json()
    if not isinstance(record, dict) or record.get("cveMetadata", {}).get("cveId") != cve_id:
        raise ValueError("El registro recibido no coincide con el CVE solicitado.")
    return record


def lookup_epss(cve_id: str) -> dict | None:
    cve_id = cve_id.strip().upper()
    if not CVE_ID_PATTERN.fullmatch(cve_id):
        raise ValueError("Introduce un identificador CVE válido, por ejemplo CVE-2024-1234.")
    # urllib uses Python's platform trust configuration. On Windows this includes
    # the system certificate stores, which can contain enterprise roots absent
    # from requests' bundled certifi store. TLS verification remains enabled.
    url = f"{EPSS_API_URL}?{urlencode({'cve': cve_id})}"
    request = Request(url, headers={"Accept": "application/json", "User-Agent": "APTHunter/1.0"})
    try:
        with urlopen(request, timeout=20, context=ssl.create_default_context()) as response:
            data = json.loads(response.read().decode("utf-8"))
    except HTTPError as error:
        raise ValueError(f"FIRST EPSS respondió HTTP {error.code}.") from error
    except URLError as error:
        raise ValueError(f"No se pudo consultar FIRST EPSS: {error.reason}") from error
    rows = data.get("data", []) if isinstance(data, dict) else []
    return next((row for row in rows if row.get("cve", "").upper() == cve_id), None)


def search_malpedia(query: str, token: str, entity_type: str = "family"):
    if entity_type not in {"family", "actor"}:
        raise ValueError("Tipo de búsqueda de Malpedia no válido.")
    if not token:
        raise ValueError("Configura MALPEDIA_API_TOKEN en el entorno para consultar Malpedia.")
    endpoint = f"{MALPEDIA_BASE_URL}/find/{entity_type}/{quote(query.strip(), safe='')}"
    response = requests.get(endpoint, headers={"Authorization": f"apitoken {token}"}, timeout=25)
    response.raise_for_status()
    return response.json()


def parse_custom_file(filename: str, content: bytes, max_bytes: int = 5_000_000) -> list[dict]:
    """Parse user-provided CSV/JSON without merging it into ATT&CK attributions."""
    if len(content) > max_bytes:
        raise ValueError("El archivo supera el límite de 5 MB.")
    suffix = filename.lower().rsplit(".", 1)[-1]
    text = content.decode("utf-8-sig")
    if suffix == "csv":
        records = list(csv.DictReader(io.StringIO(text)))
    elif suffix == "json":
        data = json.loads(text)
        if isinstance(data, list):
            records = data
        elif isinstance(data, dict):
            candidates = next((data[key] for key in ("records", "groups", "items") if isinstance(data.get(key), list)), None)
            records = candidates if candidates is not None else [data]
        else:
            raise ValueError("El JSON debe ser un objeto o una lista de objetos.")
    else:
        raise ValueError("Usa un archivo CSV o JSON.")
    if not all(isinstance(row, dict) for row in records):
        raise ValueError("Cada registro del archivo debe ser un objeto.")
    if len(records) > 20_000:
        raise ValueError("El archivo supera el límite de 20 000 registros.")
    return [{**row, "_source": "custom"} for row in records]


def nvd_summary(response: dict) -> dict | None:
    vulnerabilities = response.get("vulnerabilities", [])
    if not vulnerabilities:
        return None
    cve = vulnerabilities[0].get("cve", {})
    description = next((item.get("value", "") for item in cve.get("descriptions", [])
                        if item.get("lang") == "en"), "")
    metrics = cve.get("metrics", {})
    cvss = None
    for metric_name in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(metric_name, [])
        if entries:
            metric = entries[0].get("cvssData", {})
            cvss = {"version": metric.get("version"), "score": metric.get("baseScore"),
                    "severity": metric.get("baseSeverity") or entries[0].get("baseSeverity")}
            break
    weaknesses = sorted({item.get("value", "") for weakness in cve.get("weaknesses", [])
                         for item in weakness.get("description", []) if item.get("value")})
    return {"id": cve.get("id", ""), "description": description, "cvss": cvss,
            "weaknesses": weaknesses,
            "published": cve.get("published", ""), "last_modified": cve.get("lastModified", ""),
            "references": [item.get("url") for item in cve.get("references", []) if item.get("url")],
            "cve_url": f"https://www.cve.org/CVERecord?id={cve.get('id', '')}",
            "nvd_url": f"https://nvd.nist.gov/vuln/detail/{cve.get('id', '')}"}
