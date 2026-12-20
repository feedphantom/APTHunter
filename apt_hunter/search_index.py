"""Project ATT&CK + CISA KEV into the shared Hunter search index.

Until now the suite refresh only indexed ATT&CK intrusion-sets
(``attack-group:``); techniques, software (malware/tools) and the
CISA KEV catalog were invisible to the global search. This module
enumerates the *local* copies — the downloaded Enterprise dataset
(``data/enterprise-attack.json``) and a KEV cache
(``data/cisa-kev.json``) written only when the analyst explicitly
loads the catalog in the UI — and projects them under stable
namespaces:

- ``attack-group:<stix-id>`` (unchanged from the existing refresh)
- ``attack-technique:<stix-id>``
- ``attack-software:<stix-id>`` (malware and tool objects)
- ``kev:<CVE-ID>``

No network happens here: KEV requires one explicit prior load in
APTHunter (which now caches it locally) and ATT&CK requires the
local dataset download the app already offers. HunterSuite's
refresh reads the same local files without importing this app.

Pruning follows the tanda-2 pattern per namespace: only a complete
enumeration (source present, parseable, under the cap) may prune
its namespace; an absent/corrupt/capped source is reported skipped
and its rows are kept. Rows from other routes (``public-intel:``
bundles, case deliveries) are never pruned.
"""
from __future__ import annotations

import json
import os
import re
import tempfile
from pathlib import Path

from .core import DATA_DIR, attack_datasets, attack_external_id

NAMESPACES = ("attack-group:", "attack-technique:",
              "attack-software:", "kev:")
ATTACK_NAMESPACES = NAMESPACES[:3]
MAX_FINDINGS_PER_SOURCE = 20000
MAX_ATTACK_BYTES = 150 * 1024 * 1024
MAX_KEV_BYTES = 64 * 1024 * 1024
KEV_CATALOG_URL = ("https://www.cisa.gov/"
                   "known-exploited-vulnerabilities-catalog")
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)

_TYPE_MAP = {
    "intrusion-set": ("attack-group:", "threat-group-reference"),
    "attack-pattern": ("attack-technique:", "technique-reference"),
    "malware": ("attack-software:", "software-reference"),
    "tool": ("attack-software:", "software-reference"),
}


def kev_cache_path(data_dir=None) -> Path:
    directory = Path(data_dir) if data_dir else Path(
        os.getenv("APTHUNTER_DATA_DIR", DATA_DIR))
    return directory / "cisa-kev.json"


def _external_ref(item: dict) -> tuple[str, str]:
    refs = [ref for ref in item.get("external_references", [])
            if isinstance(ref, dict)
            and ref.get("source_name") == "mitre-attack"]
    external = attack_external_id(item) or next(
        (ref.get("external_id") for ref in refs
         if ref.get("external_id")), "")
    url = next((ref.get("url") for ref in refs if ref.get("url")), "")
    return str(external or ""), str(url or "")


def attack_findings(data: dict, observed_at: str | None = None) -> list[dict]:
    """Group/technique/software findings from a local ATT&CK bundle."""
    from hunter_common import utc_now

    now = observed_at or utc_now()
    findings = []
    for item in data.get("objects", []) if isinstance(data, dict) else []:
        if not isinstance(item, dict):
            continue
        mapping = _TYPE_MAP.get(item.get("type", ""))
        if (mapping is None or item.get("revoked")
                or item.get("x_mitre_deprecated")
                or not item.get("id")):
            continue
        prefix, kind = mapping
        external, url = _external_ref(item)
        name = str(item.get("name") or external or item["id"])
        aliases = [alias for alias in item.get("aliases", [])
                   if isinstance(alias, str) and alias]
        tactics = [phase.get("phase_name")
                   for phase in item.get("kill_chain_phases", [])
                   if isinstance(phase, dict) and phase.get("phase_name")]
        findings.append({
            "id": prefix + str(item["id"]),
            "title": name,
            "summary": str(item.get("description") or "")[:100000],
            "source": "MITRE ATT&CK",
            "source_url": url,
            "observed_at": now,
            "event_at": "",
            "entity_values": list(dict.fromkeys(
                [name, *([external] if external else []), *aliases])),
            "severity": "info",
            "kind": kind,
            "evidence": {
                "attack_id": external,
                "object_type": item.get("type", ""),
                "dataset_modified": item.get("modified", ""),
                "aliases": aliases,
                "tactics": tactics,
                "platforms": [p for p in
                              item.get("x_mitre_platforms", [])
                              if isinstance(p, str)],
                "is_subtechnique": bool(
                    item.get("x_mitre_is_subtechnique")),
            },
        })
    return findings


def kev_findings(catalog: dict,
                 observed_at: str | None = None) -> list[dict]:
    """One finding per KEV entry; severity high = known exploited."""
    from hunter_common import utc_now

    now = observed_at or str(catalog.get("dateReleased") or "") \
        or utc_now()
    findings = []
    entries = catalog.get("vulnerabilities", []) \
        if isinstance(catalog, dict) else []
    for item in entries:
        if not isinstance(item, dict):
            continue
        cve = str(item.get("cveID") or "").strip().upper()
        if not _CVE_RE.fullmatch(cve):
            continue
        vendor = str(item.get("vendorProject") or "")
        product = str(item.get("product") or "")
        name = str(item.get("vulnerabilityName") or cve)
        summary = " ".join(part for part in (
            f"{vendor} {product}.".strip(),
            str(item.get("shortDescription") or ""),
            str(item.get("requiredAction") or "")) if part.strip())
        findings.append({
            "id": "kev:" + cve,
            "title": f"{cve} · {name}",
            "summary": summary[:100000],
            "source": "CISA KEV",
            "source_url": KEV_CATALOG_URL,
            "observed_at": now,
            "event_at": str(item.get("dateAdded") or ""),
            "entity_values": list(dict.fromkeys(
                [cve, *[v for v in (vendor, product) if v]])),
            "severity": "high",
            "kind": "known-exploited-vulnerability",
            "evidence": {
                "cve_id": cve,
                "vendor_project": vendor,
                "product": product,
                "date_added": item.get("dateAdded", ""),
                "due_date": item.get("dueDate", ""),
                "known_ransomware_campaign_use": item.get(
                    "knownRansomwareCampaignUse", ""),
                "catalog_version": catalog.get("catalogVersion", ""),
                "note": ("CISA lists this CVE as known exploited; "
                         "that does not attribute any incident."),
            },
        })
    return findings


def save_kev_cache(catalog: dict, data_dir=None) -> Path:
    """Persist an explicitly loaded KEV catalog for local refresh."""
    if (not isinstance(catalog, dict)
            or not isinstance(catalog.get("vulnerabilities"), list)):
        raise ValueError("Catálogo KEV con formato inesperado")
    path = kev_cache_path(data_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(catalog, ensure_ascii=False)
    if len(text.encode("utf-8")) > MAX_KEV_BYTES:
        raise ValueError("Catálogo KEV demasiado grande para cachear")
    handle, temporary = tempfile.mkstemp(
        prefix=".cisa-kev-", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            stream.write(text)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise
    return path


def _load_json(path: Path, max_bytes: int):
    """Parsed JSON, or None absent; raises ValueError when corrupt."""
    if not path.is_file() or path.is_symlink():
        return None
    if path.stat().st_size > max_bytes:
        raise ValueError(f"{path.name} supera el límite de tamaño")
    return json.loads(path.read_text(encoding="utf-8-sig"))


def enumerate_local(data_dir=None) -> dict:
    """Per-source (findings, complete, detail); findings None = absent.

    ``complete`` False (corrupt file, cap hit) means: index what was
    found if anything, but never prune that namespace.
    """
    directory = Path(data_dir) if data_dir else None
    attack_path = (directory / "enterprise-attack.json") if directory \
        else attack_datasets()["Enterprise"]
    result = {}
    try:
        data = _load_json(attack_path, MAX_ATTACK_BYTES)
        if data is None:
            result["attack"] = (None, False,
                                "dataset ATT&CK local ausente")
        elif not isinstance(data, dict) \
                or not isinstance(data.get("objects"), list):
            result["attack"] = ([], False,
                                "dataset ATT&CK local ilegible")
        else:
            findings = attack_findings(data)
            capped = len(findings) > MAX_FINDINGS_PER_SOURCE
            result["attack"] = (
                findings[:MAX_FINDINGS_PER_SOURCE], not capped,
                "enumeración ATT&CK con tope" if capped else "")
    except (OSError, ValueError) as error:
        result["attack"] = ([], False,
                            f"dataset ATT&CK local ilegible: {error}")
    try:
        catalog = _load_json(kev_cache_path(data_dir), MAX_KEV_BYTES)
        if catalog is None:
            result["kev"] = (None, False,
                             "sin caché KEV local; carga el catálogo "
                             "en APTHunter una vez")
        elif not isinstance(catalog, dict) or not isinstance(
                catalog.get("vulnerabilities"), list):
            result["kev"] = ([], False, "caché KEV local ilegible")
        else:
            findings = kev_findings(catalog)
            capped = len(findings) > MAX_FINDINGS_PER_SOURCE
            result["kev"] = (
                findings[:MAX_FINDINGS_PER_SOURCE], not capped,
                "enumeración KEV con tope" if capped else "")
    except (OSError, ValueError) as error:
        result["kev"] = ([], False, f"caché KEV local ilegible: {error}")
    return result


def sync_search_index(attack_data: dict | None = None,
                      kev_catalog: dict | None = None,
                      data_dir=None) -> dict:
    """Index local ATT&CK/KEV and prune complete namespaces only.

    Explicit ``attack_data``/``kev_catalog`` (the copies the UI just
    loaded) win over the local files; a KEV catalog passed here is
    also cached so later suite refreshes can read it offline.
    """
    sources = enumerate_local(data_dir)
    if attack_data is not None:
        findings = attack_findings(attack_data)
        capped = len(findings) > MAX_FINDINGS_PER_SOURCE
        sources["attack"] = (findings[:MAX_FINDINGS_PER_SOURCE],
                             not capped,
                             "enumeración ATT&CK con tope" if capped
                             else "")
    if kev_catalog is not None:
        save_kev_cache(kev_catalog, data_dir)
        findings = kev_findings(kev_catalog)
        capped = len(findings) > MAX_FINDINGS_PER_SOURCE
        sources["kev"] = (findings[:MAX_FINDINGS_PER_SOURCE],
                          not capped,
                          "enumeración KEV con tope" if capped else "")

    from hunter_bridge import (
        connect,
        index_bundle,
        prune_search_items,
        suite_data_dir,
    )
    from hunter_common import make_bundle

    report = {"indexed": 0, "removed": 0, "sources": {}}
    prune_namespaces: list[str] = []
    keep_ids: set[str] = set()
    for name, namespaces in (("attack", ATTACK_NAMESPACES),
                             ("kev", ("kev:",))):
        findings, complete, detail = sources[name]
        if findings is None:
            report["sources"][name] = {
                "status": "skipped", "indexed": 0, "detail": detail}
            continue
        indexed = 0
        for start in range(0, len(findings), 100):
            indexed += index_bundle(make_bundle(
                "APTHunter", findings[start:start + 100]))
        report["indexed"] += indexed
        report["sources"][name] = {
            "status": "ok" if complete else "partial",
            "indexed": indexed, "detail": detail}
        if complete:
            prune_namespaces.extend(namespaces)
            keep_ids.update(f["id"] for f in findings)
    if prune_namespaces:
        exchange = suite_data_dir() / "exchange.sqlite3"
        if exchange.is_file():
            with connect() as db:
                existing = {row[0] for row in db.execute(
                    "SELECT id FROM search_items WHERE producer=?",
                    ("APTHunter",))}
            keep = {item for item in existing
                    if not item.startswith(tuple(prune_namespaces))}
            report["removed"] = prune_search_items(
                "APTHunter", keep_ids=keep | keep_ids)
    return report
