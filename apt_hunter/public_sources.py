"""Bounded, opt-in public intelligence adapters; importing never fetches data."""
from __future__ import annotations

import hashlib
import html
import json
import re
import time
import xml.etree.ElementTree as ET
from datetime import timezone
from email.utils import parsedate_to_datetime

import requests

MISP_RANSOMWARE_URL = "https://raw.githubusercontent.com/MISP/misp-galaxy/main/clusters/ransomware.json"
CERT_EU_INTELLIGENCE_URL = "https://cert.europa.eu/publications/threat-intelligence-rss"
PUBLIC_SOURCES = {
    "MISP Galaxy · Ransomware": (MISP_RANSOMWARE_URL, 8_000_000),
    "CERT-EU · Threat Intelligence": (CERT_EU_INTELLIGENCE_URL, 2_000_000),
}


def _read(url: str, max_bytes: int) -> bytes:
    started = time.monotonic()
    with requests.get(url, timeout=(5, 15), stream=True, allow_redirects=False,
                      headers={"User-Agent": "APTHunter/1.0", "Accept": "application/json, application/rss+xml"}) as response:
        response.raise_for_status()
        if response.status_code != 200:
            raise ValueError(f"La fuente respondió HTTP {response.status_code}; no se siguen redirecciones.")
        chunks, size = [], 0
        for chunk in response.iter_content(chunk_size=65536):
            size += len(chunk)
            if size > max_bytes or time.monotonic() - started > 25:
                raise ValueError("La fuente supera el límite de tamaño o tiempo permitido.")
            chunks.append(chunk)
        return b"".join(chunks)


def parse_misp_ransomware(raw: bytes) -> list[dict]:
    from hunter_common import safe_web_url
    if len(raw) > PUBLIC_SOURCES["MISP Galaxy · Ransomware"][1]:
        raise ValueError("La galaxia supera el límite permitido.")
    data = json.loads(raw)
    if not isinstance(data, dict) or not isinstance(data.get("values"), list):
        raise ValueError("MISP no devolvió una galaxia válida.")
    rows = []
    for cluster in data["values"][:10000]:
        if not isinstance(cluster, dict) or not isinstance(cluster.get("value"), str):
            continue
        name = cluster["value"].strip()[:300]
        if not name:
            continue
        meta = cluster.get("meta") if isinstance(cluster.get("meta"), dict) else {}
        refs = meta.get("refs", [])
        refs = refs if isinstance(refs, list) else [refs]
        references = list(dict.fromkeys(url for value in refs if (url := safe_web_url(value))))[:20]
        aliases = meta.get("synonyms", [])
        aliases = aliases if isinstance(aliases, list) else [aliases]
        rows.append({
            "id": str(cluster.get("uuid") or hashlib.sha256(name.encode()).hexdigest())[:200],
            "title": name, "summary": str(cluster.get("description") or "")[:4000],
            "source": "MISP Galaxy · Ransomware", "source_url": MISP_RANSOMWARE_URL,
            "references": references, "aliases": [a[:300] for a in aliases if isinstance(a, str)][:30],
            "event_at": None, "kind": "malware-reference", "galaxy_version": data.get("version"),
        })
    return rows


def parse_cert_eu_intelligence(raw: bytes) -> list[dict]:
    from hunter_common import safe_web_url
    if len(raw) > PUBLIC_SOURCES["CERT-EU · Threat Intelligence"][1]:
        raise ValueError("El feed supera el límite permitido.")
    declarations=raw.replace(b"\x00",b"").upper()
    if b"<!DOCTYPE" in declarations or b"<!ENTITY" in declarations:
        raise ValueError("El feed contiene declaraciones XML no permitidas.")
    try:
        document = ET.fromstring(raw)
    except ET.ParseError as error:
        raise ValueError("CERT-EU no devolvió RSS válido.") from error
    if document.tag != "rss":
        raise ValueError("CERT-EU no devolvió RSS válido.")
    rows, seen = [], set()
    for entry in document.findall("./channel/item")[:300]:
        url = safe_web_url(entry.findtext("link"))
        title = (entry.findtext("title") or "").strip()
        if not url or not title or url in seen:
            continue
        seen.add(url)
        published = None
        try:
            date = parsedate_to_datetime(entry.findtext("pubDate") or "")
            if date.tzinfo is not None:
                published = date.astimezone(timezone.utc).isoformat()
        except (ValueError, TypeError, OverflowError):
            pass
        summary = html.unescape(re.sub(r"<[^>]*>", " ", entry.findtext("description") or ""))
        rows.append({
            "id": hashlib.sha256(url.encode()).hexdigest(), "title": title[:500],
            "summary": " ".join(summary.split())[:3000], "source": "CERT-EU · Threat Intelligence",
            "source_url": url, "references": [url], "aliases": [],
            "event_at": published, "kind": "public-report",
        })
    return rows


def load_public_source(source: str) -> dict:
    """One independent result per requested source, with provenance and failure state."""
    from hunter_common import utc_now
    if source not in PUBLIC_SOURCES:
        raise ValueError("Fuente pública no admitida.")
    url, max_bytes = PUBLIC_SOURCES[source]
    observed_at = utc_now()
    try:
        raw = _read(url, max_bytes)
        parser = parse_misp_ransomware if source.startswith("MISP") else parse_cert_eu_intelligence
        items = parser(raw)
        return {"source": source, "source_url": url, "status": "success" if items else "empty",
                "observed_at": observed_at, "items": items, "error": ""}
    except (requests.RequestException, ValueError, UnicodeError) as error:
        return {"source": source, "source_url": url, "status": "error", "items": [],
                "observed_at": observed_at, "error": f"No se pudo leer la fuente ({type(error).__name__})."}
