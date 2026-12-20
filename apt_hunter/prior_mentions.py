"""«Ya visto en la suite» panel for ATT&CK groups and CVEs (tanda 4).

Reuses hunter-shared ``find_prior_mentions`` / ``render_prior_mentions``
exactly as InfoHunter does for domains/IPs: read-only lookup in the
shared local index, no network, no automatic attribution — a prior
match is a lead to verify in its original context, never proof that a
group did anything. When the shared index does not exist yet the
lookup returns [] and the panel says so honestly instead of creating
anything or failing.

Bounds, so a screen never fans out into unbounded index queries:
at most ``MAX_ENTITIES`` entities per panel (group name + first
aliases) and ``MENTIONS_PER_ENTITY`` rows per entity; the groups view
only renders the panel on the first ``MAX_GROUPS_WITH_PANEL`` cards.
The tool's own indexed rows (``attack-group:<id>``, ``kev:<CVE>``) are
excluded so a group/CVE never "warns about itself".
"""
from __future__ import annotations

import re

MAX_ENTITIES = 5
MAX_GROUPS_WITH_PANEL = 10
MENTIONS_PER_ENTITY = 10
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)


def _dedupe(values) -> list[str]:
    from hunter_bridge import normalize_entity

    seen: set[str] = set()
    entities: list[str] = []
    for value in values:
        text = str(value or "").strip()
        normalized = normalize_entity(text)
        # Very short names/aliases match unrelated tokens too easily.
        if len(normalized) < 3 or normalized in seen:
            continue
        seen.add(normalized)
        entities.append(text)
        if len(entities) >= MAX_ENTITIES:
            break
    return entities


def group_entities(group: dict) -> list[str]:
    """Name + first aliases of an ATT&CK group, deduped and capped."""
    aliases = group.get("aliases")
    aliases = aliases if isinstance(aliases, list) else []
    return _dedupe([group.get("name"), *aliases])


def group_exclude(group: dict) -> set[tuple[str, str]]:
    """The group's own indexed row, so it never matches itself."""
    group_id = str(group.get("id") or "").strip()
    return {("APTHunter", "attack-group:" + group_id)} if group_id else set()


def cve_entity(value: object) -> str:
    """Canonical CVE id from user/catalog input, or "" if not a CVE."""
    match = _CVE_RE.search(str(value or ""))
    return match.group(0).upper() if match else ""


def cve_exclude(cve: str) -> set[tuple[str, str]]:
    return {("APTHunter", "kev:" + cve)} if cve else set()


def collect_prior_mentions(entities, exclude=None) -> list[tuple[str, list[dict]]]:
    """[(entity, mentions)] for the capped entity list; []-safe.

    ``find_prior_mentions`` already returns [] when the shared index is
    absent/corrupt and never creates it or touches the network.
    """
    from hunter_bridge import find_prior_mentions

    return [
        (entity, find_prior_mentions(entity, limit=MENTIONS_PER_ENTITY,
                                     exclude=exclude))
        for entity in _dedupe(entities)
    ]


def render_prior_panel(entities, exclude=None, language: str = "es") -> int:
    """Render the «ya visto en la suite» expander; returns mention count."""
    import streamlit as st

    from hunter_bridge import render_prior_mentions
    from hunter_common import t

    collected = collect_prior_mentions(entities, exclude=exclude)
    if not collected:
        return 0
    total = sum(len(mentions) for _entity, mentions in collected)
    with st.expander(t("Ya visto en la suite", "Already seen in the suite")):
        if not total:
            st.caption(t(
                "Sin menciones previas de "
                + ", ".join(f"«{entity}»" for entity, _m in collected)
                + " en el índice compartido local (consulta solo local, "
                "sin red; si el índice aún no existe, no se crea).",
                "No prior mentions of "
                + ", ".join(f"“{entity}”" for entity, _m in collected)
                + " in the local shared index (local-only lookup, no "
                "network; a missing index is not created).",
            ))
        for entity, mentions in collected:
            if mentions:
                render_prior_mentions(entity, mentions, language=language)
        if len(_dedupe(entities)) >= MAX_ENTITIES:
            st.caption(t(
                f"Se consultan como máximo {MAX_ENTITIES} entidades "
                "(nombre y primeros alias) por panel.",
                f"At most {MAX_ENTITIES} entities (name and first "
                "aliases) are checked per panel.",
            ))
    return total
