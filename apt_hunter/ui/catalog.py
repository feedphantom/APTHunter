"""APTHunter Streamlit views (split from app.py; behaviour unchanged).

Each ``render_*`` function receives a :class:`ViewContext` with the data
app.py loaded for the selected ATT&CK domain. Views only read the context
and Streamlit session state; they never fetch on import.
"""

from __future__ import annotations

import streamlit as st

from apt_hunter.ui.common import (
    _mitre_link,
    _values,
)
from hunter_common import t


def render_attack(ctx):
    indexes = ctx.indexes
    st.subheader(t("Tácticas y técnicas", "Tactics and techniques"))
    view = st.radio(
        t("Explorar por", "Explore by"),
        ["Técnica", "Táctica"],
        horizontal=True,
        key="attack_view",
        format_func=lambda value: t(value, {"Técnica": "Technique", "Táctica": "Tactic"}[value]),
    )
    if view == "Técnica":
        search = st.text_input(
            t("Buscar técnica", "Search technique"), placeholder=t("Ej.: PowerShell, T1059…", "E.g. PowerShell, T1059…")
        )
        technique_objects = indexes["by_type"].get("attack-pattern", [])
        if search.strip():
            term = search.strip().casefold()
            technique_objects = [
                obj
                for obj in technique_objects
                if term in obj.get("name", "").casefold()
                or any(term in str(ref.get("external_id", "")).casefold() for ref in obj.get("external_references", []))
            ]
        technique_objects.sort(key=lambda obj: obj.get("name", "").casefold())
        if technique_objects:
            selected_id = st.selectbox(
                t("Selecciona una técnica", "Select a technique"),
                [obj["id"] for obj in technique_objects],
                format_func=lambda object_id: (
                    f"{indexes['by_id'][object_id].get('name') or t('Sin nombre', 'Unnamed')} · "
                    f"{next((ref.get('external_id') for ref in indexes['by_id'][object_id].get('external_references', []) if ref.get('source_name') == 'mitre-attack'), 'ATT&CK')}"
                ),
                key="technique_choice",
            )
            technique = indexes["by_id"][selected_id]
            st.markdown(f"### {technique.get('name') or t('Técnica', 'Technique')}")
            st.text(technique.get("description") or t("Sin descripción disponible.", "No description available."))
            link = _mitre_link(technique)
            if link:
                st.link_button(t("Abrir en MITRE ATT&CK ↗", "Open in MITRE ATT&CK ↗"), link)
            phases = sorted(
                {
                    phase.get("phase_name", "").replace("-", " ").title()
                    for phase in technique.get("kill_chain_phases", [])
                    if phase.get("phase_name")
                }
            )
            if phases:
                st.markdown(t("**Tácticas:** ", "**Tactics:** ") + " · ".join(phases))
            mitigation_ids = indexes["mitigations_by_technique"].get(selected_id, set())
            mitigations = [indexes["by_id"][item] for item in sorted(mitigation_ids) if item in indexes["by_id"]]
            if mitigations:
                st.markdown(t("**Mitigaciones**", "**Mitigations**"))
                for mitigation in mitigations:
                    with st.container(border=True):
                        st.markdown(f"**{mitigation.get('name') or t('Mitigación', 'Mitigation')}**")
                        st.text(mitigation.get("description", ""))
        else:
            st.info(t("No se encontraron técnicas con ese texto.", "No techniques matched that text."))
    else:
        tactics = indexes["by_type"].get("x-mitre-tactic", [])
        tactics.sort(key=lambda obj: obj.get("name", "").casefold())
        if tactics:
            selected_tactic_id = st.selectbox(
                t("Selecciona una táctica", "Select a tactic"),
                [obj["id"] for obj in tactics],
                format_func=lambda object_id: indexes["by_id"][object_id].get("name") or t("Táctica", "Tactic"),
                key="tactic_choice",
            )
            tactic = indexes["by_id"][selected_tactic_id]
            st.markdown(f"### {tactic.get('name') or t('Táctica', 'Tactic')}")
            st.text(tactic.get("description", ""))
            short_name = tactic.get("x_mitre_shortname", "")
            related = [
                obj.get("name", "")
                for obj in indexes["by_type"].get("attack-pattern", [])
                if any(
                    phase.get("phase_name") == short_name and phase.get("kill_chain_name") == "mitre-attack"
                    for phase in obj.get("kill_chain_phases", [])
                )
            ]
            st.caption(t(f"{len(related)} técnicas asociadas", f"{len(related)} associated techniques"))
            if related:
                st.write(", ".join(sorted(related, key=str.casefold)))


def render_campaigns(ctx):
    indexes = ctx.indexes
    groups = ctx.groups
    st.subheader(t("Campañas", "Campaigns"))
    campaigns = sorted(
        [obj for obj in indexes["by_type"].get("campaign", []) if obj.get("name")],
        key=lambda obj: obj.get("name", "").casefold(),
    )
    if not campaigns:
        st.info(t("No hay campañas activas en esta base.", "No active campaigns in this dataset."))
    else:
        selected_campaign_id = st.selectbox(
            t("Selecciona una campaña", "Select a campaign"),
            [obj["id"] for obj in campaigns],
            format_func=lambda object_id: indexes["by_id"][object_id].get("name") or t("Campaña", "Campaign"),
            key="campaign_choice",
        )
        campaign = indexes["by_id"][selected_campaign_id]
        col1, col2 = st.columns([2, 1])
        with col1:
            st.markdown(f"### {campaign.get('name') or t('Campaña', 'Campaign')}")
            st.text(campaign.get("description") or t("Sin descripción disponible.", "No description available."))
        with col2:
            link = _mitre_link(campaign)
            if link:
                st.link_button(t("Abrir en MITRE ATT&CK ↗", "Open in MITRE ATT&CK ↗"), link)
            first_seen = campaign.get("first_seen")
            last_seen = campaign.get("last_seen")
            if first_seen or last_seen:
                st.caption(
                    t(
                        f"Periodo: {first_seen or '?'} – {last_seen or '?'}",
                        f"Period: {first_seen or '?'} – {last_seen or '?'}",
                    )
                )
            targets = _values(campaign.get("targets"))
            if targets:
                st.caption(t("Objetivos: ", "Targets: ") + ", ".join(targets))
        attributed_groups = sorted(
            [
                group.get("name", "")
                for group in groups
                if selected_campaign_id in indexes["campaigns_by_group"].get(group.get("id"), set())
            ],
            key=str.casefold,
        )
        if attributed_groups:
            st.markdown(t("**Grupos atribuidos:** ", "**Attributed groups:** ") + ", ".join(attributed_groups))


def render_software(ctx, section: str, object_type: str, title: str):
    active_view = ctx.active_view
    indexes = ctx.indexes
    if active_view != section:
        return
    st.subheader(title)
    objects = indexes["by_type"].get(object_type, [])
    objects = sorted(
        [obj for obj in objects if obj.get("name")],
        key=lambda obj: obj.get("name", "").casefold(),
    )
    if not objects:
        st.info(
            t(
                f"No hay registros activos de {title.lower()} en esta base.",
                f"No active {title.lower()} records in this dataset.",
            )
        )
        return
    selected_id = st.selectbox(
        t(f"Selecciona {title.lower()}", f"Select {title.lower()}"),
        [obj["id"] for obj in objects],
        format_func=lambda object_id: (
            f"{indexes['by_id'][object_id].get('name') or t('Sin nombre', 'Unnamed')} · {object_id.rsplit('--', 1)[-1][:8]}"
        ),
        key=f"select_{object_type}",
    )
    selected = indexes["by_id"][selected_id]
    left, right = st.columns([2, 1])
    with left:
        st.markdown(f"### {selected.get('name', title)}")
        st.text(selected.get("description") or t("Sin descripción disponible.", "No description available."))
    with right:
        link = _mitre_link(selected)
        if link:
            st.link_button(t("Abrir en MITRE ATT&CK ↗", "Open in MITRE ATT&CK ↗"), link)
        platforms = _values(selected.get("x_mitre_platforms"))
        if platforms:
            st.caption(t("Plataformas: ", "Platforms: ") + ", ".join(platforms))

    technique_ids = indexes["techniques_by_software"].get(selected_id, set())
    technique_names = sorted(
        {
            indexes["by_id"][tech_id].get("name", "")
            for tech_id in technique_ids
            if tech_id in indexes["by_id"] and indexes["by_id"][tech_id].get("name")
        },
        key=str.casefold,
    )
    if technique_names:
        with st.expander(
            t(f"Técnicas relacionadas ({len(technique_names)})", f"Related techniques ({len(technique_names)})")
        ):
            st.write(", ".join(technique_names))
