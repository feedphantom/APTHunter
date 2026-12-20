"""APTHunter Streamlit views (split from app.py; behaviour unchanged).

Each ``render_*`` function receives a :class:`ViewContext` with the data
app.py loaded for the selected ATT&CK domain. Views only read the context
and Streamlit session state; they never fetch on import.
"""

from __future__ import annotations

import json
import sqlite3
from collections import Counter

import pandas as pd
import plotly.express as px
import pycountry
import requests
import streamlit as st

from apt_hunter.filters import filter_groups, find_group_by_alias
from apt_hunter.navigator import (
    techniques_layer,
)
from apt_hunter.output import csv_rows, html_report
from apt_hunter.prior_mentions import (
    MAX_GROUPS_WITH_PANEL,
    group_entities,
    group_exclude,
    render_prior_panel,
)
from apt_hunter.reverse import groups_for_techniques, parse_bundle_techniques, parse_technique_ids
from apt_hunter.sources import (
    match_eurepoc_events_to_groups,
)
from apt_hunter.ui.common import (
    _infohunter_news_url,
    _values,
    get_eurepoc_events,
)
from hunter_common import t
from ui_states import empty_state


def render_techniques_reverse(ctx):
    selected_domain = ctx.selected_domain
    indexes = ctx.indexes
    st.subheader(t("Qué grupos usan estas técnicas", "Which groups use these techniques"))
    st.caption(
        t(
            "Vista inversa para pistas de ReverseHunter: introduce IDs ATT&CK, "
            "llega desde su enlace o importa su bundle. Es contexto para "
            "investigar, nunca atribución automática: muchas técnicas las "
            "comparten decenas de grupos.",
            "Reverse view for ReverseHunter leads: enter ATT&CK IDs, arrive "
            "from its link or import its bundle. This is investigative "
            "context, never automatic attribution: many techniques are "
            "shared by dozens of groups.",
        )
    )
    default_ids = ", ".join(parse_technique_ids(st.query_params.get("techniques", "")))
    manual = st.text_input(
        t("Técnicas ATT&CK (separadas por comas)", "ATT&CK techniques (comma-separated)"),
        value=default_ids,
        placeholder="T1055, T1547.001, T1071.001",
        key="reverse_techniques",
    )
    bundle_upload = st.file_uploader(
        t(
            "…o importa un bundle de ReverseHunter (hunter.bundle/v1)",
            "…or import a ReverseHunter bundle (hunter.bundle/v1)",
        ),
        type=["json"],
        key="reverse_bundle",
    )
    queried = parse_technique_ids(manual)
    if bundle_upload is not None:
        from_bundle = parse_bundle_techniques(bundle_upload.getvalue())
        if from_bundle:
            queried = sorted(set(queried) | set(from_bundle))
            st.caption(
                t(
                    f"Técnicas del bundle: {', '.join(from_bundle)}",
                    f"Techniques from the bundle: {', '.join(from_bundle)}",
                )
            )
        else:
            st.warning(t("No se han encontrado técnicas en ese bundle.", "No techniques were found in that bundle."))
    if queried:
        rows = groups_for_techniques(indexes, queried)
        st.caption(
            t(
                f"{len(rows):,} grupo(s) documentados con alguna de: {', '.join(queried)}. "
                "«Padre» indica coincidencia con la técnica madre o una subtécnica.",
                f"{len(rows):,} group(s) documented with any of: {', '.join(queried)}. "
                "\u201cParent\u201d marks a match with the parent technique or a sub-technique.",
            )
        )
        if rows:
            st.dataframe(
                pd.DataFrame(
                    [
                        {
                            t("Grupo", "Group"): row["group"],
                            "ID ATT&CK": row["group_attack_id"] or "—",
                            t("Coincidencias", "Matches"): f"{row['matched']}/{row['queried']}",
                            t("Técnicas coincidentes", "Matching techniques"): ", ".join(
                                item["technique"] + (t(" (padre)", " (parent)") if item["match"] == "parent" else "")
                                for item in row["matched_techniques"]
                            ),
                            "Alias": ", ".join(row["aliases"][:4]),
                            "MITRE": row["url"],
                        }
                        for row in rows
                    ]
                ),
                hide_index=True,
                width="stretch",
            )
        else:
            st.info(t("Ningún grupo del dataset usa esas técnicas.", "No group in the dataset uses those techniques."))
        st.download_button(
            t("Descargar capa ATT&CK Navigator (JSON)", "Download ATT&CK Navigator layer (JSON)"),
            data=json.dumps(
                techniques_layer(
                    indexes,
                    queried,
                    name=t("APTHunter · técnicas ReverseHunter", "APTHunter · ReverseHunter techniques"),
                    domain=selected_domain, language=ctx.ui_language,
                    origin=t(
                        "técnicas seleccionadas en la vista Técnicas → grupos de APTHunter",
                        "techniques selected in APTHunter's Techniques → groups view",
                    ),
                    comment=t(
                        "Técnica indicada manualmente o importada de un bundle de ReverseHunter.",
                        "Technique entered manually or imported from a ReverseHunter bundle.",
                    ),
                ),
                ensure_ascii=False,
                indent=2,
            ).encode("utf-8"),
            file_name="apthunter-tecnicas.navigator.json",
            mime="application/json",
            key="reverse_navigator_layer",
        )
    else:
        st.info(
            t("Introduce al menos una técnica, por ejemplo T1055.", "Enter at least one technique, for example T1055.")
        )


def render_groups(ctx):
    selected_domain = ctx.selected_domain
    groups = ctx.groups
    countries = ctx.countries
    sectors = ctx.sectors
    ui_language = ctx.ui_language
    st.subheader(t("Buscar grupos", "Search groups"))
    params = st.query_params
    query = st.text_input(
        t("Nombre o alias", "Name or alias"),
        value=params.get("q", ""),
        placeholder=t("Ej.: APT29, Cozy Bear…", "E.g. APT29, Cozy Bear…"),
        key="group_query",
    )
    filter_cols = st.columns([1, 1, 2, 1])
    selected_countries = filter_cols[0].multiselect(
        t("Países", "Countries"),
        countries,
        default=[value for value in params.get_all("country") if value in countries],
        key="group_countries",
    )
    selected_sectors = filter_cols[1].multiselect(
        t("Sectores", "Sectors"),
        sectors,
        default=[value for value in params.get_all("sector") if value in sectors],
        key="group_sectors",
    )
    technique_names = sorted({name for group in groups for name in _values(group.get("techniques"))}, key=str.casefold)
    selected_techniques = filter_cols[2].multiselect(
        t("Técnicas documentadas", "Documented techniques"),
        technique_names,
        default=[value for value in params.get_all("technique") if value in technique_names],
        key="group_techniques",
    )
    group_id = filter_cols[3].text_input("ID ATT&CK", value=params.get("id", ""), placeholder="G0001", key="group_id")

    query_values = {
        "domain": selected_domain,
        "q": query,
        "country": selected_countries,
        "sector": selected_sectors,
        "technique": selected_techniques,
        "id": group_id,
    }
    st.query_params.clear()
    for key, value in query_values.items():
        if isinstance(value, list):
            if value:
                st.query_params[key] = value
        elif value:
            st.query_params[key] = value
    st.caption(
        t(
            "La URL se actualiza con estos filtros; puedes copiarla o guardarla como marcador.",
            "The URL updates with these filters; copy it or save it as a bookmark.",
        )
    )

    results = groups
    if query.strip():
        query_lower = query.strip().casefold()
        alias_matches = {group["id"] for group in find_group_by_alias(groups, query)}
        results = [
            group
            for group in results
            if group.get("id") in alias_matches or query_lower in group.get("name", "").casefold()
        ]
    results = filter_groups(
        results,
        countries=selected_countries,
        sectors=selected_sectors,
        techniques=selected_techniques,
        group_id=group_id,
    )

    st.caption(t(f"{len(results):,} resultado(s)", f"{len(results):,} result(s)"))
    if results:
        from apt_hunter.bundles import groups_bundle
        from hunter_bridge import index_bundle, render_case_handoff

        group_bundle = groups_bundle(results)
        try:
            index_bundle(group_bundle)
        except (OSError, ValueError, sqlite3.Error):
            st.warning(
                t(
                    "No se pudo actualizar el índice compartido; el resultado sigue disponible.",
                    "Could not update the shared index; the result is still available.",
                )
            )
        render_case_handoff(group_bundle, key="apthunter_filtered_groups", language=ui_language)
        export_frame = pd.DataFrame(csv_rows(results))
        export_cols = st.columns(4)
        export_cols[0].download_button(
            t("Descargar CSV", "Download CSV"),
            data=export_frame.to_csv(index=False).encode("utf-8-sig"),
            file_name="apthunter-grupos.csv",
            mime="text/csv",
        )
        export_cols[1].download_button(
            t("Descargar JSON", "Download JSON"),
            data=json.dumps(csv_rows(results), ensure_ascii=False, indent=2).encode("utf-8"),
            file_name="apthunter-grupos.json",
            mime="application/json",
        )
        export_cols[2].download_button(
            t("Descargar informe HTML", "Download HTML report"),
            data=html_report(results, t("APTHunter · Grupos filtrados", "APTHunter · Filtered groups")).encode("utf-8"),
            file_name="apthunter-grupos.html",
            mime="text/html",
        )
        export_cols[3].download_button(
            t("Descargar hunter.bundle/v1", "Download hunter.bundle/v1"),
            data=json.dumps(group_bundle, ensure_ascii=False, indent=2).encode("utf-8"),
            file_name="apthunter-grupos.hunter.json",
            mime="application/json",
        )

        if len(results) > MAX_GROUPS_WITH_PANEL:
            st.caption(t(
                f"El panel «ya visto en la suite» se consulta solo en las "
                f"primeras {MAX_GROUPS_WITH_PANEL} tarjetas; filtra para "
                "verlo en un grupo concreto.",
                f"The “already seen in the suite” panel is checked only "
                f"on the first {MAX_GROUPS_WITH_PANEL} cards; filter to "
                "see it for a specific group.",
            ))
        for position, group in enumerate(results):
            with st.container(border=True):
                title_col, link_col, news_col = st.columns([4, 1, 1])
                title_col.subheader(group.get("name") or t("Grupo sin nombre", "Unnamed group"))
                if group.get("url"):
                    link_col.link_button("MITRE ↗", group["url"], width="stretch")
                news_col.link_button(t("Noticias ↗", "News ↗"), _infohunter_news_url(group), width="stretch")
                aliases = _values(group.get("aliases"))
                if aliases:
                    st.caption("Alias: " + " · ".join(aliases))
                if position < MAX_GROUPS_WITH_PANEL:
                    render_prior_panel(group_entities(group),
                                       exclude=group_exclude(group),
                                       language=ui_language)
                summary_cols = st.columns(4)
                summary_cols[0].caption(t("Países", "Countries"))
                summary_cols[0].write(", ".join(_values(group.get("countries"))) or t("Sin datos", "No data"))
                summary_cols[1].caption(t("Sectores", "Sectors"))
                summary_cols[1].write(", ".join(_values(group.get("sectors"))) or t("Sin datos", "No data"))
                summary_cols[2].caption(t("Tácticas", "Tactics"))
                summary_cols[2].write(", ".join(_values(group.get("tactics"))) or t("Sin datos", "No data"))
                summary_cols[3].caption(t("Técnicas", "Techniques"))
                summary_cols[3].write(str(len(_values(group.get("techniques")))))
                related = []
                for label, field in (
                    ("Malware", "malware"),
                    (t("Herramientas", "Tools"), "tools"),
                    (t("Campañas", "Campaigns"), "campaigns"),
                ):
                    names = _values(group.get(field))
                    if names:
                        related.append(f"**{label}:** {', '.join(names)}")
                if related:
                    st.markdown("  ·  ".join(related))
                with st.expander(t("Descripción", "Description")):
                    st.text(group.get("description") or t("Sin descripción disponible.", "No description available."))
    else:
        empty_state(filtered=True)


def render_activity(ctx):
    groups = ctx.groups
    st.markdown(
        t(
            '<div class="map-shell"><h2>Incidentes y actividad documentada</h2>'
            '<p>Cronología de eventos asociados a APT mediante coincidencias explícitas de nombre o alias.</p></div>',
            '<div class="map-shell"><h2>Documented incidents and activity</h2>'
            '<p>Timeline of APT-linked events matched by explicit name or alias.</p></div>',
        ),
        unsafe_allow_html=True,
    )
    st.caption(
        t(
            "Una coincidencia de nombre en un informe no verifica por sí sola la atribución. "
            "El país objetivo, el país del iniciador y el país atribuido al grupo son campos distintos.",
            "A name match in a report does not by itself verify attribution. "
            "The target country, the initiator country and the group's attributed country are separate fields.",
        )
    )
    source_col, info_col = st.columns([1, 3])
    with source_col:
        if st.button(t("Cargar / actualizar EuRepoC", "Load / update EuRepoC"), type="primary", key="load_eurepoc"):
            try:
                get_eurepoc_events.clear()
                with st.spinner(
                    t(
                        "Descargando y validando el dataset de incidentes…",
                        "Downloading and validating the incident dataset…",
                    )
                ):
                    source_events = get_eurepoc_events()
                    matched_events = match_eurepoc_events_to_groups(source_events, groups)
                st.session_state["eurepoc_events"] = source_events
                st.session_state["eurepoc_matched_events"] = matched_events
                st.session_state.pop("eurepoc_error", None)
                st.rerun()
            except (requests.RequestException, ValueError, OSError) as error:
                st.session_state["eurepoc_error"] = str(error)
    with info_col:
        st.markdown(
            t(
                '<p class="map-note">EuRepoC · eventos 2000–2024 · descarga temporal en memoria</p>',
                '<p class="map-note">EuRepoC · 2000–2024 events · temporary in-memory download</p>',
            ),
            unsafe_allow_html=True,
        )
    if st.session_state.get("eurepoc_error"):
        st.error(
            t(
                f"No se pudieron cargar los eventos: {st.session_state['eurepoc_error']}",
                f"Could not load the events: {st.session_state['eurepoc_error']}",
            )
        )

    st.info(
        t(
            "Licencia del dataset: **CC BY-NC 4.0** (solo uso no comercial). APTHunter no incluye ni guarda una copia del CSV. "
            "Si necesitas uso comercial, usa otra fuente con licencia adecuada.",
            "Dataset licence: **CC BY-NC 4.0** (non-commercial use only). APTHunter does not include or store a copy of the CSV. "
            "For commercial use, use another source with a suitable licence.",
        )
    )
    matched_events = st.session_state.get("eurepoc_matched_events", [])
    if not matched_events:
        st.info(
            t(
                "Carga EuRepoC para ver incidentes relacionados con grupos ATT&CK y sus fuentes.",
                "Load EuRepoC to see incidents linked to ATT&CK groups and their sources.",
            )
        )
        st.link_button(
            t("Abrir Cyber Events Database de GoTech ↗", "Open the GoTech Cyber Events Database ↗"),
            "https://cybereventsdatabase.org/",
        )
    else:
        matched_group_ids = sorted(
            {group_id for event in matched_events for group_id in event.get("matched_group_ids", [])}
        )
        group_name_by_id = {group["id"]: group.get("name", group["id"]) for group in groups}
        matched_group_names = sorted(
            {group_name_by_id.get(group_id, group_id) for group_id in matched_group_ids}, key=str.casefold
        )
        all_target_countries = sorted(
            {country for event in matched_events for country in _values(event.get("target_countries"))},
            key=str.casefold,
        )

        filter_cols = st.columns([1, 2, 2])
        selected_activity_group = filter_cols[0].selectbox(
            t("Grupo APT enlazado", "Linked APT group"),
            ["Todos los grupos", *matched_group_names],
            key="activity_group",
            format_func=lambda value: t(value, "All groups") if value == "Todos los grupos" else value,
        )
        selected_target_countries = filter_cols[1].multiselect(
            t("País objetivo", "Target country"), all_target_countries, key="activity_countries"
        )
        activity_search = filter_cols[2].text_input(
            t("Buscar en título, actor o víctima", "Search title, actor or victim"), key="activity_search"
        )

        visible_events = matched_events
        if selected_activity_group != "Todos los grupos":
            visible_events = [
                event for event in visible_events if selected_activity_group in event.get("matched_group_names", [])
            ]
        if selected_target_countries:
            chosen = {country.casefold() for country in selected_target_countries}
            visible_events = [
                event
                for event in visible_events
                if chosen.intersection(country.casefold() for country in _values(event.get("target_countries")))
            ]
        if activity_search.strip():
            term = activity_search.strip().casefold()
            visible_events = [
                event
                for event in visible_events
                if term
                in " ".join(
                    [
                        event.get("title", ""),
                        event.get("description", ""),
                        " ".join(_values(event.get("target_names"))),
                        " ".join(_values(event.get("initiator_names"))),
                    ]
                ).casefold()
            ]

        event_countries = {country for event in visible_events for country in _values(event.get("target_countries"))}
        metrics = st.columns(3)
        metrics[0].metric(t("Incidentes enlazados", "Linked incidents"), f"{len(visible_events):,}")
        metrics[1].metric(
            t("Grupos APT mencionados", "APT groups mentioned"),
            f"{len({group_id for event in visible_events for group_id in event.get('matched_group_ids', [])}):,}",
        )
        metrics[2].metric(t("Países objetivo", "Target countries"), f"{len(event_countries):,}")

        timeline_rows = []
        country_counts = Counter()
        for event in visible_events:
            targets = _values(event.get("target_countries")) or [t("País no indicado", "Country not stated")]
            for country in _values(event.get("target_countries")):
                country_counts[country] += 1
            timeline_rows.append(
                {
                    t("Fecha", "Date"): event.get("start_date"),
                    t("País objetivo", "Target country"): ", ".join(targets),
                    t("Incidente", "Incident"): event.get("title"),
                    t("Tipo", "Type"): event.get("incident_type") or t("Sin clasificar", "Unclassified"),
                    t("Grupo(s) mencionado(s)", "Group(s) mentioned"): ", ".join(event.get("matched_group_names", [])),
                }
            )

        chart_col, map_col = st.columns([1.5, 1], gap="large")
        dated_rows = [row for row in timeline_rows if row[t("Fecha", "Date")]]
        with chart_col:
            st.markdown(t("#### Cronología", "#### Timeline"))
            if dated_rows:
                timeline_frame = pd.DataFrame(dated_rows)
                timeline_frame[t("Fecha", "Date")] = pd.to_datetime(timeline_frame[t("Fecha", "Date")], errors="coerce")
                timeline_frame = timeline_frame.dropna(subset=[t("Fecha", "Date")])
                timeline = px.scatter(
                    timeline_frame,
                    x=t("Fecha", "Date"),
                    y=t("País objetivo", "Target country"),
                    color=t("Tipo", "Type"),
                    hover_name=t("Incidente", "Incident"),
                    hover_data={t("Grupo(s) mencionado(s)", "Group(s) mentioned"): True},
                    color_discrete_sequence=px.colors.qualitative.Safe,
                )
                timeline.update_layout(
                    height=470,
                    margin={"r": 8, "t": 10, "l": 8, "b": 8},
                    paper_bgcolor="#f8fafc",
                    plot_bgcolor="#f8fafc",
                    font={"color": "#172033"},
                    legend_title_text=t("Tipo de incidente", "Incident type"),
                )
                st.plotly_chart(timeline, use_container_width=True, config={"displaylogo": False})
            else:
                st.info(
                    t(
                        "Los incidentes filtrados no tienen una fecha de inicio normalizable.",
                        "The filtered incidents have no normalizable start date.",
                    )
                )
        with map_col:
            st.markdown(t("#### Países afectados documentados", "#### Documented affected countries"))
            map_rows = []
            for country, count in country_counts.items():
                try:
                    resolved = pycountry.countries.lookup(country)
                except LookupError:
                    continue
                map_rows.append(
                    {"iso3": resolved.alpha_3, t("país", "country"): resolved.name, t("incidentes", "incidents"): count}
                )
            if map_rows:
                country_frame = (
                    pd.DataFrame(map_rows)
                    .groupby(["iso3", t("país", "country")], as_index=False)[t("incidentes", "incidents")]
                    .sum()
                )
                incident_map = px.choropleth(
                    country_frame,
                    locations="iso3",
                    locationmode="ISO-3",
                    color=t("incidentes", "incidents"),
                    hover_name=t("país", "country"),
                    color_continuous_scale=[[0, "#bae6fd"], [0.5, "#2563eb"], [1, "#7c3aed"]],
                    labels={t("incidentes", "incidents"): t("Incidentes", "Incidents")},
                )
                incident_map.update_geos(
                    showframe=False,
                    showcoastlines=True,
                    coastlinecolor="#94a3b8",
                    showcountries=True,
                    countrycolor="#ffffff",
                    showland=True,
                    landcolor="#e8eef5",
                    showocean=True,
                    oceancolor="#f2f7fc",
                    projection_type="natural earth",
                    projection_scale=1.12,
                )
                incident_map.update_layout(
                    height=470,
                    margin={"r": 6, "t": 10, "l": 6, "b": 8},
                    paper_bgcolor="#f8fafc",
                    plot_bgcolor="#f8fafc",
                    font={"color": "#172033"},
                )
                st.plotly_chart(incident_map, use_container_width=True, config={"displaylogo": False})
            else:
                st.info(
                    t(
                        "No hay países objetivo reconocidos en los incidentes filtrados.",
                        "No recognized target countries in the filtered incidents.",
                    )
                )

        table_rows = []
        for event in visible_events[:150]:
            links = _values(event.get("source_urls"))
            table_rows.append(
                {
                    t("Fecha", "Date"): event.get("start_date") or t("Sin fecha", "No date"),
                    t("Incidente", "Incident"): event.get("title"),
                    t("Grupo(s) mencionado(s)", "Group(s) mentioned"): ", ".join(event.get("matched_group_names", [])),
                    t("Víctima(s)", "Victim(s)"): ", ".join(_values(event.get("target_names"))),
                    t("País(es) objetivo", "Target country(ies)"): ", ".join(_values(event.get("target_countries"))),
                    t("País iniciador (EuRepoC)", "Initiator country (EuRepoC)"): ", ".join(
                        _values(event.get("initiator_countries"))
                    ),
                    t("Base de atribución", "Attribution basis"): event.get("attribution_basis", ""),
                    t("Fuente", "Source"): links[0] if links else "",
                }
            )
        st.caption(
            t(
                f"Se muestran hasta 150 de {len(visible_events):,} incidentes; el enlace principal y las fuentes originales se conservan.",
                f"Showing up to 150 of {len(visible_events):,} incidents; the main link and original sources are kept.",
            )
        )
        st.dataframe(
            pd.DataFrame(table_rows),
            hide_index=True,
            width="stretch",
            column_config={
                t("Fuente", "Source"): st.column_config.LinkColumn(
                    t("Fuente", "Source"), display_text=t("Abrir", "Open")
                )
            },
        )
        with st.expander(t("Cómo se enlazan incidentes y grupos", "How incidents and groups are linked")):
            st.write(
                t(
                    "APTHunter busca nombres y alias ATT&CK completos en el título, descripción y campo de iniciador de EuRepoC. Una coincidencia de texto sirve para localizar candidatos y no confirma por sí sola quién ejecutó el incidente.",
                    "APTHunter searches for full ATT&CK names and aliases in the EuRepoC title, description and initiator field. A text match helps locate candidates and does not by itself confirm who carried out the incident.",
                )
            )
            st.write(
                t(
                    "EuRepoC describe por separado el país receptor (objetivo), el país iniciador y las fuentes de atribución. Los países objetivo del mapa no representan el origen técnico del tráfico.",
                    "EuRepoC describes the receiving (target) country, the initiator country and the attribution sources separately. The map target countries do not represent the technical origin of the traffic.",
                )
            )
            st.write(
                t(
                    "Dataset: EuRepoC Global Dataset 1.3.2, versión publicada con incidentes hasta 2024. [Ficha y licencia CC BY-NC 4.0](https://zenodo.org/records/14965395).",
                    "Dataset: EuRepoC Global Dataset 1.3.2, published version with incidents up to 2024. [Record and CC BY-NC 4.0 licence](https://zenodo.org/records/14965395).",
                )
            )
        st.link_button(
            t(
                "Ver cobertura más reciente en GoTech Cyber Events Database ↗",
                "See more recent coverage in the GoTech Cyber Events Database ↗",
            ),
            "https://cybereventsdatabase.org/",
        )
