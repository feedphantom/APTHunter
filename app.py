<<<<<<< HEAD
from __future__ import annotations

import json
import os
import tempfile
from collections import Counter
from pathlib import Path

import pandas as pd
import requests
import streamlit as st

from apt_hunter.core import MITRE_URL, load_apt_groups
from apt_hunter.filters import filter_by_country, filter_by_sector, find_group_by_alias


ROOT = Path(__file__).resolve().parent
DATA_FILE = ROOT / "data" / "enterprise-attack.json"
CHOICES_FILE = ROOT / "data" / "choices.json"
ATTACK_BASE_URL = "https://attack.mitre.org"


st.set_page_config(
    page_title="APTHunter · MITRE ATT&CK Explorer",
    page_icon="🕵️",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown(
    """
    <style>
      .block-container {max-width: 1500px; padding-top: 2rem; padding-bottom: 3rem;}
      [data-testid="stMetric"] {background: #f5f7fb; border: 1px solid #e6eaf2;
        padding: 1rem 1.1rem; border-radius: 0.8rem;}
      [data-testid="stMetricLabel"] {font-size: .9rem;}
      h1 {letter-spacing: -0.035em;}
      .stTabs [data-baseweb="tab-list"] {gap: .45rem;}
      .stTabs [data-baseweb="tab"] {border-radius: .55rem .55rem 0 0;}
    </style>
    """,
    unsafe_allow_html=True,
)


def _active(obj: dict) -> bool:
    return not obj.get("revoked", False) and not obj.get("x_mitre_deprecated", False)


def _values(value) -> list[str]:
    if isinstance(value, str):
        return [value] if value else []
    if isinstance(value, (list, tuple, set)):
        return [item for item in value if isinstance(item, str) and item]
    return []


@st.cache_data(show_spinner=False)
def load_attack_data(path: str, modified_ns: int, size: int) -> dict:
    del modified_ns, size
    with open(path, "r", encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict) or not isinstance(data.get("objects"), list):
        raise ValueError("El archivo local no contiene un bundle STIX ATT&CK válido.")
    return data


@st.cache_data(show_spinner=False)
def load_choices(path: str) -> dict:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


@st.cache_data(ttl=3600, show_spinner=False)
def fetch_remote_attack_data() -> dict:
    response = requests.get(MITRE_URL, timeout=30)
    response.raise_for_status()
    data = response.json()
    if (
        not isinstance(data, dict)
        or not isinstance(data.get("objects"), list)
        or len(data["objects"]) < 100
        or not any(
            isinstance(obj, dict) and obj.get("type") == "x-mitre-matrix"
            for obj in data["objects"]
        )
    ):
        raise ValueError("La respuesta no parece un bundle ATT&CK Enterprise completo.")
    return data


@st.cache_data(show_spinner=False)
def build_indexes(_data: dict, fingerprint: tuple[int, int]) -> dict:
    del fingerprint
    objects = [obj for obj in _data.get("objects", []) if isinstance(obj, dict) and _active(obj)]
    by_id = {obj["id"]: obj for obj in objects if isinstance(obj.get("id"), str)}
    by_type: dict[str, list[dict]] = {}
    for obj in objects:
        by_type.setdefault(obj.get("type", ""), []).append(obj)

    relationships = [
        obj for obj in by_type.get("relationship", [])
        if obj.get("source_ref") in by_id and obj.get("target_ref") in by_id
    ]
    techniques_by_group: dict[str, set[str]] = {}
    malware_by_group: dict[str, set[str]] = {}
    tools_by_group: dict[str, set[str]] = {}
    campaigns_by_group: dict[str, set[str]] = {}
    techniques_by_software: dict[str, set[str]] = {}
    mitigations_by_technique: dict[str, set[str]] = {}

    for rel in relationships:
        relation_type = rel.get("relationship_type")
        source_id = rel["source_ref"]
        target_id = rel["target_ref"]
        source = by_id[source_id]
        target = by_id[target_id]
        source_type = source.get("type")
        target_type = target.get("type")

        if relation_type == "uses":
            if source_type == "intrusion-set":
                if target_type == "attack-pattern":
                    techniques_by_group.setdefault(source_id, set()).add(target_id)
                elif target_type == "malware":
                    malware_by_group.setdefault(source_id, set()).add(target_id)
                elif target_type == "tool":
                    tools_by_group.setdefault(source_id, set()).add(target_id)
            elif source_type in {"malware", "tool"} and target_type == "attack-pattern":
                techniques_by_software.setdefault(source_id, set()).add(target_id)

        elif relation_type == "mitigates" and source_type == "course-of-action" and target_type == "attack-pattern":
            mitigations_by_technique.setdefault(target_id, set()).add(source_id)

        elif relation_type == "attributed-to" and source_type == "campaign" and target_type == "intrusion-set":
            campaigns_by_group.setdefault(target_id, set()).add(source_id)

    return {
        "objects": objects,
        "by_id": by_id,
        "by_type": by_type,
        "relationships": relationships,
        "techniques_by_group": techniques_by_group,
        "malware_by_group": malware_by_group,
        "tools_by_group": tools_by_group,
        "campaigns_by_group": campaigns_by_group,
        "techniques_by_software": techniques_by_software,
        "mitigations_by_technique": mitigations_by_technique,
    }


@st.cache_data(show_spinner=False)
def get_groups(fingerprint: tuple[int, int]) -> list[dict]:
    del fingerprint
    return load_apt_groups()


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


def _version_tuple(value: str | None) -> tuple[int, ...]:
    try:
        return tuple(int(part) for part in (value or "").split("."))
    except ValueError:
        return ()


def _save_bundle(data: dict) -> None:
    DATA_FILE.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", dir=DATA_FILE.parent, delete=False
    ) as handle:
        temporary_path = Path(handle.name)
        json.dump(data, handle, ensure_ascii=False)
        handle.flush()
        os.fsync(handle.fileno())
    temporary_path.replace(DATA_FILE)


def _count_values(groups: list[dict], field: str) -> Counter:
    counts = Counter()
    for group in groups:
        counts.update(set(_values(group.get(field))))
    return counts


def _entity_options(objects: list[dict]) -> list[str]:
    return sorted(
        [obj["id"] for obj in objects if obj.get("id") and obj.get("name")],
        key=lambda object_id: (
            objects_by_id.get(object_id, {}).get("name", "").casefold(),
            object_id,
        ),
    )


local_data_error = ""
try:
    stat = DATA_FILE.stat()
    fingerprint = (stat.st_mtime_ns, stat.st_size)
    attack_data = load_attack_data(str(DATA_FILE), *fingerprint)
except FileNotFoundError:
    fingerprint = (0, 0)
    attack_data = None
except (OSError, ValueError, json.JSONDecodeError) as error:
    fingerprint = (0, 0)
    attack_data = None
    local_data_error = str(error)
else:
    local_data_error = ""

if attack_data is None:
    st.title("🕵️ APTHunter")
    st.error(
        local_data_error
        or "No se encontró data/enterprise-attack.json o el archivo no se pudo leer."
    )
    st.write("Descarga una copia válida de ATT&CK Enterprise para iniciar la aplicación.")
    if st.button("Descargar datos oficiales de MITRE"):
        try:
            with st.spinner("Descargando y validando ATT&CK Enterprise…"):
                remote_data = fetch_remote_attack_data()
                _save_bundle(remote_data)
            st.cache_data.clear()
            st.rerun()
        except (requests.RequestException, ValueError, OSError) as error:
            st.error(f"No se pudo descargar una copia válida: {error}")
    st.stop()

indexes = build_indexes(attack_data, fingerprint)
groups = get_groups(fingerprint)
choices = load_choices(str(CHOICES_FILE))
attack_version = attack_data.get("version")
attack_spec = _spec_version(attack_data)

with st.sidebar:
    st.title("🕵️ APTHunter")
    st.caption("Explorador de inteligencia de amenazas · MITRE ATT&CK")
    st.divider()
    st.subheader("Datos")
    if attack_spec:
        st.caption(f"ATT&CK spec local: **{attack_spec}**")
    elif attack_version:
        st.caption(f"Dataset local: **{attack_version}**")
    st.caption(f"{len(groups):,} grupos · {len(indexes['objects']):,} objetos activos")
    if st.button("Comprobar actualizaciones", use_container_width=True):
        with st.spinner("Consultando MITRE…"):
            try:
                remote_data = fetch_remote_attack_data()
                st.session_state["remote_attack_data"] = remote_data
                st.session_state["remote_check_error"] = ""
            except (requests.RequestException, ValueError) as error:
                st.session_state["remote_check_error"] = str(error)

    remote_error = st.session_state.get("remote_check_error")
    remote_data = st.session_state.get("remote_attack_data")
    if remote_error:
        st.warning(f"No se pudo consultar MITRE: {remote_error}")
    elif remote_data:
        remote_spec = _spec_version(remote_data)
        if remote_spec and attack_spec and _version_tuple(remote_spec) > _version_tuple(attack_spec):
            st.info(f"Hay una versión más nueva: **{remote_spec}**.")
            if st.button("Actualizar base local", type="primary", use_container_width=True):
                try:
                    _save_bundle(remote_data)
                    st.session_state.pop("remote_attack_data", None)
                    st.session_state.pop("remote_check_error", None)
                    st.cache_data.clear()
                    st.rerun()
                except OSError as error:
                    st.error(f"No se pudo guardar la actualización: {error}")
        elif remote_spec and attack_spec:
            st.success("La base local está actualizada.")
        else:
            st.info("MITRE respondió, pero no se encontró la versión spec en una de las bases.")

    st.divider()
    st.caption("Fuente: MITRE ATT&CK Enterprise. Revisa las referencias antes de tomar decisiones.")

st.title("APTHunter")
st.markdown(
    "Explora grupos, técnicas y herramientas documentadas en ATT&CK. "
    "Los filtros usan los campos publicados por MITRE."
)

countries = sorted(
    set(_values(choices.get("countries", [])))
    | {value for group in groups for value in _values(group.get("countries"))},
    key=str.casefold,
)
sectors = sorted(
    set(_values(choices.get("sectors", [])))
    | {value for group in groups for value in _values(group.get("sectors"))},
    key=str.casefold,
)

metric_cols = st.columns(4)
metric_cols[0].metric("Grupos", f"{len(groups):,}")
metric_cols[1].metric("Técnicas", f"{len(indexes['by_type'].get('attack-pattern', [])):,}")
metric_cols[2].metric("Malware", f"{len(indexes['by_type'].get('malware', [])):,}")
metric_cols[3].metric("Campañas", f"{len(indexes['by_type'].get('campaign', [])):,}")

tab_search, tab_techniques, tab_malware, tab_tools, tab_campaigns, tab_stats = st.tabs(
    ["🔎 Grupos", "🛡️ ATT&CK", "🦠 Malware", "🧰 Herramientas", "🎯 Campañas", "📊 Estadísticas"]
)


with tab_search:
    st.subheader("Buscar grupos")
    first, second, third = st.columns([2, 1, 1])
    query = first.text_input("Nombre o alias", placeholder="Ej.: APT29, Cozy Bear…")
    country_filter = second.selectbox("País", ["Todos"] + countries)
    sector_filter = third.selectbox("Sector", ["Todos"] + sectors)

    results = groups
    if query.strip():
        query_lower = query.strip().casefold()
        alias_matches = {group["id"] for group in find_group_by_alias(groups, query)}
        results = [
            group for group in results
            if group.get("id") in alias_matches
            or query_lower in group.get("name", "").casefold()
        ]
    if country_filter != "Todos":
        results = filter_by_country(results, country_filter)
    if sector_filter != "Todos":
        results = filter_by_sector(results, sector_filter)

    st.caption(f"{len(results):,} resultado(s)")
    if results:
        export_frame = pd.DataFrame([
            {
                "Nombre": group.get("name", ""),
                "ID ATT&CK": group.get("id", ""),
                "Alias": ", ".join(_values(group.get("aliases"))),
                "Países": ", ".join(_values(group.get("countries"))),
                "Sectores": ", ".join(_values(group.get("sectors"))),
                "Tácticas": ", ".join(_values(group.get("tactics"))),
                "Técnicas": ", ".join(_values(group.get("techniques"))),
                "Malware": ", ".join(_values(group.get("malware"))),
                "Herramientas": ", ".join(_values(group.get("tools"))),
                "Campañas": ", ".join(_values(group.get("campaigns"))),
                "MITRE": group.get("url", ""),
                "Descripción": group.get("description", ""),
            }
            for group in results
        ])
        st.download_button(
            "Descargar resultados CSV",
            data=export_frame.to_csv(index=False).encode("utf-8-sig"),
            file_name="apthunter-grupos.csv",
            mime="text/csv",
        )

        for group in results:
            with st.container(border=True):
                title_col, link_col = st.columns([5, 1])
                title_col.subheader(group.get("name", "Grupo sin nombre"))
                if group.get("url"):
                    link_col.link_button("MITRE ↗", group["url"], use_container_width=True)
                aliases = _values(group.get("aliases"))
                if aliases:
                    st.caption("Alias: " + " · ".join(aliases))
                summary_cols = st.columns(4)
                summary_cols[0].caption("Países")
                summary_cols[0].write(", ".join(_values(group.get("countries"))) or "Sin datos")
                summary_cols[1].caption("Sectores")
                summary_cols[1].write(", ".join(_values(group.get("sectors"))) or "Sin datos")
                summary_cols[2].caption("Tácticas")
                summary_cols[2].write(", ".join(_values(group.get("tactics"))) or "Sin datos")
                summary_cols[3].caption("Técnicas")
                summary_cols[3].write(str(len(_values(group.get("techniques")))))
                related = []
                for label, field in (("Malware", "malware"), ("Herramientas", "tools"), ("Campañas", "campaigns")):
                    names = _values(group.get(field))
                    if names:
                        related.append(f"**{label}:** {', '.join(names)}")
                if related:
                    st.markdown("  ·  ".join(related))
                with st.expander("Descripción"):
                    st.text(group.get("description") or "Sin descripción disponible.")
    else:
        st.info("No hay grupos que coincidan con esos filtros.")


with tab_techniques:
    st.subheader("Tácticas y técnicas")
    view = st.radio("Explorar por", ["Técnica", "Táctica"], horizontal=True, key="attack_view")
    if view == "Técnica":
        search = st.text_input("Buscar técnica", placeholder="Ej.: PowerShell, T1059…")
        technique_objects = indexes["by_type"].get("attack-pattern", [])
        if search.strip():
            term = search.strip().casefold()
            technique_objects = [
                obj for obj in technique_objects
                if term in obj.get("name", "").casefold()
                or any(term in str(ref.get("external_id", "")).casefold() for ref in obj.get("external_references", []))
            ]
        technique_objects.sort(key=lambda obj: obj.get("name", "").casefold())
        if technique_objects:
            selected_id = st.selectbox(
                "Selecciona una técnica",
                [obj["id"] for obj in technique_objects],
                format_func=lambda object_id: (
                    f"{indexes['by_id'][object_id].get('name', 'Sin nombre')} · "
                    f"{next((ref.get('external_id') for ref in indexes['by_id'][object_id].get('external_references', []) if ref.get('source_name') == 'mitre-attack'), 'ATT&CK')}"
                ),
                key="technique_choice",
            )
            technique = indexes["by_id"][selected_id]
            st.markdown(f"### {technique.get('name', 'Técnica')}")
            st.text(technique.get("description", "Sin descripción disponible."))
            link = _mitre_link(technique)
            if link:
                st.link_button("Abrir en MITRE ATT&CK ↗", link)
            phases = sorted({
                phase.get("phase_name", "").replace("-", " ").title()
                for phase in technique.get("kill_chain_phases", [])
                if phase.get("phase_name")
            })
            if phases:
                st.markdown("**Tácticas:** " + " · ".join(phases))
            mitigation_ids = indexes["mitigations_by_technique"].get(selected_id, set())
            mitigations = [indexes["by_id"][item] for item in sorted(mitigation_ids) if item in indexes["by_id"]]
            if mitigations:
                st.markdown("**Mitigaciones**")
                for mitigation in mitigations:
                    with st.container(border=True):
                        st.markdown(f"**{mitigation.get('name', 'Mitigación')}**")
                        st.text(mitigation.get("description", ""))
        else:
            st.info("No se encontraron técnicas con ese texto.")
    else:
        tactics = indexes["by_type"].get("x-mitre-tactic", [])
        tactics.sort(key=lambda obj: obj.get("name", "").casefold())
        if tactics:
            selected_tactic_id = st.selectbox(
                "Selecciona una táctica",
                [obj["id"] for obj in tactics],
                format_func=lambda object_id: indexes["by_id"][object_id].get("name", "Táctica"),
                key="tactic_choice",
            )
            tactic = indexes["by_id"][selected_tactic_id]
            st.markdown(f"### {tactic.get('name', 'Táctica')}")
            st.text(tactic.get("description", ""))
            short_name = tactic.get("x_mitre_shortname", "")
            related = [
                obj.get("name", "")
                for obj in indexes["by_type"].get("attack-pattern", [])
                if any(
                    phase.get("phase_name") == short_name
                    and phase.get("kill_chain_name") == "mitre-attack"
                    for phase in obj.get("kill_chain_phases", [])
                )
            ]
            st.caption(f"{len(related)} técnicas asociadas")
            if related:
                st.write(", ".join(sorted(related, key=str.casefold)))


def _show_software_tab(tab, object_type: str, title: str) -> None:
    with tab:
        st.subheader(title)
        objects = indexes["by_type"].get(object_type, [])
        objects = sorted(
            [obj for obj in objects if obj.get("name")],
            key=lambda obj: obj.get("name", "").casefold(),
        )
        if not objects:
            st.info(f"No hay registros activos de {title.lower()} en esta base.")
            return
        selected_id = st.selectbox(
            f"Selecciona {title.lower()}",
            [obj["id"] for obj in objects],
            format_func=lambda object_id: (
                f"{indexes['by_id'][object_id].get('name', 'Sin nombre')} · {object_id.rsplit('--', 1)[-1][:8]}"
            ),
            key=f"select_{object_type}",
        )
        selected = indexes["by_id"][selected_id]
        left, right = st.columns([2, 1])
        with left:
            st.markdown(f"### {selected.get('name', title)}")
            st.text(selected.get("description", "Sin descripción disponible."))
        with right:
            link = _mitre_link(selected)
            if link:
                st.link_button("Abrir en MITRE ATT&CK ↗", link)
            platforms = _values(selected.get("x_mitre_platforms"))
            if platforms:
                st.caption("Plataformas: " + ", ".join(platforms))

        technique_ids = indexes["techniques_by_software"].get(selected_id, set())
        technique_names = sorted({
            indexes["by_id"][tech_id].get("name", "")
            for tech_id in technique_ids
            if tech_id in indexes["by_id"] and indexes["by_id"][tech_id].get("name")
        }, key=str.casefold)
        if technique_names:
            with st.expander(f"Técnicas relacionadas ({len(technique_names)})"):
                st.write(", ".join(technique_names))


_show_software_tab(tab_malware, "malware", "Malware")
_show_software_tab(tab_tools, "tool", "Herramientas")


with tab_campaigns:
    st.subheader("Campañas")
    campaigns = sorted(
        [obj for obj in indexes["by_type"].get("campaign", []) if obj.get("name")],
        key=lambda obj: obj.get("name", "").casefold(),
    )
    if not campaigns:
        st.info("No hay campañas activas en esta base.")
    else:
        selected_campaign_id = st.selectbox(
            "Selecciona una campaña",
            [obj["id"] for obj in campaigns],
            format_func=lambda object_id: indexes["by_id"][object_id].get("name", "Campaña"),
            key="campaign_choice",
        )
        campaign = indexes["by_id"][selected_campaign_id]
        col1, col2 = st.columns([2, 1])
        with col1:
            st.markdown(f"### {campaign.get('name', 'Campaña')}")
            st.text(campaign.get("description", "Sin descripción disponible."))
        with col2:
            link = _mitre_link(campaign)
            if link:
                st.link_button("Abrir en MITRE ATT&CK ↗", link)
            first_seen = campaign.get("first_seen")
            last_seen = campaign.get("last_seen")
            if first_seen or last_seen:
                st.caption(f"Periodo: {first_seen or '?'} – {last_seen or '?'}")
            targets = _values(campaign.get("targets"))
            if targets:
                st.caption("Objetivos: " + ", ".join(targets))
        attributed_groups = sorted(
            [
                group.get("name", "")
                for group in groups
                if selected_campaign_id in indexes["campaigns_by_group"].get(group.get("id"), set())
            ],
            key=str.casefold,
        )
        if attributed_groups:
            st.markdown("**Grupos atribuidos:** " + ", ".join(attributed_groups))


with tab_stats:
    st.subheader("Resumen de actividad documentada")
    countries_count = _count_values(groups, "countries")
    sectors_count = _count_values(groups, "sectors")
    malware_count = _count_values(groups, "malware")
    technique_count = _count_values(groups, "techniques")

    col1, col2 = st.columns(2)
    with col1:
        st.markdown("#### Grupos por país")
        if countries_count:
            country_frame = pd.DataFrame(
                countries_count.most_common(15), columns=["País", "Grupos"]
            ).set_index("País")
            st.bar_chart(country_frame)
        else:
            st.info("La base no incluye países para los grupos.")
    with col2:
        st.markdown("#### Sectores objetivo")
        if sectors_count:
            sector_frame = pd.DataFrame(
                sectors_count.most_common(15), columns=["Sector", "Grupos"]
            ).set_index("Sector")
            st.bar_chart(sector_frame)
        else:
            st.info("La base no incluye sectores objetivo para los grupos.")

    col3, col4 = st.columns(2)
    with col3:
        st.markdown("#### Técnicas asociadas a grupos")
        if technique_count:
            technique_frame = pd.DataFrame(
                technique_count.most_common(10), columns=["Técnica", "Grupos"]
            ).set_index("Técnica")
            st.bar_chart(technique_frame)
        else:
            st.info("No hay relaciones de técnicas disponibles.")
    with col4:
        st.markdown("#### Malware asociado a grupos")
        if malware_count:
            malware_frame = pd.DataFrame(
                malware_count.most_common(10), columns=["Malware", "Grupos"]
            ).set_index("Malware")
            st.bar_chart(malware_frame)
        else:
            st.info("No hay relaciones de malware disponibles en esta base.")

st.divider()
st.caption("APTHunter · Datos de MITRE ATT&CK. Las atribuciones reflejan la fuente y requieren contexto.")
=======
from __future__ import annotations

import json
import os
import sqlite3
import tempfile
from collections import Counter
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import pandas as pd
import pycountry
import plotly.express as px
import requests
import streamlit as st

from apt_hunter.core import (
    ATTACK_DATASETS,
    build_attack_index,
    bundle_fingerprint,
    compare_attack_bundles,
    download_attack_bundle,
    load_attack_bundle,
    validate_attack_bundle,
)
from apt_hunter.output import csv_rows, html_report
from apt_hunter.filters import filter_groups, find_group_by_alias
from apt_hunter.sources import (
    load_cisa_kev,
    load_eurepoc_events,
    load_misp_threat_actors,
    lookup_cve_record,
    lookup_epss,
    lookup_nvd_cve,
    misp_country_attributions,
    match_eurepoc_events_to_groups,
    nvd_summary,
    parse_custom_file,
    search_malpedia,
)


ROOT = Path(__file__).resolve().parent
CHOICES_FILE = ROOT / "data" / "choices.json"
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
            parsed.port  # Reject malformed or out-of-range ports.
            return candidate
    except ValueError:
        pass
    return default


INFOHUNTER_URL = _suite_url("INFOHUNTER_URL", "http://127.0.0.1:8504")
SUITE_APPS = (
    ("HunterSuite", _suite_url("HUNTERSUITE_URL", "http://127.0.0.1:8500")),
    ("InfoHunter", INFOHUNTER_URL),
    ("WatchHunter", _suite_url("WATCHHUNTER_URL", "http://127.0.0.1:8510")),
    ("DetectionHunter", _suite_url("DETECTIONHUNTER_URL", "http://127.0.0.1:8511")),
    ("CaseHunter", _suite_url("CASEHUNTER_URL", "http://127.0.0.1:8512")),
)


st.set_page_config(
    page_title="APTHunter · MITRE ATT&CK Explorer",
    page_icon="🕵️",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.sidebar.title("🕵️ APTHunter")
st.sidebar.caption("Explorador de inteligencia de amenazas · MITRE ATT&CK")
with st.sidebar.expander("Aplicaciones de la suite"):
    st.caption("Para abrir un enlace, la aplicación correspondiente debe estar iniciada.")
    for app_name, app_url in SUITE_APPS:
        st.link_button(f"{app_name} ↗", app_url, width="stretch")
st.sidebar.divider()
selected_domain = st.sidebar.selectbox(
    "Dataset ATT&CK", list(ATTACK_DATASETS),
    index=list(ATTACK_DATASETS).index(st.query_params.get("domain", "Enterprise"))
    if st.query_params.get("domain", "Enterprise") in ATTACK_DATASETS else 0,
    key="attack_domain",
)
st.sidebar.divider()
st.sidebar.markdown("#### Navegación")
active_view = st.sidebar.radio(
    "Sección",
    [
        "🔎 Grupos", "🗺️ Mapa mundial", "📅 Actividad APT", "⚖️ Comparar", "🕸️ Relaciones",
        "🛡️ ATT&CK", "🦠 Malware", "🧰 Herramientas", "🎯 Campañas",
        "🗂️ Cambios", "🛡️ Vulnerabilidades", "🧬 Malpedia", "📥 Datos propios",
        "📊 Estadísticas", "📡 Fuentes",
    ],
    label_visibility="collapsed",
    key="active_section",
    horizontal=False,
)
st.sidebar.divider()
DATA_FILE = ATTACK_DATASETS[selected_domain]
PREVIOUS_DATA_FILE = DATA_FILE.with_name(DATA_FILE.stem + ".previous.json")

st.markdown(
    """
    <style>
      .block-container {max-width: 1500px; padding-top: 2rem; padding-bottom: 3rem;}
      [data-testid="stMetric"] {background: #f5f7fb; border: 1px solid #e6eaf2;
        padding: 1rem 1.1rem; border-radius: 0.8rem;}
      [data-testid="stMetricLabel"], [data-testid="stMetricValue"] {color: #172033 !important;}
      [data-testid="stMetricLabel"] {font-size: .9rem; color: #475569 !important;}
      h1 {letter-spacing: -0.035em;}
      [data-testid="stSidebar"] [data-testid="stSelectbox"] {margin-bottom: .35rem;}
      [data-testid="stSidebar"] [data-testid="stRadio"] [role="radiogroup"] {gap: .08rem;}
      [data-testid="stSidebar"] [data-testid="stRadio"] label {border-radius: .55rem; padding: .18rem .45rem;}
      [data-testid="stSidebar"] [data-testid="stRadio"] label:hover {background: rgba(99,102,241,.12);}
      [data-testid="stSidebar"] [data-testid="stRadio"] label:has(input:checked) {
        background: rgba(99,102,241,.2); border: 1px solid rgba(129,140,248,.48);}
      .map-shell {background: linear-gradient(135deg,#10213b 0%,#173b67 55%,#0e7490 100%);
        border: 1px solid rgba(148,163,184,.24); border-radius: 1rem; padding: 1.3rem 1.5rem;
        margin: .25rem 0 1rem 0; color: #f8fafc;}
      .map-shell h2 {color: #f8fafc; margin: 0 0 .35rem 0;}
      .map-shell p {color: #dbeafe; margin: 0;}
      .map-note {color: #64748b; font-size: .88rem;}
    </style>
    """,
    unsafe_allow_html=True,
)


def _values(value) -> list[str]:
    if isinstance(value, str):
        return [value] if value else []
    if isinstance(value, (list, tuple, set)):
        return [item for item in value if isinstance(item, str) and item]
    return []


def _infohunter_news_url(group: dict) -> str:
    labels = list(dict.fromkeys(
        label.strip().replace('"', "")
        for label in [group.get("name", ""), *_values(group.get("aliases"))]
        if label.strip()
    ))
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


@st.cache_data(show_spinner=False)
def load_choices(path: str) -> dict:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


@st.cache_data(ttl=3600, show_spinner=False)
def fetch_remote_attack_data(domain: str) -> dict:
    return download_attack_bundle(domain)


@st.cache_data(ttl=21600, show_spinner=False)
def get_cisa_kev() -> dict:
    return load_cisa_kev()


@st.cache_data(ttl=86400, show_spinner=False)
def get_misp_threat_actors() -> dict:
    return load_misp_threat_actors()


@st.cache_data(ttl=86400, show_spinner=False)
def get_eurepoc_events() -> list[dict]:
    return load_eurepoc_events()


@st.cache_data(ttl=21600, show_spinner=False)
def get_nvd_cve(cve_id: str, api_key: str) -> dict:
    return lookup_nvd_cve(cve_id, api_key or None)


@st.cache_data(ttl=21600, show_spinner=False)
def get_cve_record(cve_id: str) -> dict:
    return lookup_cve_record(cve_id)


@st.cache_data(ttl=21600, show_spinner=False)
def get_epss_score(cve_id: str) -> dict | None:
    return lookup_epss(cve_id)


@st.cache_data(ttl=3600, show_spinner=False)
def get_malpedia_matches(query: str, token: str, entity_type: str):
    return search_malpedia(query, token, entity_type)


@st.cache_data(show_spinner=False)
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
    with tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", dir=data_file.parent, delete=False
    ) as handle:
        temporary_path = Path(handle.name)
        json.dump(data, handle, ensure_ascii=False)
        handle.flush()
        os.fsync(handle.fileno())
    temporary_path.replace(data_file)


def _count_values(groups: list[dict], field: str) -> Counter:
    counts = Counter()
    for group in groups:
        counts.update(set(_values(group.get(field))))
    return counts


local_data_error = ""
try:
    stat = DATA_FILE.stat()
    fingerprint = (selected_domain, stat.st_mtime_ns, stat.st_size)
    attack_data = load_attack_bundle(DATA_FILE)
except FileNotFoundError:
    fingerprint = (selected_domain, 0, 0)
    attack_data = None
except (OSError, ValueError, json.JSONDecodeError) as error:
    fingerprint = (selected_domain, 0, 0)
    attack_data = None
    local_data_error = str(error)
else:
    local_data_error = ""

if attack_data is None:
    st.title("🕵️ APTHunter")
    st.error(local_data_error or f"No se encontró el archivo local de ATT&CK {selected_domain}.")
    st.write(f"Descarga una copia válida de ATT&CK {selected_domain} para iniciar este dominio.")
    if st.button("Descargar datos oficiales de MITRE"):
        try:
            with st.spinner(f"Descargando y validando ATT&CK {selected_domain}…"):
                remote_data = fetch_remote_attack_data(selected_domain)
                _save_bundle(remote_data, DATA_FILE)
            st.cache_data.clear()
            st.rerun()
        except (requests.RequestException, ValueError, OSError) as error:
            st.error(f"No se pudo descargar una copia válida: {error}")
    st.stop()

indexes = get_attack_index(attack_data, fingerprint)
groups = indexes["groups"]
choices = load_choices(str(CHOICES_FILE))
attack_version = attack_data.get("version")
attack_spec = _spec_version(attack_data)
try:
    previous_attack_data = load_attack_bundle(PREVIOUS_DATA_FILE)
except (OSError, ValueError, json.JSONDecodeError):
    previous_attack_data = None

with st.sidebar:
    st.subheader("Datos")
    st.caption(f"Dominio seleccionado: **{selected_domain}**")
    if attack_spec:
        st.caption(f"ATT&CK spec local: **{attack_spec}**")
    elif attack_version:
        st.caption(f"Dataset local: **{attack_version}**")
    st.caption(f"{len(groups):,} grupos · {len(indexes['objects']):,} objetos activos")
    st.caption(f"Huella del dataset: `{bundle_fingerprint(attack_data)[:12]}`")
    if st.button("Comprobar actualizaciones", width="stretch"):
        with st.spinner("Consultando MITRE…"):
            try:
                fetch_remote_attack_data.clear()
                remote_data = fetch_remote_attack_data(selected_domain)
                st.session_state["remote_attack_data"] = remote_data
                st.session_state["remote_attack_domain"] = selected_domain
                st.session_state["remote_check_error"] = ""
            except (requests.RequestException, ValueError) as error:
                st.session_state["remote_check_error"] = str(error)
                st.session_state["remote_error_domain"] = selected_domain

    remote_error = st.session_state.get("remote_check_error") if st.session_state.get("remote_error_domain") == selected_domain else None
    remote_data = st.session_state.get("remote_attack_data") if st.session_state.get("remote_attack_domain") == selected_domain else None
    if remote_error:
        st.warning(f"No se pudo consultar MITRE: {remote_error}")
    elif remote_data:
        remote_spec = _spec_version(remote_data)
        if bundle_fingerprint(remote_data) != bundle_fingerprint(attack_data):
            st.info(f"Hay cambios en el dataset remoto (spec **{remote_spec or 'desconocida'}**).")
            if st.button("Actualizar base local", type="primary", width="stretch"):
                try:
                    _save_bundle(remote_data, DATA_FILE)
                    st.session_state.pop("remote_attack_data", None)
                    st.session_state.pop("remote_attack_domain", None)
                    st.session_state.pop("remote_check_error", None)
                    st.session_state.pop("remote_error_domain", None)
                    st.cache_data.clear()
                    st.rerun()
                except OSError as error:
                    st.error(f"No se pudo guardar la actualización: {error}")
        elif remote_spec and attack_spec:
            st.success("La base local está actualizada.")
        else:
            st.info("MITRE respondió, pero no se encontró la versión spec en una de las bases.")

    st.divider()
    st.caption(f"Fuente: MITRE ATT&CK {selected_domain}. Revisa las referencias antes de tomar decisiones.")

st.title("APTHunter")
st.markdown(
    "Explora grupos, técnicas y herramientas documentadas en ATT&CK. "
    "Los filtros usan los campos publicados por MITRE."
)

countries = sorted(
    set(_values(choices.get("countries", [])))
    | {value for group in groups for value in _values(group.get("countries"))},
    key=str.casefold,
)
sectors = sorted(
    set(_values(choices.get("sectors", [])))
    | {value for group in groups for value in _values(group.get("sectors"))},
    key=str.casefold,
)

metric_cols = st.columns(4)
metric_cols[0].metric("Grupos", f"{len(groups):,}")
metric_cols[1].metric("Técnicas", f"{len(indexes['by_type'].get('attack-pattern', [])):,}")
metric_cols[2].metric("Malware", f"{len(indexes['by_type'].get('malware', [])):,}")
metric_cols[3].metric("Campañas", f"{len(indexes['by_type'].get('campaign', [])):,}")

if active_view == "🔎 Grupos":
    st.subheader("Buscar grupos")
    params = st.query_params
    query = st.text_input("Nombre o alias", value=params.get("q", ""), placeholder="Ej.: APT29, Cozy Bear…", key="group_query")
    filter_cols = st.columns([1, 1, 2, 1])
    selected_countries = filter_cols[0].multiselect(
        "Países", countries, default=[value for value in params.get_all("country") if value in countries],
        key="group_countries",
    )
    selected_sectors = filter_cols[1].multiselect(
        "Sectores", sectors, default=[value for value in params.get_all("sector") if value in sectors],
        key="group_sectors",
    )
    technique_names = sorted({name for group in groups for name in _values(group.get("techniques"))}, key=str.casefold)
    selected_techniques = filter_cols[2].multiselect(
        "Técnicas documentadas", technique_names,
        default=[value for value in params.get_all("technique") if value in technique_names],
        key="group_techniques",
    )
    group_id = filter_cols[3].text_input("ID ATT&CK", value=params.get("id", ""), placeholder="G0001", key="group_id")

    query_values = {"domain": selected_domain, "q": query, "country": selected_countries, "sector": selected_sectors,
                    "technique": selected_techniques, "id": group_id}
    st.query_params.clear()
    for key, value in query_values.items():
        if isinstance(value, list):
            if value:
                st.query_params[key] = value
        elif value:
            st.query_params[key] = value
    st.caption("La URL se actualiza con estos filtros; puedes copiarla o guardarla como marcador.")

    results = groups
    if query.strip():
        query_lower = query.strip().casefold()
        alias_matches = {group["id"] for group in find_group_by_alias(groups, query)}
        results = [
            group for group in results
            if group.get("id") in alias_matches
            or query_lower in group.get("name", "").casefold()
        ]
    results = filter_groups(
        results, countries=selected_countries, sectors=selected_sectors,
        techniques=selected_techniques, group_id=group_id,
    )

    st.caption(f"{len(results):,} resultado(s)")
    if results:
        from apt_hunter.bundles import groups_bundle
        from hunter_bridge import index_bundle, render_case_handoff
        group_bundle = groups_bundle(results)
        try:
            index_bundle(group_bundle)
        except (OSError, ValueError, sqlite3.Error):
            st.warning("No se pudo actualizar el índice compartido; el resultado sigue disponible.")
        render_case_handoff(group_bundle, key="apthunter_filtered_groups", language="es")
        export_frame = pd.DataFrame(csv_rows(results))
        export_cols = st.columns(4)
        export_cols[0].download_button(
            "Descargar CSV", data=export_frame.to_csv(index=False).encode("utf-8-sig"),
            file_name="apthunter-grupos.csv", mime="text/csv",
        )
        export_cols[1].download_button(
            "Descargar JSON", data=json.dumps(csv_rows(results), ensure_ascii=False, indent=2).encode("utf-8"),
            file_name="apthunter-grupos.json", mime="application/json",
        )
        export_cols[2].download_button(
            "Descargar informe HTML", data=html_report(results, "APTHunter · Grupos filtrados").encode("utf-8"),
            file_name="apthunter-grupos.html", mime="text/html",
        )
        export_cols[3].download_button(
            "Descargar hunter.bundle/v1", data=json.dumps(group_bundle, ensure_ascii=False, indent=2).encode("utf-8"),
            file_name="apthunter-grupos.hunter.json", mime="application/json",
        )

        for group in results:
            with st.container(border=True):
                title_col, link_col, news_col = st.columns([4, 1, 1])
                title_col.subheader(group.get("name", "Grupo sin nombre"))
                if group.get("url"):
                    link_col.link_button("MITRE ↗", group["url"], width="stretch")
                news_col.link_button("Noticias ↗", _infohunter_news_url(group), width="stretch")
                aliases = _values(group.get("aliases"))
                if aliases:
                    st.caption("Alias: " + " · ".join(aliases))
                summary_cols = st.columns(4)
                summary_cols[0].caption("Países")
                summary_cols[0].write(", ".join(_values(group.get("countries"))) or "Sin datos")
                summary_cols[1].caption("Sectores")
                summary_cols[1].write(", ".join(_values(group.get("sectors"))) or "Sin datos")
                summary_cols[2].caption("Tácticas")
                summary_cols[2].write(", ".join(_values(group.get("tactics"))) or "Sin datos")
                summary_cols[3].caption("Técnicas")
                summary_cols[3].write(str(len(_values(group.get("techniques")))))
                related = []
                for label, field in (("Malware", "malware"), ("Herramientas", "tools"), ("Campañas", "campaigns")):
                    names = _values(group.get(field))
                    if names:
                        related.append(f"**{label}:** {', '.join(names)}")
                if related:
                    st.markdown("  ·  ".join(related))
                with st.expander("Descripción"):
                    st.text(group.get("description") or "Sin descripción disponible.")
    else:
        st.info("No hay grupos que coincidan con esos filtros.")


if active_view == "📅 Actividad APT":
    st.markdown(
        '<div class="map-shell"><h2>Incidentes y actividad documentada</h2>'
        '<p>Cronología de eventos asociados a APT mediante coincidencias explícitas de nombre o alias.</p></div>',
        unsafe_allow_html=True,
    )
    st.caption(
        "Una coincidencia de nombre en un informe no verifica por sí sola la atribución. "
        "El país objetivo, el país del iniciador y el país atribuido al grupo son campos distintos."
    )
    source_col, info_col = st.columns([1, 3])
    with source_col:
        if st.button("Cargar / actualizar EuRepoC", type="primary", key="load_eurepoc"):
            try:
                get_eurepoc_events.clear()
                with st.spinner("Descargando y validando el dataset de incidentes…"):
                    source_events = get_eurepoc_events()
                    matched_events = match_eurepoc_events_to_groups(source_events, groups)
                st.session_state["eurepoc_events"] = source_events
                st.session_state["eurepoc_matched_events"] = matched_events
                st.session_state.pop("eurepoc_error", None)
                st.rerun()
            except (requests.RequestException, ValueError, OSError) as error:
                st.session_state["eurepoc_error"] = str(error)
    with info_col:
        st.markdown('<p class="map-note">EuRepoC · eventos 2000–2024 · descarga temporal en memoria</p>', unsafe_allow_html=True)
    if st.session_state.get("eurepoc_error"):
        st.error(f"No se pudieron cargar los eventos: {st.session_state['eurepoc_error']}")

    st.info(
        "Licencia del dataset: **CC BY-NC 4.0** (solo uso no comercial). APTHunter no incluye ni guarda una copia del CSV. "
        "Si necesitas uso comercial, usa otra fuente con licencia adecuada."
    )
    matched_events = st.session_state.get("eurepoc_matched_events", [])
    if not matched_events:
        st.info("Carga EuRepoC para ver incidentes relacionados con grupos ATT&CK y sus fuentes.")
        st.link_button("Abrir Cyber Events Database de GoTech ↗", "https://cybereventsdatabase.org/")
    else:
        matched_group_ids = sorted({group_id for event in matched_events for group_id in event.get("matched_group_ids", [])})
        group_name_by_id = {group["id"]: group.get("name", group["id"]) for group in groups}
        matched_group_names = sorted({group_name_by_id.get(group_id, group_id) for group_id in matched_group_ids}, key=str.casefold)
        all_target_countries = sorted({country for event in matched_events for country in _values(event.get("target_countries"))}, key=str.casefold)

        filter_cols = st.columns([1, 2, 2])
        selected_activity_group = filter_cols[0].selectbox("Grupo APT enlazado", ["Todos los grupos", *matched_group_names], key="activity_group")
        selected_target_countries = filter_cols[1].multiselect("País objetivo", all_target_countries, key="activity_countries")
        activity_search = filter_cols[2].text_input("Buscar en título, actor o víctima", key="activity_search")

        visible_events = matched_events
        if selected_activity_group != "Todos los grupos":
            visible_events = [event for event in visible_events if selected_activity_group in event.get("matched_group_names", [])]
        if selected_target_countries:
            chosen = {country.casefold() for country in selected_target_countries}
            visible_events = [event for event in visible_events if chosen.intersection(country.casefold() for country in _values(event.get("target_countries")))]
        if activity_search.strip():
            term = activity_search.strip().casefold()
            visible_events = [event for event in visible_events if term in " ".join([
                event.get("title", ""), event.get("description", ""),
                " ".join(_values(event.get("target_names"))), " ".join(_values(event.get("initiator_names"))),
            ]).casefold()]

        event_countries = {country for event in visible_events for country in _values(event.get("target_countries"))}
        metrics = st.columns(3)
        metrics[0].metric("Incidentes enlazados", f"{len(visible_events):,}")
        metrics[1].metric("Grupos APT mencionados", f"{len({group_id for event in visible_events for group_id in event.get('matched_group_ids', [])}):,}")
        metrics[2].metric("Países objetivo", f"{len(event_countries):,}")

        timeline_rows = []
        country_counts = Counter()
        for event in visible_events:
            targets = _values(event.get("target_countries")) or ["País no indicado"]
            for country in _values(event.get("target_countries")):
                country_counts[country] += 1
            timeline_rows.append({
                "Fecha": event.get("start_date"),
                "País objetivo": ", ".join(targets),
                "Incidente": event.get("title"),
                "Tipo": event.get("incident_type") or "Sin clasificar",
                "Grupo(s) mencionado(s)": ", ".join(event.get("matched_group_names", [])),
            })

        chart_col, map_col = st.columns([1.5, 1], gap="large")
        dated_rows = [row for row in timeline_rows if row["Fecha"]]
        with chart_col:
            st.markdown("#### Cronología")
            if dated_rows:
                timeline_frame = pd.DataFrame(dated_rows)
                timeline_frame["Fecha"] = pd.to_datetime(timeline_frame["Fecha"], errors="coerce")
                timeline_frame = timeline_frame.dropna(subset=["Fecha"])
                timeline = px.scatter(
                    timeline_frame, x="Fecha", y="País objetivo", color="Tipo",
                    hover_name="Incidente", hover_data={"Grupo(s) mencionado(s)": True},
                    color_discrete_sequence=px.colors.qualitative.Safe,
                )
                timeline.update_layout(
                    height=470, margin={"r": 8, "t": 10, "l": 8, "b": 8},
                    paper_bgcolor="#f8fafc", plot_bgcolor="#f8fafc", font={"color": "#172033"},
                    legend_title_text="Tipo de incidente",
                )
                st.plotly_chart(timeline, use_container_width=True, config={"displaylogo": False})
            else:
                st.info("Los incidentes filtrados no tienen una fecha de inicio normalizable.")
        with map_col:
            st.markdown("#### Países afectados documentados")
            map_rows = []
            for country, count in country_counts.items():
                try:
                    resolved = pycountry.countries.lookup(country)
                except LookupError:
                    continue
                map_rows.append({"iso3": resolved.alpha_3, "país": resolved.name, "incidentes": count})
            if map_rows:
                country_frame = pd.DataFrame(map_rows).groupby(["iso3", "país"], as_index=False)["incidentes"].sum()
                incident_map = px.choropleth(
                    country_frame, locations="iso3", locationmode="ISO-3", color="incidentes",
                    hover_name="país", color_continuous_scale=[[0, "#bae6fd"], [.5, "#2563eb"], [1, "#7c3aed"]],
                    labels={"incidentes": "Incidentes"},
                )
                incident_map.update_geos(
                    showframe=False, showcoastlines=True, coastlinecolor="#94a3b8",
                    showcountries=True, countrycolor="#ffffff", showland=True, landcolor="#e8eef5",
                    showocean=True, oceancolor="#f2f7fc", projection_type="natural earth",
                    projection_scale=1.12,
                )
                incident_map.update_layout(
                    height=470, margin={"r": 6, "t": 10, "l": 6, "b": 8},
                    paper_bgcolor="#f8fafc", plot_bgcolor="#f8fafc", font={"color": "#172033"},
                )
                st.plotly_chart(incident_map, use_container_width=True, config={"displaylogo": False})
            else:
                st.info("No hay países objetivo reconocidos en los incidentes filtrados.")

        table_rows = []
        for event in visible_events[:150]:
            links = _values(event.get("source_urls"))
            table_rows.append({
                "Fecha": event.get("start_date") or "Sin fecha",
                "Incidente": event.get("title"),
                "Grupo(s) mencionado(s)": ", ".join(event.get("matched_group_names", [])),
                "Víctima(s)": ", ".join(_values(event.get("target_names"))),
                "País(es) objetivo": ", ".join(_values(event.get("target_countries"))),
                "País iniciador (EuRepoC)": ", ".join(_values(event.get("initiator_countries"))),
                "Base de atribución": event.get("attribution_basis", ""),
                "Fuente": links[0] if links else "",
            })
        st.caption(f"Se muestran hasta 150 de {len(visible_events):,} incidentes; el enlace principal y las fuentes originales se conservan.")
        st.dataframe(pd.DataFrame(table_rows), hide_index=True, width="stretch",
                     column_config={"Fuente": st.column_config.LinkColumn("Fuente", display_text="Abrir")})
        with st.expander("Cómo se enlazan incidentes y grupos"):
            st.write("APTHunter busca nombres y alias ATT&CK completos en el título, descripción y campo de iniciador de EuRepoC. Una coincidencia de texto sirve para localizar candidatos y no confirma por sí sola quién ejecutó el incidente.")
            st.write("EuRepoC describe por separado el país receptor (objetivo), el país iniciador y las fuentes de atribución. Los países objetivo del mapa no representan el origen técnico del tráfico.")
            st.write("Dataset: EuRepoC Global Dataset 1.3.2, versión publicada con incidentes hasta 2024. [Ficha y licencia CC BY-NC 4.0](https://zenodo.org/records/14965395).")
        st.link_button("Ver cobertura más reciente en GoTech Cyber Events Database ↗", "https://cybereventsdatabase.org/")


if active_view == "⚖️ Comparar":
    st.subheader("Comparar grupos")
    selected_group_ids = st.multiselect(
        "Elige entre 2 y 5 grupos",
        [group["id"] for group in groups],
        format_func=lambda group_id: f"{indexes['by_id'][group_id].get('name', group_id)} · {group_id}",
        max_selections=5,
        key="compare_groups",
    )
    if len(selected_group_ids) < 2:
        st.info("Selecciona al menos dos grupos para comparar sus sectores, tácticas y relaciones.")
    else:
        comparison_groups = [group for group in groups if group["id"] in selected_group_ids]
        compare_fields = (
            ("ID ATT&CK", "id"), ("Alias", "aliases"), ("Países", "countries"),
            ("Sectores", "sectors"), ("Tácticas", "tactics"), ("Técnicas", "techniques"),
            ("Malware", "malware"), ("Herramientas", "tools"), ("Campañas", "campaigns"),
        )
        table = {"Campo": [label for label, _ in compare_fields]}
        for group in comparison_groups:
            column_name = f"{group.get('name', group['id'])} ({group['id']})"
            table[column_name] = [
                ", ".join(_values(group.get(key))) if key != "id" else group.get("id", "")
                for _, key in compare_fields
            ]
        st.dataframe(pd.DataFrame(table), hide_index=True, width="stretch")
        tech_sets = {
            f"{group.get('name', group['id'])} ({group['id']})": set(_values(group.get("techniques")))
            for group in comparison_groups
        }
        shared = set.intersection(*tech_sets.values()) if tech_sets else set()
        st.metric("Técnicas compartidas", len(shared))
        if shared:
            st.write(" · ".join(sorted(shared, key=str.casefold)))
        unique_cols = st.columns(len(comparison_groups))
        for column, group in zip(unique_cols, comparison_groups):
            unique = set(_values(group.get("techniques"))) - shared
            column.markdown(f"**Solo en {group.get('name', group['id'])}**")
            column.write(" · ".join(sorted(unique, key=str.casefold)) or "Sin técnicas exclusivas")


if active_view == "🕸️ Relaciones":
    st.subheader("Explorar relaciones")
    group_ids = [group["id"] for group in groups]
    selected_group_id = st.selectbox(
        "Grupo", group_ids,
        format_func=lambda group_id: f"{indexes['by_id'][group_id].get('name', group_id)} · {group_id}",
        key="relation_group",
    )
    relation_maps = (
        ("Técnicas", indexes["techniques_by_group"]),
        ("Malware", indexes["malware_by_group"]),
        ("Herramientas", indexes["tools_by_group"]),
        ("Campañas", indexes["campaigns_by_group"]),
    )
    related_rows = []
    related_ids = []
    for label, relation_map in relation_maps:
        for object_id in sorted(relation_map.get(selected_group_id, set())):
            obj = indexes["by_id"].get(object_id, {})
            related_ids.append(object_id)
            related_rows.append({"Tipo": label, "Nombre": obj.get("name", object_id), "ID STIX": object_id, "MITRE": _mitre_link(obj)})
    if not related_rows:
        st.info("Este grupo no tiene relaciones documentadas en la copia de ATT&CK.")
    else:
        st.dataframe(pd.DataFrame(related_rows), hide_index=True, width="stretch",
                     column_config={"MITRE": st.column_config.LinkColumn("Referencia MITRE")})
        selected_entity_id = st.selectbox(
            "Sigue una relación para ver qué otros grupos la comparten",
            related_ids,
            format_func=lambda object_id: f"{indexes['by_id'][object_id].get('name', object_id)} · {object_id}",
            key="relation_entity",
        )
        reverse_maps = (
            indexes["techniques_by_group"], indexes["malware_by_group"],
            indexes["tools_by_group"], indexes["campaigns_by_group"],
        )
        linked_groups = [
            group for group in groups
            if any(selected_entity_id in relation_map.get(group["id"], set()) for relation_map in reverse_maps)
        ]
        st.markdown(f"**Grupos relacionados ({len(linked_groups)})**")
        st.dataframe(pd.DataFrame([
            {"Grupo": item.get("name", item["id"]), "ID ATT&CK": item["id"], "MITRE": item.get("url", "")}
            for item in linked_groups
        ]), hide_index=True, width="stretch",
            column_config={"MITRE": st.column_config.LinkColumn("Referencia MITRE")})


if active_view == "🛡️ ATT&CK":
    st.subheader("Tácticas y técnicas")
    view = st.radio("Explorar por", ["Técnica", "Táctica"], horizontal=True, key="attack_view")
    if view == "Técnica":
        search = st.text_input("Buscar técnica", placeholder="Ej.: PowerShell, T1059…")
        technique_objects = indexes["by_type"].get("attack-pattern", [])
        if search.strip():
            term = search.strip().casefold()
            technique_objects = [
                obj for obj in technique_objects
                if term in obj.get("name", "").casefold()
                or any(term in str(ref.get("external_id", "")).casefold() for ref in obj.get("external_references", []))
            ]
        technique_objects.sort(key=lambda obj: obj.get("name", "").casefold())
        if technique_objects:
            selected_id = st.selectbox(
                "Selecciona una técnica",
                [obj["id"] for obj in technique_objects],
                format_func=lambda object_id: (
                    f"{indexes['by_id'][object_id].get('name', 'Sin nombre')} · "
                    f"{next((ref.get('external_id') for ref in indexes['by_id'][object_id].get('external_references', []) if ref.get('source_name') == 'mitre-attack'), 'ATT&CK')}"
                ),
                key="technique_choice",
            )
            technique = indexes["by_id"][selected_id]
            st.markdown(f"### {technique.get('name', 'Técnica')}")
            st.text(technique.get("description", "Sin descripción disponible."))
            link = _mitre_link(technique)
            if link:
                st.link_button("Abrir en MITRE ATT&CK ↗", link)
            phases = sorted({
                phase.get("phase_name", "").replace("-", " ").title()
                for phase in technique.get("kill_chain_phases", [])
                if phase.get("phase_name")
            })
            if phases:
                st.markdown("**Tácticas:** " + " · ".join(phases))
            mitigation_ids = indexes["mitigations_by_technique"].get(selected_id, set())
            mitigations = [indexes["by_id"][item] for item in sorted(mitigation_ids) if item in indexes["by_id"]]
            if mitigations:
                st.markdown("**Mitigaciones**")
                for mitigation in mitigations:
                    with st.container(border=True):
                        st.markdown(f"**{mitigation.get('name', 'Mitigación')}**")
                        st.text(mitigation.get("description", ""))
        else:
            st.info("No se encontraron técnicas con ese texto.")
    else:
        tactics = indexes["by_type"].get("x-mitre-tactic", [])
        tactics.sort(key=lambda obj: obj.get("name", "").casefold())
        if tactics:
            selected_tactic_id = st.selectbox(
                "Selecciona una táctica",
                [obj["id"] for obj in tactics],
                format_func=lambda object_id: indexes["by_id"][object_id].get("name", "Táctica"),
                key="tactic_choice",
            )
            tactic = indexes["by_id"][selected_tactic_id]
            st.markdown(f"### {tactic.get('name', 'Táctica')}")
            st.text(tactic.get("description", ""))
            short_name = tactic.get("x_mitre_shortname", "")
            related = [
                obj.get("name", "")
                for obj in indexes["by_type"].get("attack-pattern", [])
                if any(
                    phase.get("phase_name") == short_name
                    and phase.get("kill_chain_name") == "mitre-attack"
                    for phase in obj.get("kill_chain_phases", [])
                )
            ]
            st.caption(f"{len(related)} técnicas asociadas")
            if related:
                st.write(", ".join(sorted(related, key=str.casefold)))


def _show_software_section(section: str, object_type: str, title: str) -> None:
    if active_view != section:
        return
    st.subheader(title)
    objects = indexes["by_type"].get(object_type, [])
    objects = sorted(
        [obj for obj in objects if obj.get("name")],
        key=lambda obj: obj.get("name", "").casefold(),
    )
    if not objects:
        st.info(f"No hay registros activos de {title.lower()} en esta base.")
        return
    selected_id = st.selectbox(
        f"Selecciona {title.lower()}",
        [obj["id"] for obj in objects],
        format_func=lambda object_id: (
            f"{indexes['by_id'][object_id].get('name', 'Sin nombre')} · {object_id.rsplit('--', 1)[-1][:8]}"
        ),
        key=f"select_{object_type}",
    )
    selected = indexes["by_id"][selected_id]
    left, right = st.columns([2, 1])
    with left:
        st.markdown(f"### {selected.get('name', title)}")
        st.text(selected.get("description", "Sin descripción disponible."))
    with right:
        link = _mitre_link(selected)
        if link:
            st.link_button("Abrir en MITRE ATT&CK ↗", link)
        platforms = _values(selected.get("x_mitre_platforms"))
        if platforms:
            st.caption("Plataformas: " + ", ".join(platforms))

    technique_ids = indexes["techniques_by_software"].get(selected_id, set())
    technique_names = sorted({
        indexes["by_id"][tech_id].get("name", "")
        for tech_id in technique_ids
        if tech_id in indexes["by_id"] and indexes["by_id"][tech_id].get("name")
    }, key=str.casefold)
    if technique_names:
        with st.expander(f"Técnicas relacionadas ({len(technique_names)})"):
            st.write(", ".join(technique_names))


_show_software_section("🦠 Malware", "malware", "Malware")
_show_software_section("🧰 Herramientas", "tool", "Herramientas")


if active_view == "🎯 Campañas":
    st.subheader("Campañas")
    campaigns = sorted(
        [obj for obj in indexes["by_type"].get("campaign", []) if obj.get("name")],
        key=lambda obj: obj.get("name", "").casefold(),
    )
    if not campaigns:
        st.info("No hay campañas activas en esta base.")
    else:
        selected_campaign_id = st.selectbox(
            "Selecciona una campaña",
            [obj["id"] for obj in campaigns],
            format_func=lambda object_id: indexes["by_id"][object_id].get("name", "Campaña"),
            key="campaign_choice",
        )
        campaign = indexes["by_id"][selected_campaign_id]
        col1, col2 = st.columns([2, 1])
        with col1:
            st.markdown(f"### {campaign.get('name', 'Campaña')}")
            st.text(campaign.get("description", "Sin descripción disponible."))
        with col2:
            link = _mitre_link(campaign)
            if link:
                st.link_button("Abrir en MITRE ATT&CK ↗", link)
            first_seen = campaign.get("first_seen")
            last_seen = campaign.get("last_seen")
            if first_seen or last_seen:
                st.caption(f"Periodo: {first_seen or '?'} – {last_seen or '?'}")
            targets = _values(campaign.get("targets"))
            if targets:
                st.caption("Objetivos: " + ", ".join(targets))
        attributed_groups = sorted(
            [
                group.get("name", "")
                for group in groups
                if selected_campaign_id in indexes["campaigns_by_group"].get(group.get("id"), set())
            ],
            key=str.casefold,
        )
        if attributed_groups:
            st.markdown("**Grupos atribuidos:** " + ", ".join(attributed_groups))


if active_view == "🛡️ Vulnerabilidades":
    st.subheader("CISA KEV y registros CVE")
    st.markdown(
        "Consulta las vulnerabilidades conocidas como explotadas en CISA KEV y amplía una CVE con NVD, CVE List y FIRST EPSS. "
        "Estos datos no se atribuyen automáticamente a grupos ATT&CK. "
        "[Catálogo CISA KEV ↗](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)"
    )
    if st.button("Cargar / actualizar catálogo CISA KEV", key="load_kev"):
        try:
            get_cisa_kev.clear()
            with st.spinner("Descargando catálogo de CISA…"):
                st.session_state["cisa_kev"] = get_cisa_kev()
                st.session_state.pop("cisa_kev_error", None)
        except (requests.RequestException, ValueError) as error:
            st.session_state["cisa_kev_error"] = str(error)
    if st.session_state.get("cisa_kev_error"):
        st.error(f"No se pudo cargar CISA KEV: {st.session_state['cisa_kev_error']}")
    kev_catalog = st.session_state.get("cisa_kev")
    kev_ids = set()
    if kev_catalog:
        kev_entries = kev_catalog.get("vulnerabilities", [])
        kev_ids = {item.get("cveID", "") for item in kev_entries}
        st.caption(
            f"Fuente: CISA KEV · catálogo {kev_catalog.get('catalogVersion', '?')} · "
            f"publicado {kev_catalog.get('dateReleased', '?')} · {len(kev_entries):,} registros"
        )
        kev_filter = st.text_input("Filtrar por CVE, proveedor o producto", key="kev_filter").casefold().strip()
        if kev_filter:
            kev_entries = [item for item in kev_entries if kev_filter in " ".join(
                str(item.get(field, "")) for field in ("cveID", "vendorProject", "product", "vulnerabilityName")
            ).casefold()]
        kev_rows = [{
            "CVE": item.get("cveID", ""),
            "Proveedor": item.get("vendorProject", ""),
            "Producto": item.get("product", ""),
            "Vulnerabilidad": item.get("vulnerabilityName", ""),
            "Añadida": item.get("dateAdded", ""),
            "Fecha límite": item.get("dueDate", ""),
            "Uso en ransomware": item.get("knownRansomwareCampaignUse", ""),
            "NVD": f"https://nvd.nist.gov/vuln/detail/{item.get('cveID', '')}",
        } for item in kev_entries[:1000]]
        st.caption(f"{len(kev_entries):,} coincidencia(s); se muestran hasta 1 000 filas.")
        if kev_rows:
            st.dataframe(pd.DataFrame(kev_rows), hide_index=True, width="stretch",
                         column_config={"NVD": st.column_config.LinkColumn("NVD")})
    else:
        st.info("Carga CISA KEV para buscar la lista actual de vulnerabilidades explotadas conocidas.")

    with st.form("cve_lookup_form"):
        cve_query = st.text_input("Consultar una CVE", placeholder="CVE-2024-1234")
        lookup_clicked = st.form_submit_button("Consultar NVD, CVE List y EPSS")
    if lookup_clicked:
        normalized_cve = cve_query.strip().upper()
        for key in ("nvd_lookup_id", "nvd_lookup_result", "cve_program_id", "cve_program_record"):
            st.session_state.pop(key, None)
        st.session_state.pop("epss_result", None)
        st.session_state.pop("epss_error", None)
        api_key = os.getenv("NVD_API_KEY", "")
        try:
            st.session_state["nvd_lookup_result"] = get_nvd_cve(normalized_cve, api_key)
            st.session_state["nvd_lookup_id"] = normalized_cve
            st.session_state.pop("nvd_lookup_error", None)
        except (requests.RequestException, ValueError) as error:
            st.session_state["nvd_lookup_error"] = str(error)
        try:
            st.session_state["cve_program_record"] = get_cve_record(normalized_cve)
            st.session_state["cve_program_id"] = normalized_cve
            st.session_state.pop("cve_program_error", None)
        except (requests.RequestException, ValueError) as error:
            st.session_state["cve_program_error"] = str(error)
        try:
            st.session_state["epss_result"] = get_epss_score(normalized_cve)
        except (requests.RequestException, ValueError) as error:
            st.session_state["epss_result"] = None
            st.session_state["epss_error"] = str(error)
    lookup_id = st.session_state.get("nvd_lookup_id")
    if lookup_id or st.session_state.get("cve_program_id"):
        if lookup_id in kev_ids:
            st.warning("CISA KEV incluye esta CVE como explotada conocida.")
        epss = st.session_state.get("epss_result")
        if epss:
            epss_cols = st.columns(2)
            epss_cols[0].metric("EPSS: probabilidad estimada", f"{float(epss['epss']):.2%}")
            epss_cols[1].metric("Percentil EPSS", f"{float(epss['percentile']):.2%}")
            st.caption(f"FIRST EPSS · puntuación diaria del {epss.get('date', 'N/D')}. Es una estimación; no confirma explotación observada.")
        elif st.session_state.get("epss_error"):
            st.caption(f"FIRST EPSS no está disponible ahora: {st.session_state['epss_error']}")
        summary = nvd_summary(st.session_state["nvd_lookup_result"]) if "nvd_lookup_result" in st.session_state else None
        if summary:
            st.markdown(f"### {summary['id']}")
            st.write(summary["description"] or "NVD no incluye descripción.")
            if summary.get("cvss"):
                score = summary["cvss"]
                st.metric(f"CVSS {score.get('version') or ''}", f"{score.get('score', 'N/D')} · {score.get('severity') or 'sin severidad'}")
            if summary["weaknesses"]:
                st.write("CWE: " + ", ".join(summary["weaknesses"]))
            st.caption(f"Publicado: {summary['published'] or 'N/D'} · Modificado: {summary['last_modified'] or 'N/D'}")
            st.link_button("Abrir registro NVD ↗", summary["nvd_url"])
            st.link_button("Abrir registro CVE.org ↗", summary["cve_url"])
        else:
            st.info("NVD no devolvió resultados para este CVE.")
        record = st.session_state.get("cve_program_record", {})
        cna = record.get("containers", {}).get("cna", {})
        if cna:
            with st.expander("Registro original del programa CVE"):
                st.markdown(f"**{cna.get('title', lookup_id)}**")
                for description in cna.get("descriptions", []):
                    st.write(description.get("value", ""))
                affected = [
                    {"Proveedor": item.get("vendor", ""), "Producto": item.get("product", ""),
                     "Versiones": ", ".join(version.get("version", "") for version in item.get("versions", []))}
                    for item in cna.get("affected", [])
                ]
                if affected:
                    st.dataframe(pd.DataFrame(affected), hide_index=True, width="stretch")
        if st.session_state.get("nvd_lookup_error"):
            st.warning(f"NVD: {st.session_state['nvd_lookup_error']}")
        if st.session_state.get("cve_program_error"):
            st.warning(f"CVE List: {st.session_state['cve_program_error']}")
    if not os.getenv("NVD_API_KEY"):
        st.caption("NVD funciona sin clave con límites más bajos. Configura NVD_API_KEY como variable de entorno si necesitas mayor cuota.")


if active_view == "🧬 Malpedia":
    st.subheader("Malpedia · actores y familias")
    st.markdown("Busca alias y metadatos de actores/familias en [Malpedia ↗](https://malpedia.caad.fkie.fraunhofer.de/).")
    malpedia_token = os.getenv("MALPEDIA_API_TOKEN", "")
    if not malpedia_token:
        st.info("Malpedia requiere un token API. Configura MALPEDIA_API_TOKEN en el entorno del servidor; no lo pegues en el código ni en el repositorio.")
    with st.form("malpedia_search_form"):
        malpedia_query = st.text_input("Nombre o alias", placeholder="APT29, PlugX…")
        malpedia_type = st.selectbox("Tipo de entidad", ["family", "actor"], format_func=lambda value: "Familia" if value == "family" else "Actor")
        malpedia_submit = st.form_submit_button("Buscar en Malpedia", disabled=not bool(malpedia_token))
    if malpedia_submit:
        try:
            st.session_state["malpedia_result"] = get_malpedia_matches(malpedia_query, malpedia_token, malpedia_type)
            st.session_state.pop("malpedia_error", None)
        except (requests.RequestException, ValueError) as error:
            st.session_state["malpedia_error"] = str(error)
    if st.session_state.get("malpedia_error"):
        st.error(f"No se pudo consultar Malpedia: {st.session_state['malpedia_error']}")
    elif "malpedia_result" in st.session_state:
        st.json(st.session_state["malpedia_result"])
        st.caption("Los nombres y alias son resultados de Malpedia; APTHunter no los fusiona automáticamente con entidades ATT&CK.")


if active_view == "📥 Datos propios":
    st.subheader("Importar datos propios")
    st.write("Carga un CSV o JSON para explorar registros en esta sesión. El archivo no se guarda en el repositorio ni se mezcla con atribuciones ATT&CK.")
    uploaded_file = st.file_uploader("Archivo de datos", type=["csv", "json"], key="custom_data_file")
    if uploaded_file:
        try:
            custom_records = parse_custom_file(uploaded_file.name, uploaded_file.getvalue())
            st.caption(f"{uploaded_file.name} · {len(custom_records):,} registros · fuente: datos propios")
            if custom_records:
                st.dataframe(pd.DataFrame(custom_records), width="stretch", hide_index=True)
                st.download_button(
                    "Exportar registros importados a JSON",
                    data=json.dumps(custom_records, ensure_ascii=False, indent=2, default=str).encode("utf-8"),
                    file_name="apthunter-datos-propios.json", mime="application/json",
                )
            else:
                st.info("El archivo no contiene registros.")
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as error:
            st.error(f"No se pudo leer el archivo: {error}")


if active_view == "🗂️ Cambios":
    st.subheader("Cambios entre versiones")
    if previous_attack_data is None:
        st.info("La primera comparación estará disponible después de actualizar el dataset una vez.")
    else:
        diff = compare_attack_bundles(previous_attack_data, attack_data)
        added, removed, changed = diff["added"], diff["removed"], diff["changed"]
        summary_cols = st.columns(3)
        summary_cols[0].metric("Añadidos", len(added))
        summary_cols[1].metric("Eliminados", len(removed))
        summary_cols[2].metric("Modificados", len(changed))
        if not (added or removed or changed):
            st.success("No se detectan cambios entre las dos copias guardadas.")
        else:
            change_view = st.radio("Tipo de cambio", ["Añadidos", "Eliminados", "Modificados"], horizontal=True)
            selected_changes = {"Añadidos": added, "Eliminados": removed, "Modificados": changed}[change_view]
            st.caption("Se muestran hasta 500 objetos. Los objetos se comparan por ID STIX.")
            st.dataframe(pd.DataFrame(selected_changes[:500]), hide_index=True, width="stretch")


if active_view == "📡 Fuentes":
    from apt_hunter.public_sources import PUBLIC_SOURCES, load_public_source
    from apt_hunter.bundles import public_source_bundle
    from hunter_bridge import index_bundle, render_case_handoff

    st.subheader("Fuentes públicas de inteligencia")
    st.caption("Carga manual de metadatos y referencias, sin claves. Las menciones no confirman incidentes ni atribuciones.")
    selected_sources = st.multiselect("Fuentes que consultar", list(PUBLIC_SOURCES), default=list(PUBLIC_SOURCES), key="public_intel_sources")
    for source in selected_sources:
        st.link_button(f"Documentación / datos · {source} ↗", PUBLIC_SOURCES[source][0])
    if st.button("Consultar fuentes seleccionadas", key="load_public_intel"):
        if not selected_sources:
            st.info("Selecciona al menos una fuente.")
        else:
            with st.spinner("Consultando fuentes públicas…"):
                st.session_state["public_intel_results"] = {source: load_public_source(source) for source in selected_sources}
    source_results = st.session_state.get("public_intel_results", {})
    loaded_rows = []
    for source, result in source_results.items():
        st.caption(f"{source} · {result['status']} · Consulta: {result['observed_at']}")
        if result.get("error"):
            st.warning(f"{source}: {result['error']}")
        loaded_rows.extend(dict(row, observed_at=result["observed_at"]) for row in result.get("items", []))
    if loaded_rows:
        term = st.text_input("Filtrar referencias por nombre, alias o descripción", max_chars=180, key="public_intel_filter").strip().casefold()
        visible = [row for row in loaded_rows if not term or term in " ".join([row["title"], row.get("summary", ""), *row.get("aliases", [])]).casefold()]
        st.caption(f"{len(visible):,} referencia(s) visibles")
        visible_limit = st.selectbox("Máximo de referencias a mostrar y compartir", [25, 100, 500], index=1, key="public_intel_limit")
        if len(visible) > visible_limit:
            st.caption(f"Se muestran y comparten las primeras {visible_limit} coincidencias. Filtra para acotar el conjunto.")
        visible = visible[:visible_limit]
        st.dataframe([{ "Título": row["title"], "Fuente": row["source"], "Resumen": row.get("summary", ""), "Fecha de publicación": row.get("event_at"), "Enlace": row["source_url"]} for row in visible],
                     hide_index=True, width="stretch", column_config={"Enlace": st.column_config.LinkColumn("Fuente original")})
        if visible:
            public_bundle = public_source_bundle(visible)
            try:
                index_bundle(public_bundle)
            except (OSError, ValueError, sqlite3.Error):
                st.warning("No se pudo actualizar el índice compartido; el resultado sigue disponible.")
            render_case_handoff(public_bundle, key="apthunter_public_intelligence", language="es")
            st.download_button("Descargar hunter.bundle/v1", json.dumps(public_bundle, ensure_ascii=False, indent=2), file_name="apthunter-fuentes.hunter.json", mime="application/json", key="public_intel_bundle")
    elif not source_results:
        st.info("Pulsa «Consultar fuentes seleccionadas» para descargar estas fuentes.")


if active_view == "📊 Estadísticas":
    st.subheader("Resumen de actividad documentada")
    countries_count = _count_values(groups, "countries")
    sectors_count = _count_values(groups, "sectors")
    malware_count = _count_values(groups, "malware")
    technique_count = _count_values(groups, "techniques")

    col1, col2 = st.columns(2)
    with col1:
        st.markdown("#### Grupos por país")
        if countries_count:
            country_frame = pd.DataFrame(
                countries_count.most_common(15), columns=["País", "Grupos"]
            ).set_index("País")
            st.bar_chart(country_frame)
        else:
            st.info("La base no incluye países para los grupos.")
    with col2:
        st.markdown("#### Sectores objetivo")
        if sectors_count:
            sector_frame = pd.DataFrame(
                sectors_count.most_common(15), columns=["Sector", "Grupos"]
            ).set_index("Sector")
            st.bar_chart(sector_frame)
        else:
            st.info("La base no incluye sectores objetivo para los grupos.")

    col3, col4 = st.columns(2)
    with col3:
        st.markdown("#### Técnicas asociadas a grupos")
        if technique_count:
            technique_frame = pd.DataFrame(
                technique_count.most_common(10), columns=["Técnica", "Grupos"]
            ).set_index("Técnica")
            st.bar_chart(technique_frame)
        else:
            st.info("No hay relaciones de técnicas disponibles.")
    with col4:
        st.markdown("#### Malware asociado a grupos")
        if malware_count:
            malware_frame = pd.DataFrame(
                malware_count.most_common(10), columns=["Malware", "Grupos"]
            ).set_index("Malware")
            st.bar_chart(malware_frame)
        else:
            st.info("No hay relaciones de malware disponibles en esta base.")


if active_view == "🗺️ Mapa mundial":
    st.markdown(
        '<div class="map-shell"><h2>Panorama global de atribuciones</h2>'
        '<p>Grupos ATT&CK asociados por MISP a un país, con sus fuentes visibles.</p></div>',
        unsafe_allow_html=True,
    )
    st.caption(
        "Atribución analítica, no geolocalización de operadores ni mapa de ataques en directo. "
        "MITRE ATT&CK no publica este campo en la mayoría de los registros STIX."
    )
    map_rows = st.session_state.get("misp_map_rows", [])
    action_cols = st.columns([1, 3])
    with action_cols[0]:
        button_label = "Actualizar datos MISP" if map_rows else "Cargar datos del mapa"
        if st.button(button_label, type="primary", key="load_misp_map"):
            try:
                with st.spinner("Cargando atribuciones y referencias…"):
                    galaxy = get_misp_threat_actors()
                    st.session_state["misp_map_rows"] = misp_country_attributions(groups, galaxy)
                    st.session_state.pop("misp_map_error", None)
                st.rerun()
            except (requests.RequestException, ValueError) as error:
                st.session_state["misp_map_error"] = str(error)
    with action_cols[1]:
        st.markdown('<p class="map-note">Fuente: MISP Galaxy · caché local de 24 h · referencias por atribución</p>', unsafe_allow_html=True)
    if st.session_state.get("misp_map_error"):
        st.error(f"No se pudieron cargar las atribuciones: {st.session_state['misp_map_error']}")
    map_rows = st.session_state.get("misp_map_rows", [])
    if map_rows:
        map_frame = pd.DataFrame(map_rows)
        country_frame = (
            map_frame.groupby(["iso3", "country"], as_index=False)
            .agg(grupos=("group_id", "nunique"), nombres=("group", lambda values: ", ".join(sorted(set(values)))))
        )
        kpis = st.columns(3)
        kpis[0].metric("Países con atribuciones", f"{len(country_frame):,}")
        kpis[1].metric("Grupos enlazados", f"{map_frame['group_id'].nunique():,}")
        kpis[2].metric("Relaciones documentadas", f"{len(map_frame):,}")

        figure = px.choropleth(
            country_frame, locations="iso3", locationmode="ISO-3", color="grupos",
            hover_name="country", hover_data={"iso3": False, "grupos": True, "nombres": True},
            color_continuous_scale=[[0, "#bae6fd"], [.35, "#38bdf8"], [.7, "#2563eb"], [1, "#7c3aed"]],
            labels={"grupos": "Grupos atribuidos", "nombres": "Grupos ATT&CK"},
        )
        figure.update_geos(
            showframe=False, showcoastlines=True, coastlinecolor="#94a3b8",
            showcountries=True, countrycolor="#ffffff", showland=True, landcolor="#e8eef5",
            showocean=True, oceancolor="#f2f7fc", projection_type="natural earth",
            projection_scale=1.12,
        )
        figure.update_traces(marker_line_color="#ffffff", marker_line_width=.7)
        figure.update_layout(
            height=560, margin={"r": 8, "t": 12, "l": 8, "b": 8},
            paper_bgcolor="#f8fafc", plot_bgcolor="#f8fafc",
            font={"color": "#172033"}, coloraxis_colorbar={"title": "Grupos", "thickness": 14},
        )
        map_col, ranking_col = st.columns([2.4, 1], gap="large")
        with map_col:
            st.plotly_chart(figure, use_container_width=True, config={"displaylogo": False})
        with ranking_col:
            st.markdown("#### Países destacados")
            ranking = country_frame.sort_values(["grupos", "country"], ascending=[False, True]).head(10)
            ranking_figure = px.bar(
                ranking.sort_values("grupos"), x="grupos", y="country", orientation="h",
                text="grupos", color="grupos", color_continuous_scale=[[0, "#38bdf8"], [1, "#7c3aed"]],
                labels={"grupos": "Grupos", "country": "País"},
            )
            ranking_figure.update_layout(
                height=500, margin={"r": 12, "t": 8, "l": 4, "b": 8},
                paper_bgcolor="#f8fafc", plot_bgcolor="#f8fafc", showlegend=False,
                coloraxis_showscale=False, font={"color": "#172033"},
            )
            ranking_figure.update_traces(marker_line_width=0, textposition="outside", cliponaxis=False)
            st.plotly_chart(ranking_figure, use_container_width=True, config={"displaylogo": False})
            st.caption("Recuento de grupos enlazados por país en la fuente MISP.")

        with st.expander("Ver atribuciones, confianza y referencias", expanded=False):
            detail_cols = ["country", "group", "misp_actor", "confidence", "references"]
            st.dataframe(map_frame[detail_cols], hide_index=True, width="stretch",
                         column_config={
                             "country": st.column_config.TextColumn("País atribuido"),
                             "group": st.column_config.TextColumn("Grupo ATT&CK"),
                             "misp_actor": st.column_config.TextColumn("Nombre en MISP"),
                             "confidence": st.column_config.NumberColumn("Confianza MISP (0–100)", format="%.0f"),
                             "references": st.column_config.ListColumn("Referencias"),
                         })
    else:
        st.info("Carga los datos para ver el mapa mundial, el ranking por país y las referencias de cada atribución.")

st.divider()
st.caption("APTHunter · Datos de MITRE ATT&CK. Las atribuciones reflejan la fuente y requieren contexto.")
>>>>>>> origin/main
