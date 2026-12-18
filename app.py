from __future__ import annotations

import json
from pathlib import Path

import requests
import streamlit as st

from apt_hunter.core import attack_datasets, bundle_fingerprint, load_attack_bundle
from apt_hunter.ui import analysis, catalog, intel
from apt_hunter.ui import groups as group_views
from apt_hunter.ui.common import (
    INFOHUNTER_URL,
    _save_bundle,
    _spec_version,
    _suite_url,
    _values,
    fetch_remote_attack_data,
    get_attack_index,
    load_choices,
)
from apt_hunter.ui.context import ViewContext
from hunter_common import t

ROOT = Path(__file__).resolve().parent
ATTACK_DATASETS = attack_datasets()
CHOICES_FILE = ROOT / "data" / "choices.json"


SUITE_APPS = (
    ("HunterSuite", _suite_url("HUNTERSUITE_URL", "http://127.0.0.1:8500")),
    ("InfoHunter", INFOHUNTER_URL),
    ("WatchHunter", _suite_url("WATCHHUNTER_URL", "http://127.0.0.1:8510")),
    ("DetectionHunter", _suite_url("DETECTIONHUNTER_URL", "http://127.0.0.1:8511")),
    ("CaseHunter", _suite_url("CASEHUNTER_URL", "http://127.0.0.1:8512")),
    ("ReverseHunter", _suite_url("REVERSEHUNTER_URL", "http://127.0.0.1:8513")),
)


st.set_page_config(
    page_title="APTHunter · MITRE ATT&CK Explorer",
    page_icon="🕵️",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.sidebar.selectbox("🌐 Idioma / Language", ["es", "en"], key="ui_language",
                     format_func=lambda value: "Español" if value == "es" else "English")
ui_language = st.session_state.get("ui_language", "es")
st.sidebar.title("🕵️ APTHunter")
st.sidebar.caption(t("Explorador de inteligencia de amenazas · MITRE ATT&CK",
                     "Threat intelligence explorer · MITRE ATT&CK"))
with st.sidebar.expander(t("Aplicaciones de la suite", "Suite applications")):
    st.caption(t("Para abrir un enlace, la aplicación correspondiente debe estar iniciada.",
                 "Start the corresponding application before opening its link."))
    for app_name, app_url in SUITE_APPS:
        st.link_button(f"{app_name} ↗", app_url, width="stretch")
st.sidebar.divider()
selected_domain = st.sidebar.selectbox(
    t("Dataset ATT&CK", "ATT&CK dataset"), list(ATTACK_DATASETS),
    index=list(ATTACK_DATASETS).index(st.query_params.get("domain", "Enterprise"))
    if st.query_params.get("domain", "Enterprise") in ATTACK_DATASETS else 0,
    key="attack_domain",
)
st.sidebar.divider()
st.sidebar.markdown(t("#### Navegación", "#### Navigation"))
_VIEWS = [
        "🔎 Grupos", "🧬 Técnicas → grupos", "🗺️ Mapa mundial", "📅 Actividad APT", "⚖️ Comparar", "🧭 Navigator y cobertura", "🕸️ Relaciones",
        "🛡️ ATT&CK", "🦠 Malware", "🧰 Herramientas", "🎯 Campañas",
        "🗂️ Cambios", "🛡️ Vulnerabilidades", "🧬 Malpedia", "📥 Datos propios",
        "📊 Estadísticas", "📡 Fuentes",
    ]
# Internal view values stay stable across languages (session state and
# deep links keep working); only the displayed label is translated.
_VIEW_LABELS_EN = {
    "🔎 Grupos": "🔎 Groups",
    "🧬 Técnicas → grupos": "🧬 Techniques → groups",
    "🗺️ Mapa mundial": "🗺️ World map",
    "📅 Actividad APT": "📅 APT activity",
    "⚖️ Comparar": "⚖️ Compare",
    "🧭 Navigator y cobertura": "🧭 Navigator & coverage",
    "🕸️ Relaciones": "🕸️ Relationships",
    "🛡️ ATT&CK": "🛡️ ATT&CK",
    "🦠 Malware": "🦠 Malware",
    "🧰 Herramientas": "🧰 Tools",
    "🎯 Campañas": "🎯 Campaigns",
    "🗂️ Cambios": "🗂️ Changes",
    "🛡️ Vulnerabilidades": "🛡️ Vulnerabilities",
    "🧬 Malpedia": "🧬 Malpedia",
    "📥 Datos propios": "📥 Your data",
    "📊 Estadísticas": "📊 Statistics",
    "📡 Fuentes": "📡 Sources",
}
active_view = st.sidebar.radio(
    t("Sección", "Section"),
    _VIEWS,
    format_func=lambda value: t(value, _VIEW_LABELS_EN[value]),
    index=_VIEWS.index("🧬 Técnicas → grupos")
    if st.query_params.get("view") == "techniques" else 0,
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
    st.error(local_data_error or t(f"No se encontró el archivo local de ATT&CK {selected_domain}.", f"No local ATT&CK {selected_domain} file was found."))
    st.write(t(f"Descarga una copia válida de ATT&CK {selected_domain} para iniciar este dominio.", f"Download a valid copy of ATT&CK {selected_domain} to start using this domain."))
    if st.button(t("Descargar datos oficiales de MITRE", "Download official MITRE data")):
        try:
            with st.spinner(t(f"Descargando y validando ATT&CK {selected_domain}…", f"Downloading and validating ATT&CK {selected_domain}…")):
                remote_data = fetch_remote_attack_data(selected_domain)
                _save_bundle(remote_data, DATA_FILE)
            st.cache_data.clear()
            st.rerun()
        except (requests.RequestException, ValueError, OSError) as error:
            st.error(t(f"No se pudo descargar una copia válida: {error}", f"Could not download a valid copy: {error}"))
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
    st.subheader(t("Datos", "Data"))
    st.caption(t(f"Dominio seleccionado: **{selected_domain}**", f"Selected domain: **{selected_domain}**"))
    if attack_spec:
        st.caption(t(f"ATT&CK spec local: **{attack_spec}**", f"Local ATT&CK spec: **{attack_spec}**"))
    elif attack_version:
        st.caption(t(f"Dataset local: **{attack_version}**", f"Local dataset: **{attack_version}**"))
    st.caption(t(f"{len(groups):,} grupos · {len(indexes['objects']):,} objetos activos", f"{len(groups):,} groups · {len(indexes['objects']):,} active objects"))
    st.caption(t(f"Huella del dataset: `{bundle_fingerprint(attack_data)[:12]}`", f"Dataset fingerprint: `{bundle_fingerprint(attack_data)[:12]}`"))
    if st.button(t("Comprobar actualizaciones", "Check for updates"), width="stretch"):
        with st.spinner(t("Consultando MITRE…", "Checking MITRE…")):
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
        st.warning(t(f"No se pudo consultar MITRE: {remote_error}", f"Could not check MITRE: {remote_error}"))
    elif remote_data:
        remote_spec = _spec_version(remote_data)
        if bundle_fingerprint(remote_data) != bundle_fingerprint(attack_data):
            st.info(t(f"Hay cambios en el dataset remoto (spec **{remote_spec or 'desconocida'}**).", f"The remote dataset has changes (spec **{remote_spec or 'unknown'}**)."))
            if st.button(t("Actualizar base local", "Update local dataset"), type="primary", width="stretch"):
                try:
                    _save_bundle(remote_data, DATA_FILE)
                    st.session_state.pop("remote_attack_data", None)
                    st.session_state.pop("remote_attack_domain", None)
                    st.session_state.pop("remote_check_error", None)
                    st.session_state.pop("remote_error_domain", None)
                    st.cache_data.clear()
                    st.rerun()
                except OSError as error:
                    st.error(t(f"No se pudo guardar la actualización: {error}", f"Could not save the update: {error}"))
        elif remote_spec and attack_spec:
            st.success(t("La base local está actualizada.", "The local dataset is up to date."))
        else:
            st.info(t("MITRE respondió, pero no se encontró la versión spec en una de las bases.", "MITRE responded, but the spec version was not found in one of the datasets."))

    st.divider()
    st.caption(t(f"Fuente: MITRE ATT&CK {selected_domain}. Revisa las referencias antes de tomar decisiones.", f"Source: MITRE ATT&CK {selected_domain}. Check the references before making decisions."))

st.title("APTHunter")
st.markdown(t(
    "Explora grupos, técnicas y herramientas documentadas en ATT&CK. "
    "Los filtros usan los campos publicados por MITRE.",
    "Explore groups, techniques and tools documented in ATT&CK. "
    "Filters use the fields published by MITRE.",
))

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
metric_cols[0].metric(t("Grupos", "Groups"), f"{len(groups):,}")
metric_cols[1].metric(t("Técnicas", "Techniques"), f"{len(indexes['by_type'].get('attack-pattern', [])):,}")
metric_cols[2].metric("Malware", f"{len(indexes['by_type'].get('malware', [])):,}")
metric_cols[3].metric(t("Campañas", "Campaigns"), f"{len(indexes['by_type'].get('campaign', [])):,}")


# Views live in apt_hunter/ui/*.py; app.py only wires sidebar, data
# loading and dispatch. View keys stay stable (session state/deep links).
_ctx = ViewContext(
    active_view=active_view,
    selected_domain=selected_domain,
    data_file=DATA_FILE,
    previous_data_file=PREVIOUS_DATA_FILE,
    attack_data=attack_data,
    previous_attack_data=previous_attack_data,
    indexes=indexes,
    groups=groups,
    choices=choices,
    countries=countries,
    sectors=sectors,
    ui_language=ui_language,
)
_VIEWS_RENDER = {
    "🧬 Técnicas → grupos": group_views.render_techniques_reverse,
    "🔎 Grupos": group_views.render_groups,
    "📅 Actividad APT": group_views.render_activity,
    "⚖️ Comparar": analysis.render_compare,
    "🧭 Navigator y cobertura": analysis.render_navigator,
    "🕸️ Relaciones": analysis.render_relations,
    "🛡️ ATT&CK": catalog.render_attack,
    "🎯 Campañas": catalog.render_campaigns,
    "🛡️ Vulnerabilidades": intel.render_vulnerabilities,
    "🧬 Malpedia": intel.render_malpedia,
    "📥 Datos propios": intel.render_own_data,
    "🗂️ Cambios": intel.render_changes,
    "📡 Fuentes": intel.render_sources,
    "📊 Estadísticas": intel.render_statistics,
    "🗺️ Mapa mundial": intel.render_world_map,
}
if active_view == "🦠 Malware":
    catalog.render_software(_ctx, "🦠 Malware", "malware", t("Malware", "Malware"))
elif active_view == "🧰 Herramientas":
    catalog.render_software(_ctx, "🧰 Herramientas", "tool", t("Herramientas", "Tools"))
elif active_view in _VIEWS_RENDER:
    _VIEWS_RENDER[active_view](_ctx)

st.divider()
st.caption(t("APTHunter · Datos de MITRE ATT&CK. Las atribuciones reflejan la fuente y requieren contexto.", "APTHunter · MITRE ATT&CK data. Attributions reflect the source and require context."))
