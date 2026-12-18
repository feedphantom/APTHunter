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
    ATTACK_DIFF_TYPES,
    ATTACK_URLS,
    attack_datasets,
    attack_snapshot_diff,
    build_attack_index,
    bundle_fingerprint,
    compare_attack_bundles,
    download_attack_bundle,
    load_attack_bundle,
    validate_attack_bundle,
)
from apt_hunter.dataset import (
    dataset_status,
    record_download_metadata,
    update_summary,
)
from apt_hunter.output import csv_rows, html_report
from apt_hunter.reverse import groups_for_techniques, parse_bundle_techniques, parse_technique_ids
from apt_hunter.navigator import (
    comparison_layer,
    coverage_layer,
    coverage_report,
    group_layer,
    group_technique_ids,
    parse_sigma_rules,
    techniques_layer,
)
from apt_hunter.filters import filter_groups, find_group_by_alias
from hunter_common import t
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
ATTACK_DATASETS = attack_datasets()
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
        "🗂️ Cambios", "💾 Dataset", "🛡️ Vulnerabilidades", "🧬 Malpedia", "📥 Datos propios",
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
    "💾 Dataset": "💾 Dataset",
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
    domain = next((name for name, path in ATTACK_DATASETS.items()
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


if active_view == "🧬 Técnicas → grupos":
    st.subheader(t("Qué grupos usan estas técnicas", "Which groups use these techniques"))
    st.caption(t(
        "Vista inversa para pistas de ReverseHunter: introduce IDs ATT&CK, "
        "llega desde su enlace o importa su bundle. Es contexto para "
        "investigar, nunca atribución automática: muchas técnicas las "
        "comparten decenas de grupos.",
        "Reverse view for ReverseHunter leads: enter ATT&CK IDs, arrive "
        "from its link or import its bundle. This is investigative "
        "context, never automatic attribution: many techniques are "
        "shared by dozens of groups.",
    ))
    default_ids = ", ".join(parse_technique_ids(st.query_params.get("techniques", "")))
    manual = st.text_input(
        t("Técnicas ATT&CK (separadas por comas)", "ATT&CK techniques (comma-separated)"),
        value=default_ids, placeholder="T1055, T1547.001, T1071.001",
        key="reverse_techniques",
    )
    bundle_upload = st.file_uploader(
        t("…o importa un bundle de ReverseHunter (hunter.bundle/v1)", "…or import a ReverseHunter bundle (hunter.bundle/v1)"),
        type=["json"], key="reverse_bundle",
    )
    queried = parse_technique_ids(manual)
    if bundle_upload is not None:
        from_bundle = parse_bundle_techniques(bundle_upload.getvalue())
        if from_bundle:
            queried = sorted(set(queried) | set(from_bundle))
            st.caption(t(f"Técnicas del bundle: {', '.join(from_bundle)}", f"Techniques from the bundle: {', '.join(from_bundle)}"))
        else:
            st.warning(t("No se han encontrado técnicas en ese bundle.", "No techniques were found in that bundle."))
    if queried:
        rows = groups_for_techniques(indexes, queried)
        st.caption(t(
            f"{len(rows):,} grupo(s) documentados con alguna de: {', '.join(queried)}. "
            "«Padre» indica coincidencia con la técnica madre o una subtécnica.",
            f"{len(rows):,} group(s) documented with any of: {', '.join(queried)}. "
            "\u201cParent\u201d marks a match with the parent technique or a sub-technique.",
        ))
        if rows:
            st.dataframe(
                pd.DataFrame([{
                    t("Grupo", "Group"): row["group"],
                    "ID ATT&CK": row["group_attack_id"] or "—",
                    t("Coincidencias", "Matches"): f"{row['matched']}/{row['queried']}",
                    t("Técnicas coincidentes", "Matching techniques"): ", ".join(
                        item["technique"] + (t(" (padre)", " (parent)") if item["match"] == "parent" else "")
                        for item in row["matched_techniques"]
                    ),
                    "Alias": ", ".join(row["aliases"][:4]),
                    "MITRE": row["url"],
                } for row in rows]),
                hide_index=True, width="stretch",
            )
        else:
            st.info(t("Ningún grupo del dataset usa esas técnicas.", "No group in the dataset uses those techniques."))
        st.download_button(
            t("Descargar capa ATT&CK Navigator (JSON)", "Download ATT&CK Navigator layer (JSON)"),
            data=json.dumps(techniques_layer(
                indexes, queried,
                name=t("APTHunter · técnicas ReverseHunter", "APTHunter · ReverseHunter techniques"),
                domain=selected_domain,
                comment=t("Técnica indicada manualmente o importada de un "
                          "bundle de ReverseHunter.",
                          "Technique entered manually or imported from a "
                          "ReverseHunter bundle.")),
                ensure_ascii=False, indent=2).encode("utf-8"),
            file_name="apthunter-tecnicas.navigator.json",
            mime="application/json", key="reverse_navigator_layer",
        )
    else:
        st.info(t("Introduce al menos una técnica, por ejemplo T1055.", "Enter at least one technique, for example T1055."))

if active_view == "🔎 Grupos":
    st.subheader(t("Buscar grupos", "Search groups"))
    params = st.query_params
    query = st.text_input(t("Nombre o alias", "Name or alias"), value=params.get("q", ""), placeholder=t("Ej.: APT29, Cozy Bear…", "E.g. APT29, Cozy Bear…"), key="group_query")
    filter_cols = st.columns([1, 1, 2, 1])
    selected_countries = filter_cols[0].multiselect(
        t("Países", "Countries"), countries, default=[value for value in params.get_all("country") if value in countries],
        key="group_countries",
    )
    selected_sectors = filter_cols[1].multiselect(
        t("Sectores", "Sectors"), sectors, default=[value for value in params.get_all("sector") if value in sectors],
        key="group_sectors",
    )
    technique_names = sorted({name for group in groups for name in _values(group.get("techniques"))}, key=str.casefold)
    selected_techniques = filter_cols[2].multiselect(
        t("Técnicas documentadas", "Documented techniques"), technique_names,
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
    st.caption(t("La URL se actualiza con estos filtros; puedes copiarla o guardarla como marcador.", "The URL updates with these filters; copy it or save it as a bookmark."))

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

    st.caption(t(f"{len(results):,} resultado(s)", f"{len(results):,} result(s)"))
    if results:
        from apt_hunter.bundles import groups_bundle
        from hunter_bridge import index_bundle, render_case_handoff
        group_bundle = groups_bundle(results)
        try:
            index_bundle(group_bundle)
        except (OSError, ValueError, sqlite3.Error):
            st.warning(t("No se pudo actualizar el índice compartido; el resultado sigue disponible.", "Could not update the shared index; the result is still available."))
        render_case_handoff(group_bundle, key="apthunter_filtered_groups", language=ui_language)
        export_frame = pd.DataFrame(csv_rows(results))
        export_cols = st.columns(4)
        export_cols[0].download_button(
            t("Descargar CSV", "Download CSV"), data=export_frame.to_csv(index=False).encode("utf-8-sig"),
            file_name="apthunter-grupos.csv", mime="text/csv",
        )
        export_cols[1].download_button(
            t("Descargar JSON", "Download JSON"), data=json.dumps(csv_rows(results), ensure_ascii=False, indent=2).encode("utf-8"),
            file_name="apthunter-grupos.json", mime="application/json",
        )
        export_cols[2].download_button(
            t("Descargar informe HTML", "Download HTML report"), data=html_report(results, t("APTHunter · Grupos filtrados", "APTHunter · Filtered groups")).encode("utf-8"),
            file_name="apthunter-grupos.html", mime="text/html",
        )
        export_cols[3].download_button(
            t("Descargar hunter.bundle/v1", "Download hunter.bundle/v1"), data=json.dumps(group_bundle, ensure_ascii=False, indent=2).encode("utf-8"),
            file_name="apthunter-grupos.hunter.json", mime="application/json",
        )

        for group in results:
            with st.container(border=True):
                title_col, link_col, news_col = st.columns([4, 1, 1])
                title_col.subheader(group.get("name") or t("Grupo sin nombre", "Unnamed group"))
                if group.get("url"):
                    link_col.link_button("MITRE ↗", group["url"], width="stretch")
                news_col.link_button(t("Noticias ↗", "News ↗"), _infohunter_news_url(group), width="stretch")
                aliases = _values(group.get("aliases"))
                if aliases:
                    st.caption("Alias: " + " · ".join(aliases))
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
                for label, field in (("Malware", "malware"), (t("Herramientas", "Tools"), "tools"), (t("Campañas", "Campaigns"), "campaigns")):
                    names = _values(group.get(field))
                    if names:
                        related.append(f"**{label}:** {', '.join(names)}")
                if related:
                    st.markdown("  ·  ".join(related))
                with st.expander(t("Descripción", "Description")):
                    st.text(group.get("description") or t("Sin descripción disponible.", "No description available."))
    else:
        st.info(t("No hay grupos que coincidan con esos filtros.", "No groups match those filters."))


if active_view == "📅 Actividad APT":
    st.markdown(
        t('<div class="map-shell"><h2>Incidentes y actividad documentada</h2>'
          '<p>Cronología de eventos asociados a APT mediante coincidencias explícitas de nombre o alias.</p></div>',
          '<div class="map-shell"><h2>Documented incidents and activity</h2>'
          '<p>Timeline of APT-linked events matched by explicit name or alias.</p></div>'),
        unsafe_allow_html=True,
    )
    st.caption(t(
        "Una coincidencia de nombre en un informe no verifica por sí sola la atribución. "
        "El país objetivo, el país del iniciador y el país atribuido al grupo son campos distintos.",
        "A name match in a report does not by itself verify attribution. "
        "The target country, the initiator country and the group's attributed country are separate fields.",
    ))
    source_col, info_col = st.columns([1, 3])
    with source_col:
        if st.button(t("Cargar / actualizar EuRepoC", "Load / update EuRepoC"), type="primary", key="load_eurepoc"):
            try:
                get_eurepoc_events.clear()
                with st.spinner(t("Descargando y validando el dataset de incidentes…", "Downloading and validating the incident dataset…")):
                    source_events = get_eurepoc_events()
                    matched_events = match_eurepoc_events_to_groups(source_events, groups)
                st.session_state["eurepoc_events"] = source_events
                st.session_state["eurepoc_matched_events"] = matched_events
                st.session_state.pop("eurepoc_error", None)
                st.rerun()
            except (requests.RequestException, ValueError, OSError) as error:
                st.session_state["eurepoc_error"] = str(error)
    with info_col:
        st.markdown(t('<p class="map-note">EuRepoC · eventos 2000–2024 · descarga temporal en memoria</p>', '<p class="map-note">EuRepoC · 2000–2024 events · temporary in-memory download</p>'), unsafe_allow_html=True)
    if st.session_state.get("eurepoc_error"):
        st.error(t(f"No se pudieron cargar los eventos: {st.session_state['eurepoc_error']}", f"Could not load the events: {st.session_state['eurepoc_error']}"))

    st.info(t(
        "Licencia del dataset: **CC BY-NC 4.0** (solo uso no comercial). APTHunter no incluye ni guarda una copia del CSV. "
        "Si necesitas uso comercial, usa otra fuente con licencia adecuada.",
        "Dataset licence: **CC BY-NC 4.0** (non-commercial use only). APTHunter does not include or store a copy of the CSV. "
        "For commercial use, use another source with a suitable licence.",
    ))
    matched_events = st.session_state.get("eurepoc_matched_events", [])
    if not matched_events:
        st.info(t("Carga EuRepoC para ver incidentes relacionados con grupos ATT&CK y sus fuentes.", "Load EuRepoC to see incidents linked to ATT&CK groups and their sources."))
        st.link_button(t("Abrir Cyber Events Database de GoTech ↗", "Open the GoTech Cyber Events Database ↗"), "https://cybereventsdatabase.org/")
    else:
        matched_group_ids = sorted({group_id for event in matched_events for group_id in event.get("matched_group_ids", [])})
        group_name_by_id = {group["id"]: group.get("name", group["id"]) for group in groups}
        matched_group_names = sorted({group_name_by_id.get(group_id, group_id) for group_id in matched_group_ids}, key=str.casefold)
        all_target_countries = sorted({country for event in matched_events for country in _values(event.get("target_countries"))}, key=str.casefold)

        filter_cols = st.columns([1, 2, 2])
        selected_activity_group = filter_cols[0].selectbox(t("Grupo APT enlazado", "Linked APT group"), ["Todos los grupos", *matched_group_names], key="activity_group", format_func=lambda value: t(value, "All groups") if value == "Todos los grupos" else value)
        selected_target_countries = filter_cols[1].multiselect(t("País objetivo", "Target country"), all_target_countries, key="activity_countries")
        activity_search = filter_cols[2].text_input(t("Buscar en título, actor o víctima", "Search title, actor or victim"), key="activity_search")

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
        metrics[0].metric(t("Incidentes enlazados", "Linked incidents"), f"{len(visible_events):,}")
        metrics[1].metric(t("Grupos APT mencionados", "APT groups mentioned"), f"{len({group_id for event in visible_events for group_id in event.get('matched_group_ids', [])}):,}")
        metrics[2].metric(t("Países objetivo", "Target countries"), f"{len(event_countries):,}")

        timeline_rows = []
        country_counts = Counter()
        for event in visible_events:
            targets = _values(event.get("target_countries")) or [t("País no indicado", "Country not stated")]
            for country in _values(event.get("target_countries")):
                country_counts[country] += 1
            timeline_rows.append({
                t("Fecha", "Date"): event.get("start_date"),
                t("País objetivo", "Target country"): ", ".join(targets),
                t("Incidente", "Incident"): event.get("title"),
                t("Tipo", "Type"): event.get("incident_type") or t("Sin clasificar", "Unclassified"),
                t("Grupo(s) mencionado(s)", "Group(s) mentioned"): ", ".join(event.get("matched_group_names", [])),
            })

        chart_col, map_col = st.columns([1.5, 1], gap="large")
        dated_rows = [row for row in timeline_rows if row[t("Fecha", "Date")]]
        with chart_col:
            st.markdown(t("#### Cronología", "#### Timeline"))
            if dated_rows:
                timeline_frame = pd.DataFrame(dated_rows)
                timeline_frame[t("Fecha", "Date")] = pd.to_datetime(timeline_frame[t("Fecha", "Date")], errors="coerce")
                timeline_frame = timeline_frame.dropna(subset=[t("Fecha", "Date")])
                timeline = px.scatter(
                    timeline_frame, x=t("Fecha", "Date"), y=t("País objetivo", "Target country"), color=t("Tipo", "Type"),
                    hover_name=t("Incidente", "Incident"), hover_data={t("Grupo(s) mencionado(s)", "Group(s) mentioned"): True},
                    color_discrete_sequence=px.colors.qualitative.Safe,
                )
                timeline.update_layout(
                    height=470, margin={"r": 8, "t": 10, "l": 8, "b": 8},
                    paper_bgcolor="#f8fafc", plot_bgcolor="#f8fafc", font={"color": "#172033"},
                    legend_title_text=t("Tipo de incidente", "Incident type"),
                )
                st.plotly_chart(timeline, use_container_width=True, config={"displaylogo": False})
            else:
                st.info(t("Los incidentes filtrados no tienen una fecha de inicio normalizable.", "The filtered incidents have no normalizable start date."))
        with map_col:
            st.markdown(t("#### Países afectados documentados", "#### Documented affected countries"))
            map_rows = []
            for country, count in country_counts.items():
                try:
                    resolved = pycountry.countries.lookup(country)
                except LookupError:
                    continue
                map_rows.append({"iso3": resolved.alpha_3, t("país", "country"): resolved.name, t("incidentes", "incidents"): count})
            if map_rows:
                country_frame = pd.DataFrame(map_rows).groupby(["iso3", t("país", "country")], as_index=False)[t("incidentes", "incidents")].sum()
                incident_map = px.choropleth(
                    country_frame, locations="iso3", locationmode="ISO-3", color=t("incidentes", "incidents"),
                    hover_name=t("país", "country"), color_continuous_scale=[[0, "#bae6fd"], [.5, "#2563eb"], [1, "#7c3aed"]],
                    labels={t("incidentes", "incidents"): t("Incidentes", "Incidents")},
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
                st.info(t("No hay países objetivo reconocidos en los incidentes filtrados.", "No recognized target countries in the filtered incidents."))

        table_rows = []
        for event in visible_events[:150]:
            links = _values(event.get("source_urls"))
            table_rows.append({
                t("Fecha", "Date"): event.get("start_date") or t("Sin fecha", "No date"),
                t("Incidente", "Incident"): event.get("title"),
                t("Grupo(s) mencionado(s)", "Group(s) mentioned"): ", ".join(event.get("matched_group_names", [])),
                t("Víctima(s)", "Victim(s)"): ", ".join(_values(event.get("target_names"))),
                t("País(es) objetivo", "Target country(ies)"): ", ".join(_values(event.get("target_countries"))),
                t("País iniciador (EuRepoC)", "Initiator country (EuRepoC)"): ", ".join(_values(event.get("initiator_countries"))),
                t("Base de atribución", "Attribution basis"): event.get("attribution_basis", ""),
                t("Fuente", "Source"): links[0] if links else "",
            })
        st.caption(t(f"Se muestran hasta 150 de {len(visible_events):,} incidentes; el enlace principal y las fuentes originales se conservan.", f"Showing up to 150 of {len(visible_events):,} incidents; the main link and original sources are kept."))
        st.dataframe(pd.DataFrame(table_rows), hide_index=True, width="stretch",
                     column_config={t("Fuente", "Source"): st.column_config.LinkColumn(t("Fuente", "Source"), display_text=t("Abrir", "Open"))})
        with st.expander(t("Cómo se enlazan incidentes y grupos", "How incidents and groups are linked")):
            st.write(t("APTHunter busca nombres y alias ATT&CK completos en el título, descripción y campo de iniciador de EuRepoC. Una coincidencia de texto sirve para localizar candidatos y no confirma por sí sola quién ejecutó el incidente.", "APTHunter searches for full ATT&CK names and aliases in the EuRepoC title, description and initiator field. A text match helps locate candidates and does not by itself confirm who carried out the incident."))
            st.write(t("EuRepoC describe por separado el país receptor (objetivo), el país iniciador y las fuentes de atribución. Los países objetivo del mapa no representan el origen técnico del tráfico.", "EuRepoC describes the receiving (target) country, the initiator country and the attribution sources separately. The map target countries do not represent the technical origin of the traffic."))
            st.write(t("Dataset: EuRepoC Global Dataset 1.3.2, versión publicada con incidentes hasta 2024. [Ficha y licencia CC BY-NC 4.0](https://zenodo.org/records/14965395).", "Dataset: EuRepoC Global Dataset 1.3.2, published version with incidents up to 2024. [Record and CC BY-NC 4.0 licence](https://zenodo.org/records/14965395)."))
        st.link_button(t("Ver cobertura más reciente en GoTech Cyber Events Database ↗", "See more recent coverage in the GoTech Cyber Events Database ↗"), "https://cybereventsdatabase.org/")


if active_view == "⚖️ Comparar":
    st.subheader(t("Comparar grupos", "Compare groups"))
    selected_group_ids = st.multiselect(
        t("Elige entre 2 y 5 grupos", "Choose 2 to 5 groups"),
        [group["id"] for group in groups],
        format_func=lambda group_id: f"{indexes['by_id'][group_id].get('name', group_id)} · {group_id}",
        max_selections=5,
        key="compare_groups",
    )
    if len(selected_group_ids) < 2:
        st.info(t("Selecciona al menos dos grupos para comparar sus sectores, tácticas y relaciones.", "Select at least two groups to compare their sectors, tactics and relationships."))
    else:
        comparison_groups = [group for group in groups if group["id"] in selected_group_ids]
        compare_fields = (
            ("ID ATT&CK", "id"), ("Alias", "aliases"), (t("Países", "Countries"), "countries"),
            (t("Sectores", "Sectors"), "sectors"), (t("Tácticas", "Tactics"), "tactics"),
            (t("Técnicas", "Techniques"), "techniques"),
            ("Malware", "malware"), (t("Herramientas", "Tools"), "tools"),
            (t("Campañas", "Campaigns"), "campaigns"),
        )
        table = {t("Campo", "Field"): [label for label, _ in compare_fields]}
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
        st.metric(t("Técnicas compartidas", "Shared techniques"), len(shared))
        if shared:
            st.write(" · ".join(sorted(shared, key=str.casefold)))
        unique_cols = st.columns(len(comparison_groups))
        for column, group in zip(unique_cols, comparison_groups):
            unique = set(_values(group.get("techniques"))) - shared
            column.markdown(t(f"**Solo en {group.get('name', group['id'])}**", f"**Only in {group.get('name', group['id'])}**"))
            column.write(" · ".join(sorted(unique, key=str.casefold)) or t("Sin técnicas exclusivas", "No exclusive techniques"))
        st.download_button(
            t("Descargar capa ATT&CK Navigator de la comparación (JSON)", "Download comparison ATT&CK Navigator layer (JSON)"),
            data=json.dumps(comparison_layer(
                indexes, selected_group_ids, domain=selected_domain,
                name=t("APTHunter · comparación de grupos", "APTHunter · group comparison")),
                ensure_ascii=False, indent=2).encode("utf-8"),
            file_name="apthunter-comparacion.navigator.json",
            mime="application/json", key="compare_navigator_layer",
        )
        st.caption(t(
            "En la capa, la puntuación de cada técnica es cuántos de los "
            "grupos comparados la usan según ATT&CK.",
            "In the layer, each technique score is how many of the "
            "compared groups use it according to ATT&CK."))


if active_view == "🧭 Navigator y cobertura":
    st.subheader(t("Capa ATT&CK Navigator y cobertura Sigma", "ATT&CK Navigator layer and Sigma coverage"))
    st.caption(t(
        "Exporta una capa para ATT&CK Navigator (formato 4.5) desde un "
        "grupo, una comparación o técnicas de ReverseHunter, y contrasta "
        "esas técnicas con las reglas Sigma que subas (por ejemplo el "
        "export experimental de DetectionHunter). Todo se procesa en "
        "local: las reglas no se ejecutan ni salen de tu equipo. La "
        "cobertura es por etiquetas `attack.t####` de cada regla: una "
        "etiqueta es lo que declara su autor, no prueba que la regla "
        "dispare. Sin atribución automática: es contexto documentado.",
        "Export an ATT&CK Navigator layer (format 4.5) from a group, a "
        "comparison or ReverseHunter techniques, and check those "
        "techniques against Sigma rules you upload (for example "
        "DetectionHunter's experimental export). Everything is processed "
        "locally: rules are never executed or sent anywhere. Coverage "
        "is based on each rule's `attack.t####` tags: a tag is its "
        "author's claim, not proof the rule would fire. No automatic "
        "attribution: this is documented context."))
    source_kind = st.radio(
        t("Técnicas objetivo", "Target techniques"),
        ["Grupo", "Comparación de grupos", "Técnicas (ReverseHunter/manual)"],
        horizontal=True, key="coverage_source",
        format_func=lambda value: t(value, {
            "Grupo": "Group",
            "Comparación de grupos": "Group comparison",
            "Técnicas (ReverseHunter/manual)": "Techniques (ReverseHunter/manual)",
        }[value]),
    )
    target_ids: list[str] = []
    target_label = ""
    layer = None
    group_options = [group["id"] for group in groups]
    group_name = lambda gid: indexes["by_id"].get(gid, {}).get("name", gid)
    if source_kind == "Grupo":
        chosen = st.selectbox(
            t("Grupo", "Group"), group_options, format_func=group_name,
            key="coverage_group")
        if chosen:
            target_ids = group_technique_ids(indexes, chosen)
            target_label = group_name(chosen)
            layer = group_layer(indexes, chosen, domain=selected_domain)
    elif source_kind == "Comparación de grupos":
        chosen_many = st.multiselect(
            t("Elige entre 2 y 5 grupos", "Choose 2 to 5 groups"), group_options,
            format_func=group_name, max_selections=5,
            key="coverage_compare_groups")
        if len(chosen_many) >= 2:
            target_ids = sorted({tid for gid in chosen_many
                                 for tid in group_technique_ids(indexes, gid)})
            target_label = ", ".join(group_name(gid) for gid in chosen_many)
            layer = comparison_layer(
                indexes, chosen_many, domain=selected_domain,
                name=t("APTHunter · comparación de grupos", "APTHunter · group comparison"))
        else:
            st.info(t("Selecciona al menos dos grupos.", "Select at least two groups."))
    else:
        manual_ids = st.text_input(
            t("Técnicas ATT&CK (separadas por comas)", "ATT&CK techniques (comma-separated)"),
            value=", ".join(parse_technique_ids(
                st.query_params.get("techniques", ""))),
            placeholder="T1055, T1547.001, T1071.001",
            key="coverage_techniques")
        bundle_upload = st.file_uploader(
            t("…o importa un bundle de ReverseHunter (hunter.bundle/v1)", "…or import a ReverseHunter bundle (hunter.bundle/v1)"),
            type=["json"], key="coverage_bundle")
        target_ids = parse_technique_ids(manual_ids)
        if bundle_upload is not None:
            from_bundle = parse_bundle_techniques(bundle_upload.getvalue())
            if from_bundle:
                target_ids = sorted(set(target_ids) | set(from_bundle))
                st.caption(t(f"Técnicas del bundle: {', '.join(from_bundle)}", f"Techniques from the bundle: {', '.join(from_bundle)}"))
            else:
                st.warning(t("No se han encontrado técnicas en ese bundle.", "No techniques were found in that bundle."))
        target_label = t("técnicas indicadas", "selected techniques")
        if target_ids:
            layer = techniques_layer(
                indexes, target_ids,
                name=t("APTHunter · técnicas ReverseHunter", "APTHunter · ReverseHunter techniques"),
                domain=selected_domain,
                comment=t("Técnica indicada manualmente o importada de un "
                          "bundle de ReverseHunter.",
                          "Technique entered manually or imported from a "
                          "ReverseHunter bundle."))
    if target_ids and layer is not None:
        st.caption(t(
            f"{len(target_ids):,} técnica(s) objetivo: "
            f"{', '.join(target_ids)}",
            f"{len(target_ids):,} target technique(s): "
            f"{', '.join(target_ids)}"))
        st.download_button(
            t("Descargar capa ATT&CK Navigator (JSON)", "Download ATT&CK Navigator layer (JSON)"),
            data=json.dumps(layer, ensure_ascii=False, indent=2).encode("utf-8"),
            file_name="apthunter.navigator.json",
            mime="application/json", key="coverage_navigator_layer")
        sigma_uploads = st.file_uploader(
            t("Reglas Sigma de DetectionHunter (.yml/.yaml/.json, "
              "puedes subir varias)",
              "DetectionHunter Sigma rules (.yml/.yaml/.json, "
              "you can upload several)"),
            type=["yml", "yaml", "json", "txt"],
            accept_multiple_files=True, key="coverage_sigma")
        rules = []
        for upload in sigma_uploads or []:
            rules.extend(parse_sigma_rules(
                upload.getvalue(), source=upload.name))
        if sigma_uploads and not rules:
            st.warning(t(
                "No se han reconocido reglas Sigma en los archivos: se "
                "buscan documentos con `title:` y etiquetas "
                "`attack.t####`/`attack.<táctica>`.",
                "No Sigma rules were recognized in the files: documents "
                "with `title:` and `attack.t####`/`attack.<tactic>` "
                "tags are expected."))
        if rules:
            report = coverage_report(indexes, target_ids, rules)
            summary = report["summary"]
            metric_cols = st.columns(5)
            metric_cols[0].metric(t("Reglas Sigma", "Sigma rules"), report["rules_total"])
            metric_cols[1].metric(t("Cubiertas", "Covered"), summary["covered"])
            metric_cols[2].metric(t("Parciales", "Partial"), summary["partial"])
            metric_cols[3].metric(t("Huecos", "Gaps"), summary["gap"])
            metric_cols[4].metric(
                t("Cobertura", "Coverage"), f"{summary['coverage_percent']:.1f} %")
            st.caption(t(
                "Cubierta = etiqueta exacta o de la técnica madre. "
                "Parcial = solo hay etiquetas de subtécnicas. "
                "Hueco = ninguna regla subida lleva esa etiqueta. "
                f"Reglas sin etiqueta de técnica: "
                f"{report['rules_without_technique_tag']} "
                f"(solo táctica: {report['rules_tactic_only']}). "
                "Las etiquetas de táctica solas no cubren técnicas.",
                "Covered = exact tag or parent-technique tag. "
                "Partial = only sub-technique tags exist. "
                "Gap = no uploaded rule carries that tag. "
                f"Rules without a technique tag: "
                f"{report['rules_without_technique_tag']} "
                f"(tactic only: {report['rules_tactic_only']}). "
                "Tactic tags alone do not cover techniques."))
            status_label = {"covered": t("✅ Cubierta", "✅ Covered"),
                            "partial": t("🟡 Parcial", "🟡 Partial"),
                            "gap": t("🔴 Hueco", "🔴 Gap")}
            st.dataframe(
                pd.DataFrame([{
                    t("Estado", "Status"): status_label[row["status"]],
                    t("Técnica", "Technique"): row["technique"],
                    t("Nombre", "Name"): row["name"] or t("— (fuera del dataset local)", "— (outside the local dataset)"),
                    t("Tácticas", "Tactics"): ", ".join(row["tactics"]) or "—",
                    t("Reglas Sigma", "Sigma rules"): ", ".join(row["rules"]) or "—",
                } for row in report["rows"]]),
                hide_index=True, width="stretch")
            if report["by_tactic"]:
                st.markdown(t("**Por táctica**", "**By tactic**"))
                st.dataframe(
                    pd.DataFrame([{
                        t("Táctica", "Tactic"): tactic,
                        t("Cubiertas", "Covered"): counts["covered"],
                        t("Parciales", "Partial"): counts["partial"],
                        t("Huecos", "Gaps"): counts["gap"],
                    } for tactic, counts in report["by_tactic"].items()]),
                    hide_index=True, width="stretch")
            if report["tagged_outside_target"]:
                st.caption(t(
                    "Técnicas etiquetadas en tus reglas fuera del "
                    "objetivo: ",
                    "Techniques tagged in your rules outside the "
                    "target: ")
                    + ", ".join(report["tagged_outside_target"]))
            download_cols = st.columns(2)
            download_cols[0].download_button(
                t("Descargar capa Navigator de cobertura (JSON)", "Download coverage Navigator layer (JSON)"),
                data=json.dumps(coverage_layer(
                    indexes, report,
                    name=t(f"APTHunter · cobertura Sigma · {target_label}", f"APTHunter · Sigma coverage · {target_label}"),
                    domain=selected_domain),
                    ensure_ascii=False, indent=2).encode("utf-8"),
                file_name="apthunter-cobertura.navigator.json",
                mime="application/json", key="coverage_layer_download")
            download_cols[1].download_button(
                t("Descargar informe de cobertura (JSON)", "Download coverage report (JSON)"),
                data=json.dumps(report, ensure_ascii=False,
                                indent=2).encode("utf-8"),
                file_name="apthunter-cobertura.json",
                mime="application/json", key="coverage_report_download")
    elif source_kind != "Comparación de grupos":
        st.info(t("Elige un objetivo con técnicas para exportar la capa "
                  "y analizar la cobertura.",
                  "Choose a target with techniques to export the layer "
                  "and analyze coverage."))

if active_view == "🕸️ Relaciones":
    st.subheader(t("Explorar relaciones", "Explore relationships"))
    group_ids = [group["id"] for group in groups]
    selected_group_id = st.selectbox(
        t("Grupo", "Group"), group_ids,
        format_func=lambda group_id: f"{indexes['by_id'][group_id].get('name', group_id)} · {group_id}",
        key="relation_group",
    )
    relation_maps = (
        (t("Técnicas", "Techniques"), indexes["techniques_by_group"]),
        ("Malware", indexes["malware_by_group"]),
        (t("Herramientas", "Tools"), indexes["tools_by_group"]),
        (t("Campañas", "Campaigns"), indexes["campaigns_by_group"]),
    )
    related_rows = []
    related_ids = []
    for label, relation_map in relation_maps:
        for object_id in sorted(relation_map.get(selected_group_id, set())):
            obj = indexes["by_id"].get(object_id, {})
            related_ids.append(object_id)
            related_rows.append({t("Tipo", "Type"): label, t("Nombre", "Name"): obj.get("name", object_id), "ID STIX": object_id, "MITRE": _mitre_link(obj)})
    if not related_rows:
        st.info(t("Este grupo no tiene relaciones documentadas en la copia de ATT&CK.", "This group has no documented relationships in the ATT&CK copy."))
    else:
        st.dataframe(pd.DataFrame(related_rows), hide_index=True, width="stretch",
                     column_config={"MITRE": st.column_config.LinkColumn(t("Referencia MITRE", "MITRE reference"))})
        selected_entity_id = st.selectbox(
            t("Sigue una relación para ver qué otros grupos la comparten", "Follow a relationship to see which other groups share it"),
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
        st.markdown(t(f"**Grupos relacionados ({len(linked_groups)})**", f"**Related groups ({len(linked_groups)})**"))
        st.dataframe(pd.DataFrame([
            {t("Grupo", "Group"): item.get("name", item["id"]), "ID ATT&CK": item["id"], "MITRE": item.get("url", "")}
            for item in linked_groups
        ]), hide_index=True, width="stretch",
            column_config={"MITRE": st.column_config.LinkColumn(t("Referencia MITRE", "MITRE reference"))})


if active_view == "🛡️ ATT&CK":
    st.subheader(t("Tácticas y técnicas", "Tactics and techniques"))
    view = st.radio(t("Explorar por", "Explore by"), ["Técnica", "Táctica"], horizontal=True, key="attack_view", format_func=lambda value: t(value, {"Técnica": "Technique", "Táctica": "Tactic"}[value]))
    if view == "Técnica":
        search = st.text_input(t("Buscar técnica", "Search technique"), placeholder=t("Ej.: PowerShell, T1059…", "E.g. PowerShell, T1059…"))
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
            phases = sorted({
                phase.get("phase_name", "").replace("-", " ").title()
                for phase in technique.get("kill_chain_phases", [])
                if phase.get("phase_name")
            })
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
                    phase.get("phase_name") == short_name
                    and phase.get("kill_chain_name") == "mitre-attack"
                    for phase in obj.get("kill_chain_phases", [])
                )
            ]
            st.caption(t(f"{len(related)} técnicas asociadas", f"{len(related)} associated techniques"))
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
        st.info(t(f"No hay registros activos de {title.lower()} en esta base.", f"No active {title.lower()} records in this dataset."))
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
    technique_names = sorted({
        indexes["by_id"][tech_id].get("name", "")
        for tech_id in technique_ids
        if tech_id in indexes["by_id"] and indexes["by_id"][tech_id].get("name")
    }, key=str.casefold)
    if technique_names:
        with st.expander(t(f"Técnicas relacionadas ({len(technique_names)})", f"Related techniques ({len(technique_names)})")):
            st.write(", ".join(technique_names))


_show_software_section("🦠 Malware", "malware", "Malware")
_show_software_section("🧰 Herramientas", "tool", t("Herramientas", "Tools"))


if active_view == "🎯 Campañas":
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
                st.caption(t(f"Periodo: {first_seen or '?'} – {last_seen or '?'}", f"Period: {first_seen or '?'} – {last_seen or '?'}"))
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


if active_view == "🛡️ Vulnerabilidades":
    st.subheader(t("CISA KEV y registros CVE", "CISA KEV and CVE records"))
    st.markdown(t(
        "Consulta las vulnerabilidades conocidas como explotadas en CISA KEV y amplía una CVE con NVD, CVE List y FIRST EPSS. "
        "Estos datos no se atribuyen automáticamente a grupos ATT&CK. "
        "[Catálogo CISA KEV ↗](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)",
        "Browse known exploited vulnerabilities in CISA KEV and enrich a CVE with NVD, CVE List and FIRST EPSS. "
        "This data is not automatically attributed to ATT&CK groups. "
        "[CISA KEV catalog ↗](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)",
    ))
    if st.button(t("Cargar / actualizar catálogo CISA KEV", "Load / update CISA KEV catalog"), key="load_kev"):
        try:
            get_cisa_kev.clear()
            with st.spinner(t("Descargando catálogo de CISA…", "Downloading the CISA catalog…")):
                st.session_state["cisa_kev"] = get_cisa_kev()
                st.session_state.pop("cisa_kev_error", None)
        except (requests.RequestException, ValueError) as error:
            st.session_state["cisa_kev_error"] = str(error)
    if st.session_state.get("cisa_kev_error"):
        st.error(t(f"No se pudo cargar CISA KEV: {st.session_state['cisa_kev_error']}", f"Could not load CISA KEV: {st.session_state['cisa_kev_error']}"))
    kev_catalog = st.session_state.get("cisa_kev")
    kev_ids = set()
    if kev_catalog:
        kev_entries = kev_catalog.get("vulnerabilities", [])
        kev_ids = {item.get("cveID", "") for item in kev_entries}
        st.caption(t(
            f"Fuente: CISA KEV · catálogo {kev_catalog.get('catalogVersion', '?')} · "
            f"publicado {kev_catalog.get('dateReleased', '?')} · {len(kev_entries):,} registros",
            f"Source: CISA KEV · catalog {kev_catalog.get('catalogVersion', '?')} · "
            f"released {kev_catalog.get('dateReleased', '?')} · {len(kev_entries):,} records",
        ))
        kev_filter = st.text_input(t("Filtrar por CVE, proveedor o producto", "Filter by CVE, vendor or product"), key="kev_filter").casefold().strip()
        if kev_filter:
            kev_entries = [item for item in kev_entries if kev_filter in " ".join(
                str(item.get(field, "")) for field in ("cveID", "vendorProject", "product", "vulnerabilityName")
            ).casefold()]
        kev_rows = [{
            "CVE": item.get("cveID", ""),
            t("Proveedor", "Vendor"): item.get("vendorProject", ""),
            t("Producto", "Product"): item.get("product", ""),
            t("Vulnerabilidad", "Vulnerability"): item.get("vulnerabilityName", ""),
            t("Añadida", "Added"): item.get("dateAdded", ""),
            t("Fecha límite", "Due date"): item.get("dueDate", ""),
            t("Uso en ransomware", "Ransomware use"): item.get("knownRansomwareCampaignUse", ""),
            "NVD": f"https://nvd.nist.gov/vuln/detail/{item.get('cveID', '')}",
        } for item in kev_entries[:1000]]
        st.caption(t(f"{len(kev_entries):,} coincidencia(s); se muestran hasta 1 000 filas.", f"{len(kev_entries):,} match(es); showing up to 1,000 rows."))
        if kev_rows:
            st.dataframe(pd.DataFrame(kev_rows), hide_index=True, width="stretch",
                         column_config={"NVD": st.column_config.LinkColumn("NVD")})
    else:
        st.info(t("Carga CISA KEV para buscar la lista actual de vulnerabilidades explotadas conocidas.", "Load CISA KEV to browse the current list of known exploited vulnerabilities."))

    with st.form("cve_lookup_form"):
        cve_query = st.text_input(t("Consultar una CVE", "Look up a CVE"), placeholder="CVE-2024-1234")
        lookup_clicked = st.form_submit_button(t("Consultar NVD, CVE List y EPSS", "Query NVD, CVE List and EPSS"))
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
            st.warning(t("CISA KEV incluye esta CVE como explotada conocida.", "CISA KEV lists this CVE as known exploited."))
        epss = st.session_state.get("epss_result")
        if epss:
            epss_cols = st.columns(2)
            epss_cols[0].metric(t("EPSS: probabilidad estimada", "EPSS: estimated probability"), f"{float(epss['epss']):.2%}")
            epss_cols[1].metric(t("Percentil EPSS", "EPSS percentile"), f"{float(epss['percentile']):.2%}")
            st.caption(t(f"FIRST EPSS · puntuación diaria del {epss.get('date', 'N/D')}. Es una estimación; no confirma explotación observada.", f"FIRST EPSS · daily score for {epss.get('date', 'N/A')}. It is an estimate; it does not confirm observed exploitation."))
        elif st.session_state.get("epss_error"):
            st.caption(t(f"FIRST EPSS no está disponible ahora: {st.session_state['epss_error']}", f"FIRST EPSS is not available right now: {st.session_state['epss_error']}"))
        summary = nvd_summary(st.session_state["nvd_lookup_result"]) if "nvd_lookup_result" in st.session_state else None
        if summary:
            st.markdown(f"### {summary['id']}")
            st.write(summary["description"] or t("NVD no incluye descripción.", "NVD includes no description."))
            if summary.get("cvss"):
                score = summary["cvss"]
                st.metric(f"CVSS {score.get('version') or ''}", t(f"{score.get('score', 'N/D')} · {score.get('severity') or 'sin severidad'}", f"{score.get('score', 'N/A')} · {score.get('severity') or 'no severity'}"))
            if summary["weaknesses"]:
                st.write("CWE: " + ", ".join(summary["weaknesses"]))
            st.caption(t(f"Publicado: {summary['published'] or 'N/D'} · Modificado: {summary['last_modified'] or 'N/D'}", f"Published: {summary['published'] or 'N/A'} · Modified: {summary['last_modified'] or 'N/A'}"))
            st.link_button(t("Abrir registro NVD ↗", "Open NVD record ↗"), summary["nvd_url"])
            st.link_button(t("Abrir registro CVE.org ↗", "Open CVE.org record ↗"), summary["cve_url"])
        else:
            st.info(t("NVD no devolvió resultados para este CVE.", "NVD returned no results for this CVE."))
        record = st.session_state.get("cve_program_record", {})
        cna = record.get("containers", {}).get("cna", {})
        if cna:
            with st.expander(t("Registro original del programa CVE", "Original CVE Program record")):
                st.markdown(f"**{cna.get('title', lookup_id)}**")
                for description in cna.get("descriptions", []):
                    st.write(description.get("value", ""))
                affected = [
                    {t("Proveedor", "Vendor"): item.get("vendor", ""), t("Producto", "Product"): item.get("product", ""),
                     t("Versiones", "Versions"): ", ".join(version.get("version", "") for version in item.get("versions", []))}
                    for item in cna.get("affected", [])
                ]
                if affected:
                    st.dataframe(pd.DataFrame(affected), hide_index=True, width="stretch")
        if st.session_state.get("nvd_lookup_error"):
            st.warning(f"NVD: {st.session_state['nvd_lookup_error']}")
        if st.session_state.get("cve_program_error"):
            st.warning(f"CVE List: {st.session_state['cve_program_error']}")
    if not os.getenv("NVD_API_KEY"):
        st.caption(t("NVD funciona sin clave con límites más bajos. Configura NVD_API_KEY como variable de entorno si necesitas mayor cuota.", "NVD works without a key at lower rate limits. Set NVD_API_KEY as an environment variable if you need a higher quota."))


if active_view == "🧬 Malpedia":
    st.subheader(t("Malpedia · actores y familias", "Malpedia · actors and families"))
    st.markdown(t("Busca alias y metadatos de actores/familias en [Malpedia ↗](https://malpedia.caad.fkie.fraunhofer.de/).", "Search actor/family aliases and metadata in [Malpedia ↗](https://malpedia.caad.fkie.fraunhofer.de/)."))
    malpedia_token = os.getenv("MALPEDIA_API_TOKEN", "")
    if not malpedia_token:
        st.info(t("Malpedia requiere un token API. Configura MALPEDIA_API_TOKEN en el entorno del servidor; no lo pegues en el código ni en el repositorio.", "Malpedia requires an API token. Set MALPEDIA_API_TOKEN in the server environment; do not paste it into code or the repository."))
    with st.form("malpedia_search_form"):
        malpedia_query = st.text_input(t("Nombre o alias", "Name or alias"), placeholder="APT29, PlugX…")
        malpedia_type = st.selectbox(t("Tipo de entidad", "Entity type"), ["family", "actor"], format_func=lambda value: t("Familia", "Family") if value == "family" else t("Actor", "Actor"))
        malpedia_submit = st.form_submit_button(t("Buscar en Malpedia", "Search Malpedia"), disabled=not bool(malpedia_token))
    if malpedia_submit:
        try:
            st.session_state["malpedia_result"] = get_malpedia_matches(malpedia_query, malpedia_token, malpedia_type)
            st.session_state.pop("malpedia_error", None)
        except (requests.RequestException, ValueError) as error:
            st.session_state["malpedia_error"] = str(error)
    if st.session_state.get("malpedia_error"):
        st.error(t(f"No se pudo consultar Malpedia: {st.session_state['malpedia_error']}", f"Could not query Malpedia: {st.session_state['malpedia_error']}"))
    elif "malpedia_result" in st.session_state:
        st.json(st.session_state["malpedia_result"])
        st.caption(t("Los nombres y alias son resultados de Malpedia; APTHunter no los fusiona automáticamente con entidades ATT&CK.", "Names and aliases are Malpedia results; APTHunter does not automatically merge them with ATT&CK entities."))


if active_view == "📥 Datos propios":
    st.subheader(t("Importar datos propios", "Import your data"))
    st.write(t("Carga un CSV o JSON para explorar registros en esta sesión. El archivo no se guarda en el repositorio ni se mezcla con atribuciones ATT&CK.", "Upload a CSV or JSON file to explore records in this session. The file is not stored in the repository or mixed with ATT&CK attributions."))
    uploaded_file = st.file_uploader(t("Archivo de datos", "Data file"), type=["csv", "json"], key="custom_data_file")
    if uploaded_file:
        try:
            custom_records = parse_custom_file(uploaded_file.name, uploaded_file.getvalue())
            st.caption(t(f"{uploaded_file.name} · {len(custom_records):,} registros · fuente: datos propios", f"{uploaded_file.name} · {len(custom_records):,} records · source: your data"))
            if custom_records:
                st.dataframe(pd.DataFrame(custom_records), width="stretch", hide_index=True)
                st.download_button(
                    t("Exportar registros importados a JSON", "Export imported records to JSON"),
                    data=json.dumps(custom_records, ensure_ascii=False, indent=2, default=str).encode("utf-8"),
                    file_name="apthunter-datos-propios.json", mime="application/json",
                )
            else:
                st.info(t("El archivo no contiene registros.", "The file contains no records."))
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as error:
            st.error(t(f"No se pudo leer el archivo: {error}", f"Could not read the file: {error}"))


if active_view == "💾 Dataset":
    st.subheader(t("Estado del dataset MITRE ATT&CK",
                   "MITRE ATT&CK dataset status"))
    st.caption(t(
        "Copia local del dominio seleccionado: versión, fecha, tamaño y "
        "conteos. Esta pantalla no hace peticiones de red; comprobar y "
        "descargar una actualización es siempre una acción explícita, y "
        "antes de aplicarla se muestra el resumen de cambios.",
        "Local copy of the selected domain: version, date, size and "
        "counts. This screen makes no network requests; checking for and "
        "downloading an update is always an explicit action, and the "
        "change summary is shown before applying it."))
    status = dataset_status(selected_domain, DATA_FILE, attack_data,
                            previous_attack_data, PREVIOUS_DATA_FILE)
    cols = st.columns(4)
    cols[0].metric(t("Dominio", "Domain"), status["domain"])
    cols[1].metric(t("Versión spec", "Spec version"),
                   status["spec_version"] or status["bundle_version"]
                   or t("desconocida", "unknown"))
    cols[2].metric(t("Grupos", "Groups"),
                   f"{status['counts']['by_type']['groups']:,}")
    cols[3].metric(t("Técnicas", "Techniques"),
                   f"{status['counts']['by_type']['techniques']:,}")
    date_label = (t("Descargado", "Downloaded")
                  if status["date_source"] == "download_record"
                  else t("Fecha del archivo local (sin registro de descarga)",
                         "Local file date (no download record)"))
    st.caption(
        f"{date_label}: **{status['downloaded_at'] or '—'}**"
        + (t(f" · hace {status['age_days']} día(s)",
             f" · {status['age_days']} day(s) ago")
           if status["age_days"] is not None else "")
        + t(f" · {(status['size_bytes'] or 0) / 1e6:.1f} MB · huella "
            f"`{(status['fingerprint'] or '')[:12]}`",
            f" · {(status['size_bytes'] or 0) / 1e6:.1f} MB · fingerprint "
            f"`{(status['fingerprint'] or '')[:12]}`"))
    if status["stale"]:
        st.warning(t(
            "La copia local tiene más de 90 días: considera comprobar si "
            "MITRE ha publicado una versión nueva. La antigüedad no "
            "significa que los datos sean incorrectos.",
            "The local copy is over 90 days old: consider checking "
            "whether MITRE has published a newer release. Age does not "
            "mean the data is wrong."))
    count_labels = {
        "groups": t("Grupos", "Groups"),
        "techniques": t("Técnicas", "Techniques"),
        "malware": "Malware", "tools": t("Herramientas", "Tools"),
        "campaigns": t("Campañas", "Campaigns"),
        "tactics": t("Tácticas", "Tactics"),
        "mitigations": t("Mitigaciones", "Mitigations"),
        "relationships": t("Relaciones", "Relationships"),
    }
    st.dataframe(
        pd.DataFrame([{t("Tipo", "Type"): count_labels[key],
                       t("Activos", "Active"): value}
                      for key, value in status["counts"]["by_type"].items()]),
        hide_index=True, width="stretch")
    st.caption(t(
        f"Objetos totales: {status['counts']['total_objects']:,} · "
        f"activos: {status['counts']['active_objects']:,} · "
        f"revocados: {status['counts']['revoked']} · "
        f"deprecados: {status['counts']['deprecated']}",
        f"Total objects: {status['counts']['total_objects']:,} · "
        f"active: {status['counts']['active_objects']:,} · "
        f"revoked: {status['counts']['revoked']} · "
        f"deprecated: {status['counts']['deprecated']}"))
    if status["previous"]["present"]:
        totals = status["diff_totals"] or {}
        st.info(t(
            f"Snapshot anterior retenido (spec "
            f"{status['previous']['spec_version'] or '—'}): frente a él, "
            f"la copia actual suma {totals.get('added', 0)} añadidos, "
            f"{totals.get('removed', 0)} eliminados y "
            f"{totals.get('changed', 0)} modificados en grupos, técnicas, "
            f"malware, herramientas y campañas. Detalle en Cambios.",
            f"Previous snapshot retained (spec "
            f"{status['previous']['spec_version'] or '—'}): against it, "
            f"the current copy has {totals.get('added', 0)} added, "
            f"{totals.get('removed', 0)} removed and "
            f"{totals.get('changed', 0)} changed across groups, "
            f"techniques, malware, tools and campaigns. Detail under "
            f"Changes."))
    else:
        st.info(t(
            "Todavía no hay snapshot anterior: se retendrá la copia actual "
            "la primera vez que actualices el dataset.",
            "No previous snapshot yet: the current copy will be retained "
            "the first time you update the dataset."))
    if st.button(t("Comprobar y descargar actualización (con vista previa)",
                   "Check and download update (with preview)"),
                 type="primary", key="dataset_check_update"):
        with st.spinner(t("Consultando MITRE…", "Checking MITRE…")):
            try:
                fetch_remote_attack_data.clear()
                remote = fetch_remote_attack_data(selected_domain)
                st.session_state["remote_attack_data"] = remote
                st.session_state["remote_attack_domain"] = selected_domain
                st.session_state["remote_check_error"] = ""
            except (requests.RequestException, ValueError) as error:
                st.session_state["remote_check_error"] = str(error)
                st.session_state["remote_error_domain"] = selected_domain
    remote_data = (st.session_state.get("remote_attack_data")
                   if st.session_state.get("remote_attack_domain")
                   == selected_domain else None)
    if remote_data:
        summary = update_summary(attack_data, remote_data)
        if not summary["changed"]:
            st.success(t("La base local ya coincide con la de MITRE.",
                         "The local dataset already matches MITRE."))
        else:
            totals = summary["totals"]
            st.warning(t(
                f"Actualización disponible (spec "
                f"{summary['current_spec'] or '—'} → "
                f"{summary['remote_spec'] or '—'}): "
                f"{totals['added']} añadidos, {totals['removed']} "
                f"eliminados y {totals['changed']} modificados en grupos, "
                f"técnicas, malware, herramientas y campañas. Al aplicar "
                f"se retiene la copia actual como snapshot anterior.",
                f"Update available (spec "
                f"{summary['current_spec'] or '—'} → "
                f"{summary['remote_spec'] or '—'}): "
                f"{totals['added']} added, {totals['removed']} removed "
                f"and {totals['changed']} changed across groups, "
                f"techniques, malware, tools and campaigns. Applying it "
                f"retains the current copy as the previous snapshot."))
            if st.button(t("Aplicar actualización", "Apply update"),
                         type="primary", key="dataset_apply_update"):
                try:
                    _save_bundle(remote_data, DATA_FILE)
                    for key in ("remote_attack_data", "remote_attack_domain",
                                "remote_check_error", "remote_error_domain"):
                        st.session_state.pop(key, None)
                    st.cache_data.clear()
                    st.rerun()
                except OSError as error:
                    st.error(t(f"No se pudo guardar la actualización: {error}",
                               f"Could not save the update: {error}"))

if active_view == "🗂️ Cambios":
    st.subheader(t("Cambios entre versiones", "Changes between versions"))
    st.caption(t(
        "Compara el snapshot anterior retenido localmente con el actual, por ID STIX. "
        "Solo se usan las copias guardadas; no se hace ninguna petición de red.",
        "Compares the previous locally retained snapshot with the current one, by STIX ID. "
        "Only the stored copies are used; no network request is made.",
    ))
    snapshot_diff = attack_snapshot_diff(previous_attack_data, attack_data)
    if not snapshot_diff["has_previous"]:
        st.info(t(
            "Todavía no hay un snapshot anterior con el que comparar. "
            "La primera comparación estará disponible después de actualizar el dataset una vez: "
            "al actualizar se retiene la copia anterior.",
            "There is no previous snapshot to compare against yet. "
            "The first comparison becomes available after updating the dataset once: "
            "updating retains the previous copy.",
        ))
    else:
        diff_type_labels = {
            "intrusion-set": t("Grupos", "Groups"),
            "attack-pattern": t("Técnicas", "Techniques"),
            "malware": "Malware",
            "tool": t("Herramientas", "Tools"),
            "campaign": t("Campañas", "Campaigns"),
        }
        totals = snapshot_diff["totals"]
        summary_cols = st.columns(3)
        summary_cols[0].metric(t("Añadidos", "Added"), totals["added"])
        summary_cols[1].metric(t("Eliminados", "Removed"), totals["removed"])
        summary_cols[2].metric(t("Modificados", "Changed"), totals["changed"])
        st.dataframe(
            pd.DataFrame([
                {
                    t("Tipo", "Type"): diff_type_labels[object_type],
                    t("Añadidos", "Added"): len(snapshot_diff["types"][object_type]["added"]),
                    t("Eliminados", "Removed"): len(snapshot_diff["types"][object_type]["removed"]),
                    t("Modificados", "Changed"): len(snapshot_diff["types"][object_type]["changed"]),
                }
                for object_type in ATTACK_DIFF_TYPES
            ]),
            hide_index=True, width="stretch",
        )
        all_diff = compare_attack_bundles(previous_attack_data, attack_data)
        other_counts = {
            change_kind: len(all_diff[change_kind]) - totals[change_kind]
            for change_kind in ("added", "removed", "changed")
        }
        if any(other_counts.values()):
            st.caption(t(
                "Otros objetos STIX (relaciones, mitigaciones, tácticas, etc.): "
                f"{other_counts['added']} añadidos, {other_counts['removed']} eliminados y "
                f"{other_counts['changed']} modificados. El detalle siguiente cubre grupos, "
                "técnicas, malware, herramientas y campañas.",
                "Other STIX objects (relationships, mitigations, tactics, etc.): "
                f"{other_counts['added']} added, {other_counts['removed']} removed and "
                f"{other_counts['changed']} changed. The detail below covers groups, "
                "techniques, malware, tools and campaigns.",
            ))
        if not any(totals.values()):
            st.success(t(
                "No se detectan cambios en grupos, técnicas, malware, herramientas ni "
                "campañas entre las dos copias guardadas.",
                "No changes detected in groups, techniques, malware, tools or "
                "campaigns between the two stored copies.",
            ))
        else:
            filter_cols = st.columns(2)
            selected_type_label = filter_cols[0].selectbox(
                t("Tipo de objeto", "Object type"),
                [t("Todos", "All"), *[diff_type_labels[object_type] for object_type in ATTACK_DIFF_TYPES]],
                key="diff_type_filter",
            )
            change_view = filter_cols[1].radio(
                t("Tipo de cambio", "Change type"), ["Añadidos", "Eliminados", "Modificados"],
                horizontal=True, key="diff_change_filter",
                format_func=lambda value: t(value, {"Añadidos": "Added",
                                                    "Eliminados": "Removed",
                                                    "Modificados": "Changed"}[value]),
            )
            change_kind = {
                "Añadidos": "added", "Eliminados": "removed", "Modificados": "changed",
            }[change_view]
            detail_rows = []
            for object_type in ATTACK_DIFF_TYPES:
                if selected_type_label not in (t("Todos", "All"), diff_type_labels[object_type]):
                    continue
                for entry in snapshot_diff["types"][object_type][change_kind]:
                    row = {
                        t("Nombre", "Name"): entry["name"],
                        "ID ATT&CK": entry["attack_id"] or "—",
                        t("Tipo", "Type"): diff_type_labels[object_type],
                    }
                    if change_kind == "changed":
                        row[t("Nombre anterior", "Previous name")] = (
                            entry["previous_name"]
                            if entry["previous_name"] != entry["name"] else "—"
                        )
                        row[t("Campos cambiados", "Changed fields")] = ", ".join(entry["changed_fields"])
                    row["ID STIX"] = entry["id"]
                    detail_rows.append(row)
            st.caption(t(
                f"{len(detail_rows):,} objeto(s) en esta selección; se muestran hasta 500. "
                "Los cambios que solo actualizan la fecha «modified» no cuentan como modificación.",
                f"{len(detail_rows):,} object(s) in this selection; showing up to 500. "
                "Changes that only update the \u201cmodified\u201d date do not count as a change.",
            ))
            if detail_rows:
                st.dataframe(
                    pd.DataFrame(detail_rows[:500]), hide_index=True, width="stretch",
                )
            else:
                st.info(t("Sin objetos en esta selección.", "No objects in this selection."))


if active_view == "📡 Fuentes":
    from apt_hunter.public_sources import PUBLIC_SOURCES, load_public_source
    from apt_hunter.bundles import public_source_bundle
    from hunter_bridge import index_bundle, render_case_handoff

    st.subheader(t("Fuentes públicas de inteligencia", "Public intelligence sources"))
    st.caption(t("Carga manual de metadatos y referencias, sin claves. Las menciones no confirman incidentes ni atribuciones.", "Manual loading of metadata and references, no keys needed. Mentions do not confirm incidents or attributions."))
    selected_sources = st.multiselect(t("Fuentes que consultar", "Sources to query"), list(PUBLIC_SOURCES), default=list(PUBLIC_SOURCES), key="public_intel_sources")
    for source in selected_sources:
        st.link_button(t(f"Documentación / datos · {source} ↗", f"Documentation / data · {source} ↗"), PUBLIC_SOURCES[source][0])
    if st.button(t("Consultar fuentes seleccionadas", "Query selected sources"), key="load_public_intel"):
        if not selected_sources:
            st.info(t("Selecciona al menos una fuente.", "Select at least one source."))
        else:
            with st.spinner(t("Consultando fuentes públicas…", "Querying public sources…")):
                st.session_state["public_intel_results"] = {source: load_public_source(source) for source in selected_sources}
    source_results = st.session_state.get("public_intel_results", {})
    loaded_rows = []
    for source, result in source_results.items():
        st.caption(t(f"{source} · {result['status']} · Consulta: {result['observed_at']}", f"{source} · {result['status']} · Queried: {result['observed_at']}"))
        if result.get("error"):
            st.warning(f"{source}: {result['error']}")
        loaded_rows.extend(dict(row, observed_at=result["observed_at"]) for row in result.get("items", []))
    if loaded_rows:
        term = st.text_input(t("Filtrar referencias por nombre, alias o descripción", "Filter references by name, alias or description"), max_chars=180, key="public_intel_filter").strip().casefold()
        visible = [row for row in loaded_rows if not term or term in " ".join([row["title"], row.get("summary", ""), *row.get("aliases", [])]).casefold()]
        st.caption(t(f"{len(visible):,} referencia(s) visibles", f"{len(visible):,} visible reference(s)"))
        visible_limit = st.selectbox(t("Máximo de referencias a mostrar y compartir", "Maximum references to show and share"), [25, 100, 500], index=1, key="public_intel_limit")
        if len(visible) > visible_limit:
            st.caption(t(f"Se muestran y comparten las primeras {visible_limit} coincidencias. Filtra para acotar el conjunto.", f"Showing and sharing the first {visible_limit} matches. Filter to narrow the set."))
        visible = visible[:visible_limit]
        st.dataframe([{t("Título", "Title"): row["title"], t("Fuente", "Source"): row["source"], t("Resumen", "Summary"): row.get("summary", ""), t("Fecha de publicación", "Publication date"): row.get("event_at"), t("Enlace", "Link"): row["source_url"]} for row in visible],
                     hide_index=True, width="stretch", column_config={t("Enlace", "Link"): st.column_config.LinkColumn(t("Fuente original", "Original source"))})
        if visible:
            public_bundle = public_source_bundle(visible)
            try:
                index_bundle(public_bundle)
            except (OSError, ValueError, sqlite3.Error):
                st.warning(t("No se pudo actualizar el índice compartido; el resultado sigue disponible.", "Could not update the shared index; the result is still available."))
            render_case_handoff(public_bundle, key="apthunter_public_intelligence", language=ui_language)
            st.download_button(t("Descargar hunter.bundle/v1", "Download hunter.bundle/v1"), json.dumps(public_bundle, ensure_ascii=False, indent=2), file_name="apthunter-fuentes.hunter.json", mime="application/json", key="public_intel_bundle")
    elif not source_results:
        st.info(t("Pulsa «Consultar fuentes seleccionadas» para descargar estas fuentes.", "Press \u201cQuery selected sources\u201d to download these sources."))


if active_view == "📊 Estadísticas":
    st.subheader(t("Resumen de actividad documentada", "Documented activity summary"))
    countries_count = _count_values(groups, "countries")
    sectors_count = _count_values(groups, "sectors")
    malware_count = _count_values(groups, "malware")
    technique_count = _count_values(groups, "techniques")

    col1, col2 = st.columns(2)
    with col1:
        st.markdown(t("#### Grupos por país", "#### Groups by country"))
        if countries_count:
            country_frame = pd.DataFrame(
                countries_count.most_common(15), columns=[t("País", "Country"), t("Grupos", "Groups")]
            ).set_index(t("País", "Country"))
            st.bar_chart(country_frame)
        else:
            st.info(t("La base no incluye países para los grupos.", "The dataset includes no countries for the groups."))
    with col2:
        st.markdown(t("#### Sectores objetivo", "#### Target sectors"))
        if sectors_count:
            sector_frame = pd.DataFrame(
                sectors_count.most_common(15), columns=[t("Sector", "Sector"), t("Grupos", "Groups")]
            ).set_index(t("Sector", "Sector"))
            st.bar_chart(sector_frame)
        else:
            st.info(t("La base no incluye sectores objetivo para los grupos.", "The dataset includes no target sectors for the groups."))

    col3, col4 = st.columns(2)
    with col3:
        st.markdown(t("#### Técnicas asociadas a grupos", "#### Techniques linked to groups"))
        if technique_count:
            technique_frame = pd.DataFrame(
                technique_count.most_common(10), columns=[t("Técnica", "Technique"), t("Grupos", "Groups")]
            ).set_index(t("Técnica", "Technique"))
            st.bar_chart(technique_frame)
        else:
            st.info(t("No hay relaciones de técnicas disponibles.", "No technique relationships available."))
    with col4:
        st.markdown(t("#### Malware asociado a grupos", "#### Malware linked to groups"))
        if malware_count:
            malware_frame = pd.DataFrame(
                malware_count.most_common(10), columns=["Malware", t("Grupos", "Groups")]
            ).set_index("Malware")
            st.bar_chart(malware_frame)
        else:
            st.info(t("No hay relaciones de malware disponibles en esta base.", "No malware relationships available in this dataset."))


if active_view == "🗺️ Mapa mundial":
    st.markdown(
        t('<div class="map-shell"><h2>Panorama global de atribuciones</h2>'
          '<p>Grupos ATT&CK asociados por MISP a un país, con sus fuentes visibles.</p></div>',
          '<div class="map-shell"><h2>Global attribution overview</h2>'
          '<p>ATT&CK groups associated by MISP with a country, with their sources visible.</p></div>'),
        unsafe_allow_html=True,
    )
    st.caption(t(
        "Atribución analítica, no geolocalización de operadores ni mapa de ataques en directo. "
        "MITRE ATT&CK no publica este campo en la mayoría de los registros STIX.",
        "Analytical attribution, not operator geolocation or a live attack map. "
        "MITRE ATT&CK does not publish this field in most STIX records.",
    ))
    map_rows = st.session_state.get("misp_map_rows", [])
    action_cols = st.columns([1, 3])
    with action_cols[0]:
        button_label = t("Actualizar datos MISP", "Update MISP data") if map_rows else t("Cargar datos del mapa", "Load map data")
        if st.button(button_label, type="primary", key="load_misp_map"):
            try:
                with st.spinner(t("Cargando atribuciones y referencias…", "Loading attributions and references…")):
                    galaxy = get_misp_threat_actors()
                    st.session_state["misp_map_rows"] = misp_country_attributions(groups, galaxy)
                    st.session_state.pop("misp_map_error", None)
                st.rerun()
            except (requests.RequestException, ValueError) as error:
                st.session_state["misp_map_error"] = str(error)
    with action_cols[1]:
        st.markdown(t('<p class="map-note">Fuente: MISP Galaxy · caché local de 24 h · referencias por atribución</p>', '<p class="map-note">Source: MISP Galaxy · 24 h local cache · references per attribution</p>'), unsafe_allow_html=True)
    if st.session_state.get("misp_map_error"):
        st.error(t(f"No se pudieron cargar las atribuciones: {st.session_state['misp_map_error']}", f"Could not load the attributions: {st.session_state['misp_map_error']}"))
    map_rows = st.session_state.get("misp_map_rows", [])
    if map_rows:
        map_frame = pd.DataFrame(map_rows)
        country_frame = (
            map_frame.groupby(["iso3", "country"], as_index=False)
            .agg(grupos=("group_id", "nunique"), nombres=("group", lambda values: ", ".join(sorted(set(values)))))
        )
        kpis = st.columns(3)
        kpis[0].metric(t("Países con atribuciones", "Countries with attributions"), f"{len(country_frame):,}")
        kpis[1].metric(t("Grupos enlazados", "Linked groups"), f"{map_frame['group_id'].nunique():,}")
        kpis[2].metric(t("Relaciones documentadas", "Documented relationships"), f"{len(map_frame):,}")

        figure = px.choropleth(
            country_frame, locations="iso3", locationmode="ISO-3", color="grupos",
            hover_name="country", hover_data={"iso3": False, "grupos": True, "nombres": True},
            color_continuous_scale=[[0, "#bae6fd"], [.35, "#38bdf8"], [.7, "#2563eb"], [1, "#7c3aed"]],
            labels={"grupos": t("Grupos atribuidos", "Attributed groups"), "nombres": t("Grupos ATT&CK", "ATT&CK groups")},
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
            font={"color": "#172033"}, coloraxis_colorbar={"title": t("Grupos", "Groups"), "thickness": 14},
        )
        map_col, ranking_col = st.columns([2.4, 1], gap="large")
        with map_col:
            st.plotly_chart(figure, use_container_width=True, config={"displaylogo": False})
        with ranking_col:
            st.markdown(t("#### Países destacados", "#### Top countries"))
            ranking = country_frame.sort_values(["grupos", "country"], ascending=[False, True]).head(10)
            ranking_figure = px.bar(
                ranking.sort_values("grupos"), x="grupos", y="country", orientation="h",
                text="grupos", color="grupos", color_continuous_scale=[[0, "#38bdf8"], [1, "#7c3aed"]],
                labels={"grupos": t("Grupos", "Groups"), "country": t("País", "Country")},
            )
            ranking_figure.update_layout(
                height=500, margin={"r": 12, "t": 8, "l": 4, "b": 8},
                paper_bgcolor="#f8fafc", plot_bgcolor="#f8fafc", showlegend=False,
                coloraxis_showscale=False, font={"color": "#172033"},
            )
            ranking_figure.update_traces(marker_line_width=0, textposition="outside", cliponaxis=False)
            st.plotly_chart(ranking_figure, use_container_width=True, config={"displaylogo": False})
            st.caption(t("Recuento de grupos enlazados por país en la fuente MISP.", "Count of linked groups per country in the MISP source."))

        with st.expander(t("Ver atribuciones, confianza y referencias", "View attributions, confidence and references"), expanded=False):
            detail_cols = ["country", "group", "misp_actor", "confidence", "references"]
            st.dataframe(map_frame[detail_cols], hide_index=True, width="stretch",
                         column_config={
                             "country": st.column_config.TextColumn(t("País atribuido", "Attributed country")),
                             "group": st.column_config.TextColumn(t("Grupo ATT&CK", "ATT&CK group")),
                             "misp_actor": st.column_config.TextColumn(t("Nombre en MISP", "Name in MISP")),
                             "confidence": st.column_config.NumberColumn(t("Confianza MISP (0–100)", "MISP confidence (0–100)"), format="%.0f"),
                             "references": st.column_config.ListColumn(t("Referencias", "References")),
                         })
    else:
        st.info(t("Carga los datos para ver el mapa mundial, el ranking por país y las referencias de cada atribución.", "Load the data to see the world map, the country ranking and the references for each attribution."))

st.divider()
st.caption(t("APTHunter · Datos de MITRE ATT&CK. Las atribuciones reflejan la fuente y requieren contexto.", "APTHunter · MITRE ATT&CK data. Attributions reflect the source and require context."))
