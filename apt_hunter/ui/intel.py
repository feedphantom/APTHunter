"""APTHunter Streamlit views (split from app.py; behaviour unchanged).

Each ``render_*`` function receives a :class:`ViewContext` with the data
app.py loaded for the selected ATT&CK domain. Views only read the context
and Streamlit session state; they never fetch on import.
"""

from __future__ import annotations

import json
import os
import sqlite3

import pandas as pd
import plotly.express as px
import requests
import streamlit as st

from apt_hunter.core import (
    ATTACK_DIFF_TYPES,
    attack_snapshot_diff,
    compare_attack_bundles,
)
from apt_hunter.dataset import dataset_status, update_summary
from apt_hunter.prior_mentions import cve_entity, cve_exclude, render_prior_panel
from apt_hunter.sources import (
    misp_country_attributions,
    nvd_summary,
    parse_custom_file,
)
from apt_hunter.ui.common import (
    _count_values,
    _save_bundle,
    fetch_remote_attack_data,
    get_cisa_kev,
    get_cve_record,
    get_epss_score,
    get_malpedia_matches,
    get_misp_threat_actors,
    get_nvd_cve,
)
from hunter_common import t


def render_vulnerabilities(ctx):
    st.subheader(t("CISA KEV y registros CVE", "CISA KEV and CVE records"))
    st.markdown(
        t(
            "Consulta las vulnerabilidades conocidas como explotadas en CISA KEV y amplía una CVE con NVD, CVE List y FIRST EPSS. "
            "Estos datos no se atribuyen automáticamente a grupos ATT&CK. "
            "[Catálogo CISA KEV ↗](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)",
            "Browse known exploited vulnerabilities in CISA KEV and enrich a CVE with NVD, CVE List and FIRST EPSS. "
            "This data is not automatically attributed to ATT&CK groups. "
            "[CISA KEV catalog ↗](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)",
        )
    )
    if st.button(t("Cargar / actualizar catálogo CISA KEV", "Load / update CISA KEV catalog"), key="load_kev"):
        try:
            get_cisa_kev.clear()
            with st.spinner(t("Descargando catálogo de CISA…", "Downloading the CISA catalog…")):
                st.session_state["cisa_kev"] = get_cisa_kev()
                st.session_state.pop("cisa_kev_error", None)
                # Cache + index locally so the suite global search can
                # refresh KEV offline; best effort, never blocks KEV.
                try:
                    from apt_hunter.search_index import sync_search_index
                    report = sync_search_index(
                        kev_catalog=st.session_state["cisa_kev"])
                    st.session_state["cisa_kev_indexed"] = report
                except Exception:  # noqa: BLE001 - KEV view stays usable
                    st.session_state.pop("cisa_kev_indexed", None)
        except (requests.RequestException, ValueError) as error:
            st.session_state["cisa_kev_error"] = str(error)
    if st.session_state.get("cisa_kev_error"):
        st.error(
            t(
                f"No se pudo cargar CISA KEV: {st.session_state['cisa_kev_error']}",
                f"Could not load CISA KEV: {st.session_state['cisa_kev_error']}",
            )
        )
    if st.session_state.get("cisa_kev_indexed"):
        kev_report = st.session_state["cisa_kev_indexed"]
        st.caption(t(
            f"Catálogo cacheado en local e indexado en el buscador "
            f"global de la suite ({kev_report['sources']['kev']['indexed']:,} "
            f"registros KEV; {kev_report['removed']} fantasma(s) "
            f"retirado(s)). El refresco de HunterSuite lo relee sin red.",
            f"Catalog cached locally and indexed in the suite global "
            f"search ({kev_report['sources']['kev']['indexed']:,} KEV "
            f"records; {kev_report['removed']} ghost(s) removed). "
            f"HunterSuite refresh re-reads it offline."))
    kev_catalog = st.session_state.get("cisa_kev")
    kev_ids = set()
    if kev_catalog:
        kev_entries = kev_catalog.get("vulnerabilities", [])
        kev_ids = {item.get("cveID", "") for item in kev_entries}
        st.caption(
            t(
                f"Fuente: CISA KEV · catálogo {kev_catalog.get('catalogVersion', '?')} · "
                f"publicado {kev_catalog.get('dateReleased', '?')} · {len(kev_entries):,} registros",
                f"Source: CISA KEV · catalog {kev_catalog.get('catalogVersion', '?')} · "
                f"released {kev_catalog.get('dateReleased', '?')} · {len(kev_entries):,} records",
            )
        )
        kev_filter = (
            st.text_input(
                t("Filtrar por CVE, proveedor o producto", "Filter by CVE, vendor or product"), key="kev_filter"
            )
            .casefold()
            .strip()
        )
        if kev_filter:
            kev_entries = [
                item
                for item in kev_entries
                if kev_filter
                in " ".join(
                    str(item.get(field, "")) for field in ("cveID", "vendorProject", "product", "vulnerabilityName")
                ).casefold()
            ]
        kev_rows = [
            {
                "CVE": item.get("cveID", ""),
                t("Proveedor", "Vendor"): item.get("vendorProject", ""),
                t("Producto", "Product"): item.get("product", ""),
                t("Vulnerabilidad", "Vulnerability"): item.get("vulnerabilityName", ""),
                t("Añadida", "Added"): item.get("dateAdded", ""),
                t("Fecha límite", "Due date"): item.get("dueDate", ""),
                t("Uso en ransomware", "Ransomware use"): item.get("knownRansomwareCampaignUse", ""),
                "NVD": f"https://nvd.nist.gov/vuln/detail/{item.get('cveID', '')}",
            }
            for item in kev_entries[:1000]
        ]
        st.caption(
            t(
                f"{len(kev_entries):,} coincidencia(s); se muestran hasta 1 000 filas.",
                f"{len(kev_entries):,} match(es); showing up to 1,000 rows.",
            )
        )
        if kev_rows:
            st.dataframe(
                pd.DataFrame(kev_rows),
                hide_index=True,
                width="stretch",
                column_config={"NVD": st.column_config.LinkColumn("NVD")},
            )
        filtered_cve = cve_entity(kev_filter)
        if filtered_cve and filtered_cve in kev_ids:
            render_prior_panel([filtered_cve], exclude=cve_exclude(filtered_cve),
                               language=ctx.ui_language)
    else:
        st.info(
            t(
                "Carga CISA KEV para buscar la lista actual de vulnerabilidades explotadas conocidas.",
                "Load CISA KEV to browse the current list of known exploited vulnerabilities.",
            )
        )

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
        consulted_cve = cve_entity(lookup_id or st.session_state.get("cve_program_id"))
        if consulted_cve:
            render_prior_panel([consulted_cve], exclude=cve_exclude(consulted_cve),
                               language=ctx.ui_language)
        if lookup_id in kev_ids:
            st.warning(
                t("CISA KEV incluye esta CVE como explotada conocida.", "CISA KEV lists this CVE as known exploited.")
            )
        epss = st.session_state.get("epss_result")
        if epss:
            epss_cols = st.columns(2)
            epss_cols[0].metric(
                t("EPSS: probabilidad estimada", "EPSS: estimated probability"), f"{float(epss['epss']):.2%}"
            )
            epss_cols[1].metric(t("Percentil EPSS", "EPSS percentile"), f"{float(epss['percentile']):.2%}")
            st.caption(
                t(
                    f"FIRST EPSS · puntuación diaria del {epss.get('date', 'N/D')}. Es una estimación; no confirma explotación observada.",
                    f"FIRST EPSS · daily score for {epss.get('date', 'N/A')}. It is an estimate; it does not confirm observed exploitation.",
                )
            )
        elif st.session_state.get("epss_error"):
            st.caption(
                t(
                    f"FIRST EPSS no está disponible ahora: {st.session_state['epss_error']}",
                    f"FIRST EPSS is not available right now: {st.session_state['epss_error']}",
                )
            )
        summary = (
            nvd_summary(st.session_state["nvd_lookup_result"]) if "nvd_lookup_result" in st.session_state else None
        )
        if summary:
            st.markdown(f"### {summary['id']}")
            st.write(summary["description"] or t("NVD no incluye descripción.", "NVD includes no description."))
            if summary.get("cvss"):
                score = summary["cvss"]
                st.metric(
                    f"CVSS {score.get('version') or ''}",
                    t(
                        f"{score.get('score', 'N/D')} · {score.get('severity') or 'sin severidad'}",
                        f"{score.get('score', 'N/A')} · {score.get('severity') or 'no severity'}",
                    ),
                )
            if summary["weaknesses"]:
                st.write("CWE: " + ", ".join(summary["weaknesses"]))
            st.caption(
                t(
                    f"Publicado: {summary['published'] or 'N/D'} · Modificado: {summary['last_modified'] or 'N/D'}",
                    f"Published: {summary['published'] or 'N/A'} · Modified: {summary['last_modified'] or 'N/A'}",
                )
            )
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
                    {
                        t("Proveedor", "Vendor"): item.get("vendor", ""),
                        t("Producto", "Product"): item.get("product", ""),
                        t("Versiones", "Versions"): ", ".join(
                            version.get("version", "") for version in item.get("versions", [])
                        ),
                    }
                    for item in cna.get("affected", [])
                ]
                if affected:
                    st.dataframe(pd.DataFrame(affected), hide_index=True, width="stretch")
        if st.session_state.get("nvd_lookup_error"):
            st.warning(f"NVD: {st.session_state['nvd_lookup_error']}")
        if st.session_state.get("cve_program_error"):
            st.warning(f"CVE List: {st.session_state['cve_program_error']}")
    if not os.getenv("NVD_API_KEY"):
        st.caption(
            t(
                "NVD funciona sin clave con límites más bajos. Configura NVD_API_KEY como variable de entorno si necesitas mayor cuota.",
                "NVD works without a key at lower rate limits. Set NVD_API_KEY as an environment variable if you need a higher quota.",
            )
        )


def render_malpedia(ctx):
    st.subheader(t("Malpedia · actores y familias", "Malpedia · actors and families"))
    st.markdown(
        t(
            "Busca alias y metadatos de actores/familias en [Malpedia ↗](https://malpedia.caad.fkie.fraunhofer.de/).",
            "Search actor/family aliases and metadata in [Malpedia ↗](https://malpedia.caad.fkie.fraunhofer.de/).",
        )
    )
    malpedia_token = os.getenv("MALPEDIA_API_TOKEN", "")
    if not malpedia_token:
        st.info(
            t(
                "Malpedia requiere un token API. Configura MALPEDIA_API_TOKEN en el entorno del servidor; no lo pegues en el código ni en el repositorio.",
                "Malpedia requires an API token. Set MALPEDIA_API_TOKEN in the server environment; do not paste it into code or the repository.",
            )
        )
    with st.form("malpedia_search_form"):
        malpedia_query = st.text_input(t("Nombre o alias", "Name or alias"), placeholder="APT29, PlugX…")
        malpedia_type = st.selectbox(
            t("Tipo de entidad", "Entity type"),
            ["family", "actor"],
            format_func=lambda value: t("Familia", "Family") if value == "family" else t("Actor", "Actor"),
        )
        malpedia_submit = st.form_submit_button(
            t("Buscar en Malpedia", "Search Malpedia"), disabled=not bool(malpedia_token)
        )
    if malpedia_submit:
        try:
            st.session_state["malpedia_result"] = get_malpedia_matches(malpedia_query, malpedia_token, malpedia_type)
            st.session_state.pop("malpedia_error", None)
        except (requests.RequestException, ValueError) as error:
            st.session_state["malpedia_error"] = str(error)
    if st.session_state.get("malpedia_error"):
        st.error(
            t(
                f"No se pudo consultar Malpedia: {st.session_state['malpedia_error']}",
                f"Could not query Malpedia: {st.session_state['malpedia_error']}",
            )
        )
    elif "malpedia_result" in st.session_state:
        st.json(st.session_state["malpedia_result"])
        st.caption(
            t(
                "Los nombres y alias son resultados de Malpedia; APTHunter no los fusiona automáticamente con entidades ATT&CK.",
                "Names and aliases are Malpedia results; APTHunter does not automatically merge them with ATT&CK entities.",
            )
        )


def render_own_data(ctx):
    st.subheader(t("Importar datos propios", "Import your data"))
    st.write(
        t(
            "Carga un CSV o JSON para explorar registros en esta sesión. El archivo no se guarda en el repositorio ni se mezcla con atribuciones ATT&CK.",
            "Upload a CSV or JSON file to explore records in this session. The file is not stored in the repository or mixed with ATT&CK attributions.",
        )
    )
    uploaded_file = st.file_uploader(t("Archivo de datos", "Data file"), type=["csv", "json"], key="custom_data_file")
    if uploaded_file:
        try:
            custom_records = parse_custom_file(uploaded_file.name, uploaded_file.getvalue())
            st.caption(
                t(
                    f"{uploaded_file.name} · {len(custom_records):,} registros · fuente: datos propios",
                    f"{uploaded_file.name} · {len(custom_records):,} records · source: your data",
                )
            )
            if custom_records:
                st.dataframe(pd.DataFrame(custom_records), width="stretch", hide_index=True)
                st.download_button(
                    t("Exportar registros importados a JSON", "Export imported records to JSON"),
                    data=json.dumps(custom_records, ensure_ascii=False, indent=2, default=str).encode("utf-8"),
                    file_name="apthunter-datos-propios.json",
                    mime="application/json",
                )
            else:
                st.info(t("El archivo no contiene registros.", "The file contains no records."))
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as error:
            st.error(t(f"No se pudo leer el archivo: {error}", f"Could not read the file: {error}"))


def render_dataset(ctx):
    selected_domain = ctx.selected_domain
    DATA_FILE = ctx.data_file
    PREVIOUS_DATA_FILE = ctx.previous_data_file
    attack_data = ctx.attack_data
    previous_attack_data = ctx.previous_attack_data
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
    if selected_domain == "Enterprise" and attack_data:
        if st.button(t("Indexar grupos, técnicas y software en el "
                       "buscador global",
                       "Index groups, techniques and software in the "
                       "global search"),
                     key="dataset_index_search"):
            try:
                from apt_hunter.search_index import sync_search_index
                report = sync_search_index(attack_data=attack_data)
                st.success(t(
                    f"Indexados {report['sources']['attack']['indexed']:,} "
                    f"objetos ATT&CK (grupos, técnicas, software); "
                    f"{report['removed']} fantasma(s) retirado(s) del "
                    f"índice. Todo local, sin red.",
                    f"Indexed {report['sources']['attack']['indexed']:,} "
                    f"ATT&CK objects (groups, techniques, software); "
                    f"{report['removed']} ghost(s) removed from the "
                    f"index. All local, no network."))
            except Exception as error:  # noqa: BLE001 - dataset view stays
                st.warning(t(
                    f"No se pudo indexar ({type(error).__name__}); el "
                    f"dataset local no se ha tocado.",
                    f"Could not index ({type(error).__name__}); the "
                    f"local dataset was not touched."))
    elif selected_domain != "Enterprise":
        st.caption(t(
            "El buscador global indexa el dominio Enterprise; este "
            "dominio no se indexa para no mezclar namespaces.",
            "The global search indexes the Enterprise domain; this "
            "domain is not indexed to avoid mixing namespaces."))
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


def render_changes(ctx):
    attack_data = ctx.attack_data
    previous_attack_data = ctx.previous_attack_data
    st.subheader(t("Cambios entre versiones", "Changes between versions"))
    st.caption(
        t(
            "Compara el snapshot anterior retenido localmente con el actual, por ID STIX. "
            "Solo se usan las copias guardadas; no se hace ninguna petición de red.",
            "Compares the previous locally retained snapshot with the current one, by STIX ID. "
            "Only the stored copies are used; no network request is made.",
        )
    )
    snapshot_diff = attack_snapshot_diff(previous_attack_data, attack_data)
    if not snapshot_diff["has_previous"]:
        st.info(
            t(
                "Todavía no hay un snapshot anterior con el que comparar. "
                "La primera comparación estará disponible después de actualizar el dataset una vez: "
                "al actualizar se retiene la copia anterior.",
                "There is no previous snapshot to compare against yet. "
                "The first comparison becomes available after updating the dataset once: "
                "updating retains the previous copy.",
            )
        )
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
            pd.DataFrame(
                [
                    {
                        t("Tipo", "Type"): diff_type_labels[object_type],
                        t("Añadidos", "Added"): len(snapshot_diff["types"][object_type]["added"]),
                        t("Eliminados", "Removed"): len(snapshot_diff["types"][object_type]["removed"]),
                        t("Modificados", "Changed"): len(snapshot_diff["types"][object_type]["changed"]),
                    }
                    for object_type in ATTACK_DIFF_TYPES
                ]
            ),
            hide_index=True,
            width="stretch",
        )
        all_diff = compare_attack_bundles(previous_attack_data, attack_data)
        other_counts = {
            change_kind: len(all_diff[change_kind]) - totals[change_kind]
            for change_kind in ("added", "removed", "changed")
        }
        if any(other_counts.values()):
            st.caption(
                t(
                    "Otros objetos STIX (relaciones, mitigaciones, tácticas, etc.): "
                    f"{other_counts['added']} añadidos, {other_counts['removed']} eliminados y "
                    f"{other_counts['changed']} modificados. El detalle siguiente cubre grupos, "
                    "técnicas, malware, herramientas y campañas.",
                    "Other STIX objects (relationships, mitigations, tactics, etc.): "
                    f"{other_counts['added']} added, {other_counts['removed']} removed and "
                    f"{other_counts['changed']} changed. The detail below covers groups, "
                    "techniques, malware, tools and campaigns.",
                )
            )
        if not any(totals.values()):
            st.success(
                t(
                    "No se detectan cambios en grupos, técnicas, malware, herramientas ni "
                    "campañas entre las dos copias guardadas.",
                    "No changes detected in groups, techniques, malware, tools or "
                    "campaigns between the two stored copies.",
                )
            )
        else:
            filter_cols = st.columns(2)
            selected_type_label = filter_cols[0].selectbox(
                t("Tipo de objeto", "Object type"),
                [t("Todos", "All"), *[diff_type_labels[object_type] for object_type in ATTACK_DIFF_TYPES]],
                key="diff_type_filter",
            )
            change_view = filter_cols[1].radio(
                t("Tipo de cambio", "Change type"),
                ["Añadidos", "Eliminados", "Modificados"],
                horizontal=True,
                key="diff_change_filter",
                format_func=lambda value: t(
                    value, {"Añadidos": "Added", "Eliminados": "Removed", "Modificados": "Changed"}[value]
                ),
            )
            change_kind = {
                "Añadidos": "added",
                "Eliminados": "removed",
                "Modificados": "changed",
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
                            entry["previous_name"] if entry["previous_name"] != entry["name"] else "—"
                        )
                        row[t("Campos cambiados", "Changed fields")] = ", ".join(entry["changed_fields"])
                    row["ID STIX"] = entry["id"]
                    detail_rows.append(row)
            st.caption(
                t(
                    f"{len(detail_rows):,} objeto(s) en esta selección; se muestran hasta 500. "
                    "Los cambios que solo actualizan la fecha «modified» no cuentan como modificación.",
                    f"{len(detail_rows):,} object(s) in this selection; showing up to 500. "
                    "Changes that only update the \u201cmodified\u201d date do not count as a change.",
                )
            )
            if detail_rows:
                st.dataframe(
                    pd.DataFrame(detail_rows[:500]),
                    hide_index=True,
                    width="stretch",
                )
            else:
                st.info(t("Sin objetos en esta selección.", "No objects in this selection."))


def render_sources(ctx):
    ui_language = ctx.ui_language
    from apt_hunter.bundles import public_source_bundle
    from apt_hunter.public_sources import PUBLIC_SOURCES, load_public_source
    from hunter_bridge import index_bundle, render_case_handoff

    st.subheader(t("Fuentes públicas de inteligencia", "Public intelligence sources"))
    st.caption(
        t(
            "Carga manual de metadatos y referencias, sin claves. Las menciones no confirman incidentes ni atribuciones.",
            "Manual loading of metadata and references, no keys needed. Mentions do not confirm incidents or attributions.",
        )
    )
    selected_sources = st.multiselect(
        t("Fuentes que consultar", "Sources to query"),
        list(PUBLIC_SOURCES),
        default=list(PUBLIC_SOURCES),
        key="public_intel_sources",
    )
    for source in selected_sources:
        st.link_button(
            t(f"Documentación / datos · {source} ↗", f"Documentation / data · {source} ↗"), PUBLIC_SOURCES[source][0]
        )
    if st.button(t("Consultar fuentes seleccionadas", "Query selected sources"), key="load_public_intel"):
        if not selected_sources:
            st.info(t("Selecciona al menos una fuente.", "Select at least one source."))
        else:
            with st.spinner(t("Consultando fuentes públicas…", "Querying public sources…")):
                st.session_state["public_intel_results"] = {
                    source: load_public_source(source) for source in selected_sources
                }
    source_results = st.session_state.get("public_intel_results", {})
    loaded_rows = []
    for source, result in source_results.items():
        st.caption(
            t(
                f"{source} · {result['status']} · Consulta: {result['observed_at']}",
                f"{source} · {result['status']} · Queried: {result['observed_at']}",
            )
        )
        if result.get("error"):
            st.warning(f"{source}: {result['error']}")
        loaded_rows.extend(dict(row, observed_at=result["observed_at"]) for row in result.get("items", []))
    if loaded_rows:
        term = (
            st.text_input(
                t(
                    "Filtrar referencias por nombre, alias o descripción",
                    "Filter references by name, alias or description",
                ),
                max_chars=180,
                key="public_intel_filter",
            )
            .strip()
            .casefold()
        )
        visible = [
            row
            for row in loaded_rows
            if not term or term in " ".join([row["title"], row.get("summary", ""), *row.get("aliases", [])]).casefold()
        ]
        st.caption(t(f"{len(visible):,} referencia(s) visibles", f"{len(visible):,} visible reference(s)"))
        visible_limit = st.selectbox(
            t("Máximo de referencias a mostrar y compartir", "Maximum references to show and share"),
            [25, 100, 500],
            index=1,
            key="public_intel_limit",
        )
        if len(visible) > visible_limit:
            st.caption(
                t(
                    f"Se muestran y comparten las primeras {visible_limit} coincidencias. Filtra para acotar el conjunto.",
                    f"Showing and sharing the first {visible_limit} matches. Filter to narrow the set.",
                )
            )
        visible = visible[:visible_limit]
        st.dataframe(
            [
                {
                    t("Título", "Title"): row["title"],
                    t("Fuente", "Source"): row["source"],
                    t("Resumen", "Summary"): row.get("summary", ""),
                    t("Fecha de publicación", "Publication date"): row.get("event_at"),
                    t("Enlace", "Link"): row["source_url"],
                }
                for row in visible
            ],
            hide_index=True,
            width="stretch",
            column_config={t("Enlace", "Link"): st.column_config.LinkColumn(t("Fuente original", "Original source"))},
        )
        if visible:
            public_bundle = public_source_bundle(visible)
            try:
                index_bundle(public_bundle)
            except (OSError, ValueError, sqlite3.Error):
                st.warning(
                    t(
                        "No se pudo actualizar el índice compartido; el resultado sigue disponible.",
                        "Could not update the shared index; the result is still available.",
                    )
                )
            render_case_handoff(public_bundle, key="apthunter_public_intelligence", language=ui_language)
            st.download_button(
                t("Descargar hunter.bundle/v1", "Download hunter.bundle/v1"),
                json.dumps(public_bundle, ensure_ascii=False, indent=2),
                file_name="apthunter-fuentes.hunter.json",
                mime="application/json",
                key="public_intel_bundle",
            )
    elif not source_results:
        st.info(
            t(
                "Pulsa «Consultar fuentes seleccionadas» para descargar estas fuentes.",
                "Press \u201cQuery selected sources\u201d to download these sources.",
            )
        )


def render_statistics(ctx):
    groups = ctx.groups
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
            st.info(
                t("La base no incluye países para los grupos.", "The dataset includes no countries for the groups.")
            )
    with col2:
        st.markdown(t("#### Sectores objetivo", "#### Target sectors"))
        if sectors_count:
            sector_frame = pd.DataFrame(
                sectors_count.most_common(15), columns=[t("Sector", "Sector"), t("Grupos", "Groups")]
            ).set_index(t("Sector", "Sector"))
            st.bar_chart(sector_frame)
        else:
            st.info(
                t(
                    "La base no incluye sectores objetivo para los grupos.",
                    "The dataset includes no target sectors for the groups.",
                )
            )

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
            st.info(
                t(
                    "No hay relaciones de malware disponibles en esta base.",
                    "No malware relationships available in this dataset.",
                )
            )


def render_world_map(ctx):
    groups = ctx.groups
    st.markdown(
        t(
            '<div class="map-shell"><h2>Panorama global de atribuciones</h2>'
            '<p>Grupos ATT&CK asociados por MISP a un país, con sus fuentes visibles.</p></div>',
            '<div class="map-shell"><h2>Global attribution overview</h2>'
            '<p>ATT&CK groups associated by MISP with a country, with their sources visible.</p></div>',
        ),
        unsafe_allow_html=True,
    )
    st.caption(
        t(
            "Atribución analítica, no geolocalización de operadores ni mapa de ataques en directo. "
            "MITRE ATT&CK no publica este campo en la mayoría de los registros STIX.",
            "Analytical attribution, not operator geolocation or a live attack map. "
            "MITRE ATT&CK does not publish this field in most STIX records.",
        )
    )
    map_rows = st.session_state.get("misp_map_rows", [])
    action_cols = st.columns([1, 3])
    with action_cols[0]:
        button_label = (
            t("Actualizar datos MISP", "Update MISP data") if map_rows else t("Cargar datos del mapa", "Load map data")
        )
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
        st.markdown(
            t(
                '<p class="map-note">Fuente: MISP Galaxy · caché local de 24 h · referencias por atribución</p>',
                '<p class="map-note">Source: MISP Galaxy · 24 h local cache · references per attribution</p>',
            ),
            unsafe_allow_html=True,
        )
    if st.session_state.get("misp_map_error"):
        st.error(
            t(
                f"No se pudieron cargar las atribuciones: {st.session_state['misp_map_error']}",
                f"Could not load the attributions: {st.session_state['misp_map_error']}",
            )
        )
    map_rows = st.session_state.get("misp_map_rows", [])
    if map_rows:
        map_frame = pd.DataFrame(map_rows)
        country_frame = map_frame.groupby(["iso3", "country"], as_index=False).agg(
            grupos=("group_id", "nunique"), nombres=("group", lambda values: ", ".join(sorted(set(values))))
        )
        kpis = st.columns(3)
        kpis[0].metric(t("Países con atribuciones", "Countries with attributions"), f"{len(country_frame):,}")
        kpis[1].metric(t("Grupos enlazados", "Linked groups"), f"{map_frame['group_id'].nunique():,}")
        kpis[2].metric(t("Relaciones documentadas", "Documented relationships"), f"{len(map_frame):,}")

        figure = px.choropleth(
            country_frame,
            locations="iso3",
            locationmode="ISO-3",
            color="grupos",
            hover_name="country",
            hover_data={"iso3": False, "grupos": True, "nombres": False},
            color_continuous_scale=[[0, "#bae6fd"], [0.35, "#38bdf8"], [0.7, "#2563eb"], [1, "#7c3aed"]],
            labels={
                "grupos": t("Grupos atribuidos", "Attributed groups"),
                "nombres": t("Grupos ATT&CK", "ATT&CK groups"),
            },
        )
        figure.update_geos(
            showframe=False,
            showcoastlines=True,
            coastlinecolor="#94a3b8",
            showcountries=True,
            countrycolor="#334155",
            showland=True,
            landcolor="#1e293b",
            showocean=True,
            oceancolor="#0b1220",
            bgcolor="rgba(0,0,0,0)",
            projection_type="natural earth",
            projection_scale=1.12,
        )
        figure.update_traces(marker_line_color="#0f172a", marker_line_width=0.7)
        figure.update_layout(
            height=560,
            margin={"r": 8, "t": 12, "l": 8, "b": 8},
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
            font={"color": "#e2e8f0"},
            coloraxis_colorbar={"title": t("Grupos", "Groups"), "thickness": 14},
        )
        map_col, ranking_col = st.columns([2.4, 1], gap="large")
        with map_col:
            st.plotly_chart(figure, use_container_width=True, config={"displaylogo": False})
        with ranking_col:
            st.markdown(t("#### Países destacados", "#### Top countries"))
            ranking = country_frame.sort_values(["grupos", "country"], ascending=[False, True]).head(10)
            ranking_figure = px.bar(
                ranking.sort_values("grupos"),
                x="grupos",
                y="country",
                orientation="h",
                text="grupos",
                color="grupos",
                color_continuous_scale=[[0, "#38bdf8"], [1, "#7c3aed"]],
                labels={"grupos": t("Grupos", "Groups"), "country": t("País", "Country")},
            )
            ranking_figure.update_layout(
                height=500,
                margin={"r": 36, "t": 8, "l": 110, "b": 8},
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(0,0,0,0)",
                showlegend=False,
                coloraxis_showscale=False,
                font={"color": "#e2e8f0"},
            )
            ranking_figure.update_traces(marker_line_width=0, textposition="outside", cliponaxis=False)
            st.plotly_chart(ranking_figure, use_container_width=True, config={"displaylogo": False})
            st.caption(
                t(
                    "Recuento de grupos enlazados por país en la fuente MISP.",
                    "Count of linked groups per country in the MISP source.",
                )
            )

        with st.expander(
            t("Ver atribuciones, confianza y referencias", "View attributions, confidence and references"),
            expanded=False,
        ):
            detail_cols = ["country", "group", "misp_actor", "confidence", "references"]
            st.dataframe(
                map_frame[detail_cols],
                hide_index=True,
                width="stretch",
                column_config={
                    "country": st.column_config.TextColumn(t("País atribuido", "Attributed country")),
                    "group": st.column_config.TextColumn(t("Grupo ATT&CK", "ATT&CK group")),
                    "misp_actor": st.column_config.TextColumn(t("Nombre en MISP", "Name in MISP")),
                    "confidence": st.column_config.NumberColumn(
                        t("Confianza MISP (0–100)", "MISP confidence (0–100)"), format="%.0f"
                    ),
                    "references": st.column_config.ListColumn(t("Referencias", "References")),
                },
            )
    else:
        st.info(
            t(
                "Carga los datos para ver el mapa mundial, el ranking por país y las referencias de cada atribución.",
                "Load the data to see the world map, the country ranking and the references for each attribution.",
            )
        )
