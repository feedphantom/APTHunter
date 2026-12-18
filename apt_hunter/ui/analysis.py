"""APTHunter Streamlit views (split from app.py; behaviour unchanged).

Each ``render_*`` function receives a :class:`ViewContext` with the data
app.py loaded for the selected ATT&CK domain. Views only read the context
and Streamlit session state; they never fetch on import.
"""

from __future__ import annotations

import json

import pandas as pd
import streamlit as st

from apt_hunter.navigator import (
    comparison_layer,
    coverage_layer,
    coverage_report,
    group_layer,
    group_technique_ids,
    parse_sigma_rules,
    techniques_layer,
)
from apt_hunter.reverse import parse_bundle_techniques, parse_technique_ids
from apt_hunter.ui.common import (
    _mitre_link,
    _values,
)
from hunter_common import t
from ui_states import table_row_height


def render_compare(ctx):
    selected_domain = ctx.selected_domain
    indexes = ctx.indexes
    groups = ctx.groups
    st.subheader(t("Comparar grupos", "Compare groups"))
    selected_group_ids = st.multiselect(
        t("Elige entre 2 y 5 grupos", "Choose 2 to 5 groups"),
        [group["id"] for group in groups],
        format_func=lambda group_id: f"{indexes['by_id'][group_id].get('name', group_id)} · {group_id}",
        max_selections=5,
        key="compare_groups",
    )
    if len(selected_group_ids) < 2:
        st.info(
            t(
                "Selecciona al menos dos grupos para comparar sus sectores, tácticas y relaciones.",
                "Select at least two groups to compare their sectors, tactics and relationships.",
            )
        )
    else:
        comparison_groups = [group for group in groups if group["id"] in selected_group_ids]
        compare_fields = (
            ("ID ATT&CK", "id"),
            ("Alias", "aliases"),
            (t("Países", "Countries"), "countries"),
            (t("Sectores", "Sectors"), "sectors"),
            (t("Tácticas", "Tactics"), "tactics"),
            (t("Técnicas", "Techniques"), "techniques"),
            ("Malware", "malware"),
            (t("Herramientas", "Tools"), "tools"),
            (t("Campañas", "Campaigns"), "campaigns"),
        )
        table = {t("Campo", "Field"): [label for label, _ in compare_fields]}
        for group in comparison_groups:
            column_name = f"{group.get('name', group['id'])} ({group['id']})"
            table[column_name] = [
                ", ".join(_values(group.get(key))) if key != "id" else group.get("id", "") for _, key in compare_fields
            ]
        st.dataframe(pd.DataFrame(table), hide_index=True, width="stretch", row_height=table_row_height(), alt=t("Tabla comparativa de grupos", "Group comparison table"))
        tech_sets = {
            f"{group.get('name', group['id'])} ({group['id']})": set(_values(group.get("techniques")))
            for group in comparison_groups
        }
        shared = set.intersection(*tech_sets.values()) if tech_sets else set()
        st.metric(t("Técnicas compartidas", "Shared techniques"), len(shared))
        if shared:
            st.write(" · ".join(sorted(shared, key=str.casefold)))
        unique_cols = st.columns(len(comparison_groups))
        for column, group in zip(unique_cols, comparison_groups, strict=False):
            unique = set(_values(group.get("techniques"))) - shared
            column.markdown(
                t(f"**Solo en {group.get('name', group['id'])}**", f"**Only in {group.get('name', group['id'])}**")
            )
            column.write(
                " · ".join(sorted(unique, key=str.casefold)) or t("Sin técnicas exclusivas", "No exclusive techniques")
            )
        st.download_button(
            t(
                "Descargar capa ATT&CK Navigator de la comparación (JSON)",
                "Download comparison ATT&CK Navigator layer (JSON)",
            ),
            data=json.dumps(
                comparison_layer(
                    indexes,
                    selected_group_ids,
                    domain=selected_domain,
                    language=ctx.ui_language,
                    name=t("APTHunter · comparación de grupos", "APTHunter · group comparison"),
                ),
                ensure_ascii=False,
                indent=2,
            ).encode("utf-8"),
            file_name="apthunter-comparacion.navigator.json",
            mime="application/json",
            key="compare_navigator_layer",
        )
        st.caption(
            t(
                "En la capa, la puntuación de cada técnica es cuántos de los grupos comparados la usan según ATT&CK. La capa incluye el origen y la fecha de exportación en la descripción, los metadatos y el comentario de cada técnica.",
                "In the layer, each technique score is how many of the compared groups use it according to ATT&CK. The layer records its origin and export date in the description, metadata and every technique comment.",
            )
        )


def render_navigator(ctx):
    selected_domain = ctx.selected_domain
    indexes = ctx.indexes
    groups = ctx.groups
    st.subheader(t("Capa ATT&CK Navigator y cobertura Sigma", "ATT&CK Navigator layer and Sigma coverage"))
    st.caption(
        t(
            "Exporta una capa para ATT&CK Navigator (formato 4.5) desde un "
            "grupo, una comparación o técnicas de ReverseHunter, y contrasta "
            "esas técnicas con las reglas Sigma que subas (por ejemplo el "
            "export experimental de DetectionHunter). Todo se procesa en "
            "local: las reglas no se ejecutan ni salen de tu equipo. La "
            "cobertura es por etiquetas `attack.t####` de cada regla: una "
            "etiqueta es lo que declara su autor, no prueba que la regla "
            "dispare. Sin atribución automática: es contexto documentado. "
            "Cada capa incluye el origen y la fecha de exportación en la "
            "descripción, los metadatos y el comentario de cada técnica.",
            "Export an ATT&CK Navigator layer (format 4.5) from a group, a "
            "comparison or ReverseHunter techniques, and check those "
            "techniques against Sigma rules you upload (for example "
            "DetectionHunter's experimental export). Everything is processed "
            "locally: rules are never executed or sent anywhere. Coverage "
            "is based on each rule's `attack.t####` tags: a tag is its "
            "author's claim, not proof the rule would fire. No automatic "
            "attribution: this is documented context. Every layer records "
            "its origin and export date in the description, metadata and "
            "every technique comment.",
        )
    )
    source_kind = st.radio(
        t("Técnicas objetivo", "Target techniques"),
        ["Grupo", "Comparación de grupos", "Técnicas (ReverseHunter/manual)"],
        horizontal=True,
        key="coverage_source",
        format_func=lambda value: t(
            value,
            {
                "Grupo": "Group",
                "Comparación de grupos": "Group comparison",
                "Técnicas (ReverseHunter/manual)": "Techniques (ReverseHunter/manual)",
            }[value],
        ),
    )
    target_ids: list[str] = []
    target_label = ""
    layer = None
    group_options = [group["id"] for group in groups]
    group_name = lambda gid: indexes["by_id"].get(gid, {}).get("name", gid)
    if source_kind == "Grupo":
        chosen = st.selectbox(t("Grupo", "Group"), group_options, format_func=group_name, key="coverage_group")
        if chosen:
            target_ids = group_technique_ids(indexes, chosen)
            target_label = group_name(chosen)
            layer = group_layer(indexes, chosen, domain=selected_domain,
                                language=ctx.ui_language)
    elif source_kind == "Comparación de grupos":
        chosen_many = st.multiselect(
            t("Elige entre 2 y 5 grupos", "Choose 2 to 5 groups"),
            group_options,
            format_func=group_name,
            max_selections=5,
            key="coverage_compare_groups",
        )
        if len(chosen_many) >= 2:
            target_ids = sorted({tid for gid in chosen_many for tid in group_technique_ids(indexes, gid)})
            target_label = ", ".join(group_name(gid) for gid in chosen_many)
            layer = comparison_layer(
                indexes,
                chosen_many,
                domain=selected_domain,
                language=ctx.ui_language,
                name=t("APTHunter · comparación de grupos", "APTHunter · group comparison"),
            )
        else:
            st.info(t("Selecciona al menos dos grupos.", "Select at least two groups."))
    else:
        manual_ids = st.text_input(
            t("Técnicas ATT&CK (separadas por comas)", "ATT&CK techniques (comma-separated)"),
            value=", ".join(parse_technique_ids(st.query_params.get("techniques", ""))),
            placeholder="T1055, T1547.001, T1071.001",
            key="coverage_techniques",
        )
        bundle_upload = st.file_uploader(
            t(
                "…o importa un bundle de ReverseHunter (hunter.bundle/v1)",
                "…or import a ReverseHunter bundle (hunter.bundle/v1)",
            ),
            type=["json"],
            key="coverage_bundle",
        )
        target_ids = parse_technique_ids(manual_ids)
        if bundle_upload is not None:
            from_bundle = parse_bundle_techniques(bundle_upload.getvalue())
            if from_bundle:
                target_ids = sorted(set(target_ids) | set(from_bundle))
                st.caption(
                    t(
                        f"Técnicas del bundle: {', '.join(from_bundle)}",
                        f"Techniques from the bundle: {', '.join(from_bundle)}",
                    )
                )
            else:
                st.warning(
                    t("No se han encontrado técnicas en ese bundle.", "No techniques were found in that bundle.")
                )
        target_label = t("técnicas indicadas", "selected techniques")
        if target_ids:
            layer = techniques_layer(
                indexes,
                target_ids,
                name=t("APTHunter · técnicas ReverseHunter", "APTHunter · ReverseHunter techniques"),
                domain=selected_domain, language=ctx.ui_language,
                origin=t(
                    "técnicas objetivo seleccionadas en la vista Navigator y cobertura de APTHunter",
                    "target techniques selected in APTHunter's Navigator & coverage view",
                ),
                comment=t(
                    "Técnica indicada manualmente o importada de un bundle de ReverseHunter.",
                    "Technique entered manually or imported from a ReverseHunter bundle.",
                ),
            )
    if target_ids and layer is not None:
        st.caption(
            t(
                f"{len(target_ids):,} técnica(s) objetivo: {', '.join(target_ids)}",
                f"{len(target_ids):,} target technique(s): {', '.join(target_ids)}",
            )
        )
        st.download_button(
            t("Descargar capa ATT&CK Navigator (JSON)", "Download ATT&CK Navigator layer (JSON)"),
            data=json.dumps(layer, ensure_ascii=False, indent=2).encode("utf-8"),
            file_name="apthunter.navigator.json",
            mime="application/json",
            key="coverage_navigator_layer",
        )
        sigma_uploads = st.file_uploader(
            t(
                "Reglas Sigma de DetectionHunter (.yml/.yaml/.json, puedes subir varias)",
                "DetectionHunter Sigma rules (.yml/.yaml/.json, you can upload several)",
            ),
            type=["yml", "yaml", "json", "txt"],
            accept_multiple_files=True,
            key="coverage_sigma",
        )
        rules = []
        for upload in sigma_uploads or []:
            rules.extend(parse_sigma_rules(upload.getvalue(), source=upload.name))
        if sigma_uploads and not rules:
            st.warning(
                t(
                    "No se han reconocido reglas Sigma en los archivos: se "
                    "buscan documentos con `title:` y etiquetas "
                    "`attack.t####`/`attack.<táctica>`.",
                    "No Sigma rules were recognized in the files: documents "
                    "with `title:` and `attack.t####`/`attack.<tactic>` "
                    "tags are expected.",
                )
            )
        if rules:
            report = coverage_report(indexes, target_ids, rules)
            summary = report["summary"]
            metric_cols = st.columns(5)
            metric_cols[0].metric(t("Reglas Sigma", "Sigma rules"), report["rules_total"])
            metric_cols[1].metric(t("Cubiertas", "Covered"), summary["covered"])
            metric_cols[2].metric(t("Parciales", "Partial"), summary["partial"])
            metric_cols[3].metric(t("Huecos", "Gaps"), summary["gap"])
            metric_cols[4].metric(t("Cobertura", "Coverage"), f"{summary['coverage_percent']:.1f} %")
            st.caption(
                t(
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
                    "Tactic tags alone do not cover techniques.",
                )
            )
            status_label = {
                "covered": t("✅ Cubierta", "✅ Covered"),
                "partial": t("🟡 Parcial", "🟡 Partial"),
                "gap": t("🔴 Hueco", "🔴 Gap"),
            }
            st.dataframe(
                pd.DataFrame(
                    [
                        {
                            t("Estado", "Status"): status_label[row["status"]],
                            t("Técnica", "Technique"): row["technique"],
                            t("Nombre", "Name"): row["name"]
                            or t("— (fuera del dataset local)", "— (outside the local dataset)"),
                            t("Tácticas", "Tactics"): ", ".join(row["tactics"]) or "—",
                            t("Reglas Sigma", "Sigma rules"): ", ".join(row["rules"]) or "—",
                        }
                        for row in report["rows"]
                    ]
                ),
                hide_index=True,
                width="stretch",
            )
            if report["by_tactic"]:
                st.markdown(t("**Por táctica**", "**By tactic**"))
                st.dataframe(
                    pd.DataFrame(
                        [
                            {
                                t("Táctica", "Tactic"): tactic,
                                t("Cubiertas", "Covered"): counts["covered"],
                                t("Parciales", "Partial"): counts["partial"],
                                t("Huecos", "Gaps"): counts["gap"],
                            }
                            for tactic, counts in report["by_tactic"].items()
                        ]
                    ),
                    hide_index=True,
                    width="stretch",
                )
            if report["tagged_outside_target"]:
                st.caption(
                    t(
                        "Técnicas etiquetadas en tus reglas fuera del objetivo: ",
                        "Techniques tagged in your rules outside the target: ",
                    )
                    + ", ".join(report["tagged_outside_target"])
                )
            download_cols = st.columns(2)
            download_cols[0].download_button(
                t("Descargar capa Navigator de cobertura (JSON)", "Download coverage Navigator layer (JSON)"),
                data=json.dumps(
                    coverage_layer(
                        indexes,
                        report,
                        name=t(
                            f"APTHunter · cobertura Sigma · {target_label}",
                            f"APTHunter · Sigma coverage · {target_label}",
                        ),
                        domain=selected_domain, language=ctx.ui_language,
                    ),
                    ensure_ascii=False,
                    indent=2,
                ).encode("utf-8"),
                file_name="apthunter-cobertura.navigator.json",
                mime="application/json",
                key="coverage_layer_download",
            )
            download_cols[1].download_button(
                t("Descargar informe de cobertura (JSON)", "Download coverage report (JSON)"),
                data=json.dumps(report, ensure_ascii=False, indent=2).encode("utf-8"),
                file_name="apthunter-cobertura.json",
                mime="application/json",
                key="coverage_report_download",
            )
    elif source_kind != "Comparación de grupos":
        st.info(
            t(
                "Elige un objetivo con técnicas para exportar la capa y analizar la cobertura.",
                "Choose a target with techniques to export the layer and analyze coverage.",
            )
        )


def render_relations(ctx):
    indexes = ctx.indexes
    groups = ctx.groups
    st.subheader(t("Explorar relaciones", "Explore relationships"))
    group_ids = [group["id"] for group in groups]
    selected_group_id = st.selectbox(
        t("Grupo", "Group"),
        group_ids,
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
            related_rows.append(
                {
                    t("Tipo", "Type"): label,
                    t("Nombre", "Name"): obj.get("name", object_id),
                    "ID STIX": object_id,
                    "MITRE": _mitre_link(obj),
                }
            )
    if not related_rows:
        st.info(
            t(
                "Este grupo no tiene relaciones documentadas en la copia de ATT&CK.",
                "This group has no documented relationships in the ATT&CK copy.",
            )
        )
    else:
        st.dataframe(
            pd.DataFrame(related_rows),
            hide_index=True,
            width="stretch",
            column_config={"MITRE": st.column_config.LinkColumn(t("Referencia MITRE", "MITRE reference"))},
        )
        selected_entity_id = st.selectbox(
            t(
                "Sigue una relación para ver qué otros grupos la comparten",
                "Follow a relationship to see which other groups share it",
            ),
            related_ids,
            format_func=lambda object_id: f"{indexes['by_id'][object_id].get('name', object_id)} · {object_id}",
            key="relation_entity",
        )
        reverse_maps = (
            indexes["techniques_by_group"],
            indexes["malware_by_group"],
            indexes["tools_by_group"],
            indexes["campaigns_by_group"],
        )
        linked_groups = [
            group
            for group in groups
            if any(selected_entity_id in relation_map.get(group["id"], set()) for relation_map in reverse_maps)
        ]
        st.markdown(t(f"**Grupos relacionados ({len(linked_groups)})**", f"**Related groups ({len(linked_groups)})**"))
        st.dataframe(
            pd.DataFrame(
                [
                    {
                        t("Grupo", "Group"): item.get("name", item["id"]),
                        "ID ATT&CK": item["id"],
                        "MITRE": item.get("url", ""),
                    }
                    for item in linked_groups
                ]
            ),
            hide_index=True,
            width="stretch",
            column_config={"MITRE": st.column_config.LinkColumn(t("Referencia MITRE", "MITRE reference"))},
        )
