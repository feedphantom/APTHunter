"""ATT&CK Navigator layer export and Sigma detection-coverage analysis.

Layers follow the ATT&CK Navigator layer format (layer version 4.5) so
they can be opened in the public Navigator or a local copy. Everything
here is local and offline: technique/tactic data comes from the ATT&CK
index already loaded by APTHunter, and Sigma rules are parsed from files
the analyst supplies (for example DetectionHunter's experimental Sigma
export). No rule is executed and no attribution is implied: a layer
shows documented technique use or tag-based rule coverage, nothing more.

Every exported layer records its origin and export date (description,
layer metadata, and each technique's comment and metadata) in Spanish
or English, following the UI language; ``validate_navigator_layer``
checks a layer's structure locally against the public format.

Sigma parsing is deliberately tag-based and dependency-free. It reads
``attack.t####[.###]`` technique tags and ``attack.<tactic>`` tactic
tags, plus the ``title:``/``id:``/``status:`` lines of each YAML
document (multi-document files are split on ``---``). It does not
validate Sigma YAML, evaluate detection logic, or judge whether a rule
would actually fire; a tag is a claim by the rule author, so coverage
here means "a supplied rule is tagged with this technique".
"""
from __future__ import annotations

import json
import re
from collections.abc import Iterable
from datetime import date, datetime, timezone

from apt_hunter.core import attack_external_id
from apt_hunter.reverse import parse_technique_ids

LAYER_VERSION = "4.5"
NAVIGATOR_VERSION = "5.1.0"

_DOMAINS = {
    "Enterprise": "enterprise-attack",
    "Mobile": "mobile-attack",
    "ICS": "ics-attack",
}

# Sigma tactic tags (attack.execution, attack.defense-evasion, ...) and
# the tactic shortnames used by ATT&CK/Navigator.
TACTIC_TAGS = {
    "reconnaissance", "resource-development", "initial-access",
    "execution", "persistence", "privilege-escalation", "defense-evasion",
    "credential-access", "discovery", "lateral-movement", "collection",
    "command-and-control", "exfiltration", "impact",
}

_SIGMA_TECHNIQUE_TAG = re.compile(
    r"attack\.(t\d{4}(?:\.\d{3})?)\b", re.IGNORECASE)
_SIGMA_TACTIC_TAG = re.compile(r"attack\.([a-z][a-z-]*)\b", re.IGNORECASE)
_RULE_FIELD = re.compile(r"^(title|id|status)\s*:\s*(.+?)\s*$", re.MULTILINE)

COVERED = "covered"
PARTIAL = "partial"
GAP = "gap"


def navigator_domain(domain: str) -> str:
    """Navigator domain slug for an APTHunter dataset name."""
    return _DOMAINS.get(domain, "enterprise-attack")


def _language(language: str) -> str:
    """Normalize a UI language to the two layer languages APTHunter ships."""
    return "en" if str(language).lower().startswith("en") else "es"


def _export_date(exported_at) -> str:
    """ISO export date (UTC today by default); never a guessed dataset date."""
    if exported_at is None:
        return datetime.now(timezone.utc).date().isoformat()
    if isinstance(exported_at, datetime):
        return exported_at.date().isoformat()
    if isinstance(exported_at, date):
        return exported_at.isoformat()
    value = str(exported_at).strip()
    # Accept a full ISO timestamp but store only its date part.
    return date.fromisoformat(value[:10]).isoformat()


def _provenance(origin: str, exported: str, language: str) -> str:
    if language == "en":
        return f"Source: {origin}. Exported on {exported}."
    return f"Origen: {origin}. Exportado el {exported}."


def _with_provenance(text: str, provenance: str) -> str:
    text = (text or "").strip()
    if provenance in text:
        return text
    if not text:
        return provenance
    separator = " " if text.endswith((".", "!", "?")) else ". "
    return f"{text}{separator}{provenance}"


def dataset_attack_version(index: dict) -> str | None:
    """ATT&CK release version from the local bundle, when it carries one.

    Only an ``x-mitre-collection`` object's ``x_mitre_version`` (for
    example ``"16.1"``) is an ATT&CK release. The per-object
    ``x_mitre_attack_spec_version`` is the STIX-extension spec version,
    not a release, so it is deliberately not used here; bundles without
    a collection object (such as the legacy mitre/cti download) yield
    ``None`` and Navigator falls back to its own default matrix.
    """
    versions = []
    for obj in index.get("by_type", {}).get("x-mitre-collection", []):
        value = str(obj.get("x_mitre_version", "")).strip()
        if re.fullmatch(r"\d+(?:\.\d+)?", value):
            versions.append(tuple(int(part) for part in value.split(".")))
    if not versions:
        return None
    return ".".join(str(part) for part in max(versions))


def technique_catalog(index: dict) -> dict[str, dict]:
    """Map ATT&CK technique ID -> {name, tactics, url} from the index."""
    catalog: dict[str, dict] = {}
    for obj in index.get("by_type", {}).get("attack-pattern", []):
        technique_id = attack_external_id(obj)
        if not technique_id:
            continue
        tactics = sorted({
            phase.get("phase_name")
            for phase in obj.get("kill_chain_phases", [])
            if isinstance(phase, dict)
            and str(phase.get("kill_chain_name", "")).startswith("mitre-")
            and phase.get("phase_name")
        })
        url = ""
        for ref in obj.get("external_references", []):
            if isinstance(ref, dict) and str(ref.get("url", "")).startswith(
                    "https://attack.mitre.org/"):
                url = ref["url"]
                break
        catalog[technique_id.upper()] = {
            "name": obj.get("name", ""), "tactics": tactics, "url": url,
        }
    return catalog


def group_technique_ids(index: dict, group_id: str) -> list[str]:
    """Sorted ATT&CK technique IDs documented for one group (STIX id)."""
    by_id = index.get("by_id", {})
    found = set()
    for stix_id in index.get("techniques_by_group", {}).get(group_id, set()):
        technique_id = attack_external_id(by_id.get(stix_id, {}))
        if technique_id:
            found.add(technique_id.upper())
    return sorted(found)


def _layer_techniques(index: dict, scored: dict[str, dict], *,
                      provenance: str = "", origin: str = "",
                      exported: str = "") -> list[dict]:
    """Expand {techniqueID: {score, color, comment, metadata}} per tactic.

    Navigator keys a cell by (techniqueID, tactic); a technique under
    several tactics gets one entry per tactic. Techniques unknown to
    the local dataset are still exported once, without a tactic, so a
    ReverseHunter lead is never silently dropped.
    """
    catalog = technique_catalog(index)
    entries = []
    for technique_id in sorted(scored):
        spec = scored[technique_id]
        tactics = catalog.get(technique_id, {}).get("tactics") or [None]
        for tactic in tactics:
            metadata = list(spec.get("metadata", []))
            if origin:
                metadata.append({"name": "origin", "value": origin})
            if exported:
                metadata.append(
                    {"name": "exported_at", "value": exported})
            entry = {
                "techniqueID": technique_id,
                "score": spec.get("score", 1),
                "comment": _with_provenance(
                    spec.get("comment", ""), provenance)
                if provenance else spec.get("comment", ""),
                "enabled": True,
                "metadata": metadata,
                "links": [],
                "showSubtechniques": False,
            }
            if tactic:
                entry["tactic"] = tactic
            if spec.get("color"):
                entry["color"] = spec["color"]
            entries.append(entry)
    return entries


def navigator_layer(index: dict, name: str, scored: dict[str, dict], *,
                    domain: str = "Enterprise", description: str = "",
                    attack_version: str | None = None,
                    gradient: tuple[list[str], float, float] | None = None,
                    legend: list[dict] | None = None,
                    language: str = "es", origin: str = "",
                    exported_at=None) -> dict:
    """Build a Navigator layer dict (format 4.5) from scored techniques.

    ``scored`` maps technique IDs to ``score``/``color``/``comment``/
    ``metadata`` dicts. ``attack_version`` is the ATT&CK release the
    local dataset corresponds to when known; when omitted it is read
    from the bundle's collection object if present (see
    :func:`dataset_attack_version`), and otherwise left out so
    Navigator falls back to its default instead of a guessed release.

    Every layer carries its provenance: ``origin`` (what view/dataset
    the techniques came from) and the export date land in the layer
    description, the layer metadata, and every technique comment and
    metadata, in the selected ``language`` ("es" or "en").
    """
    language = _language(language)
    exported = _export_date(exported_at)
    origin = (origin or "").strip() or "APTHunter"
    provenance = _provenance(origin, exported, language)
    attack_version = attack_version or dataset_attack_version(index)
    versions: dict[str, str] = {
        "navigator": NAVIGATOR_VERSION, "layer": LAYER_VERSION}
    if attack_version:
        versions = {"attack": str(attack_version), **versions}
    colors, minimum, maximum = gradient or (
        ["#ffffff", "#ffe766", "#ff6666"], 0, 1)
    return {
        "name": name,
        "versions": versions,
        "domain": navigator_domain(domain),
        "description": _with_provenance(description, provenance),
        "filters": {"platforms": []},
        "sorting": 0,
        "layout": {
            "layout": "side", "aggregateFunction": "average",
            "showID": False, "showName": True,
            "showAggregateScores": False, "countUnscored": False,
        },
        "hideDisabled": False,
        "techniques": _layer_techniques(
            index, scored, provenance=provenance, origin=origin,
            exported=exported),
        "gradient": {
            "colors": colors, "minValue": minimum, "maxValue": maximum},
        "legendItems": legend or [],
        "metadata": [
            {"name": "source", "value": "APTHunter"},
            {"name": "origin", "value": origin},
            {"name": "exported_at", "value": exported},
        ],
        "links": [],
        "showTacticRowBackground": False,
        "tacticRowBackground": "#dddddd",
        "selectTechniquesAcrossTactics": True,
        "selectSubtechniquesWithParent": False,
        "selectVisibleTechniques": False,
    }


_TECHNIQUE_ID = re.compile(r"T\d{4}(?:\.\d{3})?")
_TACTIC_NAME = re.compile(r"[a-z][a-z-]*")
_HEX_COLOR = re.compile(r"#[0-9a-fA-F]{6}(?:[0-9a-fA-F]{2})?")
_LAYER_DOMAINS = {"enterprise-attack", "mobile-attack", "ics-attack"}


def _metadata_errors(value, where: str) -> list[str]:
    if not isinstance(value, list):
        return [f"{where} must be a list"]
    errors = []
    for item in value:
        if (not isinstance(item, dict)
                or not isinstance(item.get("name"), str)
                or not isinstance(item.get("value"), str)):
            errors.append(f"{where} entries need string name/value")
    return errors


def validate_navigator_layer(layer) -> list[str]:
    """Structural check against the public Navigator layer format (4.5).

    Returns a list of problems; an empty list means the layer carries
    the fields Navigator requires (name, versions, domain, techniques
    with valid techniqueIDs, a usable gradient and legend). This is a
    local structural check only: it does not contact Navigator and
    cannot prove a technique exists in a given ATT&CK release.
    """
    if not isinstance(layer, dict):
        return ["layer must be a JSON object"]
    errors = []
    if not isinstance(layer.get("name"), str) or not layer["name"].strip():
        errors.append("name must be a non-empty string")
    if layer.get("domain") not in _LAYER_DOMAINS:
        errors.append(
            "domain must be enterprise-attack, mobile-attack or ics-attack")
    versions = layer.get("versions")
    if not isinstance(versions, dict) or not isinstance(
            versions.get("layer"), str):
        errors.append("versions.layer must be a string")
    elif any(not isinstance(versions.get(key), str)
             for key in ("attack", "navigator") if key in versions):
        errors.append("versions.attack/navigator must be strings")
    if "description" in layer and not isinstance(layer["description"], str):
        errors.append("description must be a string")
    techniques = layer.get("techniques")
    if not isinstance(techniques, list):
        errors.append("techniques must be a list")
        techniques = []
    for entry in techniques:
        if not isinstance(entry, dict):
            errors.append("each technique must be an object")
            continue
        technique_id = entry.get("techniqueID")
        if not isinstance(technique_id, str) or not _TECHNIQUE_ID.fullmatch(
                technique_id):
            errors.append(f"invalid techniqueID: {technique_id!r}")
        tactic = entry.get("tactic")
        if tactic is not None and not (
                isinstance(tactic, str) and _TACTIC_NAME.fullmatch(tactic)):
            errors.append(f"invalid tactic for {technique_id!r}: {tactic!r}")
        score = entry.get("score")
        if score is not None and (isinstance(score, bool)
                                  or not isinstance(score, (int, float))):
            errors.append(f"score for {technique_id!r} must be a number")
        color = entry.get("color", "")
        if color and not (isinstance(color, str)
                          and _HEX_COLOR.fullmatch(color)):
            errors.append(f"invalid color for {technique_id!r}: {color!r}")
        if "comment" in entry and not isinstance(entry["comment"], str):
            errors.append(f"comment for {technique_id!r} must be a string")
        if "enabled" in entry and not isinstance(entry["enabled"], bool):
            errors.append(f"enabled for {technique_id!r} must be a boolean")
        errors.extend(_metadata_errors(
            entry.get("metadata", []), f"metadata of {technique_id!r}"))
    gradient = layer.get("gradient")
    if gradient is not None:
        if not isinstance(gradient, dict):
            errors.append("gradient must be an object")
        else:
            colors = gradient.get("colors")
            if (not isinstance(colors, list) or len(colors) < 2 or any(
                    not isinstance(color, str)
                    or not _HEX_COLOR.fullmatch(color) for color in colors)):
                errors.append("gradient.colors needs at least two hex colors")
            minimum, maximum = (gradient.get("minValue"),
                                gradient.get("maxValue"))
            if (isinstance(minimum, bool) or isinstance(maximum, bool)
                    or not isinstance(minimum, (int, float))
                    or not isinstance(maximum, (int, float))
                    or maximum <= minimum):
                errors.append("gradient maxValue must exceed minValue")
    legend = layer.get("legendItems", [])
    if not isinstance(legend, list):
        errors.append("legendItems must be a list")
    else:
        for item in legend:
            if (not isinstance(item, dict)
                    or not isinstance(item.get("label"), str)
                    or not item["label"].strip()
                    or not isinstance(item.get("color"), str)
                    or not _HEX_COLOR.fullmatch(item["color"])):
                errors.append("legendItems entries need a label and hex color")
    errors.extend(_metadata_errors(layer.get("metadata", []), "metadata"))
    return errors

def group_layer(index: dict, group_id: str, *, domain: str = "Enterprise",
                attack_version: str | None = None,
                language: str = "es", origin: str = "",
                exported_at=None) -> dict:
    """Layer with every technique documented for one group."""
    language = _language(language)
    group = index.get("by_id", {}).get(group_id, {})
    name = group.get("name") or group_id
    attack_id = attack_external_id(group)
    suffix = f" ({attack_id})" if attack_id else ""
    if language == "en":
        comment = (f"Documented for {name}{suffix} "
                   "in the local ATT&CK dataset.")
        description = ("Techniques documented for this group in MITRE "
                       "ATT&CK. Documented use is context, not attribution "
                       "of any specific operation.")
        legend_label = f"Used by {name}"
        default_origin = f"group {name}{suffix} in the local MITRE ATT&CK dataset"
    else:
        comment = (f"Documentada para {name}{suffix} "
                   "en el dataset local de ATT&CK.")
        description = ("Técnicas documentadas para este grupo en MITRE "
                       "ATT&CK. El uso documentado es contexto, no es "
                       "atribución de ninguna operación concreta.")
        legend_label = f"Usada por {name}"
        default_origin = f"grupo {name}{suffix} del dataset local de MITRE ATT&CK"
    scored = {
        technique_id: {"score": 1, "color": "#ff6666", "comment": comment}
        for technique_id in group_technique_ids(index, group_id)
    }
    return navigator_layer(
        index, f"APTHunter · {name}", scored, domain=domain,
        attack_version=attack_version, description=description,
        legend=[{"label": legend_label, "color": "#ff6666"}],
        language=language, origin=origin or default_origin,
        exported_at=exported_at,
    )



def comparison_layer(index: dict, group_ids: Iterable[str], *,
                     domain: str = "Enterprise",
                     attack_version: str | None = None,
                     name: str | None = None,
                     language: str = "es", origin: str = "",
                     exported_at=None) -> dict:
    """Layer scoring each technique by how many compared groups use it."""
    language = _language(language)
    by_id = index.get("by_id", {})
    names: dict[str, str] = {}
    users: dict[str, list[str]] = {}
    for group_id in group_ids:
        group_name = by_id.get(group_id, {}).get("name") or group_id
        names[group_id] = group_name
        for technique_id in group_technique_ids(index, group_id):
            users.setdefault(technique_id, []).append(group_name)
    total = max(len(names), 1)
    compared = ", ".join(sorted(names.values()))
    if language == "en":
        name = name or "APTHunter · group comparison"
        description = ("Score = number of compared groups documented as "
                       f"using the technique ({compared}).")
        legend_label = "Score: groups using the technique"
        default_origin = f"group comparison in APTHunter ({compared})"
        comment_for = lambda group_names: (
            f"Used by {len(group_names)}/{total} compared groups: "
            f"{', '.join(sorted(group_names))}.")
    else:
        name = name or "APTHunter · comparación de grupos"
        description = ("Puntuación = número de grupos comparados "
                       "documentados como usuarios de la técnica "
                       f"({compared}).")
        legend_label = "Puntuación: grupos que usan la técnica"
        default_origin = f"comparación de grupos en APTHunter ({compared})"
        comment_for = lambda group_names: (
            f"Usada por {len(group_names)}/{total} grupos comparados: "
            f"{', '.join(sorted(group_names))}.")
    scored = {
        technique_id: {
            "score": len(group_names),
            "comment": comment_for(group_names),
            "metadata": [{"name": "groups", "value": ", ".join(
                sorted(group_names))}],
        }
        for technique_id, group_names in users.items()
    }
    return navigator_layer(
        index, name, scored, domain=domain,
        attack_version=attack_version, description=description,
        gradient=(["#ffffff", "#ffe766", "#ff6666"], 0, total),
        legend=[{"label": legend_label, "color": "#ff6666"}],
        language=language, origin=origin or default_origin,
        exported_at=exported_at,
    )



def techniques_layer(index: dict, technique_ids, *, name: str,
                     domain: str = "Enterprise",
                     attack_version: str | None = None,
                     comment: str = "", language: str = "es",
                     origin: str = "", exported_at=None) -> dict:
    """Layer from a bare technique list (e.g. a ReverseHunter bundle)."""
    language = _language(language)
    if language == "en":
        description = ("Technique leads exported by APTHunter. Leads are "
                       "investigative context, never automatic attribution.")
        legend_label = "Technique lead"
        default_origin = ("techniques entered manually or imported "
                          "in APTHunter")
    else:
        description = ("Pistas de técnicas exportadas por APTHunter. Las "
                       "pistas son contexto de investigación, nunca "
                       "atribución automática.")
        legend_label = "Pista de técnica"
        default_origin = ("técnicas indicadas manualmente o importadas "
                          "en APTHunter")
    scored = {
        technique_id: {"score": 1, "color": "#66b3ff", "comment": comment}
        for technique_id in parse_technique_ids(list(technique_ids or []))
    }
    return navigator_layer(
        index, name, scored, domain=domain,
        attack_version=attack_version, description=description,
        legend=[{"label": legend_label, "color": "#66b3ff"}],
        language=language, origin=origin or default_origin,
        exported_at=exported_at,
    )



def parse_sigma_rules(raw: bytes | str, source: str = "") -> list[dict]:
    """Extract title/id/status and ATT&CK tags from Sigma rule text.

    Accepts one YAML document, a multi-document YAML file, or a JSON
    list/object of rules carrying ``tags`` (as some exporters emit).
    Returns one dict per rule: ``title``, ``id``, ``status``,
    ``techniques`` (sorted IDs), ``tactics`` (sorted shortnames) and
    ``source``. Text without a title or any ATT&CK tag yields no rule,
    so prose mentioning a technique is not counted as a detection.
    """
    text = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else str(raw)
    rules = _parse_sigma_json(text, source)
    if rules is not None:
        return rules
    rules = []
    for document in re.split(r"(?m)^---\s*$", text):
        fields = {key: value.strip().strip("'\"")
                  for key, value in _RULE_FIELD.findall(document)}
        techniques = sorted({match.upper() for match in
                             _SIGMA_TECHNIQUE_TAG.findall(document)})
        tactics = sorted({match.lower() for match in
                          _SIGMA_TACTIC_TAG.findall(document)}
                         & TACTIC_TAGS)
        if not fields.get("title") and not techniques and not tactics:
            continue
        rules.append({
            "title": fields.get("title") or "(sin título)",
            "id": fields.get("id", ""),
            "status": fields.get("status", ""),
            "techniques": techniques,
            "tactics": tactics,
            "source": source,
        })
    return rules


def _parse_sigma_json(text: str, source: str) -> list[dict] | None:
    try:
        data = json.loads(text)
    except ValueError:
        return None
    items = data if isinstance(data, list) else [data]
    if not items or not all(isinstance(item, dict) for item in items):
        return None
    if not any("tags" in item or "title" in item for item in items):
        return None
    rules = []
    for item in items:
        tags = " ".join(str(tag) for tag in item.get("tags", [])
                        if isinstance(tag, (str, int)))
        rules.append({
            "title": str(item.get("title") or "(sin título)"),
            "id": str(item.get("id") or ""),
            "status": str(item.get("status") or ""),
            "techniques": sorted({match.upper() for match in
                                  _SIGMA_TECHNIQUE_TAG.findall(tags)}),
            "tactics": sorted({match.lower() for match in
                               _SIGMA_TACTIC_TAG.findall(tags)} & TACTIC_TAGS),
            "source": source,
        })
    return rules


def _coverage_status(technique_id: str, tagged: set[str]) -> str:
    """covered / partial / gap for one target technique.

    Exact tag, or a parent-technique tag for a sub-technique target,
    counts as covered. Only sub-technique tags for a parent target is
    partial: the rules claim narrower behaviour than the target.
    """
    if technique_id in tagged:
        return COVERED
    parent = technique_id.split(".")[0]
    if "." in technique_id and parent in tagged:
        return COVERED
    if any(tag.split(".")[0] == parent for tag in tagged):
        return PARTIAL
    return GAP


def coverage_report(index: dict, target_ids, rules: list[dict]) -> dict:
    """Compare target techniques against Sigma rule tags, marking gaps.

    Returns ``rows`` (one per target technique: id, name, tactics,
    status, matching rule titles), ``summary`` counts and percentage,
    ``by_tactic`` counts, and rule hygiene counts (rules without any
    technique tag, tactic-only rules, tagged techniques outside the
    target set). Coverage is tag-based only; see module docstring.
    """
    targets = parse_technique_ids(list(target_ids or []))
    catalog = technique_catalog(index)
    tagged: set[str] = set()
    for rule in rules:
        tagged.update(rule.get("techniques", []))
    rows = []
    for technique_id in targets:
        status = _coverage_status(technique_id, tagged)
        matching = sorted({
            rule.get("title", "") for rule in rules
            if _coverage_status(technique_id,
                                set(rule.get("techniques", []))) != GAP
        })
        info = catalog.get(technique_id, {})
        rows.append({
            "technique": technique_id,
            "name": info.get("name", ""),
            "tactics": info.get("tactics", []),
            "known": technique_id in catalog,
            "status": status,
            "rules": matching,
        })
    rows.sort(key=lambda row: (
        {GAP: 0, PARTIAL: 1, COVERED: 2}[row["status"]], row["technique"]))
    summary = {status: sum(1 for row in rows if row["status"] == status)
               for status in (COVERED, PARTIAL, GAP)}
    summary["total"] = len(rows)
    summary["coverage_percent"] = (
        round(100 * summary[COVERED] / len(rows), 1) if rows else 0.0)
    by_tactic: dict[str, dict[str, int]] = {}
    for row in rows:
        for tactic in row["tactics"] or ["(sin táctica conocida)"]:
            bucket = by_tactic.setdefault(
                tactic, {COVERED: 0, PARTIAL: 0, GAP: 0})
            bucket[row["status"]] += 1
    return {
        "rows": rows,
        "summary": summary,
        "by_tactic": dict(sorted(by_tactic.items())),
        "rules_total": len(rules),
        "rules_without_technique_tag": sum(
            1 for rule in rules if not rule.get("techniques")),
        "rules_tactic_only": sum(
            1 for rule in rules
            if not rule.get("techniques") and rule.get("tactics")),
        "tagged_outside_target": sorted(
            tag for tag in tagged
            if all(_coverage_status(target, {tag}) == GAP
                   for target in targets)),
    }


def coverage_layer(index: dict, report: dict, *, name: str,
                   domain: str = "Enterprise",
                   attack_version: str | None = None,
                   language: str = "es", origin: str = "",
                   exported_at=None) -> dict:
    """Navigator layer colouring covered / partial / gap techniques."""
    language = _language(language)
    if language == "en":
        style = {
            COVERED: (100, "#8fd18b", "Covered by Sigma rule tag(s): "),
            PARTIAL: (50, "#ffe766",
                      "Partial: only sub-technique tag(s) in Sigma rule(s): "),
            GAP: (0, "#ff6666", "Gap: no supplied Sigma rule is tagged "
                                "with this technique."),
        }
        legend = [
            {"label": "Covered (exact/parent tag)", "color": "#8fd18b"},
            {"label": "Partial (sub-technique tag only)",
             "color": "#ffe766"},
            {"label": "Gap (no tagged rule)", "color": "#ff6666"},
        ]
        default_origin = "tag-based Sigma coverage in APTHunter"
    else:
        style = {
            COVERED: (100, "#8fd18b",
                      "Cubierta por etiqueta(s) de reglas Sigma: "),
            PARTIAL: (50, "#ffe766",
                      "Parcial: solo etiqueta(s) de subtécnicas en "
                      "reglas Sigma: "),
            GAP: (0, "#ff6666", "Hueco: ninguna regla Sigma aportada "
                                "lleva la etiqueta de esta técnica."),
        }
        legend = [
            {"label": "Cubierta (etiqueta exacta o de la madre)",
             "color": "#8fd18b"},
            {"label": "Parcial (solo etiquetas de subtécnicas)",
             "color": "#ffe766"},
            {"label": "Hueco (sin regla etiquetada)", "color": "#ff6666"},
        ]
        default_origin = "cobertura Sigma por etiquetas en APTHunter"
    scored = {}
    for row in report.get("rows", []):
        score, color, prefix = style[row["status"]]
        comment = prefix + ", ".join(row["rules"]) if row["rules"] else prefix
        scored[row["technique"]] = {
            "score": score, "color": color, "comment": comment,
            "metadata": [{"name": "coverage", "value": row["status"]}],
        }
    summary = report.get("summary", {})
    if language == "en":
        description = (
            "Tag-based Sigma coverage from APTHunter: "
            f"{summary.get(COVERED, 0)} covered, "
            f"{summary.get(PARTIAL, 0)} partial, "
            f"{summary.get(GAP, 0)} gaps of {summary.get('total', 0)} "
            "target techniques. A tag is the rule author's claim; it "
            "does not prove the rule fires.")
    else:
        description = (
            "Cobertura Sigma por etiquetas desde APTHunter: "
            f"{summary.get(COVERED, 0)} cubiertas, "
            f"{summary.get(PARTIAL, 0)} parciales, "
            f"{summary.get(GAP, 0)} huecos de {summary.get('total', 0)} "
            "técnicas objetivo. Una etiqueta es lo que declara el autor "
            "de la regla; no prueba que la regla dispare.")
    return navigator_layer(
        index, name, scored, domain=domain, attack_version=attack_version,
        description=description,
        gradient=(["#ff6666", "#ffe766", "#8fd18b"], 0, 100),
        legend=legend, language=language,
        origin=origin or default_origin, exported_at=exported_at,
    )
