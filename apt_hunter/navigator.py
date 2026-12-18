"""ATT&CK Navigator layer export and Sigma detection-coverage analysis.

Layers follow the ATT&CK Navigator layer format (layer version 4.5) so
they can be opened in the public Navigator or a local copy. Everything
here is local and offline: technique/tactic data comes from the ATT&CK
index already loaded by APTHunter, and Sigma rules are parsed from files
the analyst supplies (for example DetectionHunter's experimental Sigma
export). No rule is executed and no attribution is implied: a layer
shows documented technique use or tag-based rule coverage, nothing more.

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


def _layer_techniques(index: dict, scored: dict[str, dict]) -> list[dict]:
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
            entry = {
                "techniqueID": technique_id,
                "score": spec.get("score", 1),
                "comment": spec.get("comment", ""),
                "enabled": True,
                "metadata": spec.get("metadata", []),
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
                    legend: list[dict] | None = None) -> dict:
    """Build a Navigator layer dict (format 4.5) from scored techniques.

    ``scored`` maps technique IDs to ``score``/``color``/``comment``/
    ``metadata`` dicts. ``attack_version`` is the ATT&CK release the
    local dataset corresponds to when known; Navigator uses it to pick
    the matrix, and an omitted value lets it fall back to its default.
    """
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
        "description": description,
        "filters": {"platforms": []},
        "sorting": 0,
        "layout": {
            "layout": "side", "aggregateFunction": "average",
            "showID": False, "showName": True,
            "showAggregateScores": False, "countUnscored": False,
        },
        "hideDisabled": False,
        "techniques": _layer_techniques(index, scored),
        "gradient": {
            "colors": colors, "minValue": minimum, "maxValue": maximum},
        "legendItems": legend or [],
        "metadata": [],
        "links": [],
        "showTacticRowBackground": False,
        "tacticRowBackground": "#dddddd",
        "selectTechniquesAcrossTactics": True,
        "selectSubtechniquesWithParent": False,
        "selectVisibleTechniques": False,
    }


def group_layer(index: dict, group_id: str, *, domain: str = "Enterprise",
                attack_version: str | None = None) -> dict:
    """Layer with every technique documented for one group."""
    group = index.get("by_id", {}).get(group_id, {})
    name = group.get("name") or group_id
    attack_id = attack_external_id(group)
    scored = {
        technique_id: {
            "score": 1, "color": "#ff6666",
            "comment": f"Documented for {name}"
                       + (f" ({attack_id})" if attack_id else "")
                       + " in the local ATT&CK dataset.",
        }
        for technique_id in group_technique_ids(index, group_id)
    }
    return navigator_layer(
        index, f"APTHunter · {name}", scored, domain=domain,
        attack_version=attack_version,
        description="Techniques documented for this group in MITRE "
                    "ATT&CK. Documented use is context, not attribution "
                    "of any specific operation.",
        legend=[{"label": f"Used by {name}", "color": "#ff6666"}],
    )


def comparison_layer(index: dict, group_ids: Iterable[str], *,
                     domain: str = "Enterprise",
                     attack_version: str | None = None,
                     name: str = "APTHunter · comparación de grupos") -> dict:
    """Layer scoring each technique by how many compared groups use it."""
    by_id = index.get("by_id", {})
    names: dict[str, str] = {}
    users: dict[str, list[str]] = {}
    for group_id in group_ids:
        name = by_id.get(group_id, {}).get("name") or group_id
        names[group_id] = name
        for technique_id in group_technique_ids(index, group_id):
            users.setdefault(technique_id, []).append(name)
    total = max(len(names), 1)
    scored = {
        technique_id: {
            "score": len(group_names),
            "comment": f"Used by {len(group_names)}/{total} compared "
                       f"groups: {', '.join(sorted(group_names))}.",
            "metadata": [{"name": "groups", "value": ", ".join(
                sorted(group_names))}],
        }
        for technique_id, group_names in users.items()
    }
    return navigator_layer(
        index, name, scored, domain=domain,
        attack_version=attack_version,
        description="Score = number of compared groups documented as "
                    "using the technique ("
                    + ", ".join(sorted(names.values())) + ").",
        gradient=(["#ffffff", "#ffe766", "#ff6666"], 0, total),
        legend=[{"label": "Score: groups using the technique",
                 "color": "#ff6666"}],
    )


def techniques_layer(index: dict, technique_ids, *, name: str,
                     domain: str = "Enterprise",
                     attack_version: str | None = None,
                     comment: str = "") -> dict:
    """Layer from a bare technique list (e.g. a ReverseHunter bundle)."""
    scored = {
        technique_id: {"score": 1, "color": "#66b3ff", "comment": comment}
        for technique_id in parse_technique_ids(list(technique_ids or []))
    }
    return navigator_layer(
        index, name, scored, domain=domain,
        attack_version=attack_version,
        description="Technique leads exported by APTHunter. Leads are "
                    "investigative context, never automatic attribution.",
        legend=[{"label": "Technique lead", "color": "#66b3ff"}],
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
                   attack_version: str | None = None) -> dict:
    """Navigator layer colouring covered / partial / gap techniques."""
    style = {
        COVERED: (100, "#8fd18b", "Covered by Sigma rule tag(s): "),
        PARTIAL: (50, "#ffe766",
                  "Partial: only sub-technique tag(s) in Sigma rule(s): "),
        GAP: (0, "#ff6666", "Gap: no supplied Sigma rule is tagged "
                            "with this technique."),
    }
    scored = {}
    for row in report.get("rows", []):
        score, color, prefix = style[row["status"]]
        comment = prefix + ", ".join(row["rules"]) if row["rules"] else prefix
        scored[row["technique"]] = {
            "score": score, "color": color, "comment": comment,
            "metadata": [{"name": "coverage", "value": row["status"]}],
        }
    summary = report.get("summary", {})
    return navigator_layer(
        index, name, scored, domain=domain, attack_version=attack_version,
        description=(
            "Tag-based Sigma coverage from APTHunter: "
            f"{summary.get(COVERED, 0)} covered, "
            f"{summary.get(PARTIAL, 0)} partial, "
            f"{summary.get(GAP, 0)} gaps of {summary.get('total', 0)} "
            "target techniques. A tag is the rule author's claim; it "
            "does not prove the rule fires."),
        gradient=(["#ff6666", "#ffe766", "#8fd18b"], 0, 100),
        legend=[
            {"label": "Covered (exact/parent tag)", "color": "#8fd18b"},
            {"label": "Partial (sub-technique tag only)",
             "color": "#ffe766"},
            {"label": "Gap (no tagged rule)", "color": "#ff6666"},
        ],
    )
