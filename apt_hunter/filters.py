<<<<<<< HEAD
def _as_values(value):
    """Normalize a scalar or collection field to comparable strings."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple, set)):
        return [item for item in value if isinstance(item, str)]
    return []


def filter_by_country(groups, country):
    country = country.strip().casefold()
    if not country:
        return []
    return [
        group
        for group in groups
        if isinstance(group, dict)
        and any(value.casefold() == country for value in _as_values(group.get("countries")))
    ]


def filter_by_sector(groups, sector):
    sector = sector.strip().casefold()
    if not sector:
        return []
    return [
        group
        for group in groups
        if isinstance(group, dict)
        and any(value.casefold() == sector for value in _as_values(group.get("sectors")))
    ]


def find_group_by_alias(groups, alias):
    alias = alias.strip().casefold()
    if not alias:
        return []
    matched_groups = []
    for group in groups:
        if not isinstance(group, dict):
            continue
        aliases = _as_values(group.get("aliases"))
        if any(alias in value.casefold() for value in aliases):
            matched_groups.append(group)
    return matched_groups
=======
def _as_values(value):
    """Normalize a scalar or collection field to comparable strings."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple, set)):
        return [item for item in value if isinstance(item, str)]
    return []


def filter_by_country(groups, country):
    country = country.strip().casefold()
    if not country:
        return []
    return [
        group
        for group in groups
        if isinstance(group, dict)
        and any(value.casefold() == country for value in _as_values(group.get("countries")))
    ]


def filter_by_sector(groups, sector):
    sector = sector.strip().casefold()
    if not sector:
        return []
    return [
        group
        for group in groups
        if isinstance(group, dict)
        and any(value.casefold() == sector for value in _as_values(group.get("sectors")))
    ]


def find_group_by_alias(groups, alias):
    alias = alias.strip().casefold()
    if not alias:
        return []
    matched_groups = []
    for group in groups:
        if not isinstance(group, dict):
            continue
        searchable = [group.get("name", ""), *_as_values(group.get("aliases"))]
        if any(alias in value.casefold() for value in searchable if isinstance(value, str)):
            matched_groups.append(group)
    return matched_groups


def filter_groups(groups, countries=None, sectors=None, techniques=None, group_id=""):
    """Apply combined filters using the normalized ATT&CK group model."""
    country_terms = {str(value).strip().casefold() for value in (countries or []) if str(value).strip()}
    sector_terms = {str(value).strip().casefold() for value in (sectors or []) if str(value).strip()}
    technique_terms = {str(value).strip().casefold() for value in (techniques or []) if str(value).strip()}
    id_term = str(group_id or "").strip().casefold()
    filtered = []
    for group in groups:
        if not isinstance(group, dict):
            continue
        values = lambda key: {item.casefold() for item in _as_values(group.get(key))}
        if country_terms and not country_terms.intersection(values("countries")):
            continue
        if sector_terms and not sector_terms.intersection(values("sectors")):
            continue
        if technique_terms and not technique_terms.intersection(values("techniques")):
            continue
        if id_term and id_term not in str(group.get("id", "")).casefold():
            continue
        filtered.append(group)
    return filtered
>>>>>>> origin/main
