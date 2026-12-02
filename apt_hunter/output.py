<<<<<<< HEAD
=======
"""Shared output schemas and safe HTML export for APTHunter."""

from html import escape

CSV_FIELDS = (
    ("Nombre", "name"),
    ("ID ATT&CK", "id"),
    ("Alias", "aliases"),
    ("Países", "countries"),
    ("Sectores", "sectors"),
    ("Tácticas", "tactics"),
    ("Técnicas", "techniques"),
    ("Malware", "malware"),
    ("Herramientas", "tools"),
    ("Campañas", "campaigns"),
    ("MITRE", "url"),
    ("Descripción", "description"),
)


def csv_rows(groups):
    """Return CSV-compatible rows with identical columns in each interface."""
    rows = []
    for group in groups:
        row = {}
        for label, key in CSV_FIELDS:
            value = group.get(key, "")
            row[label] = ", ".join(value) if isinstance(value, (list, tuple, set)) else value
        rows.append(row)
    return rows


def html_report(groups, title="APTHunter results"):
    """Render a self-contained HTML report with escaped dataset content."""
    headers = [label for label, _ in CSV_FIELDS]
    rows = csv_rows(groups)
    header_html = "".join(f"<th>{escape(label)}</th>" for label in headers)
    body_html = "".join("<tr>" + "".join(
        "<td>" + escape(str(row.get(label, ""))) + "</td>" for label in headers
    ) + "</tr>" for row in rows)
    return (
        "<!doctype html><html lang='es'><meta charset='utf-8'>"
        f"<title>{escape(title)}</title><style>body{{font:14px system-ui;margin:2rem;color:#172033}}"
        "table{border-collapse:collapse;width:100%}th,td{text-align:left;vertical-align:top;"
        "border:1px solid #d9deea;padding:.5rem}th{background:#edf1f8;position:sticky;top:0}"
        "tr:nth-child(even){background:#f8f9fc}</style><h1>"
        f"{escape(title)}</h1><p>{len(rows)} grupo(s)</p><table><thead><tr>{header_html}</tr>"
        f"</thead><tbody>{body_html}</tbody></table></html>"
    )


>>>>>>> origin/main
def display_groups(groups):
    if not groups:
        print("No matching APT groups found.")
        return

<<<<<<< HEAD
    for g in groups:
        print(f"\n🎯 Name: {g['name']}")
        if g["aliases"]:
            print(f"🔁 Aliases: {', '.join(g['aliases'])}")
        print(f"🔗 MITRE Link: {g['url']}")
        print(f"📝 Description: {g['description'][:300]}...\n")
=======
    for group in groups:
        print(f"\n🎯 Name: {group.get('name', 'N/A')}")
        aliases = group.get("aliases", [])
        if aliases:
            print(f"🔁 Aliases: {', '.join(aliases)}")
        if group.get("url"):
            print(f"🔗 MITRE Link: {group['url']}")
        description = group.get("description", "")
        suffix = "…" if len(description) > 300 else ""
        print(f"📝 Description: {description[:300]}{suffix}\n")
>>>>>>> origin/main
