"""Local MITRE ATT&CK dataset status: version, age, counts and diff summary.

Pure/local helpers for the dataset screen. Nothing here touches the network:
checking for and downloading an update stays an explicit user action in the
app, and the diff compares the two locally retained snapshots. A small
sidecar (``<dataset>.meta.json``) records when the local copy was downloaded
and from where, because the bundle itself carries no download date; when the
sidecar is absent (copies saved before it existed) the file modification
time is reported instead and labelled as such.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from .core import attack_snapshot_diff, bundle_fingerprint

# Counts shown on the dataset screen, in display order.
COUNT_TYPES = {
    "intrusion-set": "groups",
    "attack-pattern": "techniques",
    "malware": "malware",
    "tool": "tools",
    "campaign": "campaigns",
    "x-mitre-tactic": "tactics",
    "course-of-action": "mitigations",
    "relationship": "relationships",
}

# A local copy older than this is flagged as stale on the status screen.
# MITRE publishes ATT&CK releases a few times a year; 90 days is a prompt
# to check, not a claim that the data is wrong.
STALE_AFTER_DAYS = 90


def spec_version(data: dict) -> str | None:
    """ATT&CK spec version declared by the bundle matrix, if present."""
    for obj in data.get("objects", []):
        if isinstance(obj, dict) and obj.get("type") == "x-mitre-matrix":
            version = obj.get("x_mitre_attack_spec_version")
            if version:
                return str(version)
    return None


def object_counts(data: dict) -> dict:
    """Active/total counts per displayed type, plus revoked/deprecated."""
    counts = {label: 0 for label in COUNT_TYPES.values()}
    total = active = revoked = deprecated = 0
    for obj in data.get("objects", []):
        if not isinstance(obj, dict):
            continue
        total += 1
        is_revoked = bool(obj.get("revoked"))
        is_deprecated = bool(obj.get("x_mitre_deprecated"))
        revoked += is_revoked
        deprecated += is_deprecated
        if is_revoked or is_deprecated:
            continue
        active += 1
        label = COUNT_TYPES.get(obj.get("type", ""))
        if label:
            counts[label] += 1
    return {"by_type": counts, "total_objects": total,
            "active_objects": active, "revoked": revoked,
            "deprecated": deprecated}


def meta_path(data_file: Path) -> Path:
    return data_file.with_name(data_file.stem + ".meta.json")


def record_download_metadata(data_file: Path, domain: str, source_url: str,
                             data: dict, downloaded_at: str | None = None) -> dict:
    """Write the download sidecar next to a freshly saved bundle."""
    meta = {
        "domain": domain,
        "source_url": source_url,
        "downloaded_at": downloaded_at or datetime.now(timezone.utc)
        .isoformat(timespec="seconds").replace("+00:00", "Z"),
        "spec_version": spec_version(data),
        "bundle_version": data.get("version"),
        "fingerprint": bundle_fingerprint(data),
    }
    path = meta_path(data_file)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".json.tmp")
    temporary.write_text(json.dumps(meta, ensure_ascii=False, indent=2),
                         encoding="utf-8")
    temporary.replace(path)
    return meta


def read_download_metadata(data_file: Path) -> dict | None:
    try:
        meta = json.loads(meta_path(data_file).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return meta if isinstance(meta, dict) else None


def _parse_iso(value) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def dataset_status(domain: str, data_file: Path, data: dict | None,
                   previous_data: dict | None = None,
                   previous_file: Path | None = None,
                   now: datetime | None = None) -> dict:
    """Status of one local dataset copy; no network, no writes.

    ``downloaded_at`` comes from the sidecar when it matches the current
    bundle fingerprint; otherwise the file mtime is used and
    ``date_source`` says ``"file_mtime"`` so the UI never presents a file
    timestamp as a known download date.
    """
    now = now or datetime.now(timezone.utc)
    status = {
        "domain": domain, "path": str(data_file),
        "present": data is not None and data_file.is_file(),
        "size_bytes": None, "spec_version": None, "bundle_version": None,
        "fingerprint": None, "downloaded_at": None, "date_source": None,
        "age_days": None, "stale": False, "counts": None,
        "previous": {"present": previous_data is not None,
                     "spec_version": spec_version(previous_data)
                     if previous_data else None,
                     "size_bytes": previous_file.stat().st_size
                     if previous_file and previous_file.is_file() else None},
        "diff_totals": None,
    }
    if data is None:
        return status
    if data_file.is_file():
        stat = data_file.stat()
        status["size_bytes"] = stat.st_size
        mtime = datetime.fromtimestamp(stat.st_mtime, timezone.utc)
    else:
        mtime = None
    status["spec_version"] = spec_version(data)
    status["bundle_version"] = data.get("version")
    status["fingerprint"] = bundle_fingerprint(data)
    status["counts"] = object_counts(data)
    meta = read_download_metadata(data_file)
    downloaded = None
    if meta and meta.get("fingerprint") == status["fingerprint"]:
        downloaded = _parse_iso(meta.get("downloaded_at"))
        if downloaded:
            status["date_source"] = "download_record"
            status["source_url"] = meta.get("source_url", "")
    if downloaded is None and mtime is not None:
        downloaded = mtime
        status["date_source"] = "file_mtime"
    if downloaded is not None:
        status["downloaded_at"] = downloaded.isoformat(
            timespec="seconds").replace("+00:00", "Z")
        status["age_days"] = max(0, (now - downloaded).days)
        status["stale"] = status["age_days"] > STALE_AFTER_DAYS
    if previous_data is not None:
        status["diff_totals"] = attack_snapshot_diff(
            previous_data, data)["totals"]
    return status


def update_summary(current: dict, remote: dict) -> dict:
    """What applying ``remote`` would change vs the local copy (preview).

    Used before the user confirms an update, so "update in one click"
    still shows the diff first. Pure comparison; no network or writes.
    """
    diff = attack_snapshot_diff(current, remote)
    return {
        "changed": bundle_fingerprint(current) != bundle_fingerprint(remote),
        "current_spec": spec_version(current),
        "remote_spec": spec_version(remote),
        "totals": diff["totals"],
        "by_type": {object_type: {kind: len(entries)
                                  for kind, entries in bucket.items()}
                    for object_type, bucket in diff["types"].items()},
    }
