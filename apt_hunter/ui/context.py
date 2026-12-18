"""Data app.py hands to every APTHunter view."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass
class ViewContext:
    active_view: str
    selected_domain: str
    data_file: Path
    previous_data_file: Path
    attack_data: dict
    previous_attack_data: dict | None
    indexes: dict
    groups: list
    choices: dict
    countries: list
    sectors: list
    ui_language: str = 'es'
