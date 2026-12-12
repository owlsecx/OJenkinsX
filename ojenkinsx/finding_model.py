from __future__ import annotations

from typing import Dict, List, Tuple

from .colour_design_system import C, color

# ═══════════════════════════════════════════════════════════════
# FINDING MODEL
# ═══════════════════════════════════════════════════════════════


SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info", "pass"]
_SEV_RANK: Dict[str, int] = {s: i for i, s in enumerate(reversed(SEVERITIES))}

_SEV_PENALTY: Dict[str, int] = {
    "critical": 30, "high": 14, "medium": 6, "low": 2, "info": 0, "pass": 0,
}

_SEV_COLOR: Dict[str, str] = {
    "critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE,
    "low": C.YELLOW, "info": C.BLUE, "pass": C.GREEN,
}

_SEV_ICON: Dict[str, str] = {
    "critical": "[✘✘]", "high": "[✘]", "medium": "[!]",
    "low": "[~]", "info": "[i]", "pass": "[✔]",
}

_SARIF_LEVEL: Dict[str, str] = {
    "critical": "error", "high": "error", "medium": "warning",
    "low": "note", "info": "note", "pass": "none",
}

# Category key → (display name, max penalty contributed to the score)
CATEGORIES: Dict[str, Tuple[str, int]] = {
    "core":     ("Global Security Config",  40),
    "location": ("Location / URL",          8),
    "secrets":  ("Credentials & Secrets",   35),
    "users":    ("Users & API Tokens",      15),
    "jobs":     ("Jobs & Pipelines",        30),
    "scripts":  ("Script Approvals",        20),
    "plugins":  ("Plugins",                 25),
    "war":      ("Jenkins Core",            30),
    "casc":     ("Configuration as Code",   25),
    "init":     ("init.groovy.d",           20),
    "fs":       ("Filesystem",              10),
    "parser":   ("Parser / Inventory",       0),
}

def sev_label(sev: str) -> str:
    return color(f"{_SEV_ICON.get(sev, '[?]')} {sev.upper():<8}", _SEV_COLOR.get(sev, C.WHITE))

def sev_at_least(sev: str, floor: str) -> bool:
    return _SEV_RANK.get(sev, 0) >= _SEV_RANK.get(floor, 0)
