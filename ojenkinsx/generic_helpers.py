from __future__ import annotations

import re
import stat
from pathlib import Path
from typing import List, Optional, Tuple

from .config import CONFIG
from .knowledge_base import _SECRET_RES

# ═══════════════════════════════════════════════════════════════
# GENERIC HELPERS — MASKING, VERSIONS, PERMISSIONS
# ═══════════════════════════════════════════════════════════════


def mask(value: str, keep: int = 3) -> str:
    """Mask a secret: show only a short prefix and the length. Never reversible."""
    v = str(value or "").strip()
    if not v:
        return "(empty)"
    if len(v) <= keep + 2:
        return "*" * len(v)
    return v[:keep] + "*" * 6 + f" (len={len(v)})"

def mask_in_text(text: str) -> str:
    """Replace every secret-pattern match inside free text by its masked form."""
    out = text
    for _name, rx in _SECRET_RES:
        out = rx.sub(lambda m: mask(m.group(0), 4), out)
    return out

def find_secrets(text: str) -> List[Tuple[str, str, int]]:
    """Return (pattern name, masked evidence, line number) for secrets in text."""
    hits: List[Tuple[str, str, int]] = []
    seen = set()
    for lineno, line in enumerate(text.splitlines(), 1):
        for name, rx in _SECRET_RES:
            for m in rx.finditer(line):
                raw = m.group(0)
                if re.search(r"\$\{?[A-Za-z_]", raw) or "credentials(" in line:
                    continue
                if name == "Password assignment" and re.search(
                        r"(?i)(password|token)\s*[=:]\s*['\"]?(true|false|null|none|changeme\b)", raw):
                    continue
                key = (name, raw)
                if key in seen:
                    continue
                seen.add(key)
                hits.append((name, mask(raw, 4), lineno))
    return hits

def parse_version(v: str) -> Tuple[int, ...]:
    """'2.426.3' → (2,426,3); '1189.vb_a_b' → (1189,); garbage → ()."""
    parts: List[int] = []
    for seg in str(v or "").strip().split("."):
        m = re.match(r"^(\d+)", seg)
        if not m:
            break
        parts.append(int(m.group(1)))
        if m.group(1) != seg:
            break
    return tuple(parts)

def version_lt(a: str, b: str) -> bool:
    pa, pb = parse_version(a), parse_version(b)
    if not pa or not pb:
        return False
    n = max(len(pa), len(pb))
    return pa + (0,) * (n - len(pa)) < pb + (0,) * (n - len(pb))

def is_lts(v: str) -> bool:
    return len(parse_version(v)) >= 3

def core_vulnerable(version: str, fixed_weekly: str, fixed_lts: str) -> bool:
    pv = parse_version(version)
    if len(pv) < 2:
        return False
    if is_lts(version):
        fl = parse_version(fixed_lts)
        # an LTS line newer than the fix line already contains the fix
        if pv[:2] > fl[:2]:
            return False
        return version_lt(version, fixed_lts)
    return version_lt(version, fixed_weekly)

def mode_of(p: Path) -> Optional[int]:
    try:
        return stat.S_IMODE(p.stat().st_mode)
    except OSError:
        return None

def perm_str(mode: Optional[int]) -> str:
    return "?" if mode is None else oct(mode)[2:].rjust(4, "0")

def group_other_readable(p: Path) -> bool:
    m = mode_of(p)
    return m is not None and bool(m & (stat.S_IRGRP | stat.S_IROTH))

def group_other_writable(p: Path) -> bool:
    m = mode_of(p)
    return m is not None and bool(m & (stat.S_IWGRP | stat.S_IWOTH))

def rel(home: Optional[Path], p: Path) -> str:
    if home is None:
        return str(p)
    try:
        return str(p.relative_to(home))
    except ValueError:
        return str(p)

def read_text_capped(p: Path) -> Optional[str]:
    try:
        if p.stat().st_size > int(CONFIG.get("max_file_mb", 8)) * 1024 * 1024:
            return None
        return p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
