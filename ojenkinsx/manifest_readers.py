from __future__ import annotations

import zipfile
from pathlib import Path
from typing import Dict

from .generic_helpers import read_text_capped

# ═══════════════════════════════════════════════════════════════
# MANIFEST READERS (jenkins.war, *.jpi / *.hpi, exploded plugins)
# ═══════════════════════════════════════════════════════════════


def parse_manifest(text: str) -> Dict[str, str]:
    """Parse a JAR MANIFEST.MF honouring 72-byte continuation lines."""
    out: Dict[str, str] = {}
    key = ""
    for raw in text.replace("\r\n", "\n").split("\n"):
        if raw.startswith(" ") and key:
            out[key] += raw[1:]
            continue
        if ":" in raw:
            k, v = raw.split(":", 1)
            key = k.strip()
            out[key] = v.strip()
    return out

def manifest_from_zip(path: Path) -> Dict[str, str]:
    try:
        if path.stat().st_size > 512 * 1024 * 1024:
            return {}
        with zipfile.ZipFile(path) as z:
            for name in ("META-INF/MANIFEST.MF", "meta-inf/manifest.mf"):
                try:
                    info_ = z.getinfo(name)
                except KeyError:
                    continue
                if info_.file_size > 1024 * 1024:
                    return {}
                return parse_manifest(z.read(name).decode("utf-8", "replace"))
    except (OSError, zipfile.BadZipFile, RuntimeError, ValueError):
        return {}
    return {}

def manifest_from_dir(path: Path) -> Dict[str, str]:
    mf = path / "META-INF" / "MANIFEST.MF"
    t = read_text_capped(mf) if mf.is_file() else None
    return parse_manifest(t) if t else {}
