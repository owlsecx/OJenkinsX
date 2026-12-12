from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from typing import Iterable, Optional

# ═══════════════════════════════════════════════════════════════
# SAFE XML LOADER
# ═══════════════════════════════════════════════════════════════


class UnsafeXML(Exception):
    """Raised when a document declares a DTD or entities."""

_DTD_RE = re.compile(r"<!\s*(DOCTYPE|ENTITY|ELEMENT|ATTLIST|NOTATION)", re.I)
_XML_DECL_RE = re.compile(r"^\s*<\?xml[^>]*\?>", re.I)

def safe_parse_xml(text: str) -> ET.Element:
    """Parse XML refusing DTD/entities. Tolerates Jenkins' XML 1.1 declaration."""
    if _DTD_RE.search(text):
        raise UnsafeXML("DTD / entity declaration present")
    body = _XML_DECL_RE.sub("", text, count=1)
    # XML 1.1 permits char refs to control chars that expat (1.0) rejects
    body = re.sub(r"&#x?0*([0-8bBcCeEfF]|1[0-9a-fA-F]);", "", body)
    parser = ET.XMLParser()
    try:
        parser.entity = {}  # type: ignore[attr-defined]
    except AttributeError:
        pass
    parser.feed(body)
    return parser.close()

def local(tag: str) -> str:
    return tag.split("}", 1)[-1] if "}" in tag else tag

def txt(el: Optional[ET.Element], path: str, default: str = "") -> str:
    if el is None:
        return default
    found = el.find(path)
    if found is None or found.text is None:
        return default
    return found.text.strip()

def iter_tag(el: ET.Element, name: str) -> Iterable[ET.Element]:
    lname = name.lower()
    for e in el.iter():
        if local(e.tag).lower() == lname:
            yield e

def first_tag(el: ET.Element, name: str) -> Optional[ET.Element]:
    for e in iter_tag(el, name):
        return e
    return None
