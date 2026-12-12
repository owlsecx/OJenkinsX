from __future__ import annotations

from pathlib import Path
from typing import Any, Dict

from .audit_engine import Audit
from .generic_helpers import version_lt
from .knowledge_base import PLUGIN_VULNS, RISKY_PLUGINS
from .manifest_readers import manifest_from_dir, manifest_from_zip

# ═══════════════════════════════════════════════════════════════
# MODULE — PLUGINS
# ═══════════════════════════════════════════════════════════════


def discover_plugins(pdir: Path) -> Dict[str, Dict[str, Any]]:
    plugins: Dict[str, Dict[str, Any]] = {}
    for f in sorted(pdir.iterdir()):
        if f.is_file() and f.suffix in (".jpi", ".hpi"):
            name = f.stem
            plugins.setdefault(name, {"name": name, "file": f.name, "version": "",
                                      "disabled": False, "long": ""})
            exploded = pdir / name
            mf = manifest_from_dir(exploded) if exploded.is_dir() else {}
            if not mf:
                mf = manifest_from_zip(f)
            plugins[name]["version"] = mf.get("Plugin-Version", mf.get("Implementation-Version", ""))
            plugins[name]["long"] = mf.get("Long-Name", "")
            sn = mf.get("Short-Name", "")
            if sn and sn != name:
                plugins[name]["short"] = sn
            if (pdir / (f.name + ".disabled")).exists():
                plugins[name]["disabled"] = True
        elif f.is_dir() and not (pdir / (f.name + ".jpi")).exists() and \
                not (pdir / (f.name + ".hpi")).exists():
            mf = manifest_from_dir(f)
            if mf.get("Short-Name") or mf.get("Plugin-Version"):
                plugins[f.name] = {"name": f.name, "file": f.name + "/", "disabled": False,
                                   "version": mf.get("Plugin-Version", ""),
                                   "long": mf.get("Long-Name", "")}
    return plugins

def check_plugins(a: Audit, plugins: Dict[str, Dict[str, Any]], loc_prefix: str) -> None:
    for name, p in sorted(plugins.items()):
        loc = f"{loc_prefix}{p['file']}"
        short = p.get("short", name)
        if not p["version"]:
            a.add("JKX-PLG-005", loc, short)
        else:
            for pn, fixed, cve, sev, title in PLUGIN_VULNS:
                if pn == short and version_lt(p["version"], fixed):
                    a.add("JKX-PLG-001", loc, f"{short} {p['version']} < {fixed}: {title}",
                          severity=sev, cve=cve)
        if p["disabled"]:
            a.add("JKX-PLG-002", loc, f"{short} {p['version']}")
        if short in RISKY_PLUGINS and not p["disabled"]:
            a.add("JKX-PLG-003", loc, f"{short}: {RISKY_PLUGINS[short]}")

def scan_plugins(a: Audit) -> None:
    pdir = a.path("plugins")
    if pdir is None or not pdir.is_dir():
        a.inventory["plugins"] = []
        return
    plugins = discover_plugins(pdir)
    a.files_scanned += len(plugins)
    check_plugins(a, plugins, "plugins/")
    a.inventory["plugins"] = [{"name": p.get("short", n), "version": p["version"],
                               "disabled": p["disabled"]} for n, p in sorted(plugins.items())]
    if plugins:
        a.add("JKX-PLG-004", "plugins/", f"{len(plugins)} plugin(s), "
              f"{sum(1 for p in plugins.values() if p['disabled'])} disabled")
