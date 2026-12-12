from __future__ import annotations

import sys
import time

from .identity_constants import __website__
from .banner import banner
from .colour_design_system import C, clear, color, no_color, pause, terminal_width
from .interactive_modules import _audit_interactive, module_about, module_demo, module_explain, module_full, module_last, module_rules, module_settings, module_single_file
from .ui_primitives import err, warn

# ═══════════════════════════════════════════════════════════════
# MENU
# ═══════════════════════════════════════════════════════════════


_MENU_ITEMS = [
    ("1",  C.GREEN,   "Full Audit",          "every module against a JENKINS_HOME"),
    ("2",  C.CYAN,    "Global Security",     "config.xml, location, CLI, API tokens"),
    ("3",  C.CYAN,    "Credentials/Secrets", "credentials.xml, secrets/, master.key"),
    ("4",  C.CYAN,    "Users & Tokens",      "admins, legacy API tokens, hashes"),
    ("5",  C.CYAN,    "Jobs & Pipelines",    "curl|bash, secrets, injection, sandbox"),
    ("6",  C.CYAN,    "Script Approvals",    "dangerous approved Groovy signatures"),
    ("7",  C.CYAN,    "Plugins & Core",      "vulnerable plugins, core CVEs, EOL"),
    ("8",  C.CYAN,    "JCasC & Init",        "jenkins.yaml and init.groovy.d"),
    ("9",  C.MAGENTA, "Single File",         "audit one config / yaml / war / jpi"),
    ("10", C.MAGENTA, "Last Report",         "re-filter & export the last audit"),
    ("11", C.BLUE,    "Rule Catalogue",      "list all rules"),
    ("12", C.BLUE,    "Explain Rule",        "details, CWE/CVE/ATT&CK, fix"),
    ("13", C.BLUE,    "Self-Test Demo",      "weak vs hardened verification"),
    ("S",  C.YELLOW,  "Settings",            "default home, thresholds, save dir"),
    ("A",  C.YELLOW,  "About",               "version & scoring model"),
    ("X",  C.RED,     "Exit",                ""),
]

_DISPATCH = {
    "1":  module_full,
    "2":  lambda: _audit_interactive(["core", "location", "fs"], "Global Security Configuration",
                                     ["core", "location", "fs", "parser"]),
    "3":  lambda: _audit_interactive(["secrets"], "Credentials & Secrets", ["secrets", "parser"]),
    "4":  lambda: _audit_interactive(["users"], "Users & API Tokens", ["users", "parser"]),
    "5":  lambda: _audit_interactive(["jobs"], "Jobs & Pipelines", ["jobs", "parser"]),
    "6":  lambda: _audit_interactive(["scripts"], "Script Approvals", ["scripts", "parser"]),
    "7":  lambda: _audit_interactive(["plugins", "war"], "Plugins & Jenkins Core",
                                     ["plugins", "war", "parser"]),
    "8":  lambda: _audit_interactive(["casc", "init"], "JCasC & init.groovy.d",
                                     ["casc", "init", "parser"]),
    "9":  module_single_file,
    "10": module_last,
    "11": module_rules,
    "12": module_explain,
    "13": module_demo,
    "S":  module_settings,
    "A":  module_about,
}

def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if no_color() else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            pause()
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
