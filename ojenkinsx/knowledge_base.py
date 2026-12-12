from __future__ import annotations

import re
from typing import Dict, List, Tuple

# ═══════════════════════════════════════════════════════════════
# KNOWLEDGE BASE — CORE CVEs, PLUGIN ADVISORIES, SIGNATURES
# ═══════════════════════════════════════════════════════════════


# (cve, severity, title, fixed weekly, fixed LTS)
CORE_CVES: List[Tuple[str, str, str, str, str]] = [
    ("CVE-2024-23897", "critical",
     "CLI args4j '@file' expansion → arbitrary file read (RCE via secrets)", "2.442", "2.426.3"),
    ("CVE-2024-43044", "critical",
     "Agent ClassLoaderProxy → arbitrary file read on the controller", "2.471", "2.452.4"),
    ("CVE-2018-1000861", "critical",
     "Stapler dynamic routing → unauthenticated RCE (with sandbox bypass chain)", "2.154", "2.138.4"),
    ("CVE-2017-1000353", "critical",
     "Remoting CLI Java deserialization → unauthenticated RCE", "2.57", "2.46.2"),
    ("CVE-2023-27898", "high",
     "Plugin manager stored XSS via update-site metadata", "2.394", "2.375.4"),
    ("CVE-2024-23898", "high",
     "CLI WebSocket cross-site hijacking (missing Origin check)", "2.442", "2.426.3"),
    ("CVE-2024-47803", "medium",
     "Multi-line secret values exposed in error messages", "2.479", "2.462.3"),
    ("CVE-2022-2048", "medium",
     "Bundled Jetty HTTP/2 denial of service", "2.356", "2.346.2"),
]

# (plugin short-name, fixed version, cve, severity, title)
PLUGIN_VULNS: List[Tuple[str, str, str, str, str]] = [
    ("script-security", "1.50", "CVE-2019-1003000", "critical",
     "Sandbox bypass via crafted constructor/annotation → RCE"),
    ("workflow-cps", "2.62", "CVE-2019-1003001", "critical",
     "Pipeline: Groovy sandbox bypass at script parse time → RCE"),
    ("pipeline-model-definition", "1.3.4.1", "CVE-2019-1003002", "critical",
     "Declarative pipeline sandbox bypass at parse time → RCE"),
    ("matrix-project", "1.14", "CVE-2019-1003031", "high",
     "Combination filter sandbox bypass"),
    ("email-ext", "2.65", "CVE-2019-1003032", "high",
     "Email Extension Groovy script sandbox bypass"),
    ("groovy", "2.2", "CVE-2019-1003033", "high",
     "Groovy plugin system script sandbox bypass"),
    ("job-dsl", "1.72", "CVE-2019-1003034", "high",
     "Job DSL script sandbox bypass"),
    ("git-client", "2.8.5", "CVE-2019-10392", "high",
     "OS command injection via crafted repository URL"),
    ("git", "4.11.4", "CVE-2022-36882", "medium",
     "CSRF in the notifyCommit endpoint triggers builds"),
    ("docker-commons", "1.17", "CVE-2020-2160", "medium",
     "CSRF / OS command injection via image fingerprinting"),
    ("ldap", "1.24", "CVE-2020-2299", "medium",
     "LDAP plugin authentication information disclosure"),
    ("configuration-as-code", "1.25", "CVE-2019-10345", "medium",
     "Secrets shown in plaintext on the JCasC configuration page"),
    ("credentials", "2.1.17", "CVE-2018-1000601", "medium",
     "Credentials exposed through XStream serialization"),
    ("subversion", "2.12.2", "CVE-2019-10300", "medium",
     "CSRF allows attacker-specified URLs / credential capture"),
]

RISKY_PLUGINS: Dict[str, str] = {
    "scriptler":        "stores and runs arbitrary Groovy scripts on the controller",
    "groovy":           "system Groovy build step runs in the controller JVM",
    "uno-choice":       "Active Choices parameters evaluate Groovy at render time",
    "job-dsl":          "Job DSL seeds can create arbitrary jobs and run Groovy",
    "groovy-postbuild": "post-build Groovy with access to the build object",
    "build-token-root": "allows anonymous token-based build triggers",
}

# Approved signature fragment → (rule, reason)
DANGEROUS_SIGNATURES: List[Tuple[str, str, str]] = [
    (r"java\.lang\.Runtime\s+(exec|getRuntime)", "JKX-SCR-001", "spawns OS processes"),
    (r"DefaultGroovyMethods\s+execute", "JKX-SCR-001", "String/List.execute() runs OS commands"),
    (r"java\.lang\.ProcessBuilder", "JKX-SCR-001", "spawns OS processes"),
    (r"jenkins\.model\.Jenkins\s+getInstance", "JKX-SCR-001", "full access to the Jenkins object model"),
    (r"jenkins\.model\.Jenkins\s+get\b", "JKX-SCR-001", "full access to the Jenkins object model"),
    (r"hudson\.model\.Hudson\s+getInstance", "JKX-SCR-001", "full access to the Jenkins object model"),
    (r"java\.io\.File\b", "JKX-SCR-001", "arbitrary file access on the controller"),
    (r"java\.nio\.file\.", "JKX-SCR-001", "arbitrary file access on the controller"),
    (r"groovy\.lang\.GroovyShell", "JKX-SCR-001", "evaluates arbitrary unsandboxed Groovy"),
    (r"groovy\.lang\.GroovyClassLoader", "JKX-SCR-001", "loads arbitrary classes"),
    (r"DefaultGroovyMethods\s+(getText|newInputStream|withReader)\s+java\.net", "JKX-SCR-001",
     "server-side requests / file reads"),
    (r"hudson\.util\.Secret\s+(decrypt|getPlainText|toString)", "JKX-SCR-001",
     "decrypts stored credentials"),
    (r"com\.cloudbees\.plugins\.credentials\.CredentialsProvider\s+lookupCredentials",
     "JKX-SCR-001", "enumerates every credential"),
    (r"java\.lang\.System\s+(getenv|getProperty|setProperty|exit)", "JKX-SCR-002",
     "reads/changes JVM environment"),
    (r"java\.lang\.Class\s+(forName|newInstance|getDeclared)", "JKX-SCR-002", "reflection"),
    (r"java\.lang\.reflect\.", "JKX-SCR-002", "reflection"),
    (r"java\.net\.URL\s+(openConnection|openStream|getText)", "JKX-SCR-002",
     "outbound network access from the controller"),
    (r"groovy\.json\.JsonSlurper\s+parseText", "JKX-SCR-002", "unrestricted object graphs"),
    (r"method groovy\.lang\.GroovyObject\s+invokeMethod", "JKX-SCR-002",
     "dynamic dispatch defeats the sandbox whitelist"),
]

# Secret patterns for free-text (job scripts, init scripts)
SECRET_PATTERNS: List[Tuple[str, str]] = [
    ("AWS access key",       r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("GitHub token",         r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    ("GitLab token",         r"\bglpat-[A-Za-z0-9_\-]{20,}\b"),
    ("Slack token",          r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    ("Google API key",       r"\bAIza[0-9A-Za-z_\-]{35}\b"),
    ("Private key block",    r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
    ("Bearer token",         r"(?i)authorization:\s*bearer\s+[A-Za-z0-9._\-]{16,}"),
    ("Basic auth in URL",    r"\b[a-z][a-z0-9+.-]*://[^\s:/@'\"]+:[^\s@/'\"$]{3,}@[^\s'\"]+"),
    ("Password assignment",  r"(?i)(?:pass(?:word|wd)?|secret|api[_-]?key|token)\s*[=:]\s*"
                             r"['\"]?(?!\$|\{|\*)[^\s'\";&|]{6,}"),
    ("CLI password flag",    r"(?i)(?:-p|--password[= ])\s*['\"]?(?!\$)[^\s'\"-][^\s'\"]{5,}"),
]

_SECRET_RES = [(n, re.compile(p)) for n, p in SECRET_PATTERNS]

_SECRET_XML_TAGS = {"password", "secret", "privatekey", "passphrase", "token", "apitoken",
                    "secretbytes", "accesskey", "secretkey", "secretaccesskey", "clientsecret"}

_ENCRYPTED_RE = re.compile(r"^\{[A-Za-z0-9+/=]{16,}\}$")
