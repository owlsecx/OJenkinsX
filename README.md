<h1 align="center">🦉 OJenkinsX</h1>

<p align="center"><b>Offline Jenkins Hardening Auditor</b><br/>
config.xml · credentials · users · jobs · script approvals · plugins (CVE KB) · JCasC · init.groovy.d</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OScan-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OJenkinsX/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Audit only Jenkins controllers you own or are explicitly permitted to assess. OJenkinsX is offline and read-only. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OJenkinsX is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OJenkinsX audits a Jenkins controller from its `JENKINS_HOME` on disk. It reads
the global `config.xml` and location config, credentials and secrets, users,
jobs and pipelines, script approvals, the plugin set (against a CVE / security-
advisory knowledge base), the Jenkins core (`jenkins.war`), Configuration-as-Code
(`jenkins.yaml`), `init.groovy.d` and general filesystem hygiene — reading inside
`jenkins.war` and `*.jpi` / `*.hpi` plugin archives. Each finding maps to a CWE
and a MITRE ATT&CK technique, is scored into an A–F grade, and can be exported as
TXT / Markdown / JSON / CSV / SARIF. Strictly offline and read-only.

---

## 💭 Why I built this

Jenkins is a remote-code-execution engine by design, and most compromises come
from its own configuration: anonymous admin, an exposed `/script` console, a
weak or missing CSRF crumb, credentials stored unencrypted, an `init.groovy.d`
backdoor, or a plugin with a known advisory. I wanted one offline pass over a
`JENKINS_HOME` (or a backup) that checks all of that, cross-references plugin
versions against advisories, and produces a gradeable, CI-friendly report.

---

## ✨ Features

- **Global config** — `config.xml`, security realm, authorization, CSRF, agent
  protocols, markup formatter, `/script` console
- **Location**, **credentials & secrets**, **users**
- **Jobs & pipelines** — unsafe steps, inline secrets
- **Script approvals** — pending / dangerous signatures
- **Plugins** — inventory vs a CVE / advisory **knowledge base**
- **Jenkins core** — version from `jenkins.war`
- **Configuration-as-Code** (`jenkins.yaml`) and **init.groovy.d**
- **Filesystem hygiene** — permissions, secrets on disk
- Reads inside `jenkins.war` and `*.jpi` / `*.hpi` archives
- **Framework mapping** — CWE + MITRE ATT&CK, severity, A–F grade
- **Exports** — TXT / Markdown / JSON / CSV / SARIF, `--fail-on` CI gate
- **Self-test** (`--demo`) — weak vs hardened `JENKINS_HOME` fixtures
- Interactive menu-driven TUI and a full non-interactive CLI

---

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: no Python needed
- From source: Python 3.8+ (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OJenkinsX` from the
[v1.0 release](https://github.com/owlsecx/OJenkinsX/releases/tag/v1.0):

```bash
chmod +x OJenkinsX
./OJenkinsX --help
```

**From source:**

```bash
git clone https://github.com/owlsecx/OJenkinsX.git
cd OJenkinsX
python3 -m ojenkinsx --help        # run in place
pip install .                  # or install the `OJenkinsX` command
```

---

## 🚀 Usage

```bash
OJenkinsX                                          # interactive menu
OJenkinsX --demo                                   # weak vs hardened fixtures
OJenkinsX --home /var/lib/jenkins --scan           # audit a JENKINS_HOME
OJenkinsX --home ./backup --modules plugins,jobs   # selected modules
OJenkinsX --home /var/lib/jenkins --format sarif -o out.sarif --fail-on high
OJenkinsX --explain CFG-001 | --list-rules | --version
```

`--help` lists every option.

---

## 🗂️ Project layout

A Python package (`ojenkinsx/`):

```
LICENSE
README.md
pyproject.toml
.gitignore
OJenkinsX.desktop
ojenkinsx/
ojenkinsx/__init__.py
ojenkinsx/__main__.py
ojenkinsx/audit_engine.py
ojenkinsx/banner.py
ojenkinsx/cli_non_interactive_mode.py
ojenkinsx/colour_design_system.py
ojenkinsx/config.py
ojenkinsx/demo_selftest.py
ojenkinsx/entry_point.py
ojenkinsx/exports.py
ojenkinsx/finding_model.py
ojenkinsx/generic_helpers.py
ojenkinsx/identity_constants.py
ojenkinsx/interactive_modules.py
ojenkinsx/knowledge_base.py
ojenkinsx/main_menu.py
ojenkinsx/manifest_readers.py
ojenkinsx/module_credentials.py
ojenkinsx/module_fs_hygiene.py
ojenkinsx/module_global_config.py
ojenkinsx/module_init_groovy.py
ojenkinsx/module_jcasc.py
ojenkinsx/module_jenkins_core.py
ojenkinsx/module_jobs.py
ojenkinsx/module_location.py
ojenkinsx/module_plugins.py
ojenkinsx/module_script_approvals.py
ojenkinsx/module_users.py
ojenkinsx/orchestration_scoring.py
ojenkinsx/rendering.py
ojenkinsx/rule_catalogue.py
ojenkinsx/rule_views.py
ojenkinsx/safe_xml.py
ojenkinsx/ui_primitives.py
```

---

## 🔍 Transparency

OJenkinsX is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** It uses only the Python standard library.
Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback

Found a bug or have an idea? Open an
[issue](https://github.com/owlsecx/OJenkinsX/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

OJenkinsX is part of the **OwlSec Toolkit**: 275+ original security and privacy tools,
shipped in [Owl OS](https://github.com/owlsecx/owl-os).

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0](LICENSE).
