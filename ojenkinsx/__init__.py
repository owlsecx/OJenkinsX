# OJenkinsX — Offline Jenkins Hardening Auditor
# Audits a JENKINS_HOME off disk — global config.xml, location config,
# credentials & secrets, users, jobs & pipelines, script approvals,
# plugins (with CVE / advisory knowledge base), Jenkins core
# (jenkins.war), Configuration-as-Code (jenkins.yaml), init.groovy.d
# and filesystem hygiene — reading jenkins.war and *.jpi/*.hpi plugin
# archives. Maps findings to CWE / MITRE ATT&CK, scores an A–F grade,
# and exports TXT / Markdown / JSON / CSV / SARIF. Standard library only.

__version__ = "1.0.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
