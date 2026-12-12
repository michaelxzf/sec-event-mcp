"""Deterministic synthetic investigation packs for the SIEM console.

Every value in this module is generated with integer arithmetic and fixed tables.
There is no I/O at import time, no ``hash()`` of strings (Python's salted hash is
unstable across processes), no current clock and no external dependency.

All events, hosts, users, indicators, file names and malware metadata are
fictional. No real sample, binary or detonation result is referenced or read.
Documentation IP ranges only (RFC 5737: 203.0.113.0/24, 198.51.100.0/24,
192.0.2.0/24) plus private 10.x ranges are used.
"""
from __future__ import annotations

# Mirrors siem.core.TACTICS; kept local to avoid a circular import.
ATTACK_TACTICS = (
    "Reconnaissance", "Resource Development", "Initial Access", "Execution",
    "Persistence", "Privilege Escalation", "Defense Evasion", "Credential Access",
    "Discovery", "Lateral Movement", "Collection", "Command and Control",
    "Exfiltration", "Impact",
)

CKC_PHASES = (
    "Reconnaissance", "Weaponization", "Delivery", "Exploitation",
    "Installation", "Command and Control", "Actions on Objectives",
)

TACTIC_PHASE = {
    "Reconnaissance": "Reconnaissance",
    "Resource Development": "Weaponization",
    "Initial Access": "Delivery",
    "Execution": "Exploitation",
    "Persistence": "Installation",
    "Privilege Escalation": "Exploitation",
    "Defense Evasion": "Installation",
    "Credential Access": "Exploitation",
    "Discovery": "Exploitation",
    "Lateral Movement": "Installation",
    "Collection": "Actions on Objectives",
    "Command and Control": "Command and Control",
    "Exfiltration": "Actions on Objectives",
    "Impact": "Actions on Objectives",
}

BASE_TS = 1_797_000_000_000  # fixed epoch-ms base, never the current clock
STEP_MS = 60_000
ATTESTATION = "Synthetic metadata only; no sample was executed on this host"

EXT_A = ("203.0.113.11", "203.0.113.27", "203.0.113.64", "203.0.113.141")
EXT_B = ("198.51.100.9", "198.51.100.33", "198.51.100.77", "198.51.100.203")
EXT_C = ("192.0.2.4", "192.0.2.19", "192.0.2.88", "192.0.2.176")
INT_A = ("10.20.4.8", "10.20.4.21", "10.30.7.14", "10.40.2.35")
INT_B = ("10.51.6.9", "10.51.6.42", "10.60.3.18", "10.60.3.77")
INT_C = ("10.72.1.6", "10.72.1.29", "10.80.5.12", "10.80.5.61")

# Each pack has its own zones, assets, users, services, message templates,
# tactic/technique distribution, kill-chain emphasis and synthetic malware
# family. Flow entries are (tactic, techniques, stage, relative weight).
SPECS = [
    {
        "id": "ransomware-outbreak", "name": "Ransomware Outbreak",
        "case_type": "Endpoint / Impact", "theme": "ember", "accent": "#ff6b5a", "accent2": "#ffb08f",
        "severity": "critical", "event_count": 60,
        "summary": "A malicious document reaches a finance workstation and a synthetic locker spreads to shared file shares.",
        "entry_point": "Phishing attachment opened on the finance workstation",
        "root_cause": "Unrestricted macro execution and writable shared volume snapshots",
        "zones": [("internet", "Internet", "external"), ("dmz", "DMZ", "perimeter"),
                  ("identity", "Identity", "identity"), ("endpoint", "Endpoint", "endpoint"),
                  ("data", "Data", "data")],
        "assets": [
            ("rsw-edge", "edge-gw-01", "internet", "gateway"),
            ("rsw-mail", "mail-relay-01", "dmz", "mail"),
            ("rsw-idp", "idp-01", "identity", "identity"),
            ("rsw-fin", "fin-ws-04", "endpoint", "workstation"),
            ("rsw-hr", "hr-ws-09", "endpoint", "workstation"),
            ("rsw-app", "app-srv-02", "endpoint", "server"),
            ("rsw-share", "share-01", "data", "file-share"),
            ("rsw-vault", "vault-01", "data", "backup"),
            ("rsw-db", "db-01", "data", "database"),
            ("rsw-mgmt", "mgmt-01", "identity", "management"),
        ],
        "path": ["rsw-edge", "rsw-mail", "rsw-fin", "rsw-idp", "rsw-app", "rsw-hr", "rsw-share", "rsw-vault"],
        "infected": ["rsw-fin", "rsw-app", "rsw-share", "rsw-vault"],
        "users": ("svc-finance", "svc-backup", "acct-batch", "ops-night", "svc-mail"),
        "services": ("endpoint", "auth", "egress", "mail", "endpoint", "web"),
        "actions": ("attachment-open", "process-start", "share-enum", "volume-write", "snapshot-delete", "service-stop"),
        "templates": (
            "{action} observed on {asset} for {user} from {src_ip} ({technique}, {tactic})",
            "Locker staging: {action} against {asset} with {bytes} bytes of synthetic telemetry ({stage})",
            "{user} triggered {action} on {asset}; {malware} metadata recorded at {stage}",
            "Burst {action} from {src_ip} to {dst_ip} via {asset} mapped to {technique}",
        ),
        "flow": [
            ("Reconnaissance", ("T1595", "T1592"), "Scanning exposed mail gateway", 3),
            ("Resource Development", ("T1587", "T1588"), "Preparing the decoy document", 3),
            ("Initial Access", ("T1566", "T1078"), "Attachment opened in finance", 5),
            ("Execution", ("T1059", "T1204"), "Macro chain spawned on workstation", 8),
            ("Defense Evasion", ("T1562", "T1070"), "Recovery controls disabled", 8),
            ("Discovery", ("T1083", "T1135"), "Shared volumes enumerated", 9),
            ("Lateral Movement", ("T1021", "T1570"), "Administrative share reached", 7),
            ("Impact", ("T1486", "T1490"), "File encryption and snapshot deletion", 17),
        ],
        "fail_tactics": ("Initial Access", "Defense Evasion"), "fail_mod": 4,
        "src_ips": EXT_A + INT_A[:2], "dst_ips": INT_B[:3] + EXT_C[:1],
        "malware": [
            {"name": "EmberLocker", "family": "synthetic-locker", "severity": "critical",
             "behaviors": ["bulk-file-rename", "volume-shadow-copy-removal", "ransom-note-drop", "share-traversal"],
             "indicators": ["mutex:synthetic-ember-locker", "note:README_RESTORE_SYNTHETIC.txt", "registry:synthetic-ember-run"],
             "techniques": ["T1486", "T1490", "T1083"]},
            {"name": "EmberDropper", "family": "synthetic-dropper", "severity": "high",
             "behaviors": ["macro-spawn", "temp-directory-staging"],
             "indicators": ["file:synthetic-ember-stage.bin", "command:synthetic-macro-chain"],
             "techniques": ["T1566", "T1059"]},
        ],
        "iocs": [
            {"indicator": "203.0.113.141", "type": "ip", "category": "stager", "intention": "malicious", "source": "synthetic:ransomware-outbreak"},
            {"indicator": "locker-update.example.net", "type": "domain", "category": "c2", "intention": "malicious", "source": "synthetic:ransomware-outbreak"},
            {"indicator": "README_RESTORE_SYNTHETIC.txt", "type": "filename", "category": "ransom-note", "intention": "malicious", "source": "synthetic:ransomware-outbreak"},
        ],
    },
    {
        "id": "supply-chain-trojan", "name": "Supply-Chain Trojan",
        "case_type": "Supply Chain", "theme": "violet", "accent": "#a77bff", "accent2": "#d0b6ff",
        "severity": "critical", "event_count": 66,
        "summary": "A tampered build artifact carries a synthetic trojan into the release pipeline and downstream services.",
        "entry_point": "Unsigned dependency promoted from the vendor mirror",
        "root_cause": "Missing artifact signature verification in the build promotion job",
        "zones": [("internet", "Vendor Internet", "external"), ("dmz", "Build DMZ", "perimeter"),
                  ("app", "App", "application"), ("identity", "Identity", "identity"),
                  ("data", "Data", "data"), ("endpoint", "Endpoint", "endpoint")],
        "assets": [
            ("sct-vendor", "vendor-mirror", "internet", "repository"),
            ("sct-relay", "artifact-relay", "dmz", "gateway"),
            ("sct-ci", "ci-runner-03", "app", "build"),
            ("sct-reg", "registry-01", "app", "registry"),
            ("sct-sign", "signing-01", "identity", "identity"),
            ("sct-api", "api-gw-02", "app", "service"),
            ("sct-order", "order-svc-01", "app", "service"),
            ("sct-cache", "cache-01", "data", "cache"),
            ("sct-db", "ledger-db", "data", "database"),
            ("sct-dev", "dev-ws-07", "endpoint", "workstation"),
            ("sct-audit", "audit-01", "identity", "management"),
        ],
        "path": ["sct-vendor", "sct-relay", "sct-ci", "sct-reg", "sct-sign", "sct-api", "sct-order", "sct-cache"],
        "infected": ["sct-ci", "sct-reg", "sct-api", "sct-order"],
        "users": ("svc-build", "svc-release", "ci-bot", "pkg-maintainer", "svc-sign"),
        "services": ("web", "endpoint", "cloud", "egress", "auth", "web"),
        "actions": ("artifact-pull", "manifest-rewrite", "package-promote", "signature-skip", "container-start", "env-read"),
        "templates": (
            "Build pipeline {action} on {asset} by {user}; evidence {technique} / {tactic}",
            "{action} promoted through {asset} with {bytes} bytes from {src_ip} to {dst_ip}",
            "Trojan metadata {malware} noted during {stage} on {asset}",
            "{user} performed {action} against {asset}; {technique} at {stage}",
        ),
        "flow": [
            ("Reconnaissance", ("T1592", "T1589"), "Vendor repository surveyed", 3),
            ("Resource Development", ("T1587", "T1608"), "Tampered artifact assembled", 5),
            ("Initial Access", ("T1195", "T1078"), "Dependency mirror accepted", 6),
            ("Execution", ("T1059", "T1106"), "Build hook executed", 9),
            ("Persistence", ("T1505", "T1543"), "Implant stored in image layer", 9),
            ("Defense Evasion", ("T1553", "T1070"), "Signature checks bypassed", 8),
            ("Command and Control", ("T1071", "T1573"), "Release channel beaconing", 10),
            ("Collection", ("T1005", "T1552"), "Build secrets collected", 8),
            ("Exfiltration", ("T1041", "T1567"), "Artifact telemetry exported", 8),
        ],
        "fail_tactics": ("Initial Access", "Defense Evasion"), "fail_mod": 5,
        "src_ips": EXT_B + INT_B[:2], "dst_ips": EXT_A[:2] + INT_C[:2],
        "malware": [
            {"name": "VioletHitch", "family": "synthetic-build-trojan", "severity": "critical",
             "behaviors": ["image-layer-injection", "manifest-rewrite", "env-harvest", "signed-artifact-mimicry"],
             "indicators": ["file:synthetic-violet-layer.tar", "env:BUILD_TOKEN_SYNTHETIC", "path:/opt/synthetic/violet"],
             "techniques": ["T1195", "T1505", "T1553"]},
        ],
        "iocs": [
            {"indicator": "198.51.100.77", "type": "ip", "category": "vendor-mirror", "intention": "malicious", "source": "synthetic:supply-chain-trojan"},
            {"indicator": "artifact-sync.example.org", "type": "domain", "category": "c2", "intention": "malicious", "source": "synthetic:supply-chain-trojan"},
            {"indicator": "synthetic-violet-layer.tar", "type": "filename", "category": "artifact", "intention": "suspicious", "source": "synthetic:supply-chain-trojan"},
            {"indicator": "192.0.2.176", "type": "ip", "category": "exfil", "intention": "malicious", "source": "synthetic:supply-chain-trojan"},
        ],
    },
    {
        "id": "credential-stuffing", "name": "Credential Stuffing",
        "case_type": "Identity", "theme": "cyan", "accent": "#38e8d0", "accent2": "#9df6e9",
        "severity": "high", "event_count": 72,
        "summary": "A high-volume synthetic login wave tests breached-looking credentials against the identity provider.",
        "entry_point": "Distributed sign-in attempts against the login portal",
        "root_cause": "No adaptive lockout or credential-spray throttling on the portal",
        "zones": [("internet", "Internet", "external"), ("dmz", "DMZ", "perimeter"),
                  ("identity", "Identity", "identity"), ("app", "App", "application"),
                  ("data", "Data", "data")],
        "assets": [
            ("cst-bot", "bot-pool", "internet", "client"),
            ("cst-cdn", "cdn-edge-02", "dmz", "gateway"),
            ("cst-portal", "login-portal", "dmz", "web"),
            ("cst-idp", "idp-core", "identity", "identity"),
            ("cst-mfa", "mfa-01", "identity", "identity"),
            ("cst-dir", "directory-01", "identity", "directory"),
            ("cst-sso", "sso-broker", "app", "service"),
            ("cst-hr", "hr-api", "app", "service"),
            ("cst-vault", "secret-vault", "data", "vault"),
            ("cst-log", "auth-log-01", "data", "log-store"),
        ],
        "path": ["cst-bot", "cst-cdn", "cst-portal", "cst-idp", "cst-mfa", "cst-dir", "cst-sso", "cst-vault"],
        "infected": ["cst-portal", "cst-idp", "cst-sso"],
        "users": ("acct-batch-01", "acct-batch-02", "svc-directory", "svc-sso", "helpdesk-bot"),
        "services": ("auth", "auth", "web", "auth", "endpoint", "cloud"),
        "actions": ("login", "password-spray", "token-request", "mfa-challenge", "session-reuse", "attribute-read"),
        "templates": (
            "{action} for {user} on {asset} from {src_ip} classified {verdict} ({technique})",
            "Identity event {action} at {asset} during {stage}; {bytes} bytes to {dst_ip}",
            "{user} hit {action} on {asset} with {confidence} confidence ({tactic})",
            "Synthetic {malware} metadata linked to {action} on {asset} from {src_ip}",
        ),
        "flow": [
            ("Reconnaissance", ("T1589", "T1595"), "Login surface enumerated", 4),
            ("Resource Development", ("T1586", "T1588"), "Credential list assembled", 4),
            ("Initial Access", ("T1078", "T1110"), "Valid account discovered", 12),
            ("Credential Access", ("T1110", "T1552"), "Brute-force wave against portal", 18),
            ("Privilege Escalation", ("T1098", "T1078"), "Session elevated through broker", 8),
            ("Defense Evasion", ("T1556", "T1078"), "MFA policy modified", 7),
            ("Discovery", ("T1087", "T1069"), "Directory groups enumerated", 8),
            ("Collection", ("T1005", "T1552"), "Secrets gathered from broker", 6),
            ("Command and Control", ("T1071", "T1105"), "Session check-in observed", 5),
        ],
        "fail_tactics": ("Initial Access", "Credential Access", "Privilege Escalation"), "fail_mod": 3,
        "src_ips": EXT_A + EXT_B[:2] + EXT_C[:1], "dst_ips": INT_A[:3] + INT_B[:1],
        "malware": [
            {"name": "CyanSprayKit", "family": "synthetic-credential-tool", "severity": "high",
             "behaviors": ["login-rotation", "user-agent-cycling", "token-replay"],
             "indicators": ["header:X-Synthetic-Spray", "path:/auth/synthetic/probe"],
             "techniques": ["T1110", "T1078"]},
            {"name": "CyanSessionGrabber", "family": "synthetic-token-tool", "severity": "medium",
             "behaviors": ["session-cookie-harvest", "mfa-policy-read"],
             "indicators": ["cookie:synthetic_session_id", "file:synthetic-token-cache.json"],
             "techniques": ["T1556", "T1552"]},
        ],
        "iocs": [
            {"indicator": "203.0.113.27", "type": "ip", "category": "spray-source", "intention": "malicious", "source": "synthetic:credential-stuffing"},
            {"indicator": "198.51.100.33", "type": "ip", "category": "spray-source", "intention": "malicious", "source": "synthetic:credential-stuffing"},
            {"indicator": "login-probe.example.com", "type": "domain", "category": "automation", "intention": "suspicious", "source": "synthetic:credential-stuffing"},
        ],
    },
    {
        "id": "lateral-movement", "name": "Lateral Movement",
        "case_type": "Network", "theme": "azure", "accent": "#5b93ff", "accent2": "#a8c6ff",
        "severity": "high", "event_count": 56,
        "summary": "A compromised jump host is used to pivot east-west across synthetic server segments.",
        "entry_point": "Administrative session on the jump host",
        "root_cause": "Shared local administrator credential across server tiers",
        "zones": [("dmz", "Perimeter DMZ", "perimeter"), ("identity", "Identity", "identity"),
                  ("app", "App", "application"), ("data", "Data", "data"),
                  ("endpoint", "Endpoint", "endpoint")],
        "assets": [
            ("lmv-jump", "jump-01", "dmz", "jump-host"),
            ("lmv-adm", "admin-01", "identity", "management"),
            ("lmv-dir", "dir-01", "identity", "directory"),
            ("lmv-app1", "app-01", "app", "server"),
            ("lmv-app2", "app-02", "app", "server"),
            ("lmv-app3", "app-03", "app", "server"),
            ("lmv-db", "db-02", "data", "database"),
            ("lmv-nas", "nas-01", "data", "file-share"),
            ("lmv-ws", "eng-ws-03", "endpoint", "workstation"),
            ("lmv-mon", "monitor-01", "endpoint", "telemetry"),
        ],
        "path": ["lmv-jump", "lmv-adm", "lmv-dir", "lmv-app1", "lmv-app2", "lmv-app3", "lmv-db", "lmv-nas"],
        "infected": ["lmv-jump", "lmv-app1", "lmv-app2", "lmv-db"],
        "users": ("svc-admin", "ops-shift-a", "svc-deploy", "net-bot", "svc-backup"),
        "services": ("auth", "endpoint", "web", "endpoint", "egress", "dns"),
        "actions": ("admin-logon", "remote-exec", "share-mount", "ticket-request", "port-scan", "service-create"),
        "templates": (
            "East-west {action} from {asset} to {dst_ip} by {user} ({technique} / {tactic})",
            "Pivot step {action} recorded on {asset} during {stage} with {bytes} bytes",
            "{src_ip} initiated {action} against {asset}; {malware} metadata at {stage}",
            "{user} reused {action} on {asset} with {confidence} confidence",
        ),
        "flow": [
            ("Reconnaissance", ("T1595", "T1590"), "Network ranges surveyed", 3),
            ("Resource Development", ("T1587", "T1588"), "Pivot tooling prepared", 3),
            ("Initial Access", ("T1078", "T1021"), "Jump host session established", 5),
            ("Credential Access", ("T1550", "T1558"), "Ticket material reused", 7),
            ("Discovery", ("T1046", "T1135"), "Server segments enumerated", 8),
            ("Lateral Movement", ("T1021", "T1570", "T1080"), "Remote execution chained", 18),
            ("Persistence", ("T1543", "T1136"), "Service account created", 6),
            ("Collection", ("T1005", "T1039"), "Network share data staged", 6),
        ],
        "fail_tactics": ("Initial Access", "Lateral Movement"), "fail_mod": 6,
        "src_ips": INT_A + INT_B[:2], "dst_ips": INT_B + INT_C[:2],
        "malware": [
            {"name": "AzurePivot", "family": "synthetic-pivot-kit", "severity": "high",
             "behaviors": ["remote-service-create", "ticket-replay", "share-traversal"],
             "indicators": ["service:synthetic-pivot-svc", "mutex:synthetic-azure-pivot"],
             "techniques": ["T1021", "T1550", "T1570"]},
        ],
        "iocs": [
            {"indicator": "10.30.7.14", "type": "ip", "category": "pivot-host", "intention": "suspicious", "source": "synthetic:lateral-movement"},
            {"indicator": "synthetic-pivot-svc", "type": "service", "category": "persistence", "intention": "malicious", "source": "synthetic:lateral-movement"},
            {"indicator": "192.0.2.88", "type": "ip", "category": "scan-target", "intention": "suspicious", "source": "synthetic:lateral-movement"},
        ],
    },
    {
        "id": "data-exfiltration", "name": "Data Exfiltration",
        "case_type": "Data Loss", "theme": "gold", "accent": "#ffb454", "accent2": "#ffd9a0",
        "severity": "critical", "event_count": 54,
        "summary": "Synthetic records are collected from a warehouse and pushed to an external staging endpoint.",
        "entry_point": "Over-privileged analytics service account",
        "root_cause": "No egress allow-list on the analytics subnet",
        "zones": [("internet", "Internet", "external"), ("dmz", "DMZ", "perimeter"),
                  ("identity", "Identity", "identity"), ("app", "App", "application"),
                  ("data", "Data", "data"), ("endpoint", "Endpoint", "endpoint")],
        "assets": [
            ("dxf-stage", "external-stage", "internet", "storage"),
            ("dxf-proxy", "egress-proxy", "dmz", "gateway"),
            ("dxf-idp", "idp-02", "identity", "identity"),
            ("dxf-bi", "bi-node-01", "app", "analytics"),
            ("dxf-api", "export-api", "app", "service"),
            ("dxf-wh", "warehouse-01", "data", "warehouse"),
            ("dxf-lake", "lake-01", "data", "data-lake"),
            ("dxf-arch", "archive-01", "data", "archive"),
            ("dxf-ws", "analyst-ws-02", "endpoint", "workstation"),
            ("dxf-dlp", "dlp-01", "identity", "management"),
        ],
        "path": ["dxf-idp", "dxf-bi", "dxf-api", "dxf-wh", "dxf-lake", "dxf-arch", "dxf-proxy", "dxf-stage"],
        "infected": ["dxf-bi", "dxf-wh", "dxf-lake", "dxf-proxy"],
        "users": ("svc-analytics", "report-bot", "svc-export", "data-ops", "svc-archive"),
        "services": ("egress", "cloud", "egress", "endpoint", "auth", "web"),
        "actions": ("query-batch", "archive-pack", "upload-chunk", "token-refresh", "policy-read", "compress"),
        "templates": (
            "{action} exported {bytes} bytes from {asset} to {dst_ip} ({technique} / {stage})",
            "Egress {action} by {user} on {asset} toward {src_ip}; verdict {verdict}",
            "{malware} metadata associated with {action} on {asset} during {tactic}",
            "Staging {action} at {asset}; {confidence} confidence for {technique}",
        ),
        "flow": [
            ("Reconnaissance", ("T1592", "T1589"), "Data catalog surveyed", 2),
            ("Resource Development", ("T1587", "T1588"), "Staging bucket prepared", 3),
            ("Initial Access", ("T1078", "T1552"), "Analytics token obtained", 4),
            ("Execution", ("T1059", "T1106"), "Export job launched", 5),
            ("Collection", ("T1005", "T1039", "T1537"), "Warehouse records staged", 12),
            ("Defense Evasion", ("T1562", "T1070"), "DLP logging trimmed", 5),
            ("Command and Control", ("T1071", "T1572"), "Upload channel coordinated", 6),
            ("Exfiltration", ("T1041", "T1567", "T1048"), "Chunked outbound transfer", 17),
        ],
        "fail_tactics": ("Initial Access", "Defense Evasion"), "fail_mod": 7,
        "src_ips": INT_C[:2] + INT_A[:2], "dst_ips": EXT_A[:2] + EXT_B[:2],
        "malware": [
            {"name": "GoldPacker", "family": "synthetic-exfil-utility", "severity": "high",
             "behaviors": ["chunked-upload", "archive-packing", "transfer-throttling"],
             "indicators": ["file:synthetic-gold-bundle.arc", "header:X-Synthetic-Batch"],
             "techniques": ["T1039", "T1041", "T1567"]},
        ],
        "iocs": [
            {"indicator": "203.0.113.64", "type": "ip", "category": "exfil", "intention": "malicious", "source": "synthetic:data-exfiltration"},
            {"indicator": "stage-drop.example.com", "type": "domain", "category": "exfil", "intention": "malicious", "source": "synthetic:data-exfiltration"},
            {"indicator": "synthetic-gold-bundle.arc", "type": "filename", "category": "staging", "intention": "suspicious", "source": "synthetic:data-exfiltration"},
        ],
    },
    {
        "id": "dns-tunneling", "name": "DNS Tunneling",
        "case_type": "Command and Control", "theme": "teal", "accent": "#2fd6b4", "accent2": "#9bf0de",
        "severity": "high", "event_count": 64,
        "summary": "Encoded synthetic queries to a resolver create a low-volume covert channel from a lab host.",
        "entry_point": "Long-label DNS queries from a lab workstation",
        "root_cause": "Recursive resolver allowed unrestricted outbound zones",
        "zones": [("internet", "Internet", "external"), ("dmz", "DMZ", "perimeter"),
                  ("app", "App", "application"), ("endpoint", "Endpoint", "endpoint"),
                  ("data", "Data", "data")],
        "assets": [
            ("dns-auth", "auth-ns", "internet", "nameserver"),
            ("dns-relay", "resolver-01", "dmz", "resolver"),
            ("dns-fwd", "forwarder-02", "dmz", "resolver"),
            ("dns-gw", "api-gw-03", "app", "service"),
            ("dns-labb", "lab-ws-01", "endpoint", "workstation"),
            ("dns-lab2", "lab-ws-02", "endpoint", "workstation"),
            ("dns-cache", "cache-02", "app", "cache"),
            ("dns-log", "dns-log-01", "data", "log-store"),
            ("dns-db", "telemetry-db", "data", "database"),
        ],
        "path": ["dns-labb", "dns-fwd", "dns-relay", "dns-auth", "dns-cache", "dns-gw", "dns-lab2", "dns-log"],
        "infected": ["dns-labb", "dns-fwd", "dns-cache", "dns-lab2"],
        "users": ("svc-resolver", "lab-bot", "net-ops", "svc-telemetry", "svc-cache"),
        "services": ("dns", "dns", "dns", "egress", "endpoint", "cloud"),
        "actions": ("dns-query", "txt-lookup", "label-encode", "zone-transfer", "cache-insert", "beacon"),
        "templates": (
            "{action} from {asset} to {dst_ip} with {bytes} bytes ({technique} / {stage})",
            "Resolver {action} by {user} on {asset}; {malware} metadata recorded",
            "Covert {action} observed at {asset} from {src_ip}, confidence {confidence}",
            "{user} issued {action} on {asset} mapped to {tactic} via {technique}",
        ),
        "flow": [
            ("Reconnaissance", ("T1590", "T1595"), "Resolver policy probed", 3),
            ("Resource Development", ("T1583", "T1587"), "Tunnel domain registered", 4),
            ("Initial Access", ("T1078", "T1204"), "Lab host enrolled", 4),
            ("Execution", ("T1059", "T1106"), "Encoding helper started", 6),
            ("Defense Evasion", ("T1070", "T1562"), "Query logging reduced", 5),
            ("Command and Control", ("T1071", "T1572", "T1573"), "Encoded TXT channel", 22),
            ("Collection", ("T1005", "T1114"), "Small payload chunks assembled", 6),
            ("Exfiltration", ("T1041", "T1048"), "Data carried over DNS", 14),
        ],
        "fail_tactics": ("Initial Access",), "fail_mod": 5,
        "src_ips": INT_A[:2] + INT_C[:2], "dst_ips": EXT_C[:2] + EXT_B[:2],
        "malware": [
            {"name": "TealLabel", "family": "synthetic-dns-tunnel", "severity": "high",
             "behaviors": ["base32-label-encoding", "txt-record-beacon", "low-rate-polling"],
             "indicators": ["domain:tunnel.example.net", "query-type:SYNTH-TXT", "label:synthetic-teal-chunk"],
             "techniques": ["T1071", "T1572", "T1048"]},
            {"name": "TealResolverStub", "family": "synthetic-resolver-helper", "severity": "medium",
             "behaviors": ["resolver-cache-injection", "query-batching"],
             "indicators": ["cache:synthetic-teal-entry", "path:/tmp/synthetic-teal-queue"],
             "techniques": ["T1070", "T1106"]},
        ],
        "iocs": [
            {"indicator": "tunnel.example.net", "type": "domain", "category": "c2", "intention": "malicious", "source": "synthetic:dns-tunneling"},
            {"indicator": "192.0.2.19", "type": "ip", "category": "nameserver", "intention": "malicious", "source": "synthetic:dns-tunneling"},
            {"indicator": "198.51.100.9", "type": "ip", "category": "c2", "intention": "suspicious", "source": "synthetic:dns-tunneling"},
        ],
    },
    {
        "id": "insider-threat", "name": "Insider Threat",
        "case_type": "Insider", "theme": "rose", "accent": "#ff7aa2", "accent2": "#ffc0d3",
        "severity": "high", "event_count": 50,
        "summary": "A synthetic privileged account browses customer-like datasets and copies them to removable staging.",
        "entry_point": "After-hours access by a privileged internal account",
        "root_cause": "Excessive standing privilege and no just-in-time access review",
        "zones": [("identity", "Identity", "identity"), ("endpoint", "Endpoint", "endpoint"),
                  ("app", "App", "application"), ("data", "Data", "data"), ("dmz", "DMZ", "perimeter")],
        "assets": [
            ("ith-idp", "idp-03", "identity", "identity"),
            ("ith-pam", "pam-01", "identity", "management"),
            ("ith-ws", "ops-ws-05", "endpoint", "workstation"),
            ("ith-thin", "thin-client-02", "endpoint", "workstation"),
            ("ith-crm", "crm-app", "app", "service"),
            ("ith-report", "report-svc", "app", "service"),
            ("ith-cust", "customer-db", "data", "database"),
            ("ith-files", "documents-01", "data", "file-share"),
            ("ith-export", "export-gw", "dmz", "gateway"),
            ("ith-audit", "audit-02", "identity", "management"),
        ],
        "path": ["ith-idp", "ith-pam", "ith-ws", "ith-crm", "ith-report", "ith-cust", "ith-files", "ith-export"],
        "infected": ["ith-ws", "ith-report", "ith-cust", "ith-files"],
        "users": ("priv-ops-01", "svc-report", "review-bot", "data-steward", "svc-audit"),
        "services": ("auth", "endpoint", "web", "egress", "endpoint", "cloud"),
        "actions": ("after-hours-login", "bulk-read", "report-export", "permission-change", "usb-stage", "audit-clear"),
        "templates": (
            "Internal {action} by {user} on {asset} during {stage} ({technique})",
            "{user} performed {action} against {asset}; {bytes} bytes, verdict {verdict}",
            "{malware} metadata tagged to {action} on {asset} under {tactic}",
            "Privileged {action} from {src_ip} at {asset} with confidence {confidence}",
        ),
        "flow": [
            ("Reconnaissance", ("T1589", "T1592"), "Internal data catalog browsed", 3),
            ("Resource Development", ("T1587", "T1588"), "Export templates prepared", 2),
            ("Initial Access", ("T1078", "T1098"), "Standing privilege used", 5),
            ("Privilege Escalation", ("T1098", "T1078"), "Additional role granted", 6),
            ("Discovery", ("T1083", "T1087"), "Datasets and roles enumerated", 7),
            ("Collection", ("T1005", "T1039", "T1114"), "Customer-like records copied", 13),
            ("Defense Evasion", ("T1070", "T1562"), "Audit entries cleared", 6),
            ("Exfiltration", ("T1052", "T1048"), "Removable staging transfer", 8),
        ],
        "fail_tactics": ("Privilege Escalation",), "fail_mod": 4,
        "src_ips": INT_B[:2] + INT_A[:2], "dst_ips": INT_C[:2] + EXT_A[:1],
        "malware": [
            {"name": "RoseCollector", "family": "synthetic-insider-helper", "severity": "medium",
             "behaviors": ["bulk-record-read", "report-batching", "removable-media-staging"],
             "indicators": ["file:synthetic-rose-export.csv", "device:SYNTH-REMOVABLE-01"],
             "techniques": ["T1005", "T1052"]},
        ],
        "iocs": [
            {"indicator": "10.51.6.42", "type": "ip", "category": "internal-abuse", "intention": "suspicious", "source": "synthetic:insider-threat"},
            {"indicator": "synthetic-rose-export.csv", "type": "filename", "category": "staging", "intention": "suspicious", "source": "synthetic:insider-threat"},
            {"indicator": "203.0.113.11", "type": "ip", "category": "egress", "intention": "suspicious", "source": "synthetic:insider-threat"},
        ],
    },
    {
        "id": "cloud-metadata-abuse", "name": "Cloud Metadata Abuse",
        "case_type": "Cloud", "theme": "indigo", "accent": "#7c8cff", "accent2": "#bcc4ff",
        "severity": "critical", "event_count": 58,
        "summary": "A synthetic server-side request forgery reaches the instance metadata service and mints cloud tokens.",
        "entry_point": "Unvalidated URL parameter on a public image proxy",
        "root_cause": "Instance metadata endpoint reachable from the application workload",
        "zones": [("internet", "Internet", "external"), ("dmz", "Cloud DMZ", "perimeter"),
                  ("app", "App", "application"), ("identity", "Identity", "identity"),
                  ("data", "Data", "data")],
        "assets": [
            ("cma-client", "external-client", "internet", "client"),
            ("cma-lb", "lb-01", "dmz", "gateway"),
            ("cma-proxy", "image-proxy", "app", "service"),
            ("cma-meta", "metadata-svc", "app", "metadata"),
            ("cma-imds", "imds-01", "identity", "identity"),
            ("cma-role", "role-broker", "identity", "identity"),
            ("cma-bucket", "asset-bucket", "data", "object-store"),
            ("cma-queue", "event-queue", "data", "queue"),
            ("cma-db", "config-db", "data", "database"),
            ("cma-fn", "worker-fn-01", "app", "function"),
        ],
        "path": ["cma-client", "cma-lb", "cma-proxy", "cma-meta", "cma-imds", "cma-role", "cma-fn", "cma-bucket"],
        "infected": ["cma-proxy", "cma-imds", "cma-role", "cma-fn"],
        "users": ("svc-image", "svc-worker", "fn-runtime", "cloud-audit", "svc-config"),
        "services": ("cloud", "web", "cloud", "auth", "egress", "cloud"),
        "actions": ("url-fetch", "metadata-read", "token-mint", "role-assume", "bucket-list", "function-invoke"),
        "templates": (
            "Cloud {action} on {asset} by {user} mapped to {technique} / {tactic}",
            "{action} from {src_ip} to {dst_ip} via {asset} during {stage}",
            "{malware} metadata tied to {action} at {asset} with {bytes} bytes",
            "{user} executed {action} on {asset}; confidence {confidence} ({stage})",
        ),
        "flow": [
            ("Reconnaissance", ("T1595", "T1580"), "Public endpoints and cloud footprint mapped", 3),
            ("Resource Development", ("T1583", "T1587"), "Request chain staged", 3),
            ("Initial Access", ("T1190", "T1078"), "SSRF reached proxy", 5),
            ("Execution", ("T1059", "T1203"), "Metadata helper invoked", 6),
            ("Credential Access", ("T1552", "T1528"), "Cloud credentials harvested", 12),
            ("Privilege Escalation", ("T1098", "T1078"), "Role assumed via token", 9),
            ("Discovery", ("T1580", "T1619"), "Buckets and functions enumerated", 8),
            ("Collection", ("T1530", "T1005"), "Configuration data gathered", 6),
            ("Exfiltration", ("T1537", "T1567"), "Object-store copy out", 6),
        ],
        "fail_tactics": ("Initial Access", "Privilege Escalation"), "fail_mod": 5,
        "src_ips": EXT_A[:2] + EXT_C[:2], "dst_ips": INT_C[:2] + INT_A[:2],
        "malware": [
            {"name": "IndigoTokenMint", "family": "synthetic-cloud-token-tool", "severity": "critical",
             "behaviors": ["metadata-service-probe", "token-minting", "role-assumption"],
             "indicators": ["path:/synthetic/metadata/token", "header:X-Synthetic-Cloud-Probe"],
             "techniques": ["T1552", "T1528", "T1098"]},
        ],
        "iocs": [
            {"indicator": "203.0.113.27", "type": "ip", "category": "ssrf-source", "intention": "malicious", "source": "synthetic:cloud-metadata-abuse"},
            {"indicator": "192.0.2.4", "type": "ip", "category": "metadata-probe", "intention": "suspicious", "source": "synthetic:cloud-metadata-abuse"},
            {"indicator": "token-sync.example.org", "type": "domain", "category": "c2", "intention": "malicious", "source": "synthetic:cloud-metadata-abuse"},
        ],
    },
    {
        "id": "phishing-to-malware", "name": "Phishing to Malware",
        "case_type": "Email", "theme": "lime", "accent": "#9ee36a", "accent2": "#d0f3ab",
        "severity": "high", "event_count": 62,
        "summary": "A synthetic lure message delivers a fabricated downloader chain to a mailbox and workstation.",
        "entry_point": "Look-alike invoice message accepted by the mail gateway",
        "root_cause": "Attachment sandbox policy did not cover archive formats",
        "zones": [("internet", "Internet", "external"), ("dmz", "DMZ", "perimeter"),
                  ("identity", "Identity", "identity"), ("endpoint", "Endpoint", "endpoint"),
                  ("app", "App", "application")],
        "assets": [
            ("ptm-sender", "sender-mirror", "internet", "mail"),
            ("ptm-gw", "mail-gw-01", "dmz", "mail"),
            ("ptm-filter", "filter-01", "dmz", "gateway"),
            ("ptm-idp", "idp-04", "identity", "identity"),
            ("ptm-box", "mailbox-01", "app", "mailbox"),
            ("ptm-ws", "sales-ws-06", "endpoint", "workstation"),
            ("ptm-ws2", "sales-ws-08", "endpoint", "workstation"),
            ("ptm-share", "team-share", "app", "file-share"),
            ("ptm-c2", "beacon-relay", "internet", "gateway"),
            ("ptm-log", "mail-log-01", "identity", "management"),
        ],
        "path": ["ptm-sender", "ptm-gw", "ptm-filter", "ptm-box", "ptm-ws", "ptm-idp", "ptm-share", "ptm-c2"],
        "infected": ["ptm-gw", "ptm-box", "ptm-ws", "ptm-share"],
        "users": ("mail-bot", "acct-sales-01", "svc-filter", "svc-mailbox", "ops-desk"),
        "services": ("mail", "mail", "endpoint", "web", "egress", "auth"),
        "actions": ("message-accept", "attachment-detach", "link-redirect", "archive-extract", "process-spawn", "beacon-send"),
        "templates": (
            "Mail {action} on {asset} for {user} from {src_ip} ({technique} / {stage})",
            "{action} delivered {bytes} bytes to {asset}; {malware} metadata noted",
            "{user} triggered {action} at {asset} toward {dst_ip} under {tactic}",
            "Lure chain {action} on {asset} with confidence {confidence} and verdict {verdict}",
        ),
        "flow": [
            ("Reconnaissance", ("T1589", "T1592"), "Recipient list assembled", 4),
            ("Resource Development", ("T1587", "T1608"), "Lure and archive crafted", 5),
            ("Initial Access", ("T1566", "T1204"), "Invoice message delivered", 10),
            ("Execution", ("T1204", "T1059"), "Attachment chain executed", 10),
            ("Persistence", ("T1547", "T1137"), "Startup entry registered", 7),
            ("Defense Evasion", ("T1027", "T1562"), "Attachment checks evaded", 7),
            ("Command and Control", ("T1071", "T1105"), "Downloader beacon observed", 11),
            ("Impact", ("T1499", "T1486"), "Workstation disruption reported", 8),
        ],
        "fail_tactics": ("Initial Access", "Defense Evasion"), "fail_mod": 6,
        "src_ips": EXT_B[:2] + EXT_C[:2] + INT_A[:1], "dst_ips": INT_B[:2] + EXT_A[:2],
        "malware": [
            {"name": "LimeLure", "family": "synthetic-mail-downloader", "severity": "high",
             "behaviors": ["archive-extraction", "link-redirect", "startup-registration"],
             "indicators": ["subject:SYNTHETIC-INVOICE-REVIEW", "file:synthetic-lime-invoice.arc"],
             "techniques": ["T1566", "T1204", "T1547"]},
            {"name": "LimeBeacon", "family": "synthetic-beacon", "severity": "medium",
             "behaviors": ["periodic-poll", "chunked-download"],
             "indicators": ["url:https://beacon.example.net/synthetic", "header:X-Lime-Synthetic"],
             "techniques": ["T1071", "T1105"]},
        ],
        "iocs": [
            {"indicator": "198.51.100.203", "type": "ip", "category": "sender", "intention": "malicious", "source": "synthetic:phishing-to-malware"},
            {"indicator": "invoice-review.example.com", "type": "domain", "category": "phishing", "intention": "malicious", "source": "synthetic:phishing-to-malware"},
            {"indicator": "synthetic-lime-invoice.arc", "type": "filename", "category": "attachment", "intention": "suspicious", "source": "synthetic:phishing-to-malware"},
        ],
    },
    {
        "id": "webshell-persistence", "name": "Web Shell Persistence",
        "case_type": "Web", "theme": "crimson", "accent": "#e5484d", "accent2": "#ff9a9d",
        "severity": "critical", "event_count": 68,
        "summary": "A synthetic upload flaw plants a web shell on a public application and maintains hidden access.",
        "entry_point": "Unvalidated file upload on the public content endpoint",
        "root_cause": "Executable upload directory inside the web root",
        "zones": [("internet", "Internet", "external"), ("dmz", "DMZ", "perimeter"),
                  ("app", "App", "application"), ("identity", "Identity", "identity"),
                  ("data", "Data", "data"), ("endpoint", "Endpoint", "endpoint")],
        "assets": [
            ("wsp-client", "external-client", "internet", "client"),
            ("wsp-waf", "waf-01", "dmz", "gateway"),
            ("wsp-lb", "lb-02", "dmz", "gateway"),
            ("wsp-web", "web-01", "app", "web"),
            ("wsp-web2", "web-02", "app", "web"),
            ("wsp-upload", "upload-svc", "app", "service"),
            ("wsp-idp", "idp-05", "identity", "identity"),
            ("wsp-db", "content-db", "data", "database"),
            ("wsp-files", "content-store", "data", "object-store"),
            ("wsp-ws", "admin-ws-01", "endpoint", "workstation"),
            ("wsp-audit", "audit-03", "identity", "management"),
        ],
        "path": ["wsp-client", "wsp-waf", "wsp-lb", "wsp-web", "wsp-upload", "wsp-web2", "wsp-files", "wsp-db"],
        "infected": ["wsp-web", "wsp-upload", "wsp-web2", "wsp-files"],
        "users": ("svc-web", "svc-upload", "content-bot", "web-admin", "svc-audit"),
        "services": ("web", "web", "endpoint", "web", "auth", "egress"),
        "actions": ("upload-post", "path-traversal", "shell-invoke", "config-write", "cron-edit", "db-dump"),
        "templates": (
            "Web {action} on {asset} from {src_ip} during {stage} ({technique})",
            "{action} at {asset} by {user} with {bytes} bytes toward {dst_ip}",
            "{malware} metadata attached to {action} on {asset} under {tactic}",
            "Persistent {action} against {asset}; confidence {confidence}, verdict {verdict}",
        ),
        "flow": [
            ("Reconnaissance", ("T1595", "T1592"), "Upload endpoints fingerprinted", 4),
            ("Resource Development", ("T1587", "T1608"), "Shell payload prepared", 4),
            ("Initial Access", ("T1190", "T1505"), "Upload flaw exploited", 8),
            ("Execution", ("T1059", "T1505"), "Server-side command executed", 9),
            ("Persistence", ("T1505", "T1053", "T1546"), "Hidden shell and scheduled job", 14),
            ("Privilege Escalation", ("T1068", "T1078"), "Service context elevated", 6),
            ("Defense Evasion", ("T1027", "T1070"), "Log and content masking", 7),
            ("Command and Control", ("T1071", "T1105"), "Shell polling observed", 9),
            ("Collection", ("T1005", "T1039"), "Content store enumerated", 7),
        ],
        "fail_tactics": ("Initial Access", "Privilege Escalation"), "fail_mod": 6,
        "src_ips": EXT_C[:2] + EXT_B[:2] + INT_A[:1], "dst_ips": INT_B[:2] + INT_C[:2],
        "malware": [
            {"name": "CrimsonShell", "family": "synthetic-web-shell", "severity": "critical",
             "behaviors": ["upload-path-abuse", "server-side-command", "scheduled-job-persistence"],
             "indicators": ["path:/uploads/synthetic-crimson.php", "param:synthetic_cmd", "cron:synthetic-crimson-job"],
             "techniques": ["T1505", "T1059", "T1053"]},
            {"name": "CrimsonTunnel", "family": "synthetic-web-tunnel", "severity": "high",
             "behaviors": ["http-polling", "response-encoding"],
             "indicators": ["header:X-Synthetic-Shell", "url:https://web.example.net/synthetic/poll"],
             "techniques": ["T1071", "T1027"]},
        ],
        "iocs": [
            {"indicator": "192.0.2.176", "type": "ip", "category": "exploit-source", "intention": "malicious", "source": "synthetic:webshell-persistence"},
            {"indicator": "/uploads/synthetic-crimson.php", "type": "path", "category": "webshell", "intention": "malicious", "source": "synthetic:webshell-persistence"},
            {"indicator": "shell-poll.example.org", "type": "domain", "category": "c2", "intention": "malicious", "source": "synthetic:webshell-persistence"},
            {"indicator": "198.51.100.9", "type": "ip", "category": "c2", "intention": "suspicious", "source": "synthetic:webshell-persistence"},
        ],
    },
]


def _flow_counts(n: int, flow: list) -> list[int]:
    """Largest-remainder split of n events over the flow entries (deterministic)."""
    weights = [entry[3] for entry in flow]
    total = sum(weights)
    counts = [max(1, (n * w) // total) for w in weights]
    while sum(counts) > n:
        k = max(range(len(counts)), key=lambda i: (counts[i], -i))
        counts[k] -= 1
    remainder = sorted(((n * w) % total, i) for i, w in enumerate(weights))
    i = 0
    while sum(counts) < n:
        counts[remainder[i % len(remainder)][1]] += 1
        i += 1
    return counts


def _sha256_synthetic(seed: int) -> str:
    """64 lowercase hex chars with a clearly synthetic prefix; no string hashing."""
    value = (seed * 2654435761 + 1013904223) & ((1 << 64) - 1)
    out = ["5", "e", "e", "d"]
    for k in range(60):
        value = (value * 6364136223846793005 + 1442695040888963407 + k * 37) & ((1 << 64) - 1)
        out.append("0123456789abcdef"[(value >> (4 * (k % 16))) & 0xf])
    return "".join(out)


def _build_events(spec: dict, pi: int, zone_of: dict) -> list[dict]:
    sid = spec["id"]
    counts = _flow_counts(spec["event_count"], spec["flow"])
    templates, users, services, actions = spec["templates"], spec["users"], spec["services"], spec["actions"]
    src_pool, dst_pool = spec["src_ips"], spec["dst_ips"]
    path = spec["path"]
    malware_name = spec["malware"][0]["name"]
    events = []
    i = 0
    for fi, (tactic, techniques, stage, _weight) in enumerate(spec["flow"]):
        for _j in range(counts[fi]):
            uid = f"scn-{sid}-{i:04d}"
            ts = BASE_TS + (pi * 100 + i) * STEP_MS
            technique = techniques[(i + fi) % len(techniques)]
            action = actions[(i * 3 + fi) % len(actions)]
            asset = path[fi] if fi < len(path) else path[-1]
            service = services[(i + fi) % len(services)]
            user = users[(i * 2 + fi) % len(users)]
            src_ip = src_pool[(i * 5 + fi) % len(src_pool)]
            dst_ip = dst_pool[(i * 7 + fi + 1) % len(dst_pool)]
            if dst_ip == src_ip:
                dst_ip = dst_pool[(i * 7 + fi + 2) % len(dst_pool)]
            nbytes = 512 + ((i * 9173 + fi * 331 + pi * 7717) % 950000)
            confidence = round(0.42 + ((i * 7 + fi * 11 + pi * 3) % 57) / 100, 2)
            verdict = ("true_positive", "suspicious", "true_positive", "false_positive")[(i + fi) % 4]
            status = "failed" if (tactic in spec["fail_tactics"] and (i + fi) % spec["fail_mod"] == 0) else "ok"
            ctx = {"action": action, "asset": asset, "user": user, "src_ip": src_ip, "dst_ip": dst_ip,
                   "bytes": nbytes, "technique": technique, "tactic": tactic, "stage": stage,
                   "malware": malware_name, "confidence": confidence, "verdict": verdict}
            message = templates[(i + fi) % len(templates)].format(**ctx)
            attributes = {
                "scenario": sid, "action": action, "technique": technique, "tactic": tactic,
                "stage": stage, "asset": asset, "zone": zone_of[asset], "src_ip": src_ip,
                "dst_ip": dst_ip, "bytes": nbytes, "confidence": confidence, "verdict": verdict,
                "kill_chain_phase": TACTIC_PHASE[tactic], "malware": malware_name,
                "user": user, "host": asset, "service": service, "status": status,
            }
            events.append({"ts": ts, "uid": uid, "source": f"scenario:{sid}", "service": service,
                           "host": asset, "status": status, "user": user, "message": message,
                           "attributes": attributes})
            i += 1
    return events


def _build_architecture(spec: dict, pi: int) -> dict:
    zones = [{"id": z[0], "name": z[1], "kind": z[2]} for z in spec["zones"]]
    zone_pos = {z["id"]: k for k, z in enumerate(zones)}
    assets = []
    for k, (aid, name, zone, kind) in enumerate(spec["assets"]):
        infected = aid in spec["infected"]
        confidence = (round(0.58 + ((k * 13 + pi * 7) % 40) / 100, 2) if infected
                      else round(0.02 + ((k * 7 + pi * 3) % 22) / 100, 2))
        assets.append({"id": aid, "name": name, "zone": zone, "kind": kind,
                       "infected": infected, "confidence": confidence,
                       "x": round(0.08 + (zone_pos[zone] + 0.5) / len(zones) * 0.84, 3),
                       "y": round(0.10 + ((k % 4) + 0.5) / 4 * 0.76 + (pi % 3) * 0.01, 3)})
    links = []
    path = spec["path"]
    for k in range(len(path) - 1):
        links.append({"from": path[k], "to": path[k + 1], "kind": "attack-path"})
    anchors = {}
    for a in assets:
        anchors.setdefault(a["zone"], a["id"])
    zone_ids = [z["id"] for z in zones]
    for k in range(len(zone_ids) - 1):
        if zone_ids[k] in anchors and zone_ids[k + 1] in anchors:
            links.append({"from": anchors[zone_ids[k]], "to": anchors[zone_ids[k + 1]], "kind": "network"})
    return {"zones": zones, "assets": assets, "links": links}


def _build_traceback(spec: dict, events: list[dict]) -> dict:
    counts = _flow_counts(spec["event_count"], spec["flow"])
    steps = []
    offset = 0
    for k, (_tactic, _techniques, _stage, _weight) in enumerate(spec["flow"]):
        ev = events[offset]
        attrs = ev["attributes"]
        steps.append({"step": k + 1, "uid": ev["uid"], "asset": attrs["asset"],
                      "technique": attrs["technique"], "tactic": attrs["tactic"],
                      "message": ev["message"], "action": attrs["action"],
                      "confidence": attrs["confidence"], "ts": ev["ts"]})
        offset += counts[k]
    path = list(dict.fromkeys(s["asset"] for s in steps))
    return {"steps": steps, "path": path}


def _build_impacted(spec: dict, events: list[dict], assets: list[dict]) -> list[dict]:
    lookup = {a["id"]: a for a in assets}
    out = []
    for aid in spec["infected"]:
        asset = lookup[aid]
        first = next((e for e in events if e["attributes"]["asset"] == aid), None)
        out.append({"id": aid, "name": asset["name"], "zone": asset["zone"], "kind": asset["kind"],
                    "confidence": asset["confidence"], "first_uid": first["uid"] if first else "",
                    "technique": first["attributes"]["technique"] if first else ""})
    return out


def _unique(values) -> list:
    return list(dict.fromkeys(values))


def _build_kill_chain(events: list[dict]) -> tuple[list[dict], list[dict], dict]:
    stages = []
    counts = {}
    for ev in events:
        tech = ev["attributes"]["technique"]
        counts[tech] = counts.get(tech, 0) + 1
    for tactic in ATTACK_TACTICS:
        matched = [e for e in events if e["attributes"]["tactic"] == tactic]
        stages.append({"stage": matched[0]["attributes"]["stage"] if matched else "not observed",
                       "tactic": tactic,
                       "techniques": _unique(e["attributes"]["technique"] for e in matched),
                       "count": len(matched),
                       "evidence": [e["uid"] for e in matched[:6]]})
    cyber = []
    for phase in CKC_PHASES:
        matched = [e for e in events if e["attributes"]["kill_chain_phase"] == phase]
        cyber.append({"phase": phase, "tactics": _unique(e["attributes"]["tactic"] for e in matched),
                      "count": len(matched), "evidence": [e["uid"] for e in matched[:6]]})
    return stages, cyber, dict(sorted(counts.items()))


def _build_malware(spec: dict, pi: int) -> list[dict]:
    techniques = _unique(t for _tactic, techs, _stage, _w in spec["flow"] for t in techs)
    profiles = []
    for k, m in enumerate(spec["malware"]):
        profiles.append({
            "name": m["name"], "family": m["family"],
            "sha256": _sha256_synthetic((pi + 1) * 1000003 + (k + 1) * 91711 + 17),
            "behaviors": list(m["behaviors"]),
            "assets": list(m.get("assets") or spec["infected"][:2]),
            "techniques": list(m["techniques"]),
            "severity": m["severity"], "indicators": list(m["indicators"]),
            "attestation": ATTESTATION,
        })
    # Keep techniques honest: every profile uses techniques observed in the flow.
    for p in profiles:
        p["techniques"] = [t for t in p["techniques"] if t in techniques] or techniques[:2]
    return profiles


def _build_pack(spec: dict, pi: int) -> dict:
    zone_of = {a[0]: a[2] for a in spec["assets"]}
    events = _build_events(spec, pi, zone_of)
    architecture = _build_architecture(spec, pi)
    stages, cyber, _ = _build_kill_chain(events)
    return {
        "id": spec["id"], "name": spec["name"], "case_type": spec["case_type"],
        "theme": spec["theme"], "accent": spec["accent"], "accent2": spec["accent2"],
        "summary": spec["summary"], "entry_point": spec["entry_point"],
        "root_cause": spec["root_cause"], "severity": spec["severity"],
        "events": events, "architecture": architecture,
        "traceback": _build_traceback(spec, events),
        "kill_chain": stages, "cyber_kill_chain": cyber,
        "malware": _build_malware(spec, pi),
        "iocs": [dict(i) for i in spec["iocs"]],
        "impacted": _build_impacted(spec, events, architecture["assets"]),
    }


SCENARIOS = [_build_pack(spec, pi) for pi, spec in enumerate(SPECS)]
_BY_ID = {p["id"]: p for p in SCENARIOS}


def get_scenario(sid: str):
    """Return the pack with the given id, or None when unknown."""
    return _BY_ID.get(sid)
