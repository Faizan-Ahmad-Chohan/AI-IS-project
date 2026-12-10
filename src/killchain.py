"""Kill-chain mapping for NSL-KDD attacks.

Maps each NSL-KDD attack label and category to a Cyber Kill Chain stage.
The mapping is a hand-written, explainable table used for the Part C demo
and for the SQLite alert correlation layer.
"""

from __future__ import annotations

# NSL-KDD attack label -> kill-chain stage
ATTACK_KILLCHAIN: dict[str, str] = {
    # Reconnaissance: scanning / probing
    "satan": "Reconnaissance", "ipsweep": "Reconnaissance", "nmap": "Reconnaissance",
    "portsweep": "Reconnaissance", "mscan": "Reconnaissance", "saint": "Reconnaissance",
    # Delivery / exploitation: denial of service floods
    "back": "Delivery", "land": "Delivery", "neptune": "Delivery", "pod": "Delivery",
    "smurf": "Delivery", "teardrop": "Delivery", "apache2": "Delivery",
    "udpstorm": "Delivery", "processtable": "Delivery", "worm": "Delivery",
    "mailbomb": "Delivery",
    # Initial access: remote to local
    "guess_passwd": "Initial Access", "ftp_write": "Initial Access",
    "imap": "Initial Access", "phf": "Initial Access", "multihop": "Initial Access",
    "warezmaster": "Initial Access", "warezclient": "Initial Access", "spy": "Initial Access",
    "xlock": "Initial Access", "xsnoop": "Initial Access", "snmpguess": "Initial Access",
    "snmpgetattack": "Initial Access", "httptunnel": "Initial Access",
    "sendmail": "Initial Access", "named": "Initial Access",
    # Privilege escalation: user to root
    "buffer_overflow": "Privilege Escalation", "loadmodule": "Privilege Escalation",
    "rootkit": "Privilege Escalation", "perl": "Privilege Escalation",
    "sqlattack": "Privilege Escalation", "xterm": "Privilege Escalation",
    "ps": "Privilege Escalation",
}

# NSL-KDD category -> kill-chain stage (fallback)
CATEGORY_KILLCHAIN: dict[str, str] = {
    "normal": "None",
    "DoS": "Delivery",
    "Probe": "Reconnaissance",
    "R2L": "Initial Access",
    "U2R": "Privilege Escalation",
}

# severity weight per stage (higher = more severe)
STAGE_SEVERITY: dict[str, int] = {
    "None": 0,
    "Reconnaissance": 1,
    "Delivery": 2,
    "Initial Access": 3,
    "Privilege Escalation": 4,
}

KILL_CHAIN_ORDER = ["Reconnaissance", "Delivery", "Initial Access",
                    "Privilege Escalation", "Actions on Objectives"]


def stage_for_label(label: str) -> str:
    label = str(label).strip().lower()
    if label in ATTACK_KILLCHAIN:
        return ATTACK_KILLCHAIN[label]
    # category fallback
    cat_map = {"dos": "Delivery", "probe": "Reconnaissance", "r2l": "Initial Access",
               "u2r": "Privilege Escalation", "normal": "None"}
    return cat_map.get(label, "Unknown")


def stage_for_category(category: str) -> str:
    return CATEGORY_KILLCHAIN.get(str(category), "Unknown")


def severity_for_stage(stage: str) -> int:
    return STAGE_SEVERITY.get(stage, 0)


def severity_label(score: int) -> str:
    if score >= 4:
        return "critical"
    if score >= 3:
        return "high"
    if score >= 2:
        return "medium"
    if score >= 1:
        return "low"
    return "info"
