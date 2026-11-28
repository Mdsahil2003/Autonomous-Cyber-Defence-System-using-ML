"""Field validation and detection rules for normalized defensive observations."""
from dataclasses import dataclass
from ipaddress import ip_address
import re


def identity(value):
    return isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.@:+-]{0,127}", value) is not None


def ip(value):
    if not isinstance(value, str) or "%" in value:
        return False
    try:
        ip_address(value)
        return True
    except ValueError:
        return False


def count(value):
    return type(value) is int and 0 <= value < 2**40


def ports(value):
    return (
        isinstance(value, list) and len(value) <= 128
        and all(type(item) is int and 1 <= item <= 65535 for item in value)
        and len(set(value)) == len(value)
    )


def choice(*options):
    return lambda value: isinstance(value, str) and value in options


SCHEMAS = {
    "network": ("peer", {"peer": ip, "packets": count, "destination_ports": ports}),
    "auth": ("account", {"account": identity, "outcome": choice("success", "failure"),
                         "risk": choice("normal", "elevated")}),
    "web": ("client", {"client": ip, "action": choice("allowed", "blocked"),
                        "signal": choice("none", "flagged")}),
}


@dataclass(frozen=True)
class Rule:
    name: str
    family: str
    source: str
    predicate: str
    measure: str
    minimum: int
    unit: str
    blind_spot: str


rows = "COUNT(*)"
RULES = (
    Rule("dos", "Denial of service", "network", "json_extract(fields, '$.packets') > 0",
         "SUM(json_extract(fields, '$.packets'))", 10000, "observed packets",
         "Packet bursts also occur during normal high-traffic periods."),
    Rule("recon", "Reconnaissance", "network", "json_array_length(fields, '$.destination_ports') > 0",
         "COUNT(DISTINCT port.value)", 20, "distinct destination ports",
         "Slow or distributed activity can fall into separate windows."),
    Rule("repeated_failures", "Repeated authentication failures", "auth",
         "json_extract(fields, '$.outcome') = 'failure'", rows, 5, "failed sign-ins",
         "Shared identities and misconfigured clients can generate legitimate failures."),
    Rule("suspicious_signin", "Suspicious sign-in", "auth",
         "json_extract(fields, '$.outcome') = 'success' AND json_extract(fields, '$.risk') = 'elevated'",
         rows, 1, "risk-flagged successful sign-ins", "Depends on the identity provider risk signal."),
    Rule("suspicious_web", "Suspicious web activity", "web",
         "json_extract(fields, '$.action') = 'blocked' AND json_extract(fields, '$.signal') = 'flagged'",
         rows, 1, "blocked, flagged web observations", "Requires preclassified WAF or application flags."),
)
SCHEMAS.update({
    "endpoint": ("host", {"host": identity, "signal": choice(
        "none", "malware", "ransomware", "privilege_change", "lateral_movement"
    ), "severity": choice("low", "medium", "high")}),
    "email": ("mailbox", {"mailbox": identity, "signal": choice("none", "phishing"),
                           "confidence": choice("low", "medium", "high")}),
    "egress": ("peer", {"peer": ip, "bytes": count, "approved": lambda value: type(value) is bool}),
    "cloud": ("principal", {"principal": identity, "action": choice("identity_use", "privilege_change"),
                             "risk": choice("normal", "elevated")}),
})

RULES += (
    Rule("malware", "Malware indicator", "endpoint",
         "json_extract(fields, '$.signal') = 'malware' AND json_extract(fields, '$.severity') = 'high'",
         rows, 1, "high-severity malware observations", "Requires an endpoint product verdict."),
    Rule("ransomware", "Ransomware indicator", "endpoint",
         "json_extract(fields, '$.signal') = 'ransomware' AND json_extract(fields, '$.severity') = 'high'",
         rows, 1, "high-severity ransomware observations", "Activity without an upstream endpoint flag is outside coverage."),
    Rule("endpoint_privilege", "Suspicious endpoint privilege change", "endpoint",
         "json_extract(fields, '$.signal') = 'privilege_change' AND json_extract(fields, '$.severity') = 'high'",
         rows, 1, "high-severity privilege-change observations", "Administrative exceptions depend on upstream policy."),
    Rule("lateral_movement", "Lateral movement indicator", "endpoint",
         "json_extract(fields, '$.signal') = 'lateral_movement' AND json_extract(fields, '$.severity') = 'high'",
         rows, 1, "high-severity lateral movement observations", "Endpoint isolation and missing lateral context can hide activity."),
    Rule("phishing", "Phishing indicator", "email",
         "json_extract(fields, '$.signal') = 'phishing' AND json_extract(fields, '$.confidence') = 'high'",
         rows, 1, "high-confidence phishing observations", "Requires a mail security or analyst-supplied verdict."),
    Rule("unusual_egress", "Unusual outbound transfer", "egress",
         "json_extract(fields, '$.approved') = 0 AND json_extract(fields, '$.bytes') > 0",
         "SUM(json_extract(fields, '$.bytes'))", 1073741824, "unapproved outbound bytes",
         "Requires accurate approvals and byte accounting. Small transfers may escape the threshold."),
    Rule("cloud_identity", "Cloud identity misuse", "cloud",
         "json_extract(fields, '$.action') = 'identity_use' AND json_extract(fields, '$.risk') = 'elevated'",
         rows, 1, "risk-flagged cloud identity observations", "Requires cloud identity risk context."),
    Rule("cloud_privilege", "Suspicious cloud privilege change", "cloud",
         "json_extract(fields, '$.action') = 'privilege_change' AND json_extract(fields, '$.risk') = 'elevated'",
         rows, 1, "risk-flagged cloud privilege observations", "Cloud coverage depends on audit sources and upstream risk policy."),
)