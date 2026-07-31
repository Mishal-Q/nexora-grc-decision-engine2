"""
policy/framework_mapper.py — Maps every policy_id to NIST CSF and
ISO/IEC 27001 controls, each with a plain-English explanation.

Rule: a control ID alone is useless to 90% of readers. Every mapping
here returns both the ID and what it actually means in one sentence.
"""

NIST_CSF_CONTROLS = {
    "PR.AC-1": "Identities and credentials for authorised devices and users are managed.",
    "PR.AC-3": "Remote access is managed and restricted to authorised users only.",
    "PR.AC-4": "Access permissions are managed following least-privilege principles.",
    "PR.AC-5": "Network integrity is protected through segregation and access control.",
    "PR.AC-6": "Identities are proofed and bound to credentials before access is granted.",
    "PR.DS-1": "Data at rest is protected against unauthorised access or disclosure.",
    "PR.DS-2": "Data in transit is protected against interception or modification.",
    "PR.IP-4": "Backups of information are conducted, maintained, and tested.",
    "DE.AE-3": "Event data is aggregated and correlated to identify anomalies.",
    "RS.MI-1": "Incidents are contained to prevent further damage.",
}

ISO27001_CONTROLS = {
    "A.9.1.2": "Users only get access to networks and services they are specifically authorised to use.",
    "A.9.2.3": "Privileged account rights are allocated and reviewed, with strong authentication required.",
    "A.9.4.2": "Where required by policy, access to systems uses secure log-on procedures including MFA.",
    "A.9.4.3": "Password management systems enforce quality requirements and secure storage.",
    "A.10.1.1": "A policy for the use of cryptographic controls to protect information is defined.",
    "A.10.1.2": "Cryptographic keys are managed through their full lifecycle including rotation.",
    "A.12.3.1": "Backup copies of information are taken and tested regularly to enable recovery.",
    "A.12.4.1": "Event logs recording user activities and system events are produced and kept.",
    "A.12.4.3": "Logging infrastructure is protected against tampering and unauthorised access.",
    "A.13.1.1": "Networks are managed and controlled to protect information in systems and applications.",
    "A.13.1.3": "Information transferred between systems is protected using appropriate controls.",
}

# policy_id -> {"nist_csf": [ids], "iso27001": [ids]}
POLICY_TO_FRAMEWORK = {
    "POL-DATA-001": {"nist_csf": ["PR.AC-3"], "iso27001": ["A.13.1.1"]},
    "POL-DATA-002": {"nist_csf": ["PR.DS-1"], "iso27001": ["A.10.1.1"]},
    "POL-DATA-003": {"nist_csf": ["PR.IP-4"], "iso27001": ["A.12.3.1"]},
    "POL-DATA-004": {"nist_csf": ["PR.IP-4"], "iso27001": ["A.12.3.1"]},

    "POL-IAM-001": {"nist_csf": ["PR.AC-1"], "iso27001": ["A.9.4.2"]},
    "POL-IAM-002": {"nist_csf": ["PR.AC-4"], "iso27001": ["A.9.2.3"]},
    "POL-IAM-003": {"nist_csf": ["PR.AC-6"], "iso27001": ["A.9.1.2"]},
    "POL-IAM-004": {"nist_csf": ["PR.AC-4"], "iso27001": []},
    "POL-IAM-005": {"nist_csf": [], "iso27001": ["A.9.4.3"]},

    "POL-NET-001": {"nist_csf": ["PR.AC-5"], "iso27001": ["A.13.1.3"]},
    "POL-NET-002": {"nist_csf": ["PR.AC-5"], "iso27001": []},
    "POL-NET-003": {"nist_csf": ["PR.AC-5"], "iso27001": []},
    "POL-NET-004": {"nist_csf": [], "iso27001": ["A.13.1.1"]},
    "POL-NET-005": {"nist_csf": ["PR.AC-5"], "iso27001": []},

    "POL-LOG-001": {"nist_csf": ["DE.AE-3"], "iso27001": ["A.12.4.1"]},
    "POL-LOG-002": {"nist_csf": ["DE.AE-3"], "iso27001": []},
    "POL-LOG-003": {"nist_csf": [], "iso27001": ["A.12.4.3"]},
    "POL-LOG-004": {"nist_csf": ["RS.MI-1"], "iso27001": []},

    "POL-ENC-001": {"nist_csf": ["PR.DS-1"], "iso27001": ["A.10.1.1"]},
    "POL-ENC-002": {"nist_csf": ["PR.DS-2"], "iso27001": []},
    "POL-ENC-003": {"nist_csf": [], "iso27001": ["A.10.1.2"]},
    "POL-ENC-004": {"nist_csf": ["PR.DS-2"], "iso27001": ["A.10.1.1"]},
}


def get_framework_mapping(policy_id: str) -> dict:
    """
    Returns a flat dict of {control_id: plain_english_meaning} across both
    NIST CSF and ISO 27001, for a given policy_id. This is what gets
    attached to a Finding.
    """
    mapping = POLICY_TO_FRAMEWORK.get(policy_id, {"nist_csf": [], "iso27001": []})
    result = {}
    for cid in mapping.get("nist_csf", []):
        result[f"NIST CSF {cid}"] = NIST_CSF_CONTROLS.get(cid, "")
    for cid in mapping.get("iso27001", []):
        result[f"ISO 27001 {cid}"] = ISO27001_CONTROLS.get(cid, "")
    return result
