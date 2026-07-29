"""rules/network_rules.py — Network and exposure rules."""

from models.findings import Finding
from policy.framework_mapper import get_framework_mapping


def _open_to_world(config: dict, port: int) -> bool:
    network = config.get("network", {})
    open_ports = network.get("open_ports", [])
    firewall_rules = network.get("firewall_rules", [])
    return port in open_ports and "0.0.0.0/0" in firewall_rules


def rule_net_001(config: dict):
    """Port 3389 (RDP) open to the world — CRITICAL."""
    if _open_to_world(config, 3389):
        return Finding(
            rule_id="NET-001",
            name="RDP (3389) open to 0.0.0.0/0",
            severity="CRITICAL",
            explanation=(
                "Remote Desktop is reachable from anywhere on the internet. RDP "
                "is one of the most commonly brute-forced and ransomware-exploited "
                "entry points in cloud environments."
            ),
            policy_id="POL-NET-001",
            framework_mapping=get_framework_mapping("POL-NET-001"),
            remediation="Restrict RDP access to a VPN or bastion host CIDR only. Remove the 0.0.0.0/0 rule.",
            category="network",
            source_field="network.open_ports",
        )
    return None


def rule_net_002(config: dict):
    """Port 22 (SSH) open to the world — HIGH."""
    if _open_to_world(config, 22):
        return Finding(
            rule_id="NET-002",
            name="SSH (22) open to 0.0.0.0/0",
            severity="HIGH",
            explanation=(
                "SSH is reachable from any IP address on the internet, exposing "
                "the instance to brute-force and credential-stuffing attempts."
            ),
            policy_id="POL-NET-002",
            framework_mapping=get_framework_mapping("POL-NET-002"),
            remediation="Restrict SSH access to a bastion host or VPN CIDR range.",
            category="network",
            source_field="network.open_ports",
        )
    return None


def rule_net_003(config: dict):
    """Port 23 (Telnet) open — CRITICAL."""
    network = config.get("network", {})
    if 23 in network.get("open_ports", []):
        return Finding(
            rule_id="NET-003",
            name="Telnet (23) open",
            severity="CRITICAL",
            explanation=(
                "Telnet transmits credentials and data in plaintext. Any port "
                "23 exposure should be treated as an active, trivially "
                "exploitable vulnerability."
            ),
            policy_id="POL-NET-003",
            framework_mapping=get_framework_mapping("POL-NET-003"),
            remediation="Disable Telnet entirely. Use SSH with key-based authentication instead.",
            category="network",
            source_field="network.open_ports",
        )
    return None


def rule_net_004(config: dict):
    """No VPC / flat network — HIGH."""
    network = config.get("network", {})
    if network.get("vpc_configured") is False:
        return Finding(
            rule_id="NET-004",
            name="No VPC or flat network",
            severity="HIGH",
            explanation=(
                "Resources are not segmented into a VPC with subnets. A single "
                "compromised resource can reach every other resource in the "
                "environment without any network-level barrier."
            ),
            policy_id="POL-NET-004",
            framework_mapping=get_framework_mapping("POL-NET-004"),
            remediation="Deploy resources into a segmented VPC with public/private subnet separation.",
            category="network",
            source_field="network.vpc_configured",
        )
    return None


def rule_net_005(config: dict):
    """Public IP on a database instance — HIGH."""
    network = config.get("network", {})
    if network.get("public_ip") is True and network.get("resource_type") == "database":
        return Finding(
            rule_id="NET-005",
            name="Public IP assigned to database instance",
            severity="HIGH",
            explanation=(
                "A database instance is directly reachable from the internet. "
                "Databases should never be publicly addressable — access should "
                "always be brokered through an application layer or VPN."
            ),
            policy_id="POL-NET-005",
            framework_mapping=get_framework_mapping("POL-NET-005"),
            remediation="Remove the public IP. Place the database in a private subnet only reachable from the application tier.",
            category="network",
            source_field="network.public_ip",
        )
    return None


ALL_NETWORK_RULES = [
    rule_net_001,
    rule_net_002,
    rule_net_003,
    rule_net_004,
    rule_net_005,
]
