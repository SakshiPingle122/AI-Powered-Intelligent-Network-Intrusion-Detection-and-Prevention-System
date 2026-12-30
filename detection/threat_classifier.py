"""Threat severity scoring, attack category metadata, and administrator response recommendations."""

from __future__ import annotations

from typing import Any

THREAT_PLAYBOOK: dict[str, dict[str, str]] = {
    "DoS/DDoS": {
        "base_severity": "Critical",
        "title": "Volumetric DoS / SYN Flood Activity Detected",
        "recommended_action": "Simulate rate-limiting on destination port, inspect SYN backlog, and validate upstream scrubbing rules.",
    },
    "PortScan": {
        "base_severity": "Medium",
        "title": "Automated Port Scanning / Service Enumeration",
        "recommended_action": "Simulate temporary source IP quarantine, verify firewall port exposure, and review perimeter logs.",
    },
    "Reconnaissance": {
        "base_severity": "Medium",
        "title": "Network Reconnaissance / Probing Behavior",
        "recommended_action": "Simulate source subnet monitoring escalation and verify IDS signatures on exposed services.",
    },
    "BruteForce": {
        "base_severity": "High",
        "title": "Credential Brute-Force Attack Attempt",
        "recommended_action": "Simulate account/IP lockout policy, enforce MFA/key-only auth, and audit authentication logs.",
    },
    "Botnet": {
        "base_severity": "Critical",
        "title": "Suspected Botnet Command-and-Control (C2) Beaconing",
        "recommended_action": "Simulate host network isolation, inspect outbound C2 destinations, and perform endpoint malware triage.",
    },
    "WebAttack": {
        "base_severity": "High",
        "title": "Web Application Exploitation Attempt",
        "recommended_action": "Simulate WAF virtual patch rule, inspect HTTP request payloads, and review application error logs.",
    },
    "Exploits": {
        "base_severity": "Critical",
        "title": "Active Service Exploit Pattern Detected",
        "recommended_action": "Simulate host containment, check CVE patch status on target service port, and capture forensic PCAP.",
    },
    "Fuzzers": {
        "base_severity": "Medium",
        "title": "Protocol Fuzzing / Malformed Packet Probing",
        "recommended_action": "Simulate strict protocol validation rule and monitor target daemon stability.",
    },
    "Backdoor": {
        "base_severity": "Critical",
        "title": "Potential Backdoor Communication Channel",
        "recommended_action": "Simulate immediate session termination and initiate incident response containment.",
    },
    "Infiltration": {
        "base_severity": "High",
        "title": "Lateral Movement / Internal Infiltration Indicator",
        "recommended_action": "Simulate internal VLAN segmentation policy and audit compromised host credentials.",
    },
    "Anomalous Behavior": {
        "base_severity": "High",
        "title": "Zero-Day / Unsupervised Traffic Anomaly Detected",
        "recommended_action": "Simulate traffic throttling, inspect packet capture in Wireshark, and correlate with baseline flows.",
    },
}


def classify_threat_details(
    attack_label: str,
    confidence_score: float,
    anomaly_score: float,
) -> dict[str, Any]:
    """Compute final threat category, severity level, and SOC response recommendation."""
    playbook = THREAT_PLAYBOOK.get(
        attack_label,
        {
            "base_severity": "High" if confidence_score >= 0.75 else "Medium",
            "title": f"Suspicious {attack_label} Network Activity",
            "recommended_action": "Review flow details, verify authorized host status, and apply simulated containment if unverified.",
        },
    )

    severity = playbook["base_severity"]
    combined_risk = max(confidence_score, anomaly_score)
    # Escalate or moderate severity conservatively based on confidence
    if severity == "Critical" and combined_risk < 0.60:
        severity = "High"
    elif severity == "Medium" and combined_risk >= 0.90:
        severity = "High"
    elif severity == "Low" and combined_risk >= 0.80:
        severity = "Medium"

    return {
        "threat_category": attack_label,
        "severity": severity,
        "title": playbook["title"],
        "recommended_action": playbook["recommended_action"],
    }
