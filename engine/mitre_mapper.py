"""
engine/mitre_mapper.py - MITRE ATT&CK Mapping Engine

Associates detected behavioural anomalies with relevant MITRE ATT&CK
tactics, techniques, and documented forensic detection logic.
"""

from typing import Any, Dict, List, Optional
import database

# Structured MITRE ATT&CK Reference Catalog
MITRE_CATALOG: Dict[str, Dict[str, Any]] = {
    "T1071.001": {
        "technique_id": "T1071.001",
        "technique_name": "Web Protocols: HTTPS/TLS",
        "tactic": "Command and Control",
        "tactic_id": "TA0011",
        "description": "Adversaries may communicate using application layer protocols (HTTPS/TLS) to blend with normal network traffic.",
        "detection_logic": "Identification of anomalous TLS ClientHello parameters, unclassified SNI domains, or suspicious JA4 fingerprints."
    },
    "T1573.002": {
        "technique_id": "T1573.002",
        "technique_name": "Encrypted Channel: Asymmetric Cryptography",
        "tactic": "Command and Control",
        "tactic_id": "TA0011",
        "description": "Adversaries may employ asymmetric encryption with TLS handshakes to conceal command-and-control communications.",
        "detection_logic": "Detection of known adversary JA4 fingerprints (e.g. Metasploit, Cobalt Strike) or non-standard cipher/extension combinations."
    },
    "T1041": {
        "technique_id": "T1041",
        "technique_name": "Exfiltration Over C2 Channel",
        "tactic": "Exfiltration",
        "tactic_id": "TA0010",
        "description": "Adversaries may steal data by sending it through existing encrypted command and control channels.",
        "detection_logic": "Abnormally high outbound traffic volume / byte count from an internal host to external endpoints over TLS."
    },
    "T1046": {
        "technique_id": "T1046",
        "technique_name": "Network Service Discovery",
        "tactic": "Discovery",
        "tactic_id": "TA0007",
        "description": "Adversaries may attempt to enumerate network services by probing numerous remote hosts or ports.",
        "detection_logic": "High volume of distinct connection attempts to different destination IPs within a short observation window."
    },
    "T1568.002": {
        "technique_id": "T1568.002",
        "technique_name": "Dynamic Resolution: Domain Generation Algorithms",
        "tactic": "Command and Control",
        "tactic_id": "TA0011",
        "description": "Adversaries may use DGAs to dynamically identify C2 domains, leading to frequent distinct DNS queries.",
        "detection_logic": "High-frequency DNS queries for algorithmically generated domains, or resolution followed by immediate TLS beaconing."
    },
    "T1090.003": {
        "technique_id": "T1090.003",
        "technique_name": "Proxy: Multi-hop Proxy",
        "tactic": "Command and Control",
        "tactic_id": "TA0011",
        "description": "Adversaries may chain multiple proxies or anonymizers (e.g. Tor, VPNs) to obscure their origin.",
        "detection_logic": "Connections matching known proxy/Tor exit node IP addresses or specialized JA4 proxy signatures."
    },
    "T1571": {
        "technique_id": "T1571",
        "technique_name": "Non-Standard Port",
        "tactic": "Command and Control",
        "tactic_id": "TA0011",
        "description": "Adversaries may communicate using a protocol and port pairing that are typically not associated.",
        "detection_logic": "TLS ClientHello handshake observed over non standard destination ports (outside 443)."
    },
    "T1040": {
        "technique_id": "T1040",
        "technique_name": "Cleartext Web Transmission",
        "tactic": "Credential Access",
        "tactic_id": "TA0006",
        "description": "Unencrypted HTTP requests expose session metadata or submitted forms to passive network capture.",
        "detection_logic": "Cleartext HTTP POST or PUT request sent over unencrypted ports (80, 8080, 8000)."
    }
}


class MitreMapper:
    """Provides MITRE ATT&CK enrichment and technique associations."""

    @staticmethod
    def map_technique(technique_id: str, evidence: Dict[str, Any], related_alert_id: Optional[str] = None) -> Dict[str, Any]:
        """
        Creates a complete MITRE mapping record backed by evidence.
        Requirement: Do not map a JA4 fingerprint directly to an attack technique
        without supporting forensic evidence.
        """
        technique = MITRE_CATALOG.get(technique_id, {
            "technique_id": technique_id,
            "technique_name": "Unspecified Security Behaviour",
            "tactic": "Command and Control",
            "tactic_id": "TA0011",
            "description": "Adversary network activity detected through heuristic or behavioural analysis.",
            "detection_logic": "Behavioural rule match with forensic indicators."
        })

        mapping = {
            "technique_id": technique["technique_id"],
            "technique_name": technique["technique_name"],
            "tactic": technique["tactic"],
            "tactic_id": technique.get("tactic_id", "TA0011"),
            "description": technique["description"],
            "detection_logic": technique["detection_logic"],
            "evidence": evidence,
            "related_alert_id": related_alert_id
        }

        # Persist or update reference in database
        try:
            database.store_mitre_mapping({
                "technique_id": technique["technique_id"],
                "technique_name": technique["technique_name"],
                "tactic": technique["tactic"],
                "description": technique["description"],
                "detection_logic": technique["detection_logic"]
            })
        except Exception:
            pass

        return mapping

    @staticmethod
    def get_all_techniques() -> List[Dict[str, Any]]:
        """Return all catalogued techniques."""
        return list(MITRE_CATALOG.values())
