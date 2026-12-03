"""
tests/test_engine.py - Verification suite for Correlation, Behavioural Engine, and MITRE Mapper
"""

import pytest
from datetime import datetime, timezone, timedelta
import database
from engine.correlation import CorrelationEngine
from engine.behaviour import BehaviouralEngine
from engine.mitre_mapper import MitreMapper
from engine.detector import DetectionPipeline


@pytest.fixture(autouse=True)
def clean_db():
    db = database.get_db(force_reconnect=True)
    for col_name in database.COLLECTIONS.values():
        db[col_name].delete_many({})
    database.init_default_data(db)
    yield
    database.close_database()


def test_mitre_mapping_structure():
    """Verify MITRE mapper enriches alerts with tactic, technique, and evidence."""
    evidence = {"sample_key": "sample_val"}
    mapping = MitreMapper.map_technique("T1071.001", evidence, related_alert_id="alt-001")
    assert mapping["technique_id"] == "T1071.001"
    assert mapping["tactic"] == "Command and Control"
    assert mapping["evidence"] == evidence
    assert mapping["related_alert_id"] == "alt-001"


def test_dns_tls_correlation():
    """Verify correlation between a DNS query and a subsequent TLS connection."""
    corr = CorrelationEngine(dns_ttl_seconds=300)
    now = datetime.now(timezone.utc)

    # 1. Register DNS event
    dns_event = {
        "event_id": "dns-001",
        "client_ip": "192.168.1.55",
        "query_name": "target-service.com",
        "resolved_ips": ["93.184.216.34"],
        "timestamp": now - timedelta(seconds=2)
    }
    corr.register_dns_event(dns_event)

    # 2. Incoming TLS connection from same client to resolved IP
    tls_event = {
        "event_id": "evt-001",
        "source_ip": "192.168.1.55",
        "dest_ip": "93.184.216.34",
        "source_port": 50123,
        "dest_port": 443,
        "protocol": "TCP",
        "connection_id": "conn-001",
        "ja4": "t13d1516h2_8daaf6152771_000000000000",
        "timestamp": now
    }
    result = corr.correlate_tls_event(tls_event)
    assert result["is_correlated"] is True
    assert result["dns_event_id"] == "dns-001"
    assert result["correlated_domain"] == "target-service.com"


def test_flow_tls_correlation():
    """Verify correlation between network flow and TLS session."""
    corr = CorrelationEngine()
    now = datetime.now(timezone.utc)

    # Register TLS
    tls_event = {
        "event_id": "evt-tls-002",
        "source_ip": "10.0.0.5",
        "dest_ip": "10.0.0.100",
        "source_port": 40000,
        "dest_port": 443,
        "protocol": "TCP",
        "connection_id": "conn-xyz",
        "ja4": "t13d1516h2_sample_ja4",
        "timestamp": now
    }
    corr.correlate_tls_event(tls_event)

    # Network Flow with same connection_id
    flow = {
        "connection_id": "conn-xyz",
        "source_ip": "10.0.0.5",
        "destination_ip": "10.0.0.100",
        "source_port": 40000,
        "destination_port": 443,
        "protocol": "TCP",
        "bytes_sent": 1200,
        "bytes_received": 5000
    }
    corr_flow = corr.correlate_network_flow(flow)
    assert corr_flow["is_correlated"] is True
    assert corr_flow["associated_ja4"] == "t13d1516h2_sample_ja4"
    assert flow["ja4"] == "t13d1516h2_sample_ja4"


def test_threat_intel_ip_detection():
    """Verify detection when connection connects to known malicious IP."""
    behaviour = BehaviouralEngine()
    event = {
        "event_id": "evt-threat-ip",
        "source_ip": "192.168.1.10",
        "dest_ip": "198.51.100.45",  # In default threat intel seed
        "source_port": 50001,
        "dest_port": 443,
        "ja4": "t13d1516h2_some_fingerprint",
        "timestamp": datetime.now(timezone.utc)
    }
    alerts = behaviour.evaluate_tls_event(event)
    assert len(alerts) >= 1
    intel_alert = next(a for a in alerts if a["alert_type"] == "THREAT_INTEL_MATCH_IP")
    assert intel_alert["severity"] == "critical"
    assert intel_alert["mitre_technique_id"] == "T1071.001"
    assert "evidence" in intel_alert


def test_suspicious_ja4_detection():
    """Verify detection of suspicious JA4 fingerprint."""
    behaviour = BehaviouralEngine()
    event = {
        "event_id": "evt-threat-ja4",
        "source_ip": "192.168.1.20",
        "dest_ip": "203.0.113.10",
        "ja4": "t12i050000_27cd3472be9c_000000000000",  # Cobalt Strike seed
        "timestamp": datetime.now(timezone.utc)
    }
    alerts = behaviour.evaluate_tls_event(event)
    assert len(alerts) >= 1
    ja4_alert = next(a for a in alerts if a["alert_type"] == "SUSPICIOUS_JA4_FINGERPRINT")
    assert ja4_alert["mitre_technique_id"] == "T1071.001"
    assert ja4_alert["evidence"]["observed_ja4"] == "t12i050000_27cd3472be9c_000000000000"


def test_port_scanning_detection():
    """Verify detection of scanning multiple distinct destinations."""
    behaviour = BehaviouralEngine()
    src = "192.168.1.99"
    now = datetime.now(timezone.utc)

    # Trigger connections to 6 distinct destination IPs
    for i in range(1, 7):
        ev = {
            "event_id": f"evt-scan-{i}",
            "source_ip": src,
            "dest_ip": f"10.0.0.{i}",
            "ja4": "some_ja4",
            "timestamp": now + timedelta(seconds=i)
        }
        alerts = behaviour.evaluate_tls_event(ev)

    # The 5th or 6th should trigger NETWORK_SERVICE_DISCOVERY
    assert any(a["alert_type"] == "NETWORK_SERVICE_DISCOVERY" for a in alerts)
    scan_alert = next(a for a in alerts if a["alert_type"] == "NETWORK_SERVICE_DISCOVERY")
    assert scan_alert["mitre_technique_id"] == "T1046"


def test_exfiltration_volume_detection():
    """Verify detection of large data exfiltration flow."""
    behaviour = BehaviouralEngine()
    flow = {
        "connection_id": "conn-exfil-99",
        "source_ip": "192.168.1.10",
        "destination_ip": "203.0.113.88",
        "bytes_sent": 10 * 1024 * 1024,  # 10 MB > 5 MB
        "duration_seconds": 30
    }
    alerts = behaviour.evaluate_network_flow(flow)
    assert len(alerts) == 1
    assert alerts[0]["alert_type"] == "DATA_EXFILTRATION_VOLUME"
    assert alerts[0]["mitre_technique_id"] == "T1041"


def test_full_detection_pipeline():
    """Verify orchestrator coordinates storage, correlation, and alerts."""
    dns_event = {
        "event_id": "dns-pipe-1",
        "client_ip": "192.168.1.80",
        "query_name": "malicious-beacon.org",
        "resolved_ips": ["198.51.100.45"]
    }
    DetectionPipeline.process_dns_event(dns_event)

    tls_event = {
        "event_id": "tls-pipe-1",
        "source_ip": "192.168.1.80",
        "dest_ip": "198.51.100.45",
        "source_port": 52100,
        "dest_port": 443,
        "ja4": "t12i050000_27cd3472be9c_000000000000",
        "sni": "malicious-beacon.org"
    }
    event_id, alerts, corr_info = DetectionPipeline.process_security_event(tls_event)
    assert event_id is not None
    assert corr_info["is_correlated"] is True
    assert len(alerts) >= 1  # Should trigger threat intel IP / JA4 / domain
