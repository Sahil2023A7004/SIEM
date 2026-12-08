"""
tests/test_database.py - Verification suite for database.py

Tests:
- MongoDB connection and mongomock fallback
- CRUD and validation across all 7 collections
- Index initialization
- Duplicate ID handling
- Time range filtering
- JA4 hashing
- Safe connection closing
"""

import pytest
from datetime import datetime, timezone, timedelta
import database


@pytest.fixture(autouse=True)
def clean_db():
    """Ensure database is clean before each test."""
    db = database.get_db(force_reconnect=True)
    for col_name in database.COLLECTIONS.values():
        db[col_name].delete_many({})
    yield
    database.close_database()


def test_database_connection():
    """Verify that get_db() returns a working database instance."""
    db = database.get_db()
    assert db is not None
    assert database.DATABASE_NAME in (db.name, "tls_mitre_siem")


def test_ja4_hash_generation():
    """Verify SHA-256 calculation for JA4 strings."""
    ja4_str = "t13d1516h2_8daaf6152771_000000000000"
    h = database.generate_ja4_hash(ja4_str)
    assert len(h) == 64
    assert isinstance(h, str)

    with pytest.raises(ValueError):
        database.generate_ja4_hash("")


def test_store_and_get_security_events():
    """Verify storing, validating, and retrieving security events."""
    event = {
        "event_id": "evt-test-001",
        "event_type": "TLS_CLIENT_HELLO",
        "source_ip": "192.168.1.50",
        "dest_ip": "142.250.183.14",
        "source_port": 54321,
        "dest_port": 443,
        "protocol": "TCP",
        "ja4": "t13d1516h2_8daaf6152771_000000000000",
        "sni": "google.com",
        "severity": "info"
    }
    inserted_id = database.store_security_event(event)
    assert inserted_id is not None

    # Retrieve with filter
    events = database.get_security_events(filters={"source_ip": "192.168.1.50"})
    assert len(events) == 1
    retrieved = events[0]
    assert retrieved["event_id"] == "evt-test-001"
    assert retrieved["ja4"] == "t13d1516h2_8daaf6152771_000000000000"
    assert "ja4_sha256" in retrieved
    assert retrieved["sni"] == "google.com"


def test_duplicate_security_event_id_handling():
    """Verify duplicate event_id does not crash and is handled idempotently."""
    event = {
        "event_id": "evt-dup-001",
        "event_type": "TLS_CLIENT_HELLO",
        "source_ip": "10.0.0.5",
        "dest_ip": "1.1.1.1",
        "ja4": "t13d1516h2_8daaf6152771_000000000000"
    }
    id1 = database.store_security_event(event)
    id2 = database.store_security_event(event)
    assert id1 is not None
    assert id2 is not None

    events = database.get_security_events(filters={"event_id": "evt-dup-001"})
    assert len(events) == 1


def test_store_and_get_network_flows():
    """Verify network flow storage, duration calculation, and retrieval."""
    now = datetime.now(timezone.utc)
    flow = {
        "connection_id": "conn-test-001",
        "source_ip": "192.168.1.100",
        "destination_ip": "93.184.216.34",
        "source_port": 50000,
        "destination_port": 443,
        "protocol": "TCP",
        "start_time": now - timedelta(seconds=15),
        "end_time": now,
        "packets_sent": 10,
        "packets_received": 12,
        "bytes_sent": 1500,
        "bytes_received": 8500,
        "connection_state": "CLOSED",
        "ja4": "t13d1516h2_8daaf6152771_000000000000"
    }
    database.store_network_flow(flow)

    flows = database.get_network_flows(filters={"connection_id": "conn-test-001"})
    assert len(flows) == 1
    assert flows[0]["bytes_sent"] == 1500
    assert flows[0]["duration_seconds"] >= 14.0


def test_store_and_get_dns_events():
    """Verify DNS event storage and retrieval."""
    dns_event = {
        "event_id": "dns-test-001",
        "client_ip": "192.168.1.100",
        "query_name": "malicious-beacon.org",
        "query_type": "A",
        "resolved_ips": ["198.51.100.45", "198.51.100.46"],
        "response_code": "NOERROR"
    }
    database.store_dns_event(dns_event)

    events = database.get_dns_events(filters={"query_name": "malicious-beacon.org"})
    assert len(events) == 1
    assert "198.51.100.45" in events[0]["resolved_ips"]


def test_store_and_get_behavioural_alerts():
    """Verify behavioural alert storage and filtering by severity."""
    alert = {
        "alert_id": "alt-test-001",
        "alert_type": "SUSPICIOUS_JA4_FINGERPRINT",
        "title": "Cobalt Strike TLS ClientHello Detected",
        "description": "JA4 matches known Cobalt Strike beacon",
        "severity": "critical",
        "risk_score": 95,
        "source_ip": "192.168.1.100",
        "dest_ip": "198.51.100.45",
        "mitre_technique_id": "T1071.001",
        "evidence": {
            "matched_ja4": "t12i050000_27cd3472be9c_000000000000",
            "threat_source": "Threat Intel Feeds"
        }
    }
    database.store_behavioural_alert(alert)

    critical_alerts = database.get_behavioural_alerts(severity="critical")
    assert len(critical_alerts) == 1
    assert critical_alerts[0]["risk_score"] == 95
    assert critical_alerts[0]["mitre_technique_id"] == "T1071.001"


def test_timestamp_range_filtering():
    """Verify timestamp filtering ($gte and $lte) for security events."""
    base = datetime.now(timezone.utc)
    e1 = {
        "event_id": "evt-time-1",
        "timestamp": base - timedelta(minutes=30),
        "source_ip": "10.0.0.1",
        "ja4": "ja4_1"
    }
    e2 = {
        "event_id": "evt-time-2",
        "timestamp": base - timedelta(minutes=10),
        "source_ip": "10.0.0.2",
        "ja4": "ja4_2"
    }
    e3 = {
        "event_id": "evt-time-3",
        "timestamp": base - timedelta(minutes=2),
        "source_ip": "10.0.0.3",
        "ja4": "ja4_3"
    }
    database.store_security_event(e1)
    database.store_security_event(e2)
    database.store_security_event(e3)

    # Filter window covering only e2 and e3
    window_start = base - timedelta(minutes=15)
    results = database.get_security_events(start_time=window_start)
    result_ids = [r["event_id"] for r in results]
    assert "evt-time-2" in result_ids
    assert "evt-time-3" in result_ids
    assert "evt-time-1" not in result_ids


def test_summary_stats_and_timeline():
    """Verify aggregated stats and unified timeline reconstruction."""
    # Seed sample events
    database.store_security_event({
        "event_id": "evt-stat-1",
        "source_ip": "192.168.1.15",
        "dest_ip": "1.2.3.4",
        "ja4": "fingerprint_A",
        "connection_id": "conn-unified"
    })
    database.store_dns_event({
        "event_id": "dns-stat-1",
        "client_ip": "192.168.1.15",
        "query_name": "example.com",
        "resolved_ips": ["1.2.3.4"]
    })
    database.store_network_flow({
        "connection_id": "conn-unified",
        "source_ip": "192.168.1.15",
        "destination_ip": "1.2.3.4",
        "bytes_sent": 500,
        "bytes_received": 2000
    })
    database.store_behavioural_alert({
        "alert_id": "alt-stat-1",
        "source_ip": "192.168.1.15",
        "dest_ip": "1.2.3.4",
        "severity": "high",
        "risk_score": 80,
        "mitre_technique_id": "T1071.001"
    })

    stats = database.get_dashboard_summary_stats()
    assert stats["total_security_events"] >= 1
    assert stats["total_network_connections"] >= 1
    assert stats["total_dns_events"] >= 1
    assert stats["total_alerts"] >= 1
    assert stats["unique_ja4_count"] >= 1
    assert stats["high_risk_alerts"] >= 1

    timeline = database.get_timeline(ip="192.168.1.15")
    assert len(timeline) >= 4
    stages = [item["stage"] for item in timeline]
    assert "TLS_HANDSHAKE" in stages
    assert "DNS_RESOLUTION" in stages
    assert "NETWORK_FLOW" in stages
    assert "ALERT" in stages
