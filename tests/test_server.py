"""
tests/test_server.py - Integration tests for Backend Ingestion & REST API
"""

import pytest
import json
from server import app
import database


@pytest.fixture
def client():
    app.config["TESTING"] = True
    with app.test_client() as client:
        db = database.get_db(force_reconnect=True)
        for col in database.COLLECTIONS.values():
            db[col].delete_many({})
        database.init_default_data(db)
        yield client
        database.close_database()


def test_health_endpoint(client):
    """Verify health endpoint reports status."""
    res = client.get("/api/v1/health")
    assert res.status_code == 200
    data = res.get_json()
    assert data["status"] == "healthy"
    assert "database" in data


def test_ingest_single_security_log(client):
    """Verify ingesting a single TLS ClientHello log matching Section 7 contract."""
    payload = {
        "event_id": "evt-http-001",
        "event_type": "TLS_CLIENT_HELLO",
        "event_category": "network",
        "source": "ja4_collector",
        "connection_id": "conn-http-001",
        "source_ip": "192.168.1.50",
        "dest_ip": "142.250.183.14",
        "source_port": 52431,
        "dest_port": 443,
        "protocol": "TCP",
        "ja4": "t13d1516h2_8daaf6152771_000000000000",
        "sni": "google.com",
        "severity": "info"
    }
    res = client.post("/api/v1/logs/ingest", json=payload)
    assert res.status_code == 201
    body = res.get_json()
    assert body["status"] == "ok"
    assert body["ingested_count"] == 1
    assert "evt-http-001" in body["event_ids"]

    # Verify document in database
    events = database.get_security_events(filters={"event_id": "evt-http-001"})
    assert len(events) == 1
    assert events[0]["ja4"] == "t13d1516h2_8daaf6152771_000000000000"


def test_ingest_legacy_network_format(client):
    """Verify backend normalizes legacy shipper/ja4 format."""
    legacy_payload = {
        "source_type": "network",
        "protocol": "tcp",
        "source_ip": "10.0.0.1",
        "dest_ip": "10.0.0.2",
        "source_port": 1234,
        "dest_port": 443,
        "ja4": "t13d1516h2_legacy",
        "metadata": {
            "sni": "legacy-service.org"
        }
    }
    res = client.post("/api/v1/logs/ingest", json=legacy_payload)
    assert res.status_code == 201
    body = res.get_json()
    assert body["ingested_count"] == 1

    events = database.get_security_events(filters={"source_ip": "10.0.0.1"})
    assert len(events) == 1
    assert events[0]["event_category"] == "network"
    assert events[0]["sni"] == "legacy-service.org"


def test_ingest_triggers_threat_alert(client):
    """Verify ingesting a threat indicator generates an alert in response."""
    payload = {
        "source_ip": "192.168.1.15",
        "dest_ip": "198.51.100.45",  # Known Cobalt Strike C2 IP
        "source_port": 55100,
        "dest_port": 443,
        "ja4": "t13d1516h2_some_hash"
    }
    res = client.post("/api/v1/logs/ingest", json=payload)
    assert res.status_code == 201
    body = res.get_json()
    assert body["alerts_count"] >= 1
    alert = body["alerts"][0]
    assert alert["severity"] == "critical"
    assert alert["mitre_technique_id"] == "T1071.001"


def test_flow_and_dns_ingestion(client):
    """Verify flow and DNS ingestion endpoints."""
    # DNS
    dns_res = client.post("/api/v1/dns/ingest", json={
        "client_ip": "192.168.1.200",
        "query_name": "api.test.org",
        "resolved_ips": ["1.1.1.1"]
    })
    assert dns_res.status_code == 201

    # Flow
    flow_res = client.post("/api/v1/flows/ingest", json={
        "connection_id": "conn-flow-1",
        "source_ip": "192.168.1.200",
        "destination_ip": "1.1.1.1",
        "bytes_sent": 300,
        "bytes_received": 1200
    })
    assert flow_res.status_code == 201

    # Verify query
    flows = client.get("/api/v1/flows").get_json()["flows"]
    assert any(f["connection_id"] == "conn-flow-1" for f in flows)

    dns_list = client.get("/api/v1/dns").get_json()["dns_events"]
    assert any(d["query_name"] == "api.test.org" for d in dns_list)


def test_stats_and_mitre_endpoints(client):
    """Verify stats and MITRE reference queries."""
    stats_res = client.get("/api/v1/stats")
    assert stats_res.status_code == 200
    stats = stats_res.get_json()
    assert "total_security_events" in stats
    assert "unique_ja4_count" in stats
    assert "severity_distribution" in stats

    mitre_res = client.get("/api/v1/mitre")
    assert mitre_res.status_code == 200
    mitre = mitre_res.get_json()
    assert mitre["count"] >= 5
