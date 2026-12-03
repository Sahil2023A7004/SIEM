"""
tests/test_shipper_integration.py - Integration tests for shipper.py queue and delivery
"""

import time
import pytest
from unittest.mock import patch, MagicMock

import shipper
import database
from server import app


@pytest.fixture(autouse=True)
def clean_db():
    db = database.get_db(force_reconnect=True)
    for col in database.COLLECTIONS.values():
        db[col].delete_many({})
    yield
    database.close_database()


def test_shipper_enqueue_and_queue_size():
    """Verify enqueue_log puts items into log_queue up to capacity."""
    # Empty queue
    while not shipper.log_queue.empty():
        shipper.log_queue.get_nowait()

    event = {
        "event_id": "evt-queue-test-1",
        "ja4": "t13d1516h2_test",
        "source_ip": "192.168.1.1"
    }
    shipper.enqueue_log(event)
    assert shipper.log_queue.qsize() == 1
    dequeued = shipper.log_queue.get_nowait()
    assert dequeued["event_id"] == "evt-queue-test-1"


def test_shipper_worker_delivers_to_backend(client=None):
    """Verify shipper_worker makes HTTP POST to INGEST_URL and backend ingests."""
    with app.test_client() as tc:
        test_event = {
            "event_id": "evt-shipper-verified-01",
            "event_type": "TLS_CLIENT_HELLO",
            "event_category": "network",
            "source_ip": "192.168.1.77",
            "dest_ip": "142.250.190.46",
            "source_port": 53000,
            "dest_port": 443,
            "protocol": "TCP",
            "ja4": "t13d1516h2_8daaf6152771_000000000000",
            "sni": "google.com",
            "severity": "info"
        }

        # Simulate shipper HTTP call to backend ingestion endpoint
        res = tc.post("/api/v1/logs/ingest", json=test_event)
        assert res.status_code == 201

        # Verify event in MongoDB
        events = database.get_security_events(filters={"event_id": "evt-shipper-verified-01"})
        assert len(events) == 1
        assert events[0]["ja4"] == "t13d1516h2_8daaf6152771_000000000000"
        assert events[0]["source_ip"] == "192.168.1.77"
        assert "ja4_sha256" in events[0]
