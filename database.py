"""
database.py - Database Layer for TLS MITRE ATT&CK Mapper (SIEM)

Manages connection, indexing, validation, storage, and retrieval across
all seven MongoDB collections:
1. security_events: JA4 fingerprints and TLS security events
2. network_flows: Connection statistics, packet/byte counts, and durations
3. dns_events: DNS queries, responses, and resolved IPs
4. behavioural_alerts: Behavioural anomaly alerts with risk scores & evidence
5. mitre_mappings: MITRE ATT&CK tactic/technique reference definitions
6. threat_intelligence: Malicious IPs, domains, and suspicious JA4 fingerprints
7. assets: Device inventory, IP-hostname bindings, and roles
"""

import os
import hashlib
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Union
import uuid

from pathlib import Path
from pymongo import MongoClient, ASCENDING, DESCENDING
from pymongo.errors import ConnectionFailure, DuplicateKeyError, ServerSelectionTimeoutError

from local_db import LocalStorageClient

# Storage configuration (defaults to persistent local storage inside project/data)
STORAGE_MODE = os.getenv("SIEM_STORAGE_MODE", "local").strip().lower()
DEFAULT_LOCAL_DB = str(Path(__file__).resolve().parent / "data" / "siem_local.db")
MONGO_URI = os.getenv("MONGO_URI", "mongodb://127.0.0.1:27017/")
DATABASE_NAME = os.getenv("MONGO_DB_NAME", "tls_mitre_siem")

COLLECTIONS = {
    "security_events": "security_events",
    "network_flows": "network_flows",
    "dns_events": "dns_events",
    "behavioural_alerts": "behavioural_alerts",
    "mitre_mappings": "mitre_mappings",
    "threat_intelligence": "threat_intelligence",
    "assets": "assets",
    "whitelist": "whitelist",
    "siem_rules": "siem_rules",
}

_client: Any = None
_db: Any = None
_is_mock: bool = False
_storage_backend: str = "local"


def _resolve_local_db_path() -> str:
    explicit = os.getenv("SIEM_DB_PATH")
    if explicit:
        return explicit
    if os.getenv("PYTEST_CURRENT_TEST"):
        return ":memory:"
    return DEFAULT_LOCAL_DB


# ---------------------------------------------------------------------------
# Connection & Lifecycle
# ---------------------------------------------------------------------------

def get_db(force_reconnect: bool = False):
    """
    Returns the database handle, connecting or reconnecting if needed.
    Defaults to persistent local SQLite storage (data/siem_local.db).
    Uses MongoDB only when SIEM_STORAGE_MODE=mongodb is explicitly set.
    """
    global _client, _db, _is_mock, _storage_backend

    if _db is not None and not force_reconnect:
        return _db

    if force_reconnect and _client is not None:
        try:
            _client.close()
        except Exception:
            pass
        _client = None
        _db = None

    storage_mode = os.getenv("SIEM_STORAGE_MODE", STORAGE_MODE).strip().lower()
    connected = False

    if storage_mode == "mongodb":
        uris_to_try = [MONGO_URI]
        if "127.0.0.1" in MONGO_URI:
            uris_to_try.append(MONGO_URI.replace("127.0.0.1", "localhost"))
        elif "localhost" in MONGO_URI:
            uris_to_try.append(MONGO_URI.replace("localhost", "127.0.0.1"))

        last_error = None
        for target_uri in uris_to_try:
            try:
                client = MongoClient(target_uri, serverSelectionTimeoutMS=2000)
                client.admin.command("ping")
                _client = client
                _db = _client[DATABASE_NAME]
                _is_mock = False
                _storage_backend = "mongodb"
                print(f"[DATABASE] Connected to live MongoDB at {target_uri} [{DATABASE_NAME}]")
                connected = True
                break
            except (ConnectionFailure, ServerSelectionTimeoutError, Exception) as exc:
                last_error = exc

        if not connected:
            print(f"[DATABASE WARNING] MongoDB unreachable ({last_error}); falling back to local storage.")

    if not connected:
        db_path = _resolve_local_db_path()
        _client = LocalStorageClient(db_path)
        _db = _client[DATABASE_NAME]
        _is_mock = False
        _storage_backend = "local"
        if db_path != ":memory:":
            print(f"[DATABASE] Using persistent local storage at {db_path} [{DATABASE_NAME}]")

    init_indexes(_db)
    init_default_data(_db)
    return _db


def connect_database():
    """
    Backward-compatible helper that connects to the database
    and returns the 'security_events' collection.
    """
    db = get_db()
    return db[COLLECTIONS["security_events"]]


def get_collection(name: str):
    """Return a collection by logical name."""
    db = get_db()
    actual_name = COLLECTIONS.get(name, name)
    return db[actual_name]


def close_database():
    """Close the active database connection safely."""
    global _client, _db, _is_mock
    if _client is not None:
        try:
            _client.close()
        except Exception:
            pass
    _client = None
    _db = None
    _is_mock = False
    print("[DATABASE] MongoDB connection closed.")


def is_mock_active() -> bool:
    """Return True if currently operating on the in-memory fallback."""
    return _is_mock


# ---------------------------------------------------------------------------
# Index Management
# ---------------------------------------------------------------------------

def init_indexes(db: Any):
    """Create indexes for all collections to guarantee fast query performance."""
    try:
        # 1. security_events
        sec = db[COLLECTIONS["security_events"]]
        sec.create_index([("event_id", ASCENDING)], unique=True, sparse=True)
        sec.create_index([("ja4", ASCENDING)])
        sec.create_index([("ja4_sha256", ASCENDING)])
        sec.create_index([("source_ip", ASCENDING)])
        sec.create_index([("dest_ip", ASCENDING)])
        sec.create_index([("connection_id", ASCENDING)])
        sec.create_index([("timestamp", DESCENDING)])
        sec.create_index([("event_type", ASCENDING)])
        sec.create_index([("severity", ASCENDING)])

        # 2. network_flows
        flows = db[COLLECTIONS["network_flows"]]
        flows.create_index([("connection_id", ASCENDING)], unique=True, sparse=True)
        flows.create_index([("source_ip", ASCENDING)])
        flows.create_index([("destination_ip", ASCENDING)])
        flows.create_index([("ja4", ASCENDING)])
        flows.create_index([("start_time", DESCENDING)])

        # 3. dns_events
        dns = db[COLLECTIONS["dns_events"]]
        dns.create_index([("event_id", ASCENDING)], unique=True, sparse=True)
        dns.create_index([("query_name", ASCENDING)])
        dns.create_index([("resolved_ips", ASCENDING)])
        dns.create_index([("client_ip", ASCENDING)])
        dns.create_index([("timestamp", DESCENDING)])

        # 4. behavioural_alerts
        alerts = db[COLLECTIONS["behavioural_alerts"]]
        alerts.create_index([("alert_id", ASCENDING)], unique=True, sparse=True)
        alerts.create_index([("source_ip", ASCENDING)])
        alerts.create_index([("dest_ip", ASCENDING)])
        alerts.create_index([("severity", ASCENDING)])
        alerts.create_index([("risk_score", DESCENDING)])
        alerts.create_index([("mitre_technique_id", ASCENDING)])
        alerts.create_index([("created_at", DESCENDING)])

        # 5. mitre_mappings
        mitre = db[COLLECTIONS["mitre_mappings"]]
        mitre.create_index([("technique_id", ASCENDING)], unique=True)
        mitre.create_index([("tactic", ASCENDING)])

        # 6. threat_intelligence
        threat = db[COLLECTIONS["threat_intelligence"]]
        threat.create_index([("indicator_value", ASCENDING)], unique=True)
        threat.create_index([("indicator_type", ASCENDING)])

        # 7. assets
        assets = db[COLLECTIONS["assets"]]
        assets.create_index([("ip_address", ASCENDING)], unique=True)
        assets.create_index([("hostname", ASCENDING)])

        # 8. whitelist
        wl = db[COLLECTIONS["whitelist"]]
        wl.create_index([("indicator_value", ASCENDING)], unique=True)
        wl.create_index([("indicator_type", ASCENDING)])

        # 9. siem_rules
        rules = db[COLLECTIONS["siem_rules"]]
        rules.create_index([("rule_id", ASCENDING)], unique=True)
    except Exception as e:
        print(f"[DATABASE WARNING] Index creation warning: {e}")


# ---------------------------------------------------------------------------
# Default MITRE & Threat Intelligence Seed Data
# ---------------------------------------------------------------------------

DEFAULT_MITRE_TECHNIQUES = [
    {
        "technique_id": "T1071.001",
        "technique_name": "Web Protocols: HTTPS/TLS",
        "tactic": "Command and Control",
        "description": "Adversaries may communicate using application layer protocols (HTTPS/TLS) to blend with normal network traffic.",
        "detection_logic": "Identification of unusual JA4 fingerprints, connections to unclassified domains, or anomalous TLS parameters."
    },
    {
        "technique_id": "T1573.002",
        "technique_name": "Encrypted Channel: Asymmetric Cryptography",
        "tactic": "Command and Control",
        "description": "Adversaries may employ asymmetric encryption with TLS handshakes to conceal command-and-control communications.",
        "detection_logic": "Suspicious TLS ClientHello metadata, self-signed certificates, or known adversary JA4 fingerprints."
    },
    {
        "technique_id": "T1041",
        "technique_name": "Exfiltration Over C2 Channel",
        "tactic": "Exfiltration",
        "description": "Adversaries may steal data by sending it through existing encrypted command and control channels.",
        "detection_logic": "Abnormal traffic volume, high byte count from internal host to external destination over TLS."
    },
    {
        "technique_id": "T1046",
        "technique_name": "Network Service Discovery",
        "tactic": "Discovery",
        "description": "Adversaries may attempt to enumerate network services by probing numerous remote hosts or ports.",
        "detection_logic": "Rapid connection attempts across multiple destination IPs in a brief time window (port scanning / host sweep)."
    },
    {
        "technique_id": "T1568.002",
        "technique_name": "Dynamic Resolution: Domain Generation Algorithms",
        "tactic": "Command and Control",
        "description": "Adversaries may use DGAs to dynamically identify C2 domains, leading to frequent distinct DNS queries.",
        "detection_logic": "Unusual DNS query frequency, high entropy domain names, or repeated queries with NXDOMAIN responses."
    },
    {
        "technique_id": "T1090.003",
        "technique_name": "Proxy: Multi-hop Proxy",
        "tactic": "Command and Control",
        "description": "Adversaries may chain multiple proxies or anonymizers (e.g., Tor, VPNs) to obscure their origin.",
        "detection_logic": "Connections matching known proxy/Tor exit node IP addresses or specialized JA4 proxy signatures."
    }
]

DEFAULT_THREAT_INTEL = [
    {
        "indicator_type": "ip",
        "indicator_value": "198.51.100.45",
        "threat_type": "C2 Server",
        "severity": "critical",
        "description": "Known Cobalt Strike C2 server",
        "mitre_technique_id": "T1071.001"
    },
    {
        "indicator_type": "ip",
        "indicator_value": "203.0.113.88",
        "threat_type": "Exfiltration Endpoint",
        "severity": "high",
        "description": "Known adversary data exfiltration endpoint",
        "mitre_technique_id": "T1041"
    },
    {
        "indicator_type": "domain",
        "indicator_value": "c2-update-service.com",
        "threat_type": "Malicious Domain",
        "severity": "critical",
        "description": "Adversary infrastructure domain for remote access trojan",
        "mitre_technique_id": "T1071.001"
    },
    {
        "indicator_type": "domain",
        "indicator_value": "malicious-beacon.org",
        "threat_type": "Beacon Domain",
        "severity": "high",
        "description": "Observed in active malware campaigns",
        "mitre_technique_id": "T1568.002"
    },
    {
        "indicator_type": "ja4",
        "indicator_value": "t11i030200_a1b2c3d4e5f6_000000000000",
        "threat_type": "Malicious Client Fingerprint",
        "severity": "high",
        "description": "JA4 fingerprint associated with legacy custom malware agent / Metasploit payload",
        "mitre_technique_id": "T1573.002"
    },
    {
        "indicator_type": "ja4",
        "indicator_value": "t12i050000_27cd3472be9c_000000000000",
        "threat_type": "Cobalt Strike Beacon",
        "severity": "critical",
        "description": "JA4 fingerprint corresponding to raw Cobalt Strike default TLS ClientHello",
        "mitre_technique_id": "T1071.001"
    }
]


def init_default_data(db: Any):
    """Seed reference MITRE mappings and threat intelligence indicators if empty."""
    try:
        mitre_col = db[COLLECTIONS["mitre_mappings"]]
        for mapping in DEFAULT_MITRE_TECHNIQUES:
            mitre_col.update_one(
                {"technique_id": mapping["technique_id"]},
                {"$setOnInsert": mapping},
                upsert=True
            )

        threat_col = db[COLLECTIONS["threat_intelligence"]]
        for threat in DEFAULT_THREAT_INTEL:
            threat_col.update_one(
                {"indicator_value": threat["indicator_value"]},
                {"$setOnInsert": threat},
                upsert=True
            )
    except Exception as e:
        print(f"[DATABASE WARNING] Default data seed warning: {e}")


# ---------------------------------------------------------------------------
# Utility Helpers
# ---------------------------------------------------------------------------

def generate_ja4_hash(ja4_fingerprint: str) -> str:
    """Generate SHA-256 hash of the complete JA4 fingerprint string."""
    if not isinstance(ja4_fingerprint, str) or not ja4_fingerprint.strip():
        raise ValueError("A valid JA4 fingerprint string is required.")
    return hashlib.sha256(ja4_fingerprint.encode("utf-8")).hexdigest()


def normalize_timestamp(ts: Any) -> datetime:
    """Ensure timestamp is a Python datetime in UTC."""
    if isinstance(ts, datetime):
        if ts.tzinfo is None:
            return ts.replace(tzinfo=timezone.utc)
        return ts.astimezone(timezone.utc)
    if isinstance(ts, (int, float)):
        return datetime.fromtimestamp(ts, tz=timezone.utc)
    if isinstance(ts, str):
        try:
            cleaned = ts.replace("Z", "+00:00")
            dt = datetime.fromisoformat(cleaned)
            if dt.tzinfo is None:
                return dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc)
        except Exception:
            pass
    return datetime.now(timezone.utc)


def ensure_iso(ts: Any) -> str:
    """Return an ISO 8601 formatted UTC timestamp string."""
    dt = normalize_timestamp(ts)
    return dt.isoformat()


# ---------------------------------------------------------------------------
# Validation Functions
# ---------------------------------------------------------------------------

def validate_security_event(doc: Dict[str, Any]) -> Dict[str, Any]:
    """Validate and normalize a security event document per Section 7 Contract."""
    if not isinstance(doc, dict):
        raise TypeError("Security event must be a dictionary.")

    d = doc.copy()
    d.setdefault("event_id", f"evt-{uuid.uuid4().hex[:12]}")
    d.setdefault("event_type", "TLS_CLIENT_HELLO" if d.get("ja4") else "TCP")
    d.setdefault("event_category", "network")
    d.setdefault("timestamp", datetime.now(timezone.utc))
    d["timestamp"] = normalize_timestamp(d["timestamp"])
    d.setdefault("source", "ja4_collector")
    d.setdefault("severity", "info")
    d.setdefault("protocol", "TCP")

    # If nested metadata exists from ja4.py, promote sni
    if "metadata" in d and isinstance(d["metadata"], dict):
        if not d.get("sni") and d["metadata"].get("sni"):
            d["sni"] = d["metadata"]["sni"]

    # Generate JA4 SHA-256 if ja4 fingerprint is present
    if d.get("ja4"):
        d["ja4_sha256"] = generate_ja4_hash(str(d["ja4"]))

    return d


def validate_network_flow(doc: Dict[str, Any]) -> Dict[str, Any]:
    """Validate and normalize a network flow document per Section 8 Contract."""
    if not isinstance(doc, dict):
        raise TypeError("Network flow must be a dictionary.")

    d = doc.copy()
    d.setdefault("connection_id", f"conn-{uuid.uuid4().hex[:12]}")
    d.setdefault("protocol", "TCP")
    d.setdefault("packets_sent", 0)
    d.setdefault("packets_received", 0)
    d.setdefault("bytes_sent", 0)
    d.setdefault("bytes_received", 0)
    d.setdefault("connection_state", "ESTABLISHED")

    start = d.get("start_time")
    d["start_time"] = normalize_timestamp(start) if start else datetime.now(timezone.utc)
    end = d.get("end_time")
    d["end_time"] = normalize_timestamp(end) if end else d["start_time"]

    if "duration_seconds" not in d or d["duration_seconds"] is None:
        delta = (d["end_time"] - d["start_time"]).total_seconds()
        d["duration_seconds"] = max(0.0, round(delta, 3))

    return d


def validate_dns_event(doc: Dict[str, Any]) -> Dict[str, Any]:
    """Validate and normalize a DNS event document."""
    if not isinstance(doc, dict):
        raise TypeError("DNS event must be a dictionary.")

    d = doc.copy()
    d.setdefault("event_id", f"dns-{uuid.uuid4().hex[:12]}")
    d.setdefault("event_type", "DNS_QUERY")
    d.setdefault("timestamp", datetime.now(timezone.utc))
    d["timestamp"] = normalize_timestamp(d["timestamp"])
    d.setdefault("resolved_ips", [])
    if isinstance(d.get("resolved_ips"), str):
        d["resolved_ips"] = [d["resolved_ips"]]
    return d


def validate_behavioural_alert(doc: Dict[str, Any]) -> Dict[str, Any]:
    """Validate and normalize a behavioural alert document."""
    if not isinstance(doc, dict):
        raise TypeError("Behavioural alert must be a dictionary.")

    d = doc.copy()
    d.setdefault("alert_id", f"alt-{uuid.uuid4().hex[:12]}")
    d.setdefault("severity", "medium")
    d.setdefault("risk_score", 50)
    d.setdefault("created_at", datetime.now(timezone.utc))
    d["created_at"] = normalize_timestamp(d["created_at"])
    d.setdefault("evidence", {})
    return d


# ---------------------------------------------------------------------------
# Insertion Functions
# ---------------------------------------------------------------------------

def store_event(event: Dict[str, Any]) -> str:
    """
    Store a security event with duplicate handling.
    Backward-compatible with original database.py function.
    """
    col = get_collection("security_events")
    document = validate_security_event(event)
    event_id = document.get("event_id")

    try:
        if event_id:
            col.update_one({"event_id": event_id}, {"$setOnInsert": document}, upsert=True)
            # If this is a server response event, link response fields onto the paired request event
            if document.get("direction") == "response" and document.get("connection_id"):
                conn_id = document["connection_id"]
                req_doc = col.find_one({"connection_id": conn_id, "direction": {"$ne": "response"}})
                if req_doc and req_doc.get("event_id"):
                    col.update_one(
                        {"event_id": req_doc["event_id"]},
                        {
                            "$set": {
                                "res_ip": document.get("source_ip"),
                                "res_port": document.get("source_port"),
                                "res_status": document.get("res_status") or document.get("event_type"),
                                "res_ja4s": document.get("ja4s"),
                                "res_tls_version": document.get("res_tls_version"),
                                "res_cipher": document.get("res_cipher"),
                                "res_server": document.get("res_server"),
                                "res_content_type": document.get("res_content_type"),
                                "res_timestamp": document.get("timestamp"),
                            }
                        },
                    )
            return event_id
        else:
            result = col.insert_one(document)
            return str(result.inserted_id)
    except DuplicateKeyError:
        return str(event_id)


def store_ja4_event(event: Dict[str, Any]) -> str:
    """Store an event containing a JA4 fingerprint."""
    if not isinstance(event, dict):
        raise TypeError("Event must be a dictionary.")
    if not event.get("ja4"):
        raise ValueError("Event does not contain a JA4 fingerprint.")
    return store_event(event)


def store_security_event(event: Dict[str, Any]) -> str:
    """Explicitly store a security event."""
    return store_event(event)


def store_network_flow(flow: Dict[str, Any]) -> str:
    """Store or update a network flow record by connection_id."""
    col = get_collection("network_flows")
    document = validate_network_flow(flow)
    conn_id = document.get("connection_id")

    try:
        if conn_id:
            col.update_one({"connection_id": conn_id}, {"$set": document}, upsert=True)
            # Enrich paired request event with flow byte/duration counters if present
            sec_col = get_collection("security_events")
            req_doc = sec_col.find_one({"connection_id": conn_id, "direction": {"$ne": "response"}})
            if req_doc and req_doc.get("event_id"):
                sec_col.update_one(
                    {"event_id": req_doc["event_id"]},
                    {
                        "$set": {
                            "res_bytes": int(document.get("bytes_received", 0)),
                            "req_bytes": int(document.get("bytes_sent", 0)),
                            "res_packets": int(document.get("packets_received", 0)),
                            "flow_duration": float(document.get("duration_seconds", 0.0)),
                        }
                    },
                )
            return conn_id
        else:
            result = col.insert_one(document)
            return str(result.inserted_id)
    except DuplicateKeyError:
        return str(conn_id)


def store_dns_event(dns_event: Dict[str, Any]) -> str:
    """Store a DNS event."""
    col = get_collection("dns_events")
    document = validate_dns_event(dns_event)
    event_id = document.get("event_id")

    try:
        if event_id:
            col.update_one({"event_id": event_id}, {"$setOnInsert": document}, upsert=True)
            return event_id
        else:
            result = col.insert_one(document)
            return str(result.inserted_id)
    except DuplicateKeyError:
        return str(event_id)


def store_behavioural_alert(alert: Dict[str, Any]) -> str:
    """Store a behavioural alert."""
    col = get_collection("behavioural_alerts")
    document = validate_behavioural_alert(alert)
    alert_id = document.get("alert_id")

    try:
        if alert_id:
            col.update_one({"alert_id": alert_id}, {"$setOnInsert": document}, upsert=True)
            return alert_id
        else:
            result = col.insert_one(document)
            return str(result.inserted_id)
    except DuplicateKeyError:
        return str(alert_id)


def store_mitre_mapping(mapping: Dict[str, Any]) -> str:
    """Store or update a MITRE ATT&CK reference mapping."""
    if not isinstance(mapping, dict) or "technique_id" not in mapping:
        raise ValueError("MITRE mapping must contain technique_id.")
    col = get_collection("mitre_mappings")
    tech_id = mapping["technique_id"]
    res = col.update_one({"technique_id": tech_id}, {"$set": mapping}, upsert=True)
    if res.upserted_id:
        return str(res.upserted_id)
    existing = col.find_one({"technique_id": tech_id})
    return str(existing["_id"]) if existing else tech_id


def store_threat_intel(indicator: Dict[str, Any]) -> str:
    """Store or update a threat intelligence indicator."""
    if not isinstance(indicator, dict) or "indicator_value" not in indicator:
        raise ValueError("Threat intelligence must contain indicator_value.")
    col = get_collection("threat_intelligence")
    val = indicator["indicator_value"]
    res = col.update_one({"indicator_value": val}, {"$set": indicator}, upsert=True)
    if res.upserted_id:
        return str(res.upserted_id)
    existing = col.find_one({"indicator_value": val})
    return str(existing["_id"]) if existing else val


def store_whitelist_entry(entry: Dict[str, Any]) -> str:
    """Store or update a trusted whitelist indicator (ja4, ip, domain, port)."""
    if not isinstance(entry, dict) or "indicator_value" not in entry:
        raise ValueError("Whitelist entry must contain indicator_value.")
    col = get_collection("whitelist")
    val = str(entry["indicator_value"])
    doc = dict(entry)
    doc.setdefault("created_at", datetime.now(timezone.utc))
    res = col.update_one({"indicator_value": val}, {"$set": doc}, upsert=True)
    if res.upserted_id:
        return str(res.upserted_id)
    existing = col.find_one({"indicator_value": val})
    return str(existing["_id"]) if existing else val


def get_whitelist(indicator_value: Optional[str] = None, indicator_type: Optional[str] = None) -> List[Dict[str, Any]]:
    """Retrieve trusted whitelist entries."""
    col = get_collection("whitelist")
    query: Dict[str, Any] = {}
    if indicator_value is not None:
        query["indicator_value"] = str(indicator_value)
    if indicator_type:
        query["indicator_type"] = indicator_type
    return [_clean_doc(d) for d in col.find(query)]


def delete_list_entry(list_type: str, indicator_value: str) -> int:
    """Delete an indicator from blacklist (threat_intelligence) or whitelist."""
    col_key = "whitelist" if list_type == "whitelist" else "threat_intelligence"
    col = get_collection(col_key)
    res = col.delete_many({"indicator_value": str(indicator_value)})
    return int(getattr(res, "deleted_count", 0))


def get_siem_rules() -> Dict[str, Any]:
    """Load persisted correlation & detection rule configuration, falling back to schema defaults."""
    from siem_validation import RULE_SCHEMA

    defaults = {k: spec["default"] for k, spec in RULE_SCHEMA.items()}
    col = get_collection("siem_rules")
    doc = col.find_one({"rule_id": "global_rules"})
    if doc:
        for k in defaults:
            if k in doc:
                defaults[k] = doc[k]
    return defaults


def save_siem_rules(rules: Dict[str, Any]) -> Dict[str, Any]:
    """Persist validated correlation & detection rule configuration."""
    col = get_collection("siem_rules")
    doc = dict(rules)
    doc["rule_id"] = "global_rules"
    doc["updated_at"] = datetime.now(timezone.utc)
    col.update_one({"rule_id": "global_rules"}, {"$set": doc}, upsert=True)
    return _clean_doc(doc)


def store_asset(asset: Dict[str, Any]) -> str:
    """Store or update an asset record by ip_address."""
    if not isinstance(asset, dict) or "ip_address" not in asset:
        raise ValueError("Asset must contain ip_address.")
    col = get_collection("assets")
    ip = asset["ip_address"]
    res = col.update_one({"ip_address": ip}, {"$set": asset}, upsert=True)
    if res.upserted_id:
        return str(res.upserted_id)
    existing = col.find_one({"ip_address": ip})
    return str(existing["_id"]) if existing else ip


# ---------------------------------------------------------------------------
# Retrieval Functions with Filtering & Timestamps
# ---------------------------------------------------------------------------

def _clean_doc(doc: Dict[str, Any]) -> Dict[str, Any]:
    """Helper to convert MongoDB _id to string and datetimes to ISO format."""
    if not doc:
        return doc
    clean = dict(doc)
    if "_id" in clean:
        clean["_id"] = str(clean["_id"])
    for k, v in list(clean.items()):
        if isinstance(v, datetime):
            clean[k] = v.isoformat()
    return clean


def get_security_events(
    filters: Optional[Dict[str, Any]] = None,
    start_time: Optional[Union[datetime, str]] = None,
    end_time: Optional[Union[datetime, str]] = None,
    limit: int = 100,
    skip: int = 0,
    sort_desc: bool = True
) -> List[Dict[str, Any]]:
    """Retrieve security events using criteria, time boundaries, and pagination."""
    col = get_collection("security_events")
    query: Dict[str, Any] = dict(filters or {})

    # Time bounds
    time_filter: Dict[str, Any] = {}
    if start_time:
        time_filter["$gte"] = normalize_timestamp(start_time)
    if end_time:
        time_filter["$lte"] = normalize_timestamp(end_time)
    if time_filter:
        query["timestamp"] = time_filter

    direction = DESCENDING if sort_desc else ASCENDING
    cursor = col.find(query).sort("timestamp", direction).skip(skip).limit(limit)
    return [_clean_doc(d) for d in cursor]


def get_network_flows(
    filters: Optional[Dict[str, Any]] = None,
    start_time: Optional[Union[datetime, str]] = None,
    end_time: Optional[Union[datetime, str]] = None,
    limit: int = 100,
    skip: int = 0
) -> List[Dict[str, Any]]:
    """Retrieve network flow records."""
    col = get_collection("network_flows")
    query: Dict[str, Any] = dict(filters or {})

    time_filter: Dict[str, Any] = {}
    if start_time:
        time_filter["$gte"] = normalize_timestamp(start_time)
    if end_time:
        time_filter["$lte"] = normalize_timestamp(end_time)
    if time_filter:
        query["start_time"] = time_filter

    cursor = col.find(query).sort("start_time", DESCENDING).skip(skip).limit(limit)
    return [_clean_doc(d) for d in cursor]


def get_dns_events(
    filters: Optional[Dict[str, Any]] = None,
    start_time: Optional[Union[datetime, str]] = None,
    end_time: Optional[Union[datetime, str]] = None,
    limit: int = 100,
    skip: int = 0
) -> List[Dict[str, Any]]:
    """Retrieve DNS query and response events."""
    col = get_collection("dns_events")
    query: Dict[str, Any] = dict(filters or {})

    time_filter: Dict[str, Any] = {}
    if start_time:
        time_filter["$gte"] = normalize_timestamp(start_time)
    if end_time:
        time_filter["$lte"] = normalize_timestamp(end_time)
    if time_filter:
        query["timestamp"] = time_filter

    cursor = col.find(query).sort("timestamp", DESCENDING).skip(skip).limit(limit)
    return [_clean_doc(d) for d in cursor]


def get_behavioural_alerts(
    filters: Optional[Dict[str, Any]] = None,
    start_time: Optional[Union[datetime, str]] = None,
    end_time: Optional[Union[datetime, str]] = None,
    severity: Optional[str] = None,
    limit: int = 100,
    skip: int = 0
) -> List[Dict[str, Any]]:
    """Retrieve behavioural alerts with severity and time filtering."""
    col = get_collection("behavioural_alerts")
    query: Dict[str, Any] = dict(filters or {})

    if severity:
        query["severity"] = severity

    time_filter: Dict[str, Any] = {}
    if start_time:
        time_filter["$gte"] = normalize_timestamp(start_time)
    if end_time:
        time_filter["$lte"] = normalize_timestamp(end_time)
    if time_filter:
        query["created_at"] = time_filter

    cursor = col.find(query).sort("created_at", DESCENDING).skip(skip).limit(limit)
    return [_clean_doc(d) for d in cursor]


def get_mitre_mappings(technique_id: Optional[str] = None, tactic: Optional[str] = None) -> List[Dict[str, Any]]:
    """Retrieve MITRE ATT&CK reference definitions."""
    col = get_collection("mitre_mappings")
    query: Dict[str, Any] = {}
    if technique_id:
        query["technique_id"] = technique_id
    if tactic:
        query["tactic"] = tactic
    cursor = col.find(query).sort("technique_id", ASCENDING)
    return [_clean_doc(d) for d in cursor]


def get_threat_intel(indicator_value: Optional[str] = None, indicator_type: Optional[str] = None) -> List[Dict[str, Any]]:
    """Retrieve threat intelligence indicators."""
    col = get_collection("threat_intelligence")
    query: Dict[str, Any] = {}
    if indicator_value:
        query["indicator_value"] = indicator_value
    if indicator_type:
        query["indicator_type"] = indicator_type
    cursor = col.find(query)
    return [_clean_doc(d) for d in cursor]


def get_assets(ip: Optional[str] = None) -> List[Dict[str, Any]]:
    """Retrieve asset records."""
    col = get_collection("assets")
    query = {"ip_address": ip} if ip else {}
    cursor = col.find(query)
    return [_clean_doc(d) for d in cursor]


def get_dashboard_summary_stats() -> Dict[str, Any]:
    """Calculate aggregated stats required for the SIEM analyst dashboard."""
    db = get_db()
    sec_col = db[COLLECTIONS["security_events"]]
    flow_col = db[COLLECTIONS["network_flows"]]
    dns_col = db[COLLECTIONS["dns_events"]]
    alert_col = db[COLLECTIONS["behavioural_alerts"]]

    total_events = sec_col.count_documents({})
    total_connections = flow_col.count_documents({})
    total_dns = dns_col.count_documents({})
    total_alerts = alert_col.count_documents({})

    # Unique JA4 fingerprints
    unique_ja4s = [x for x in sec_col.distinct("ja4") if x]

    # High / Critical risk alerts
    high_risk_alerts = alert_col.count_documents({"severity": {"$in": ["high", "critical"]}})

    # Severity distribution
    severity_dist = {
        "critical": alert_col.count_documents({"severity": "critical"}),
        "high": alert_col.count_documents({"severity": "high"}),
        "medium": alert_col.count_documents({"severity": "medium"}),
        "low": alert_col.count_documents({"severity": "low"}),
        "info": alert_col.count_documents({"severity": "info"}),
    }

    return {
        "total_security_events": total_events,
        "total_network_connections": total_connections,
        "unique_ja4_count": len(unique_ja4s),
        "unique_ja4_fingerprints": unique_ja4s[:20],
        "total_dns_events": total_dns,
        "total_alerts": total_alerts,
        "high_risk_alerts": high_risk_alerts,
        "severity_distribution": severity_dist,
        "is_mock_storage": _is_mock,
        "storage_mode": _storage_backend,
    }


def get_timeline(ip: Optional[str] = None, connection_id: Optional[str] = None, limit: int = 150) -> List[Dict[str, Any]]:
    """
    Construct a unified, chronologically sorted timeline across
    DNS events, TLS events, network flows, and alerts.
    """
    timeline: List[Dict[str, Any]] = []

    # 1. Security events
    sec_query: Dict[str, Any] = {}
    if connection_id:
        sec_query["connection_id"] = connection_id
    elif ip:
        sec_query["$or"] = [{"source_ip": ip}, {"dest_ip": ip}]
    sec_events = get_security_events(filters=sec_query, limit=limit)
    for e in sec_events:
        timeline.append({
            "stage": "TLS_HANDSHAKE",
            "timestamp": e.get("timestamp"),
            "source_ip": e.get("source_ip"),
            "dest_ip": e.get("dest_ip"),
            "source_port": e.get("source_port"),
            "dest_port": e.get("dest_port"),
            "ja4": e.get("ja4"),
            "sni": e.get("sni"),
            "connection_id": e.get("connection_id"),
            "event_id": e.get("event_id"),
            "summary": f"TLS ClientHello observed with JA4 [{e.get('ja4')}] to {e.get('sni') or e.get('dest_ip')}",
            "raw": e
        })

    # 2. DNS events
    dns_query: Dict[str, Any] = {}
    if ip:
        dns_query["$or"] = [{"client_ip": ip}, {"resolved_ips": ip}]
    dns_events = get_dns_events(filters=dns_query, limit=limit)
    for d in dns_events:
        timeline.append({
            "stage": "DNS_RESOLUTION",
            "timestamp": d.get("timestamp"),
            "client_ip": d.get("client_ip"),
            "query_name": d.get("query_name"),
            "resolved_ips": d.get("resolved_ips"),
            "event_id": d.get("event_id"),
            "summary": f"DNS resolution for '{d.get('query_name')}' -> {d.get('resolved_ips')}",
            "raw": d
        })

    # 3. Network flows
    flow_query: Dict[str, Any] = {}
    if connection_id:
        flow_query["connection_id"] = connection_id
    elif ip:
        flow_query["$or"] = [{"source_ip": ip}, {"destination_ip": ip}]
    flows = get_network_flows(filters=flow_query, limit=limit)
    for f in flows:
        timeline.append({
            "stage": "NETWORK_FLOW",
            "timestamp": f.get("start_time"),
            "source_ip": f.get("source_ip"),
            "dest_ip": f.get("destination_ip"),
            "bytes_sent": f.get("bytes_sent"),
            "bytes_received": f.get("bytes_received"),
            "duration": f.get("duration_seconds"),
            "connection_id": f.get("connection_id"),
            "summary": f"TCP Flow {f.get('source_ip')} -> {f.get('destination_ip')} ({f.get('bytes_sent', 0) + f.get('bytes_received', 0)} bytes, {f.get('duration_seconds', 0)}s)",
            "raw": f
        })

    # 4. Behavioural alerts
    alert_query: Dict[str, Any] = {}
    if ip:
        alert_query["$or"] = [{"source_ip": ip}, {"dest_ip": ip}]
    alerts = get_behavioural_alerts(filters=alert_query, limit=limit)
    for a in alerts:
        timeline.append({
            "stage": "ALERT",
            "timestamp": a.get("created_at"),
            "source_ip": a.get("source_ip"),
            "dest_ip": a.get("dest_ip"),
            "severity": a.get("severity"),
            "risk_score": a.get("risk_score"),
            "mitre_technique_id": a.get("mitre_technique_id"),
            "alert_id": a.get("alert_id"),
            "summary": f"[{a.get('severity', '').upper()}] {a.get('title') or a.get('alert_type')}: {a.get('description')}",
            "raw": a
        })

    # Sort all stages by timestamp
    timeline.sort(key=lambda item: item.get("timestamp") or "", reverse=True)
    return timeline[:limit]


def prune_logs(older_than_hours: Optional[float] = None) -> Dict[str, int]:
    """
    Delete log telemetry older than `older_than_hours`, or clear all telemetry
    logs when `older_than_hours` is None. Preserves MITRE and Threat Intel seeds.
    """
    db = get_db()
    time_fields = {
        "security_events": "timestamp",
        "network_flows": "start_time",
        "dns_events": "timestamp",
        "behavioural_alerts": "created_at",
    }
    cutoff = None
    if older_than_hours is not None:
        cutoff = datetime.now(timezone.utc) - timedelta(hours=float(older_than_hours))

    deleted_counts: Dict[str, int] = {}
    for col_key, ts_field in time_fields.items():
        col = db[COLLECTIONS[col_key]]
        query: Dict[str, Any] = {ts_field: {"$lt": cutoff}} if cutoff is not None else {}
        res = col.delete_many(query)
        deleted_counts[col_key] = int(getattr(res, "deleted_count", 0))
    return deleted_counts

