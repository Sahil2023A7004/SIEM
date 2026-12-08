"""
view_database.py - MongoDB Inspector for TLS MITRE ATT&CK Mapper (SIEM)

Inspects the 'tls_mitre_siem' database, displays collection statistics,
and prints recent security events, JA4 fingerprints, and behavioural alerts.

Usage:
  python3 view_database.py                  # Overview of all collections and stats
  python3 view_database.py --alerts         # View recent behavioural alerts
  python3 view_database.py --events         # View recent TLS / JA4 events
  python3 view_database.py --flows          # View recent network flows
  python3 view_database.py --dns            # View recent DNS events
  python3 view_database.py --all            # Detailed dump of all collections
"""

import sys
import json
import argparse
from datetime import datetime
from pymongo import MongoClient

import database


def format_doc(doc):
    """Helper to format MongoDB document for clean printing."""
    d = dict(doc)
    if "_id" in d:
        d["_id"] = str(d["_id"])
    for k, v in list(d.items()):
        if isinstance(v, datetime):
            d[k] = v.isoformat()
    return json.dumps(d, indent=2)


def main():
    parser = argparse.ArgumentParser(description="Inspect MongoDB for TLS MITRE ATT&CK Mapper SIEM")
    parser.add_argument("--alerts", action="store_true", help="Print recent behavioural alerts")
    parser.add_argument("--events", action="store_true", help="Print recent TLS security events and JA4s")
    parser.add_argument("--flows", action="store_true", help="Print recent network flows")
    parser.add_argument("--dns", action="store_true", help="Print recent DNS query/response events")
    parser.add_argument("--all", action="store_true", help="Print all documents across all collections")
    parser.add_argument("--limit", type=int, default=5, help="Number of documents to preview (default: 5)")
    args = parser.parse_args()

    print("=" * 70)
    print("  TLS MITRE ATT&CK Mapper (SIEM) - Database Inspector")
    print(f"  Target URI: {database.MONGO_URI}")
    print(f"  Database:   {database.DATABASE_NAME}")
    print("=" * 70)

    try:
        db = database.get_db()
        is_mock = database.is_mock_active()
        mode_str = "High-Fidelity In-Memory Mock" if is_mock else "Live MongoDB Instance"
        print(f"  Connection Status: [OK] Running on {mode_str}\n")
    except Exception as e:
        print(f"  [ERROR] Could not connect to database: {e}")
        sys.exit(1)

    # 1. Summary of All Collections
    print(f"{'Collection Name':<25} | {'Document Count':<15} | {'Primary Purpose'}")
    print("-" * 70)

    purposes = {
        "security_events": "TLS ClientHello & JA4 fingerprints",
        "network_flows": "Connection metrics, bytes & packets",
        "dns_events": "DNS queries & resolved IPs",
        "behavioural_alerts": "Anomalies with risk scores & evidence",
        "mitre_mappings": "MITRE ATT&CK technique catalog",
        "threat_intelligence": "Malicious IPs, domains & JA4s",
        "assets": "Device inventory & IP bindings"
    }

    for col_key, col_name in database.COLLECTIONS.items():
        col = db[col_name]
        count = col.count_documents({})
        purpose = purposes.get(col_key, "")
        print(f"{col_name:<25} | {count:<15} | {purpose}")

    print("-" * 70)

    # 2. Detailed views if requested
    if args.alerts or args.all:
        print("\n" + "=" * 30 + " RECENT BEHAVIOURAL ALERTS " + "=" * 30)
        alerts = list(db["behavioural_alerts"].find().sort("created_at", -1).limit(args.limit))
        if not alerts:
            print("  No alerts found.")
        for a in alerts:
            print(f"\n[ALERT] {a.get('alert_id')} | {a.get('severity', '').upper()} | Risk: {a.get('risk_score')}/100")
            print(f" Title:     {a.get('title')}")
            print(f" MITRE:     {a.get('mitre_technique_id')} ({a.get('mitre_technique_name')}) - Tactic: {a.get('mitre_tactic')}")
            print(f" Hosts:     {a.get('source_ip')} -> {a.get('dest_ip')}")
            print(f" Evidence:  {json.dumps(a.get('evidence', {}))}")

    if args.events or args.all:
        print("\n" + "=" * 30 + " RECENT TLS & JA4 EVENTS " + "=" * 30)
        events = list(db["security_events"].find().sort("timestamp", -1).limit(args.limit))
        if not events:
            print("  No security events found.")
        for e in events:
            print(f"\n[EVENT] {e.get('event_id')} | {e.get('timestamp')}")
            print(f" Flow:      {e.get('source_ip')}:{e.get('source_port')} -> {e.get('dest_ip')}:{e.get('dest_port')}")
            print(f" SNI:       {e.get('sni') or 'None'}")
            print(f" JA4:       {e.get('ja4')}")
            if e.get("ja4_sha256"):
                print(f" JA4 SHA256: {e.get('ja4_sha256')}")

    if args.flows or args.all:
        print("\n" + "=" * 30 + " RECENT NETWORK FLOWS " + "=" * 30)
        flows = list(db["network_flows"].find().sort("start_time", -1).limit(args.limit))
        if not flows:
            print("  No network flows found.")
        for f in flows:
            print(f"\n[FLOW] {f.get('connection_id')} | State: {f.get('connection_state')}")
            print(f" Endpoints: {f.get('source_ip')} -> {f.get('destination_ip')}")
            print(f" Volume:    {f.get('bytes_sent', 0)} bytes sent, {f.get('bytes_received', 0)} bytes received")
            print(f" Duration:  {f.get('duration_seconds', 0)}s | Associated JA4: {f.get('ja4') or 'None'}")

    if args.dns or args.all:
        print("\n" + "=" * 30 + " RECENT DNS EVENTS " + "=" * 30)
        dns_list = list(db["dns_events"].find().sort("timestamp", -1).limit(args.limit))
        if not dns_list:
            print("  No DNS events found.")
        for d in dns_list:
            print(f"\n[DNS] {d.get('event_id')} | Client: {d.get('client_ip')}")
            print(f" Query:     {d.get('query_name')} ({d.get('query_type')})")
            print(f" Resolved:  {d.get('resolved_ips')}")

    print("\n" + "=" * 70)
    print(" Inspection Complete.")
    print("=" * 70)


if __name__ == "__main__":
    main()
