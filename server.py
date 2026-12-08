"""
server.py - Backend Ingestion & REST API Server for TLS MITRE ATT&CK Mapper (SIEM)

Listens on port 8431 (matching shipper.py's SIEM_INGEST_URL).
Exposes ingestion endpoints, analytical query endpoints, MITRE catalog,
and dashboard statistics.
"""

import os
from datetime import datetime, timezone
from typing import Any, Dict, List
from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS

import database
import siem_validation
from engine.detector import pipeline
from engine.correlation import correlation_engine
from engine.behaviour import behavioural_engine
from engine.mitre_mapper import MitreMapper

PORT = int(os.getenv("PORT", os.getenv("SIEM_PORT", "8431")))
HOST = os.getenv("HOST", "127.0.0.1")

app = Flask(__name__, static_folder="frontend/dist", static_url_path="")
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024  # 2 MB cap per request
CORS(
    app,
    resources={
        r"/api/*": {
            "origins": [f"http://127.0.0.1:{PORT}", f"http://localhost:{PORT}"]
        }
    },
)


@app.after_request
def apply_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    return response


@app.errorhandler(413)
def payload_too_large(_err):
    return jsonify({"status": "error", "message": "Payload exceeds maximum allowed size"}), 413


@app.errorhandler(500)
def internal_error(_err):
    return jsonify({"status": "error", "message": "Internal server error"}), 500


def _parse_pagination(default_limit: int = 100) -> tuple[int, int]:
    try:
        limit = int(request.args.get("limit", default_limit))
        skip = int(request.args.get("skip", 0))
    except (TypeError, ValueError):
        return default_limit, 0
    return max(1, min(limit, 1000)), max(0, min(skip, 100000))


# ---------------------------------------------------------------------------
# Ingestion Endpoints
# ---------------------------------------------------------------------------

@app.route("/api/v1/logs/ingest", methods=["POST"])
def ingest_logs():
    """
    Primary ingestion endpoint for TLS ClientHello and network security events
    sent by shipper.py and the network sensing layer.
    Supports single JSON objects or arrays of events.
    """
    data = request.get_json(force=True, silent=True)
    if not data:
        return jsonify({"status": "error", "message": "Invalid JSON or empty body"}), 400

    items = data if isinstance(data, list) else [data]
    processed_ids = []
    generated_alerts = []

    for raw_event in items:
        if not isinstance(raw_event, dict):
            continue

        event = raw_event.copy()

        # Normalize legacy shipper / ja4.py formats to Section 7 contract
        if "source_type" in event and "event_category" not in event:
            event["event_category"] = event["source_type"]

        if "metadata" in event and isinstance(event["metadata"], dict):
            if not event.get("sni") and event["metadata"].get("sni"):
                event["sni"] = event["metadata"]["sni"]

        if not event.get("event_type"):
            event["event_type"] = "TLS_CLIENT_HELLO" if event.get("ja4") else "TCP"

        # Process through detection and correlation pipeline (skip scan/beacon noise on response packets)
        if event.get("direction") == "response":
            event_id = database.store_security_event(event)
        else:
            event_id, alerts, corr = pipeline.process_security_event(event)
            if alerts:
                generated_alerts.extend(alerts)
        processed_ids.append(event_id)

    return jsonify({
        "status": "ok",
        "ingested_count": len(processed_ids),
        "event_ids": processed_ids,
        "alerts_count": len(generated_alerts),
        "alerts": generated_alerts
    }), 201


@app.route("/api/v1/flows/ingest", methods=["POST"])
def ingest_flows():
    """Ingest connection flow metrics (bytes, packets, durations)."""
    data = request.get_json(force=True, silent=True)
    if not data:
        return jsonify({"status": "error", "message": "Invalid JSON or empty body"}), 400

    items = data if isinstance(data, list) else [data]
    processed_ids = []
    generated_alerts = []

    for flow in items:
        if not isinstance(flow, dict):
            continue
        flow_id, alerts, corr = pipeline.process_network_flow(flow)
        processed_ids.append(flow_id)
        if alerts:
            generated_alerts.extend(alerts)

    return jsonify({
        "status": "ok",
        "ingested_count": len(processed_ids),
        "flow_ids": processed_ids,
        "alerts_count": len(generated_alerts),
        "alerts": generated_alerts
    }), 201


@app.route("/api/v1/dns/ingest", methods=["POST"])
def ingest_dns():
    """Ingest DNS query and response events."""
    data = request.get_json(force=True, silent=True)
    if not data:
        return jsonify({"status": "error", "message": "Invalid JSON or empty body"}), 400

    items = data if isinstance(data, list) else [data]
    processed_ids = []

    for dns_event in items:
        if not isinstance(dns_event, dict):
            continue
        event_id, _ = pipeline.process_dns_event(dns_event)
        processed_ids.append(event_id)

    return jsonify({
        "status": "ok",
        "ingested_count": len(processed_ids),
        "event_ids": processed_ids
    }), 201


# ---------------------------------------------------------------------------
# Query & Retrieval Endpoints for Analyst Dashboard
# ---------------------------------------------------------------------------

@app.route("/api/v1/events", methods=["GET"])
def get_events():
    """Query security events with filters, time windows, and pagination."""
    source_ip = request.args.get("source_ip")
    dest_ip = request.args.get("dest_ip")
    ja4 = request.args.get("ja4")
    severity = request.args.get("severity")
    event_type = request.args.get("event_type")
    start_time = request.args.get("start_time")
    end_time = request.args.get("end_time")
    limit, skip = _parse_pagination(100)

    filters: Dict[str, Any] = {}
    if source_ip:
        filters["source_ip"] = source_ip
    if dest_ip:
        filters["dest_ip"] = dest_ip
    if ja4:
        filters["ja4"] = ja4
    if severity:
        filters["severity"] = severity
    if event_type:
        filters["event_type"] = event_type

    events = database.get_security_events(
        filters=filters,
        start_time=start_time,
        end_time=end_time,
        limit=limit,
        skip=skip
    )
    return jsonify({"count": len(events), "events": events})


@app.route("/api/v1/flows", methods=["GET"])
def get_flows():
    """Query network flow records."""
    source_ip = request.args.get("source_ip")
    dest_ip = request.args.get("dest_ip")
    connection_id = request.args.get("connection_id")
    start_time = request.args.get("start_time")
    end_time = request.args.get("end_time")
    limit, skip = _parse_pagination(100)

    filters: Dict[str, Any] = {}
    if source_ip:
        filters["source_ip"] = source_ip
    if dest_ip:
        filters["destination_ip"] = dest_ip
    if connection_id:
        filters["connection_id"] = connection_id

    flows = database.get_network_flows(
        filters=filters,
        start_time=start_time,
        end_time=end_time,
        limit=limit,
        skip=skip
    )
    return jsonify({"count": len(flows), "flows": flows})


@app.route("/api/v1/dns", methods=["GET"])
def get_dns():
    """Query DNS events."""
    client_ip = request.args.get("client_ip")
    query_name = request.args.get("query_name")
    resolved_ip = request.args.get("resolved_ip")
    start_time = request.args.get("start_time")
    end_time = request.args.get("end_time")
    limit, skip = _parse_pagination(100)

    filters: Dict[str, Any] = {}
    if client_ip:
        filters["client_ip"] = client_ip
    if query_name:
        filters["query_name"] = query_name
    if resolved_ip:
        filters["resolved_ips"] = resolved_ip

    events = database.get_dns_events(
        filters=filters,
        start_time=start_time,
        end_time=end_time,
        limit=limit,
        skip=skip
    )
    return jsonify({"count": len(events), "dns_events": events})


@app.route("/api/v1/alerts", methods=["GET"])
def get_alerts():
    """Query behavioural alerts with severity and technique filters."""
    severity = request.args.get("severity")
    source_ip = request.args.get("source_ip")
    technique_id = request.args.get("technique_id")
    start_time = request.args.get("start_time")
    end_time = request.args.get("end_time")
    limit, skip = _parse_pagination(100)

    filters: Dict[str, Any] = {}
    if source_ip:
        filters["source_ip"] = source_ip
    if technique_id:
        filters["mitre_technique_id"] = technique_id

    alerts = database.get_behavioural_alerts(
        filters=filters,
        start_time=start_time,
        end_time=end_time,
        severity=severity,
        limit=limit,
        skip=skip
    )
    return jsonify({"count": len(alerts), "alerts": alerts})


@app.route("/api/v1/mitre", methods=["GET"])
def get_mitre():
    """Return MITRE ATT&CK reference catalog."""
    technique_id = request.args.get("technique_id")
    tactic = request.args.get("tactic")
    mappings = database.get_mitre_mappings(technique_id=technique_id, tactic=tactic)
    if not mappings:
        mappings = MitreMapper.get_all_techniques()
    return jsonify({"count": len(mappings), "mitre_mappings": mappings})


@app.route("/api/v1/threat-intel", methods=["GET", "POST"])
def handle_threat_intel():
    """Query or register threat intelligence indicators."""
    if request.method == "POST":
        indicator = request.get_json(force=True, silent=True)
        if not indicator or "indicator_value" not in indicator:
            return jsonify({"status": "error", "message": "Missing indicator_value"}), 400
        val = database.store_threat_intel(indicator)
        return jsonify({"status": "ok", "indicator": val}), 201

    val = request.args.get("value")
    itype = request.args.get("type")
    results = database.get_threat_intel(indicator_value=val, indicator_type=itype)
    return jsonify({"count": len(results), "threat_intel": results})


@app.route("/api/v1/stats", methods=["GET"])
def get_stats():
    """Return aggregated metrics for top-level dashboard KPI cards."""
    stats = database.get_dashboard_summary_stats()
    return jsonify(stats)


@app.route("/api/v1/timeline", methods=["GET"])
def get_timeline():
    """Return connected chronological timeline across DNS, TLS, Flow, and Alerts."""
    ip = request.args.get("ip")
    conn_id = request.args.get("connection_id")
    limit, _ = _parse_pagination(150)
    timeline = database.get_timeline(ip=ip, connection_id=conn_id, limit=limit)
    return jsonify({"count": len(timeline), "timeline": timeline})


@app.route("/api/v1/lists", methods=["GET", "POST", "DELETE"])
def handle_security_lists():
    """Manage validated Blacklist (threat_intelligence) and Whitelist entries."""
    if request.method == "GET":
        return jsonify({
            "blacklist": database.get_threat_intel(),
            "whitelist": database.get_whitelist(),
        })

    if request.method == "DELETE":
        data = request.get_json(force=True, silent=True) or {}
        list_type = str(data.get("list_type", "")).strip().lower()
        val = str(data.get("indicator_value", "")).strip()
        if list_type not in siem_validation.ALLOWED_LIST_TYPES or not val:
            return jsonify({"status": "error", "message": "Invalid list_type or indicator_value"}), 400
        deleted = database.delete_list_entry(list_type, val)
        return jsonify({"status": "ok", "deleted": deleted}), 200

    # POST: accept single value or newline/comma list with strict SIEM validation
    data = request.get_json(force=True, silent=True) or {}
    list_type = str(data.get("list_type", "blacklist")).strip().lower()
    if list_type not in siem_validation.ALLOWED_LIST_TYPES:
        return jsonify({"status": "error", "message": "list_type must be 'blacklist' or 'whitelist'"}), 400

    ind_type = str(data.get("indicator_type", "")).strip().lower()
    if ind_type == "hostname":
        ind_type = "domain"

    raw_items: List[str] = []
    if isinstance(data.get("entries"), list):
        raw_items = [str(x).strip() for x in data["entries"] if str(x).strip()]
    elif isinstance(data.get("entries"), str):
        for line in data["entries"].splitlines():
            for part in line.split(","):
                if part.strip():
                    raw_items.append(part.strip())
    elif data.get("indicator_value"):
        raw_items = [str(data["indicator_value"]).strip()]

    if not raw_items:
        return jsonify({"status": "error", "message": "No indicator entries provided."}), 400

    validated_values: List[str] = []
    errors: List[str] = []
    for raw_val in raw_items:
        ok, norm_val, err = siem_validation.validate_indicator(ind_type, raw_val)
        if not ok:
            errors.append(err)
        elif norm_val not in validated_values:
            validated_values.append(norm_val)

    if errors:
        return jsonify({"status": "error", "message": errors[0], "errors": errors[:20]}), 400

    sev = str(data.get("severity", "critical")).strip().lower()
    if sev not in siem_validation.ALLOWED_SEVERITIES:
        sev = "critical"
    tech_id = str(data.get("mitre_technique_id", "T1071.001")).strip() or "T1071.001"
    desc = str(data.get("description") or data.get("threat_type") or f"User {list_type} entry").strip()[:240]

    for val in validated_values:
        record = {
            "indicator_type": ind_type,
            "indicator_value": val,
            "threat_type": desc,
            "description": desc,
            "severity": "info" if list_type == "whitelist" else sev,
            "mitre_technique_id": tech_id,
        }
        if list_type == "whitelist":
            database.store_whitelist_entry(record)
        else:
            database.store_threat_intel(record)

    return jsonify({"status": "ok", "list_type": list_type, "added_count": len(validated_values), "values": validated_values}), 201


@app.route("/api/v1/lists/import-ja4", methods=["POST"])
def import_ja4_list():
    """Import JA4 fingerprints strictly from a .md or .txt file after RFC JA4 validation."""
    list_type = "blacklist"
    filename = ""
    text_content = ""

    if request.files and "file" in request.files:
        fobj = request.files["file"]
        filename = fobj.filename or ""
        list_type = str(request.form.get("list_type", "blacklist")).strip().lower()
        raw_bytes = fobj.read(1024 * 1024 + 1)
        if len(raw_bytes) > 1024 * 1024:
            return jsonify({"status": "error", "message": "File exceeds 1 MB maximum size."}), 400
        text_content = raw_bytes.decode("utf-8", errors="ignore")
    else:
        data = request.get_json(force=True, silent=True) or {}
        filename = str(data.get("filename", "")).strip()
        text_content = str(data.get("content", ""))
        list_type = str(data.get("list_type", "blacklist")).strip().lower()

    if list_type not in siem_validation.ALLOWED_LIST_TYPES:
        return jsonify({"status": "error", "message": "list_type must be 'blacklist' or 'whitelist'"}), 400

    try:
        parsed = siem_validation.parse_ja4_document(filename, text_content)
    except ValueError as exc:
        return jsonify({"status": "error", "message": str(exc)}), 400

    for ja4_val in parsed["valid_ja4s"]:
        record = {
            "indicator_type": "ja4",
            "indicator_value": ja4_val,
            "threat_type": f"Imported JA4 ({filename})" if list_type == "blacklist" else f"Trusted JA4 ({filename})",
            "description": f"Imported from {filename}",
            "severity": "critical" if list_type == "blacklist" else "info",
            "mitre_technique_id": "T1573.002",
        }
        if list_type == "whitelist":
            database.store_whitelist_entry(record)
        else:
            database.store_threat_intel(record)

    return jsonify({
        "status": "ok",
        "list_type": list_type,
        "added_count": len(parsed["valid_ja4s"]),
        "invalid_count": parsed["invalid_count"],
        "invalid_lines": parsed["invalid_lines"],
    }), 201


@app.route("/api/v1/settings/rules", methods=["GET", "POST"])
def handle_siem_rules():
    """Retrieve or update permitted correlation & detection rule thresholds."""
    if request.method == "GET":
        schema_meta = {
            k: {
                "type": spec["type"].__name__,
                "min": spec["min"],
                "max": spec["max"],
                "default": spec["default"],
                "label": spec["label"],
            }
            for k, spec in siem_validation.RULE_SCHEMA.items()
        }
        return jsonify({"rules": database.get_siem_rules(), "schema": schema_meta})

    data = request.get_json(force=True, silent=True) or {}
    current = database.get_siem_rules()
    ok, validated, errors = siem_validation.validate_rules_payload(data, current)
    if not ok:
        return jsonify({"status": "error", "message": errors[0], "errors": errors}), 400

    saved = database.save_siem_rules(validated)
    correlation_engine.apply_rules(validated)
    behavioural_engine.apply_rules(validated)
    return jsonify({"status": "ok", "rules": saved}), 200


@app.route("/api/v1/logs/prune", methods=["POST"])
def prune_stored_logs():
    """Delete stored logs by specified retention range ('1h', '24h', '7d', or 'all')."""
    data = request.get_json(force=True, silent=True) or {}
    range_key = str(data.get("range", "")).strip().lower()
    range_map = {
        "1h": 1.0,
        "24h": 24.0,
        "7d": 168.0,
        "all": None,
    }
    if range_key not in range_map:
        return jsonify({
            "status": "error",
            "message": "Invalid range. Use '1h', '24h', '7d', or 'all'."
        }), 400

    deleted = database.prune_logs(older_than_hours=range_map[range_key])
    total_deleted = sum(deleted.values())
    return jsonify({
        "status": "ok",
        "range": range_key,
        "total_deleted": total_deleted,
        "deleted": deleted,
    }), 200


@app.route("/api/v1/health", methods=["GET"])
def health_check():
    """System health check endpoint."""
    return jsonify({
        "status": "healthy",
        "service": "TLS MITRE ATT&CK Mapper SIEM",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "database": {
            "name": database.DATABASE_NAME,
            "mock_mode": database.is_mock_active()
        }
    })


# ---------------------------------------------------------------------------
# Frontend Dashboard Serving
# ---------------------------------------------------------------------------

@app.route("/", defaults={"path": ""})
@app.route("/<path:path>")
def serve_dashboard(path):
    """Serve built React dashboard if present, else redirect to dashboard HTML."""
    dist_dir = os.path.join(os.path.dirname(__file__), "frontend", "dist")
    if os.path.exists(dist_dir) and path and os.path.exists(os.path.join(dist_dir, path)):
        return send_from_directory(dist_dir, path)
    if os.path.exists(os.path.join(dist_dir, "index.html")):
        return send_from_directory(dist_dir, "index.html")

    # Fallback to rich embedded analyst dashboard if static bundle is not yet built
    standalone_html = os.path.join(os.path.dirname(__file__), "frontend", "standalone_dashboard.html")
    if os.path.exists(standalone_html):
        with open(standalone_html, "r", encoding="utf-8") as f:
            return f.read(), 200, {"Content-Type": "text/html"}

    return jsonify({
        "message": "TLS MITRE ATT&CK Mapper SIEM API is running.",
        "api_docs": {
            "ingest": "POST /api/v1/logs/ingest",
            "stats": "GET /api/v1/stats",
            "alerts": "GET /api/v1/alerts",
            "events": "GET /api/v1/events",
            "timeline": "GET /api/v1/timeline"
        }
    })


if __name__ == "__main__":
    print(f"[INFO] Connecting to local storage...")
    database.get_db()
    loaded_rules = database.get_siem_rules()
    correlation_engine.apply_rules(loaded_rules)
    behavioural_engine.apply_rules(loaded_rules)
    print(f"[INFO] Starting SIEM Ingestion & REST API Server on http://{HOST}:{PORT}")
    app.run(host=HOST, port=PORT, debug=False)
