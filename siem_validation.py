"""
siem_validation.py - Strict SIEM List & Correlation Rule Validation

Validates:
1. Blacklist / Whitelist entries (JA4, IP, Domain/Hostname, Port)
2. Uploaded .md / .txt JA4 fingerprint files
3. Correlation & Behavioural Detection Rule parameter bounds
"""

import ipaddress
import re
from typing import Any, Dict, List, Optional, Tuple


# RFC 8701 / FoxIO JA4 format: [tq](00|10|11|12|13)[di]\d{4}[a-z0-9]{2}_[0-9a-f]{12}_[0-9a-f]{12}
JA4_PATTERN = re.compile(
    r"^[tq](?:00|10|11|12|13)[di]\d{4}[a-z0-9]{2}_[0-9a-f]{12}_[0-9a-f]{12}$"
)
DOMAIN_PATTERN = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
)
LOCAL_HOST_PATTERN = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9\-]{0,62}$")

ALLOWED_LIST_TYPES = {"blacklist", "whitelist"}
ALLOWED_INDICATOR_TYPES = {"ja4", "ip", "domain", "port"}
ALLOWED_SEVERITIES = {"critical", "high", "medium", "low", "info"}
ALLOWED_UPLOAD_EXTENSIONS = {".md", ".txt"}

# Permitted correlation & behavioural engine bounds (tuned to Splunk ES / RBA / RITA baselines)
RULE_SCHEMA: Dict[str, Dict[str, Any]] = {
    "dns_ttl_seconds": {"type": int, "min": 30, "max": 3600, "default": 300, "label": "DNS Correlation TTL (s)"},
    "session_ttl_seconds": {"type": int, "min": 60, "max": 7200, "default": 600, "label": "Session Cache TTL (s)"},
    "scan_window_seconds": {"type": int, "min": 10, "max": 600, "default": 60, "label": "Scan Window (s)"},
    "scan_raw_ip_threshold": {"type": int, "min": 3, "max": 50, "default": 6, "label": "Internal / Raw-IP Scan Threshold"},
    "scan_cdn_sni_threshold": {"type": int, "min": 10, "max": 500, "default": 100, "label": "Public Web CDN Scan Threshold"},
    "beacon_min_connections": {"type": int, "min": 3, "max": 50, "default": 8, "label": "Beacon Min Connections"},
    "beacon_min_interval_seconds": {"type": float, "min": 1.0, "max": 120.0, "default": 5.0, "label": "Beacon Min Interval (s)"},
    "beacon_jitter_threshold_seconds": {"type": float, "min": 0.1, "max": 10.0, "default": 1.5, "label": "Beacon Max Jitter (s)"},
    "exfiltration_mb_threshold": {"type": int, "min": 1, "max": 1024, "default": 8, "label": "Outbound Exfil Threshold (MB)"},
    "exfiltration_min_kbps": {"type": int, "min": 10, "max": 10000, "default": 250, "label": "Exfil Min Outbound Rate (KB/s)"},
    "nxdomain_burst_threshold": {"type": int, "min": 3, "max": 100, "default": 10, "label": "DNS NXDOMAIN Burst Threshold"},
    "alert_cooldown_seconds": {"type": int, "min": 10, "max": 3600, "default": 120, "label": "Alert Cooldown Window (s)"},
}


def validate_indicator(indicator_type: str, raw_value: Any) -> Tuple[bool, str, str]:
    """Validate a single blacklist/whitelist indicator against strict SIEM rules."""
    itype = str(indicator_type or "").strip().lower()
    if itype == "hostname":
        itype = "domain"
    if itype not in ALLOWED_INDICATOR_TYPES:
        return False, "", f"Unsupported indicator type '{indicator_type}'. Permitted: ja4, ip, domain, port."

    val = str(raw_value or "").strip()
    if not val:
        return False, "", "Indicator value cannot be empty."

    if itype == "ja4":
        low = val.lower()
        if not JA4_PATTERN.match(low):
            return False, "", f"Invalid JA4 format '{val}'. Must match 36-char RFC JA4 signature."
        return True, low, ""

    if itype == "ip":
        try:
            norm_ip = str(ipaddress.ip_address(val))
            return True, norm_ip, ""
        except ValueError:
            return False, "", f"Invalid IPv4 or IPv6 address '{val}'."

    if itype == "domain":
        low = val.lower().rstrip(".")
        if "://" in low or "/" in low or " " in low or "<" in low or ">" in low:
            return False, "", f"Invalid hostname '{val}'. Provide only a domain name without URL schemes or paths."
        if DOMAIN_PATTERN.match(low) or LOCAL_HOST_PATTERN.match(low):
            return True, low, ""
        return False, "", f"Invalid domain or hostname format '{val}'."

    if itype == "port":
        try:
            port_num = int(val)
        except ValueError:
            return False, "", f"Invalid port '{val}'. Must be an integer 1..65535."
        if not (1 <= port_num <= 65535):
            return False, "", f"Port {port_num} out of permitted range (1..65535)."
        return True, str(port_num), ""

    return False, "", "Validation failed."


def parse_ja4_document(filename: str, text_content: str) -> Dict[str, Any]:
    """
    Strictly validate an uploaded .md or .txt file and extract only valid JA4 signatures.
    Rejects unsupported extensions or files with zero valid JA4 entries.
    """
    ext = ""
    if "." in filename:
        ext = "." + filename.rsplit(".", 1)[-1].strip().lower()
    if ext not in ALLOWED_UPLOAD_EXTENSIONS:
        raise ValueError("Only .md or .txt files are permitted for JA4 list imports.")

    if not isinstance(text_content, str) or not text_content.strip():
        raise ValueError("Uploaded file is empty.")

    valid_ja4s: List[str] = []
    seen = set()
    invalid_lines: List[Dict[str, Any]] = []

    for idx, raw_line in enumerate(text_content.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith("//") or line.startswith("```"):
            continue
        # Strip markdown list markers and inline backticks cleanly
        cleaned = re.sub(r"^[-*+]\s+", "", line).strip()
        cleaned = re.sub(r"^\d+\.\s+", "", cleaned).strip()
        # Allow "ja4_hash # comment" or "`ja4_hash` - note"
        token = cleaned.split()[0].strip("`'\",").rstrip("`'\",").lower()

        ok, normalized, err = validate_indicator("ja4", token)
        if ok:
            if normalized not in seen:
                seen.add(normalized)
                valid_ja4s.append(normalized)
        else:
            invalid_lines.append({"line": idx, "value": token[:60], "reason": err})

    if not valid_ja4s:
        raise ValueError("No valid JA4 fingerprints found in the uploaded .md/.txt file.")

    return {
        "valid_ja4s": valid_ja4s,
        "invalid_lines": invalid_lines[:20],
        "invalid_count": len(invalid_lines),
    }


def validate_rules_payload(payload: Dict[str, Any], current_rules: Optional[Dict[str, Any]] = None) -> Tuple[bool, Dict[str, Any], List[str]]:
    """Validate incoming correlation & detection thresholds against permitted SIEM rules."""
    if not isinstance(payload, dict) or not payload:
        return False, {}, ["Rules payload must be a non empty JSON object."]

    merged = {k: spec["default"] for k, spec in RULE_SCHEMA.items()}
    if current_rules:
        for k in RULE_SCHEMA:
            if k in current_rules:
                merged[k] = current_rules[k]

    errors: List[str] = []
    for key, val in payload.items():
        if key not in RULE_SCHEMA:
            errors.append(f"Unknown rule parameter '{key}'.")
            continue
        spec = RULE_SCHEMA[key]
        try:
            casted = spec["type"](val)
        except (TypeError, ValueError):
            errors.append(f"Rule '{key}' must be of type {spec['type'].__name__}.")
            continue
        if casted < spec["min"] or casted > spec["max"]:
            errors.append(f"Rule '{key}' ({casted}) must be between {spec['min']} and {spec['max']}.")
            continue
        merged[key] = casted

    if merged["scan_cdn_sni_threshold"] < merged["scan_raw_ip_threshold"]:
        errors.append("Public web scan threshold must be greater than or equal to raw IP scan threshold.")

    if errors:
        return False, {}, errors
    return True, merged, []
