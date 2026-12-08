"""
engine/correlation.py - Multi-Source Event Correlation Engine

Connects events across:
- DNS events (Domain resolution -> Resolved IPs)
- TLS ClientHello security events (JA4 fingerprints, SNI)
- Network flows (Connection stats, byte counts, duration)

Strictly adheres to Section 9:
- Correlates by IP bindings, DNS resolutions, connection IDs, and 5-tuples
- Ensures unrelated events are NOT linked merely due to coincident timestamps
"""

from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional, Tuple
import threading
import database


class CorrelationEngine:
    """
    Maintains active resolution mappings and session state
    to correlate DNS, TLS, and flow records.
    """

    def __init__(self, dns_ttl_seconds: int = 300, session_ttl_seconds: int = 600):
        self.dns_ttl = timedelta(seconds=dns_ttl_seconds)
        self.session_ttl = timedelta(seconds=session_ttl_seconds)
        self._lock = threading.Lock()

        # Resolution cache: (client_ip, resolved_ip) -> list of {domain, query_name, timestamp, event_id}
        self._resolution_cache: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}

        # Connection registry: connection_id -> {connection_id, tls_event, flows, dns_event, ja4, created_at}
        self._sessions: Dict[str, Dict[str, Any]] = {}

        # 5-tuple index: (src_ip, dst_ip, src_port, dst_port, proto) -> connection_id
        self._five_tuple_index: Dict[Tuple[str, str, int, int, str], str] = {}

    def apply_rules(self, rules: Dict[str, Any]) -> None:
        """Hot-reload correlation TTL rules safely."""
        with self._lock:
            if "dns_ttl_seconds" in rules:
                self.dns_ttl = timedelta(seconds=int(rules["dns_ttl_seconds"]))
            if "session_ttl_seconds" in rules:
                self.session_ttl = timedelta(seconds=int(rules["session_ttl_seconds"]))

    def register_dns_event(self, dns_event: Dict[str, Any]) -> None:
        """Register a DNS query/response to correlate with future TLS connections."""
        client_ip = dns_event.get("client_ip")
        query_name = dns_event.get("query_name")
        resolved_ips = dns_event.get("resolved_ips", [])
        ts = database.normalize_timestamp(dns_event.get("timestamp"))

        if not client_ip or not resolved_ips:
            return

        with self._lock:
            for ip in resolved_ips:
                key = (client_ip, ip)
                if key not in self._resolution_cache:
                    self._resolution_cache[key] = []
                self._resolution_cache[key].append({
                    "event_id": dns_event.get("event_id"),
                    "domain": query_name,
                    "query_name": query_name,
                    "timestamp": ts,
                    "response_code": dns_event.get("response_code", "NOERROR")
                })
            self._purge_expired()

    def find_dns_for_connection(self, client_ip: str, dest_ip: str, event_time: datetime) -> Optional[Dict[str, Any]]:
        """
        Check if there is a known DNS resolution from client_ip to dest_ip
        within the valid TTL window preceding event_time.
        """
        key = (client_ip, dest_ip)
        with self._lock:
            records = self._resolution_cache.get(key, [])
            # Search backwards for the most recent resolution prior to or at event_time
            valid_records = [
                r for r in records
                if r["timestamp"] <= event_time and (event_time - r["timestamp"]) <= self.dns_ttl
            ]
            if valid_records:
                return valid_records[-1]

        # Fallback query to database dns_events if not found in RAM
        db_records = database.get_dns_events(
            filters={"client_ip": client_ip, "resolved_ips": dest_ip},
            start_time=event_time - self.dns_ttl,
            end_time=event_time,
            limit=1
        )
        if db_records:
            return db_records[0]

        # Dual-stack fallback: DNS query may arrive on IPv4 while QUIC/TLS opens on IPv6
        cross_records = database.get_dns_events(
            filters={"resolved_ips": dest_ip},
            start_time=event_time - self.dns_ttl,
            end_time=event_time,
            limit=1
        )
        if cross_records:
            return cross_records[0]

        return None

    def correlate_tls_event(self, tls_event: Dict[str, Any]) -> Dict[str, Any]:
        """
        Enrich a TLS ClientHello event by correlating it with
        the preceding DNS query and registering its connection session.
        """
        src_ip = tls_event.get("source_ip")
        dst_ip = tls_event.get("dest_ip")
        src_port = tls_event.get("source_port")
        dst_port = tls_event.get("dest_port")
        proto = str(tls_event.get("protocol", "TCP")).upper()
        conn_id = tls_event.get("connection_id")
        ts = database.normalize_timestamp(tls_event.get("timestamp"))

        correlated: Dict[str, Any] = {
            "is_correlated": False,
            "dns_event_id": None,
            "correlated_domain": tls_event.get("sni"),
            "connection_id": conn_id,
            "related_event_ids": []
        }

        # 1. DNS Correlation
        if src_ip and dst_ip:
            dns_match = self.find_dns_for_connection(src_ip, dst_ip, ts)
            if dns_match:
                correlated["is_correlated"] = True
                correlated["dns_event_id"] = dns_match.get("event_id")
                correlated["correlated_domain"] = dns_match.get("domain") or dns_match.get("query_name")
                if dns_match.get("event_id"):
                    correlated["related_event_ids"].append(dns_match["event_id"])

        # 2. Register active session
        with self._lock:
            if conn_id:
                self._sessions[conn_id] = {
                    "connection_id": conn_id,
                    "tls_event": tls_event,
                    "ja4": tls_event.get("ja4"),
                    "source_ip": src_ip,
                    "dest_ip": dst_ip,
                    "source_port": src_port,
                    "dest_port": dst_port,
                    "dns_match": dns_match if 'dns_match' in locals() and dns_match else None,
                    "created_at": ts
                }
                if src_port and dst_port:
                    self._five_tuple_index[(src_ip, dst_ip, int(src_port), int(dst_port), proto)] = conn_id
                    # Also register reverse direction
                    self._five_tuple_index[(dst_ip, src_ip, int(dst_port), int(src_port), proto)] = conn_id

        return correlated

    def correlate_network_flow(self, flow: Dict[str, Any]) -> Dict[str, Any]:
        """
        Correlate a network flow with its associated TLS handshake and JA4 fingerprint.
        """
        conn_id = flow.get("connection_id")
        src_ip = flow.get("source_ip")
        dst_ip = flow.get("destination_ip")
        src_port = flow.get("source_port")
        dst_port = flow.get("destination_port")
        proto = str(flow.get("protocol", "TCP")).upper()

        correlated: Dict[str, Any] = {
            "matched_connection_id": conn_id,
            "associated_ja4": flow.get("ja4"),
            "associated_sni": flow.get("sni"),
            "is_correlated": False
        }

        with self._lock:
            session = self._sessions.get(conn_id) if conn_id else None

            # Fallback 5-tuple lookup if connection_id was not provided
            if not session and src_ip and dst_ip and src_port and dst_port:
                key = (src_ip, dst_ip, int(src_port), int(dst_port), proto)
                matched_id = self._five_tuple_index.get(key)
                if matched_id:
                    session = self._sessions.get(matched_id)
                    correlated["matched_connection_id"] = matched_id

            if session:
                correlated["is_correlated"] = True
                if session.get("ja4") and not correlated["associated_ja4"]:
                    correlated["associated_ja4"] = session["ja4"]
                    flow["ja4"] = session["ja4"]
                tls_ev = session.get("tls_event") or {}
                sni_val = tls_ev.get("sni") or (session.get("dns_match") or {}).get("domain")
                if sni_val and not correlated["associated_sni"]:
                    correlated["associated_sni"] = sni_val
                    flow["sni"] = sni_val

        # DNS fallback when flow arrived without an active in-memory TLS session
        if not correlated["associated_sni"] and src_ip and dst_ip:
            dns_match = self.find_dns_for_connection(src_ip, dst_ip, datetime.now(timezone.utc))
            if dns_match:
                sni_val = dns_match.get("domain") or dns_match.get("query_name")
                if sni_val:
                    correlated["associated_sni"] = sni_val
                    flow["sni"] = sni_val

        return correlated

    def _purge_expired(self):
        """Purge entries older than TTLs to prevent memory accumulation."""
        now = datetime.now(timezone.utc)
        for key in list(self._resolution_cache.keys()):
            self._resolution_cache[key] = [
                r for r in self._resolution_cache[key]
                if (now - r["timestamp"]) <= self.dns_ttl
            ]
            if not self._resolution_cache[key]:
                del self._resolution_cache[key]

        for cid in list(self._sessions.keys()):
            if (now - self._sessions[cid]["created_at"]) > self.session_ttl:
                del self._sessions[cid]


# Global instance
correlation_engine = CorrelationEngine()
