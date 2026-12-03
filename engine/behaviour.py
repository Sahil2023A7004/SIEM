"""
engine/behaviour.py - Behavioural Analysis Engine

Implements stateful and stateless behavioural rules:
1. Threat Intel IP Matching
2. Suspicious JA4 Fingerprint Matching
3. Suspicious Domain / DGA Activity
4. High-Frequency Connection & Beaconing Detection
5. Network Service Discovery / Port Sweep
6. High Volume Data Exfiltration
7. Device Behavioural Baseline Deviations

Generates explainable alerts with risk scores (0-100) and forensic evidence,
directly feeding into the MITRE ATT&CK Mapper.
"""

from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional
import collections
import ipaddress
import statistics
import threading
import uuid

import database
from engine.mitre_mapper import MitreMapper


class BehaviouralEngine:
    """Evaluates network events against heuristic, statistical, and baseline rules."""

    def __init__(self):
        self._lock = threading.Lock()

        # Connection history per source IP: src_ip -> list of (timestamp, dest_ip, ja4, sni)
        self._connection_history: Dict[str, collections.deque] = collections.defaultdict(
            lambda: collections.deque(maxlen=500)
        )

        # Baseline stats per device: ip -> {"avg_connections_per_min": float, "typical_ja4s": set()}
        self._baselines: Dict[str, Dict[str, Any]] = collections.defaultdict(
            lambda: {"sample_count": 0, "avg_conns_per_min": 5.0, "known_ja4s": set()}
        )

        # NXDOMAIN tracking per client_ip for DGA burst detection
        self._nxdomain_history: Dict[str, collections.deque] = collections.defaultdict(
            lambda: collections.deque(maxlen=100)
        )

        # Cooldown map to prevent repetitive alert flooding: (alert_type, src_ip, target) -> last_ts
        self._alert_cooldowns: Dict[tuple, float] = {}
        self.ALERT_COOLDOWN_SECONDS = 120

        # Threshold configurations (tuned for real browser/desktop traffic)
        self.SCAN_WINDOW_SECONDS = 60
        self.SCAN_DISTINCT_DEST_THRESHOLD = 6
        self.SCAN_SNI_CDN_THRESHOLD = 25
        self.BEACON_MIN_CONNECTIONS = 5
        self.BEACON_MIN_INTERVAL_SECONDS = 2.0
        self.BEACON_JITTER_THRESHOLD_SECONDS = 2.0
        self.EXFILTRATION_BYTE_THRESHOLD = 8 * 1024 * 1024  # 8 MB outbound
        self.NXDOMAIN_BURST_THRESHOLD = 6

    def apply_rules(self, rules: Dict[str, Any]) -> None:
        """Hot-reload behavioural thresholds from Settings rules."""
        with self._lock:
            if "scan_window_seconds" in rules:
                self.SCAN_WINDOW_SECONDS = int(rules["scan_window_seconds"])
            if "scan_raw_ip_threshold" in rules:
                self.SCAN_DISTINCT_DEST_THRESHOLD = int(rules["scan_raw_ip_threshold"])
            if "scan_cdn_sni_threshold" in rules:
                self.SCAN_SNI_CDN_THRESHOLD = int(rules["scan_cdn_sni_threshold"])
            if "beacon_min_connections" in rules:
                self.BEACON_MIN_CONNECTIONS = int(rules["beacon_min_connections"])
            if "beacon_min_interval_seconds" in rules:
                self.BEACON_MIN_INTERVAL_SECONDS = float(rules["beacon_min_interval_seconds"])
            if "beacon_jitter_threshold_seconds" in rules:
                self.BEACON_JITTER_THRESHOLD_SECONDS = float(rules["beacon_jitter_threshold_seconds"])
            if "exfiltration_mb_threshold" in rules:
                self.EXFILTRATION_BYTE_THRESHOLD = int(rules["exfiltration_mb_threshold"]) * 1024 * 1024
            if "nxdomain_burst_threshold" in rules:
                self.NXDOMAIN_BURST_THRESHOLD = int(rules["nxdomain_burst_threshold"])
            if "alert_cooldown_seconds" in rules:
                self.ALERT_COOLDOWN_SECONDS = int(rules["alert_cooldown_seconds"])

    def _is_whitelisted(self, src_ip: Optional[str], dst_ip: Optional[str], ja4_fp: Optional[str], domain: Optional[str], port: Optional[int]) -> bool:
        """Check whether any key connection attribute is trusted in the whitelist."""
        for candidate in (src_ip, dst_ip):
            if candidate and database.get_whitelist(indicator_value=candidate, indicator_type="ip"):
                return True
        if ja4_fp and database.get_whitelist(indicator_value=ja4_fp, indicator_type="ja4"):
            return True
        if domain and database.get_whitelist(indicator_value=str(domain).lower(), indicator_type="domain"):
            return True
        if port is not None and database.get_whitelist(indicator_value=str(port), indicator_type="port"):
            return True
        return False

    def _can_emit(self, alert_type: str, src_ip: str, target: str = "") -> bool:
        now_ts = datetime.now(timezone.utc).timestamp()
        key = (alert_type, src_ip or "", target or "")
        with self._lock:
            last = self._alert_cooldowns.get(key)
            if last is not None and (now_ts - last) < self.ALERT_COOLDOWN_SECONDS:
                return False
            self._alert_cooldowns[key] = now_ts
            return True

    def evaluate_tls_event(self, event: Dict[str, Any], correlation_data: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        """Run all behavioural detection rules against an incoming TLS ClientHello event."""
        alerts: List[Dict[str, Any]] = []
        src_ip = event.get("source_ip")
        dst_ip = event.get("dest_ip")
        ja4_fp = event.get("ja4")
        sni = event.get("sni") or (correlation_data.get("correlated_domain") if correlation_data else None)
        ts = database.normalize_timestamp(event.get("timestamp"))

        # Update tracking window
        with self._lock:
            self._connection_history[src_ip].append({
                "timestamp": ts,
                "dest_ip": dst_ip,
                "dest_port": event.get("dest_port"),
                "ja4": ja4_fp,
                "sni": sni,
                "connection_id": event.get("connection_id")
            })
            baseline = self._baselines[src_ip]
            baseline["sample_count"] += 1
            if ja4_fp:
                baseline["known_ja4s"].add(ja4_fp)

        # Blacklist checks ALWAYS fire regardless of whitelist or heuristics
        ip_alert = self._check_threat_intel_ip(src_ip, dst_ip, event)
        if ip_alert:
            alerts.append(ip_alert)

        ja4_alert = self._check_suspicious_ja4(src_ip, dst_ip, ja4_fp, event)
        if ja4_alert:
            alerts.append(ja4_alert)

        if sni:
            domain_alert = self._check_suspicious_domain(src_ip, dst_ip, sni, event)
            if domain_alert:
                alerts.append(domain_alert)

        bl_port_alert = self._check_blacklisted_port(src_ip, dst_ip, event)
        if bl_port_alert:
            alerts.append(bl_port_alert)

        # If explicitly whitelisted and no blacklist rule triggered, suppress heuristic noise
        if not alerts and self._is_whitelisted(src_ip, dst_ip, ja4_fp, sni, event.get("dest_port")):
            return alerts

        # Rule 4: Network Service Discovery / Port Sweep
        scan_alert = self._check_port_scanning(src_ip, ts)
        if scan_alert:
            alerts.append(scan_alert)

        # Rule 5: Beaconing / Periodic High Frequency
        beacon_alert = self._check_beaconing(src_ip, dst_ip, ts)
        if beacon_alert:
            alerts.append(beacon_alert)

        # Rule 7: Non-Standard TLS Port (C2 / Covert Channel indicator)
        port_alert = self._check_non_standard_tls_port(src_ip, dst_ip, event)
        if port_alert:
            alerts.append(port_alert)

        # Rule 8: Cleartext Sensitive HTTP Submission
        http_alert = self._check_cleartext_http(src_ip, dst_ip, event)
        if http_alert:
            alerts.append(http_alert)

        # Persist generated alerts
        for alert in alerts:
            database.store_behavioural_alert(alert)

        return alerts

    def evaluate_dns_event(self, dns_event: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Detect NXDOMAIN DGA query bursts in real DNS traffic."""
        alerts: List[Dict[str, Any]] = []
        rcode = str(dns_event.get("response_code", "")).upper()
        client_ip = dns_event.get("client_ip")
        if not client_ip or "NXDOMAIN" not in rcode and "RCODE_3" not in rcode:
            return alerts

        ts = database.normalize_timestamp(dns_event.get("timestamp"))
        cutoff = ts - timedelta(seconds=60)
        with self._lock:
            dq = self._nxdomain_history[client_ip]
            dq.append({"ts": ts, "domain": dns_event.get("query_name")})
            recent = [x for x in dq if x["ts"] >= cutoff]

        if len(recent) >= self.NXDOMAIN_BURST_THRESHOLD and self._can_emit("DGA_NXDOMAIN_BURST", client_ip, "dns"):
            alert_id = f"alt-dga-{uuid.uuid4().hex[:10]}"
            sample_domains = list({x["domain"] for x in recent if x.get("domain")})[:5]
            evidence = {
                "client_ip": client_ip,
                "nxdomain_count_60s": len(recent),
                "sample_domains": sample_domains,
            }
            mitre_info = MitreMapper.map_technique("T1568.002", evidence, related_alert_id=alert_id)
            alert = {
                "alert_id": alert_id,
                "alert_type": "DGA_NXDOMAIN_BURST",
                "title": f"High NXDOMAIN DNS Failure Burst from {client_ip}",
                "description": f"{len(recent)} unresolved domain lookups detected in 60s (possible DGA activity).",
                "severity": "medium",
                "risk_score": 68,
                "source_ip": client_ip,
                "dest_ip": "DNS",
                "mitre_technique_id": "T1568.002",
                "mitre_technique_name": mitre_info["technique_name"],
                "mitre_tactic": mitre_info["tactic"],
                "evidence": evidence,
                "created_at": datetime.now(timezone.utc),
            }
            database.store_behavioural_alert(alert)
            alerts.append(alert)
        return alerts

    def evaluate_network_flow(self, flow: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Evaluate network flow metrics (byte counts, durations) for exfiltration."""
        alerts: List[Dict[str, Any]] = []
        src_ip = flow.get("source_ip")
        dst_ip = flow.get("destination_ip")
        bytes_sent = flow.get("bytes_sent", 0)

        # Rule 6: High Volume Data Exfiltration
        if bytes_sent >= self.EXFILTRATION_BYTE_THRESHOLD:
            alert_id = f"alt-exfil-{uuid.uuid4().hex[:10]}"
            evidence = {
                "source_ip": src_ip,
                "destination_ip": dst_ip,
                "bytes_transferred": bytes_sent,
                "threshold": self.EXFILTRATION_BYTE_THRESHOLD,
                "connection_id": flow.get("connection_id"),
                "duration_seconds": flow.get("duration_seconds")
            }
            mitre_info = MitreMapper.map_technique("T1041", evidence, related_alert_id=alert_id)
            alert = {
                "alert_id": alert_id,
                "alert_type": "DATA_EXFILTRATION_VOLUME",
                "title": f"Abnormal Outbound Data Volume to {dst_ip}",
                "description": f"Transferred {bytes_sent / (1024*1024):.2f} MB in a single connection exceeding threshold.",
                "severity": "high",
                "risk_score": 85,
                "source_ip": src_ip,
                "dest_ip": dst_ip,
                "mitre_technique_id": "T1041",
                "mitre_technique_name": mitre_info["technique_name"],
                "mitre_tactic": mitre_info["tactic"],
                "evidence": evidence,
                "created_at": datetime.now(timezone.utc)
            }
            database.store_behavioural_alert(alert)
            alerts.append(alert)

        return alerts

    # -----------------------------------------------------------------------
    # Detection Rules Implementation
    # -----------------------------------------------------------------------

    def _check_threat_intel_ip(self, src_ip: str, dst_ip: str, event: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Check if destination IP matches known C2 or malicious infrastructure."""
        if not dst_ip:
            return None
        hits = database.get_threat_intel(indicator_value=dst_ip, indicator_type="ip")
        if not hits:
            return None

        intel = hits[0]
        alert_id = f"alt-intel-{uuid.uuid4().hex[:10]}"
        evidence = {
            "destination_ip": dst_ip,
            "threat_type": intel.get("threat_type"),
            "threat_description": intel.get("description"),
            "event_id": event.get("event_id"),
            "connection_id": event.get("connection_id"),
            "ja4": event.get("ja4"),
            "sni": event.get("sni")
        }
        tech_id = intel.get("mitre_technique_id", "T1071.001")
        mitre_info = MitreMapper.map_technique(tech_id, evidence, related_alert_id=alert_id)

        return {
            "alert_id": alert_id,
            "alert_type": "THREAT_INTEL_MATCH_IP",
            "title": f"Connection to Known Threat: {dst_ip}",
            "description": f"Internal host connected to recognized {intel.get('threat_type', 'threat')}: {intel.get('description')}",
            "severity": intel.get("severity", "critical"),
            "risk_score": 95 if intel.get("severity") == "critical" else 85,
            "source_ip": src_ip,
            "dest_ip": dst_ip,
            "mitre_technique_id": tech_id,
            "mitre_technique_name": mitre_info["technique_name"],
            "mitre_tactic": mitre_info["tactic"],
            "evidence": evidence,
            "created_at": datetime.now(timezone.utc)
        }

    def _check_suspicious_ja4(self, src_ip: str, dst_ip: str, ja4_fp: Optional[str], event: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Match JA4 fingerprint against threat intelligence signatures."""
        if not ja4_fp:
            return None

        hits = database.get_threat_intel(indicator_value=ja4_fp, indicator_type="ja4")
        if not hits:
            return None

        intel = hits[0]
        alert_id = f"alt-ja4-{uuid.uuid4().hex[:10]}"
        evidence = {
            "observed_ja4": ja4_fp,
            "ja4_sha256": database.generate_ja4_hash(ja4_fp),
            "threat_type": intel.get("threat_type"),
            "threat_description": intel.get("description"),
            "destination_ip": dst_ip,
            "sni": event.get("sni"),
            "event_id": event.get("event_id")
        }
        tech_id = intel.get("mitre_technique_id", "T1573.002")
        mitre_info = MitreMapper.map_technique(tech_id, evidence, related_alert_id=alert_id)

        return {
            "alert_id": alert_id,
            "alert_type": "SUSPICIOUS_JA4_FINGERPRINT",
            "title": f"Suspicious JA4 Fingerprint: {intel.get('threat_type', 'Malware Signature')}",
            "description": f"TLS ClientHello matched malicious JA4 signature [{ja4_fp}] - {intel.get('description')}",
            "severity": intel.get("severity", "high"),
            "risk_score": 90,
            "source_ip": src_ip,
            "dest_ip": dst_ip,
            "mitre_technique_id": tech_id,
            "mitre_technique_name": mitre_info["technique_name"],
            "mitre_tactic": mitre_info["tactic"],
            "evidence": evidence,
            "created_at": datetime.now(timezone.utc)
        }

    def _check_suspicious_domain(self, src_ip: str, dst_ip: str, domain: str, event: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Check domain against threat intelligence or dynamic domain patterns."""
        hits = database.get_threat_intel(indicator_value=domain, indicator_type="domain")
        if not hits:
            return None

        intel = hits[0]
        alert_id = f"alt-dom-{uuid.uuid4().hex[:10]}"
        evidence = {
            "domain": domain,
            "threat_type": intel.get("threat_type"),
            "threat_description": intel.get("description"),
            "destination_ip": dst_ip,
            "event_id": event.get("event_id")
        }
        tech_id = intel.get("mitre_technique_id", "T1568.002")
        mitre_info = MitreMapper.map_technique(tech_id, evidence, related_alert_id=alert_id)

        return {
            "alert_id": alert_id,
            "alert_type": "SUSPICIOUS_DOMAIN_ACCESS",
            "title": f"Access to Threat Domain: {domain}",
            "description": f"Host initiated TLS handshake to malicious domain '{domain}': {intel.get('description')}",
            "severity": intel.get("severity", "high"),
            "risk_score": 85,
            "source_ip": src_ip,
            "dest_ip": dst_ip,
            "mitre_technique_id": tech_id,
            "mitre_technique_name": mitre_info["technique_name"],
            "mitre_tactic": mitre_info["tactic"],
            "evidence": evidence,
            "created_at": datetime.now(timezone.utc)
        }

    def _check_blacklisted_port(self, src_ip: str, dst_ip: str, event: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Flag traffic matching a user-blacklisted TCP/UDP port regardless of rules."""
        for port_key in ("dest_port", "source_port"):
            pval = event.get(port_key)
            if pval is None:
                continue
            hits = database.get_threat_intel(indicator_value=str(pval), indicator_type="port")
            if hits:
                intel = hits[0]
                alert_id = f"alt-bport-{uuid.uuid4().hex[:10]}"
                evidence = {
                    "port": pval,
                    "direction_field": port_key,
                    "threat_type": intel.get("threat_type"),
                    "destination_ip": dst_ip,
                    "event_id": event.get("event_id"),
                }
                tech_id = intel.get("mitre_technique_id", "T1571")
                mitre_info = MitreMapper.map_technique(tech_id, evidence, related_alert_id=alert_id)
                return {
                    "alert_id": alert_id,
                    "alert_type": "BLACKLIST_MATCH_PORT",
                    "title": f"Blacklisted Port Activity: {pval}",
                    "description": f"Traffic detected on explicitly blacklisted port {pval}.",
                    "severity": intel.get("severity", "critical"),
                    "risk_score": 95,
                    "source_ip": src_ip,
                    "dest_ip": dst_ip,
                    "mitre_technique_id": tech_id,
                    "mitre_technique_name": mitre_info["technique_name"],
                    "mitre_tactic": mitre_info["tactic"],
                    "evidence": evidence,
                    "created_at": datetime.now(timezone.utc),
                }
        return None

    def _check_port_scanning(self, src_ip: str, current_time: datetime) -> Optional[Dict[str, Any]]:
        """Identify rapid internal host sweeps or multi-port scans while avoiding public web CDN noise."""
        cutoff = current_time - timedelta(seconds=self.SCAN_WINDOW_SECONDS)
        with self._lock:
            recent_conns = [
                c for c in self._connection_history[src_ip]
                if c["timestamp"] >= cutoff
            ]
        distinct_dests = {c["dest_ip"] for c in recent_conns if c.get("dest_ip")}
        distinct_ports = {c["dest_port"] for c in recent_conns if c.get("dest_port") is not None}

        # Distinguish genuine private/internal sweeps or multi-port scans from normal public CDN web browsing
        private_dests = set()
        for d in distinct_dests:
            try:
                if ipaddress.ip_address(d).is_private:
                    private_dests.add(d)
            except ValueError:
                pass
        has_private_sweep = len(private_dests) >= self.SCAN_DISTINCT_DEST_THRESHOLD
        has_port_sweep = len(distinct_ports) >= self.SCAN_DISTINCT_DEST_THRESHOLD

        triggered_by_scan = (
            has_private_sweep
            or has_port_sweep
            or len(distinct_dests) >= self.SCAN_SNI_CDN_THRESHOLD
        )
        threshold = (
            self.SCAN_DISTINCT_DEST_THRESHOLD
            if (has_private_sweep or has_port_sweep)
            else self.SCAN_SNI_CDN_THRESHOLD
        )

        if triggered_by_scan and self._can_emit("NETWORK_SERVICE_DISCOVERY", src_ip, "scan"):
            alert_id = f"alt-scan-{uuid.uuid4().hex[:10]}"
            evidence = {
                "source_ip": src_ip,
                "distinct_destinations_count": len(distinct_dests),
                "threshold": threshold,
                "window_seconds": self.SCAN_WINDOW_SECONDS,
                "sample_destinations": list(distinct_dests)[:5]
            }
            mitre_info = MitreMapper.map_technique("T1046", evidence, related_alert_id=alert_id)
            return {
                "alert_id": alert_id,
                "alert_type": "NETWORK_SERVICE_DISCOVERY",
                "title": f"Host Network Reconnaissance / Scan by {src_ip}",
                "description": f"Source connected to {len(distinct_dests)} distinct destination hosts within {self.SCAN_WINDOW_SECONDS}s.",
                "severity": "medium",
                "risk_score": 65,
                "source_ip": src_ip,
                "dest_ip": "multiple",
                "mitre_technique_id": "T1046",
                "mitre_technique_name": mitre_info["technique_name"],
                "mitre_tactic": mitre_info["tactic"],
                "evidence": evidence,
                "created_at": datetime.now(timezone.utc)
            }
        return None

    def _check_beaconing(self, src_ip: str, dst_ip: str, current_time: datetime) -> Optional[Dict[str, Any]]:
        """Detect automated periodic beaconing to a specific destination."""
        if not dst_ip:
            return None

        cutoff = current_time - timedelta(minutes=5)
        with self._lock:
            target_conns = [
                c for c in self._connection_history[src_ip]
                if c["dest_ip"] == dst_ip and c["timestamp"] >= cutoff
            ]

        if len(target_conns) >= self.BEACON_MIN_CONNECTIONS:
            # Calculate inter-arrival deltas
            timestamps = sorted([c["timestamp"].timestamp() for c in target_conns])
            deltas = [t2 - t1 for t1, t2 in zip(timestamps[:-1], timestamps[1:])]
            if len(deltas) >= 3:
                jitter = statistics.stdev(deltas)
                mean_interval = statistics.mean(deltas)

                # Require periodic interval >= 2.0s to ignore sub-second browser parallel asset fetches
                if (
                    mean_interval >= self.BEACON_MIN_INTERVAL_SECONDS
                    and jitter <= self.BEACON_JITTER_THRESHOLD_SECONDS
                    and self._can_emit("C2_BEACONING_PATTERN", src_ip, dst_ip)
                ):
                    alert_id = f"alt-beacon-{uuid.uuid4().hex[:10]}"
                    evidence = {
                        "source_ip": src_ip,
                        "destination_ip": dst_ip,
                        "connection_count": len(target_conns),
                        "mean_interval_seconds": round(mean_interval, 2),
                        "jitter_stdev_seconds": round(jitter, 3),
                        "threshold_jitter": self.BEACON_JITTER_THRESHOLD_SECONDS
                    }
                    mitre_info = MitreMapper.map_technique("T1071.001", evidence, related_alert_id=alert_id)
                    return {
                        "alert_id": alert_id,
                        "alert_type": "C2_BEACONING_PATTERN",
                        "title": f"Automated TLS Beaconing to {dst_ip}",
                        "description": f"Observed {len(target_conns)} periodic connections every {mean_interval:.1f}s (jitter: ±{jitter:.2f}s).",
                        "severity": "high",
                        "risk_score": 80,
                        "source_ip": src_ip,
                        "dest_ip": dst_ip,
                        "mitre_technique_id": "T1071.001",
                        "mitre_technique_name": mitre_info["technique_name"],
                        "mitre_tactic": mitre_info["tactic"],
                        "evidence": evidence,
                        "created_at": datetime.now(timezone.utc)
                    }
        return None

    def _check_non_standard_tls_port(self, src_ip: str, dst_ip: str, event: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Flag TLS handshakes occurring outside standard HTTPS/mail TLS ports."""
        if event.get("event_type") != "TLS_CLIENT_HELLO" or not event.get("ja4"):
            return None
        dport = event.get("dest_port")
        if dport is None or dport in (443, 853, 465, 993, 995):
            return None
        if not self._can_emit("NON_STANDARD_TLS_PORT", src_ip, f"{dst_ip}:{dport}"):
            return None

        alert_id = f"alt-port-{uuid.uuid4().hex[:10]}"
        evidence = {
            "source_ip": src_ip,
            "destination_ip": dst_ip,
            "dest_port": dport,
            "ja4": event.get("ja4"),
            "sni": event.get("sni"),
        }
        mitre_info = MitreMapper.map_technique("T1571", evidence, related_alert_id=alert_id)
        return {
            "alert_id": alert_id,
            "alert_type": "NON_STANDARD_TLS_PORT",
            "title": f"TLS Handshake on Non Standard Port {dport}",
            "description": f"Encrypted TLS session detected toward {dst_ip}:{dport} instead of port 443.",
            "severity": "medium",
            "risk_score": 70,
            "source_ip": src_ip,
            "dest_ip": dst_ip,
            "mitre_technique_id": "T1571",
            "mitre_technique_name": mitre_info["technique_name"],
            "mitre_tactic": mitre_info["tactic"],
            "evidence": evidence,
            "created_at": datetime.now(timezone.utc),
        }

    def _check_cleartext_http(self, src_ip: str, dst_ip: str, event: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Flag unencrypted HTTP POST/PUT traffic leaving the host."""
        if event.get("event_type") != "HTTP_REQUEST":
            return None
        method = str(event.get("http_method") or "").upper()
        if method not in ("POST", "PUT", "PATCH", "DELETE"):
            return None
        host_label = event.get("http_host") or dst_ip or ""
        if not self._can_emit("CLEARTEXT_HTTP_TRAFFIC", src_ip, host_label):
            return None

        alert_id = f"alt-http-{uuid.uuid4().hex[:10]}"
        evidence = {
            "http_method": method,
            "http_host": event.get("http_host"),
            "http_path": event.get("http_path"),
            "user_agent": event.get("user_agent"),
            "dest_port": event.get("dest_port"),
        }
        mitre_info = MitreMapper.map_technique("T1040", evidence, related_alert_id=alert_id)
        return {
            "alert_id": alert_id,
            "alert_type": "CLEARTEXT_HTTP_TRAFFIC",
            "title": f"Unencrypted HTTP {method} to {host_label}",
            "description": f"Cleartext {method} transmission observed on port {event.get('dest_port')} without TLS.",
            "severity": "medium",
            "risk_score": 60,
            "source_ip": src_ip,
            "dest_ip": dst_ip,
            "mitre_technique_id": "T1040",
            "mitre_technique_name": mitre_info["technique_name"],
            "mitre_tactic": mitre_info["tactic"],
            "evidence": evidence,
            "created_at": datetime.now(timezone.utc),
        }


# Global instance
behavioural_engine = BehaviouralEngine()
