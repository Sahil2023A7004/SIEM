"""
flow_dns_collector.py - Network Flow and DNS Event Collector

Captures:
1. DNS queries & responses (UDP port 53)
2. Network connection flows (TCP byte/packet counters, durations, connection states)

Provides records directly to the SIEM backend ingestion API.
"""

import os
import sys
import uuid
import time
import requests
import threading
from datetime import datetime, timezone
from scapy.all import sniff, IP, IPv6, TCP, UDP, DNS, DNSQR, DNSRR
from network_utils import detect_active_interface, describe_interface, get_local_ip_addresses

BACKEND_URL = os.getenv("SIEM_BACKEND_URL", "http://127.0.0.1:8431")
FLOWS_INGEST_URL = f"{BACKEND_URL}/api/v1/flows/ingest"
DNS_INGEST_URL = f"{BACKEND_URL}/api/v1/dns/ingest"

DEFAULT_IFACE = detect_active_interface()
LOCAL_HOST_IPS = get_local_ip_addresses()
_LOOPBACK_IPS = {"127.0.0.1", "::1"}
MAX_ACTIVE_FLOWS = 4096

# Active connection flow table: 5-tuple -> flow state dict
flow_table = {}
flow_lock = threading.Lock()


def get_five_tuple(packet):
    """Extract standard 5-tuple key."""
    if not (packet.haslayer(IP) or packet.haslayer(IPv6)):
        return None
    ip_layer = packet[IP] if packet.haslayer(IP) else packet[IPv6]
    src_ip = ip_layer.src
    dst_ip = ip_layer.dst

    if packet.haslayer(TCP):
        proto = "TCP"
        sport = packet[TCP].sport
        dport = packet[TCP].dport
    elif packet.haslayer(UDP):
        proto = "UDP"
        sport = packet[UDP].sport
        dport = packet[UDP].dport
    else:
        return None

    return (src_ip, dst_ip, sport, dport, proto)


def handle_dns_packet(packet):
    """Dissects DNS queries and responses."""
    if not packet.haslayer(DNS):
        return

    dns = packet[DNS]
    if not (packet.haslayer(IP) or packet.haslayer(IPv6)):
        return

    ip_layer = packet[IP] if packet.haslayer(IP) else packet[IPv6]
    now_iso = datetime.now(timezone.utc).isoformat()

    # We are interested in DNS responses (qr == 1) or queries (qr == 0)
    if dns.qdcount > 0:
        qname = dns.qd.qname.decode("utf-8", errors="ignore").rstrip(".")
        qtype = dns.qd.qtype
    else:
        qname = "unknown"
        qtype = 1

    resolved_ips = []
    if dns.ancount > 0 and dns.an:
        curr = dns.an
        while curr:
            if hasattr(curr, "rdata") and curr.type in (1, 28):  # A or AAAA
                resolved_ips.append(str(curr.rdata))
            curr = curr.payload if hasattr(curr, "payload") and isinstance(curr.payload, DNSRR) else None

    # Determine client IP: in a response (qr=1), destination IP is client; in query (qr=0), source is client
    client_ip = ip_layer.dst if dns.qr == 1 else ip_layer.src

    dns_event = {
        "event_id": f"dns-{uuid.uuid4().hex[:12]}",
        "event_type": "DNS_RESPONSE" if dns.qr == 1 else "DNS_QUERY",
        "timestamp": now_iso,
        "client_ip": client_ip,
        "query_name": qname,
        "query_type": "A" if qtype == 1 else ("AAAA" if qtype == 28 else str(qtype)),
        "resolved_ips": resolved_ips,
        "response_code": "NOERROR" if dns.rcode == 0 else f"RCODE_{dns.rcode}"
    }

    try:
        requests.post(DNS_INGEST_URL, json=dns_event, timeout=2)
    except Exception:
        pass


_SERVICE_PORTS = {80, 443, 8000, 8080, 8443, 53}


def _is_outbound_flow(src_ip: str, dst_ip: str, sport: int, dport: int) -> bool:
    """Identify local client -> remote server flow even when Windows rotates temporary IPv6 addresses."""
    if src_ip in LOCAL_HOST_IPS and dst_ip not in LOCAL_HOST_IPS:
        return True
    if dst_ip in LOCAL_HOST_IPS and src_ip not in LOCAL_HOST_IPS:
        return False
    # Check IPv6 /64 prefix match for Windows SLAAC temporary privacy addresses
    for lip in LOCAL_HOST_IPS:
        if ":" in lip:
            prefix = ":".join(lip.split(":")[:4])
            if prefix and src_ip.startswith(prefix) and not dst_ip.startswith(prefix):
                return True
            if prefix and dst_ip.startswith(prefix) and not src_ip.startswith(prefix):
                return False
    # Service port fallback: client ephemeral -> server well-known web port
    if dport in _SERVICE_PORTS and sport not in _SERVICE_PORTS:
        return True
    if sport in _SERVICE_PORTS and dport not in _SERVICE_PORTS:
        return False
    return True


def handle_tcp_flow_packet(packet):
    """Tracks TCP packet counts, bytes, and durations for Network Flows."""
    if not packet.haslayer(TCP):
        return

    key = get_five_tuple(packet)
    if not key:
        return

    src_ip, dst_ip, sport, dport, proto = key
    if src_ip in _LOOPBACK_IPS and dst_ip in _LOOPBACK_IPS:
        return

    canonical_key = tuple(sorted([(src_ip, sport), (dst_ip, dport)])) + (proto,)
    pkt_len = len(packet)
    now = datetime.now(timezone.utc)
    flags = int(packet[TCP].flags)
    fin_or_rst = bool(flags & 0x01 or flags & 0x04)

    flow_to_ship = None
    with flow_lock:
        if canonical_key not in flow_table:
            if len(flow_table) >= MAX_ACTIVE_FLOWS:
                oldest_key = next(iter(flow_table))
                flow_table.pop(oldest_key, None)
            conn_id = f"conn-{uuid.uuid4().hex[:12]}"
            # Orient flow accurately even across Windows temporary IPv6 privacy addresses
            outbound_first = _is_outbound_flow(src_ip, dst_ip, sport, dport)
            flow_src_ip, flow_dst_ip = (src_ip, dst_ip) if outbound_first else (dst_ip, src_ip)
            flow_sport, flow_dport = (sport, dport) if outbound_first else (dport, sport)
            flow_table[canonical_key] = {
                "connection_id": conn_id,
                "source_ip": flow_src_ip,
                "destination_ip": flow_dst_ip,
                "source_port": flow_sport,
                "destination_port": flow_dport,
                "protocol": proto,
                "start_time": now,
                "end_time": now,
                "packets_sent": 1 if outbound_first else 0,
                "packets_received": 0 if outbound_first else 1,
                "bytes_sent": pkt_len if outbound_first else 0,
                "bytes_received": 0 if outbound_first else pkt_len,
                "connection_state": "ESTABLISHED",
                "ja4": None
            }
        else:
            rec = flow_table[canonical_key]
            rec["end_time"] = now
            if src_ip == rec["source_ip"]:
                rec["packets_sent"] += 1
                rec["bytes_sent"] += pkt_len
            else:
                rec["packets_received"] += 1
                rec["bytes_received"] += pkt_len

            if fin_or_rst:
                rec["connection_state"] = "CLOSED"
                flow_to_ship = flow_table.pop(canonical_key)

    if flow_to_ship:
        _ship_flow(flow_to_ship)


def _ship_flow(flow_record: dict):
    """Sends completed network flow record to SIEM backend."""
    duration = (flow_record["end_time"] - flow_record["start_time"]).total_seconds()
    flow_record["duration_seconds"] = max(0.0, round(duration, 3))
    flow_record["start_time"] = flow_record["start_time"].isoformat()
    flow_record["end_time"] = flow_record["end_time"].isoformat()

    try:
        requests.post(FLOWS_INGEST_URL, json=flow_record, timeout=2)
    except Exception:
        pass


def on_flow_dns_packet(packet):
    """Multiplexes packet processing between DNS and Flow analyzers."""
    if packet.haslayer(DNS):
        handle_dns_packet(packet)
    elif packet.haslayer(TCP):
        handle_tcp_flow_packet(packet)


def run_flow_dns_sensor(iface: str = DEFAULT_IFACE):
    """Starts listening for DNS (port 53) and TCP/QUIC web flows."""
    print(f"[INFO] Flow & DNS Collector active on adapter '{describe_interface(iface)}'")
    bpf = "port 53 or tcp port 443 or tcp port 8443 or tcp port 80 or tcp port 8080 or tcp port 8000"
    try:
        sniff(iface=iface, filter=bpf, prn=on_flow_dns_packet, store=0)
    except Exception as e:
        print(f"[ERROR] Flow & DNS sniffer error: {e}")


if __name__ == "__main__":
    run_flow_dns_sensor()
