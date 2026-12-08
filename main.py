"""
main.py - Network Sensing Layer for TLS MITRE ATT&CK Mapper (SIEM)

Captures live network traffic across HTTPS (TCP 443, 8443), HTTP/3 QUIC
(UDP 443), and HTTP (TCP 80, 8080, 8000), extracts JA4 TLS ClientHello
fingerprints, HTTP methods/User-Agent headers, and QUIC metadata, formats
events to the Common Data Contract, and ships them via shipper.py.
"""

import uuid
from datetime import datetime, timezone
from scapy.all import sniff, IP, IPv6, TCP, UDP

from ja4 import process_packet, session_table, hello_buffer
from shipper import start_shipper, enqueue_log
from network_utils import detect_active_interface, describe_interface

DEFAULT_IFACE = detect_active_interface()
DEFAULT_BPF_FILTER = (
    "tcp port 443 or tcp port 8443 or "
    "tcp port 80 or tcp port 8080 or tcp port 8000 or "
    "udp port 443"
)

MAX_TRACKED_SESSIONS = 4096
active_sessions = {}
stored_sessions = set()
stored_responses = set()


def get_session_key(packet):
    """Build bidirectional 5-tuple connection key."""
    if packet.haslayer(IP):
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
    elif packet.haslayer(IPv6):
        src_ip = packet[IPv6].src
        dst_ip = packet[IPv6].dst
    else:
        return None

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

    src = (src_ip, sport)
    dst = (dst_ip, dport)
    return (proto, *tuple(sorted([src, dst])))


def clear_session(session_key):
    """Remove session tracking data when connection closes."""
    active_sessions.pop(session_key, None)
    stored_sessions.discard(session_key)
    stored_responses.discard(session_key)
    # ja4 session_table/hello_buffer are keyed by 2-tuple sorted endpoints
    if isinstance(session_key, tuple) and len(session_key) == 3:
        ep_key = (session_key[1], session_key[2])
        session_table.pop(ep_key, None)
        hello_buffer.pop(ep_key, None)


def on_packet(packet):
    """Callback invoked by Scapy for every captured packet."""
    session_key = get_session_key(packet)
    if session_key is None:
        return

    fin = False
    rst = False
    if packet.haslayer(TCP):
        flags = int(packet[TCP].flags)
        syn = bool(flags & 0x02)
        ack = bool(flags & 0x10)
        fin = bool(flags & 0x01)
        rst = bool(flags & 0x04)

        if syn and not ack:
            syn_seq = int(packet[TCP].seq)
            existing = active_sessions.get(session_key)
            if existing is None or existing["syn_seq"] != syn_seq:
                clear_session(session_key)
                active_sessions[session_key] = {
                    "connection_id": f"conn-{uuid.uuid4().hex[:12]}",
                    "syn_seq": syn_seq,
                }

    if session_key not in active_sessions:
        if len(active_sessions) >= MAX_TRACKED_SESSIONS:
            oldest_key = next(iter(active_sessions))
            clear_session(oldest_key)
        active_sessions[session_key] = {
            "connection_id": f"conn-{uuid.uuid4().hex[:12]}",
            "syn_seq": None,
        }

    try:
        meta = process_packet(packet)
        if not meta:
            return

        extra = meta.get("metadata") if isinstance(meta.get("metadata"), dict) else {}
        ev_type = meta.get("event_type", "TCP")
        ja4_fingerprint = meta.get("ja4")

        direction = None
        if ev_type in ("TLS_SERVER_HELLO", "HTTP_RESPONSE", "QUIC_RESPONSE"):
            if session_key not in stored_responses or ev_type == "HTTP_RESPONSE":
                direction = "response"
                stored_responses.add(session_key)
        elif ja4_fingerprint and session_key not in stored_sessions and ev_type != "TLS_SERVER_HELLO":
            ev_type = "TLS_CLIENT_HELLO"
            direction = "request"
            stored_sessions.add(session_key)
        elif ev_type == "HTTP_REQUEST":
            direction = "request"
        elif ev_type == "QUIC_HANDSHAKE" and session_key not in stored_sessions:
            direction = "request"
            stored_sessions.add(session_key)

        if direction is not None:
            event = {
                "event_id": f"evt-{uuid.uuid4().hex[:12]}",
                "event_type": ev_type,
                "direction": direction,
                "event_category": "network",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "source": "ja4_collector",
                "connection_id": active_sessions[session_key]["connection_id"],
                "source_ip": meta.get("source_ip"),
                "dest_ip": meta.get("dest_ip"),
                "source_port": meta.get("source_port"),
                "dest_port": meta.get("dest_port"),
                "protocol": meta.get("protocol", "TCP").upper(),
                "tcp_flags": meta.get("tcp_flags"),
                "packet_size": meta.get("packet_size"),
                "ja4": ja4_fingerprint,
                "ja4s": extra.get("ja4s"),
                "sni": extra.get("sni"),
                "http_method": extra.get("http_method"),
                "http_path": extra.get("http_path"),
                "http_host": extra.get("http_host"),
                "user_agent": extra.get("user_agent"),
                "tls_version": extra.get("tls_version"),
                "alpn": extra.get("alpn"),
                "quic_version": extra.get("quic_version"),
                "res_status": extra.get("res_status"),
                "res_status_code": extra.get("res_status_code"),
                "res_server": extra.get("res_server"),
                "res_content_type": extra.get("res_content_type"),
                "res_cipher": extra.get("res_cipher"),
                "res_tls_version": extra.get("res_tls_version"),
                "metadata": extra,
                "severity": "info",
            }
            enqueue_log(event)
            if direction == "request":
                label = event.get("sni") or event.get("http_host") or event.get("dest_ip")
                tag = ja4_fingerprint or event.get("http_method") or event.get("quic_version") or ev_type
                print(f"[SENSOR REQ] {ev_type}: {tag} -> {label}")
            else:
                res_tag = event.get("ja4s") or event.get("res_status") or event.get("quic_version") or ev_type
                print(f"[SENSOR RES] {ev_type}: {res_tag} from {event.get('source_ip')}")

    finally:
        if fin or rst:
            clear_session(session_key)


def run_sensor(interface: str = DEFAULT_IFACE, bpf_filter: str = DEFAULT_BPF_FILTER):
    """Starts the network sensing layer."""
    print(f"[INFO] Starting SIEM Network Sensing Layer on adapter '{describe_interface(interface)}'...")
    print(f"[INFO] BPF Filter: '{bpf_filter}'")
    start_shipper()
    try:
        sniff(iface=interface, filter=bpf_filter, prn=on_packet, store=0)
    except PermissionError:
        print(f"[ERROR] Permission denied capturing on {interface}. Run with administrator/root privileges.")
    except Exception as exc:
        print(f"[ERROR] Sniffer error: {exc}")


if __name__ == "__main__":
    run_sensor()
