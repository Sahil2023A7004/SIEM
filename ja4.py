from scapy.all import sniff, IP, TCP, UDP, IPv6
from scapy.layers.tls.handshake import TLSClientHello
from scapy.layers.tls.record import TLS
import hashlib
from urllib.parse import urlsplit
from capture import capture

# Bounded caches prevent memory exhaustion under packet flood or incomplete flows
MAX_SESSION_CACHE = 4096
MAX_HELLO_BUFFER = 2048
MAX_TLS_RECORD_BYTES = 20480

# Session table: in memory dictionary to track active connections across both directions
# Allows ongoing encrypted packets to inherit the negotiated ja4 and domain name
session_table = {}

# Reassembly buffer: holds partial ClientHello bytes when TCP splits them across segments
hello_buffer = {}

# Table of sixteen reserved GREASE values defined by RFC 8701 that must be ignored
GREASE_TABLE = {
    0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a,
    0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a,
    0x8a8a, 0x9a9a, 0xaaaa, 0xbaba,
    0xcaca, 0xdada, 0xeaea, 0xfafa
}

def metadata(packet):
    # Extracts basic network layers and connection attributes from packet
    if packet.haslayer(IP):
        ip_version = "IPv4"
        source_ip = packet["IP"].src
        destination_ip = packet["IP"].dst
        time_to_live = packet["IP"].ttl
    elif packet.haslayer(IPv6):
        ip_version = "IPv6"
        source_ip = packet["IPv6"].src
        destination_ip = packet["IPv6"].dst
        time_to_live = packet["IPv6"].hlim # Hop limit acts as time to live for IPv6
    else:
        return None

    if packet.haslayer(TCP):
        proto = "tcp"
        source_port = packet["TCP"].sport
        destination_port = packet["TCP"].dport
        flags = str(packet["TCP"].flags)
    elif packet.haslayer(UDP):
        proto = "udp"
        source_port = packet["UDP"].sport
        destination_port = packet["UDP"].dport
        flags = "UDP"
    else:
        return None

    packet_size = len(packet)
    master_directory = {
        "source_type": "network",
        "protocol": proto,
        "source_ip": source_ip,
        "dest_ip": destination_ip,
        "source_port": source_port,
        "dest_port": destination_port,
        "tcp_flags": flags,
        "packet_size": packet_size,
        "ja4": None,
        "event_type": proto.upper(),
        "metadata": {
            "ip_version": ip_version,
            "time_to_live": time_to_live,
            "sni": None
        }
    }
    return master_directory

def ja4(packet):
    # If Scapy successfully parsed the TLS Client Hello, extract fingerprint using Scapy objects
    if not packet.haslayer(TLSClientHello):
        return None, None
    hello = packet[TLSClientHello]
    ciphers = hello.ciphers
    clean_ciphers = [c for c in ciphers if c not in GREASE_TABLE]
    clean_extensions = []
    extensions = hello.ext
    for e in extensions:
        if e.type not in GREASE_TABLE:
            clean_extensions.append(e.type)
    # Format counts to two digits with maximum cap of 99
    c_count = f"{min(len(clean_ciphers), 99):02d}"
    e_count = f"{min(len(clean_extensions), 99):02d}"
    sni = "i"
    sni_hostname = None
    versions = "00"
    alpn = "00"
    sig_algs = []
    for e in extensions:
        if e.type == 0:
            sni = "d" # Indicates destination domain was supplied in extension
            if hasattr(e, "servernames") and len(e.servernames) > 0:
                sni_hostname = e.servernames[0].servername.decode("utf-8", errors="ignore")
        elif e.type == 16:
            # ALPN: extract first and last character of negotiated application protocol
            if hasattr(e, "protocols") and len(e.protocols) > 0:
                raw_protocol = e.protocols[0].protocol.decode("utf-8", errors="ignore")
                if raw_protocol:
                    alpn = raw_protocol[0] + raw_protocol[-1]
        elif e.type == 13 and hasattr(e, "sig_algs") and e.sig_algs:
            sig_algs = [int(a) for a in e.sig_algs if int(a) not in GREASE_TABLE]
        elif e.type == 43 and hasattr(e, "versions"):
            # Supported versions extension overrides outer header version
            if 0x0304 in e.versions:
                versions = "13"
            elif 0x0303 in e.versions:
                versions = "12"
    if versions == "00":
        if hello.version == 0x0303:
            versions = "12"
    return compute_ja4(clean_ciphers, clean_extensions, versions, sni, alpn, sni_hostname, sig_algs)

def try_get_hello_bytes(packet, session_key):
    # Checks raw TCP payload for a ClientHello start byte sequence
    # If the record is split across two TCP segments, buffers the first and
    # concatenates the second on arrival to produce the complete record
    if not packet.haslayer(TCP):
        return None
    payload = bytes(packet[TCP].payload)
    if len(payload) < 1:
        return None
    # Check if this is a continuation of a buffered partial ClientHello
    if session_key in hello_buffer:
        buf = hello_buffer[session_key]
        combined = buf["data"] + payload
        if len(combined) >= buf["needed"]:
            del hello_buffer[session_key]
            return bytes(combined[:buf["needed"]])
        elif len(combined) > MAX_TLS_RECORD_BYTES:
            del hello_buffer[session_key]
            return None
        else:
            buf["data"] = combined
            return None
    # Check if this starts a new TLS Handshake with ClientHello type
    # Byte 0 must be 0x16 (handshake) and byte 5 must be 0x01 (ClientHello)
    if len(payload) < 6:
        return None
    if payload[0] != 0x16 or payload[5] != 0x01:
        return None
    # Read the declared TLS record length from bytes 3 and 4
    record_len = int.from_bytes(payload[3:5], "big")
    needed = record_len + 5 # 5 bytes for TLS record header
    if needed > MAX_TLS_RECORD_BYTES or needed < 6:
        return None
    if len(payload) >= needed:
        return payload[:needed] # Complete in a single segment
    else:
        # Evict oldest partial buffer if table is at capacity
        if len(hello_buffer) >= MAX_HELLO_BUFFER:
            oldest_key = next(iter(hello_buffer))
            del hello_buffer[oldest_key]
        # Buffer partial record and wait for the next TCP segment
        hello_buffer[session_key] = {"data": bytearray(payload), "needed": needed}
        return None

def ja4_from_raw(data):
    # Parses a complete ClientHello from raw bytes when Scapy fails to dissect it
    # Returns the same (ja4_string, sni_hostname) pair as ja4()
    try:
        # TLS record header is 5 bytes, handshake header is 4 bytes, total offset 9
        pos = 9
        # Client version field (2 bytes) at the start of ClientHello body
        client_version = int.from_bytes(data[pos:pos + 2], "big")
        pos += 2
        # Skip 32 byte random
        pos += 32
        # Session ID: 1 byte length then variable
        sid_len = data[pos]
        pos += 1 + sid_len
        # Cipher suites: 2 byte length then pairs of 2 byte values
        cs_len = int.from_bytes(data[pos:pos + 2], "big")
        pos += 2
        ciphers = []
        for i in range(0, cs_len, 2):
            c = int.from_bytes(data[pos + i:pos + i + 2], "big")
            ciphers.append(c)
        pos += cs_len
        # Compression methods: 1 byte length then variable
        cm_len = data[pos]
        pos += 1 + cm_len
        # Extensions block: 2 byte total length
        if pos + 2 > len(data):
            return None, None
        ext_len = int.from_bytes(data[pos:pos + 2], "big")
        pos += 2
        ext_end = pos + ext_len
        ext_types = []
        sni_hostname = None
        alpn = "00"
        versions_found = []
        sig_algs = []
        # Walk each extension: 2 byte type, 2 byte length, then data
        while pos + 4 <= ext_end and pos + 4 <= len(data):
            etype = int.from_bytes(data[pos:pos + 2], "big")
            elen = int.from_bytes(data[pos + 2:pos + 4], "big")
            edata = data[pos + 4:pos + 4 + elen]
            ext_types.append(etype)
            if etype == 0 and len(edata) >= 5:
                # SNI: skip list length (2) and type (1), read name length (2) then name
                name_len = int.from_bytes(edata[3:5], "big")
                sni_hostname = edata[5:5 + name_len].decode("utf-8", errors="ignore")
            elif etype == 16 and len(edata) >= 4:
                # ALPN: skip list length (2), read protocol length (1) then name
                proto_len = edata[2]
                proto = edata[3:3 + proto_len].decode("utf-8", errors="ignore")
                if proto:
                    alpn = proto[0] + proto[-1]
            elif etype == 43 and len(edata) >= 3:
                # Supported versions: 1 byte list length then 2 byte entries
                vlen = edata[0]
                for i in range(1, 1 + vlen, 2):
                    if i + 1 < len(edata):
                        v = int.from_bytes(edata[i:i + 2], "big")
                        versions_found.append(v)
            elif etype == 13 and len(edata) >= 4:
                # Signature algorithms: 2 byte list length then 2 byte entries
                alg_len = int.from_bytes(edata[0:2], "big")
                for i in range(2, 2 + alg_len, 2):
                    if i + 1 < len(edata):
                        a = int.from_bytes(edata[i:i + 2], "big")
                        sig_algs.append(a)
            pos += 4 + elen
        # Filter GREASE from ciphers and extensions
        clean_ciphers = [c for c in ciphers if c not in GREASE_TABLE]
        clean_extensions = [e for e in ext_types if e not in GREASE_TABLE]
        c_count = f"{min(len(clean_ciphers), 99):02d}"
        e_count = f"{min(len(clean_extensions), 99):02d}"
        sni = "d" if 0 in clean_extensions else "i"
        # Resolve TLS version from supported versions extension
        versions = "00"
        if 0x0304 in versions_found:
            versions = "13"
        elif 0x0303 in versions_found:
            versions = "12"
        if versions == "00" and client_version == 0x0303:
            versions = "12"
        return compute_ja4(clean_ciphers, clean_extensions, versions, sni, alpn, sni_hostname, sig_algs)
    except Exception:
        return None, None

def compute_ja4(clean_ciphers, clean_extensions, versions, sni, alpn, sni_hostname, sig_algs=None):
    # Shared computation that both ja4() and ja4_from_raw() use to produce the final hash
    c_count = f"{min(len(clean_ciphers), 99):02d}"
    e_count = f"{min(len(clean_extensions), 99):02d}"
    # 10 character ja4 prefix combining transport, version, sni, counts, and alpn
    prefix = f"t{versions}{sni}{c_count}{e_count}{alpn}"
    # Convert non GREASE ciphers to four digit hex, sort alphabetically, and hash with sha256
    hex_ciphers = sorted([f"{c:04x}" for c in clean_ciphers])
    cipher_string = ",".join(hex_ciphers)
    if clean_ciphers:
        cipher_hash = hashlib.sha256(cipher_string.encode()).hexdigest()[:12]
    else:
        cipher_hash = "000000000000"
    # Filter out SNI 0 and ALPN 16 from extension hash list per ja4 standard
    ext_for_hash = [e for e in clean_extensions if e not in (0, 16)]
    hex_ext = sorted([f"{e:04x}" for e in ext_for_hash])
    hex_string = ",".join(hex_ext)
    # Extract signature algorithms if not already provided (comma-separated per FoxIO JA4 spec)
    if sig_algs is None:
        sig_algs = []
    hex_algorithms = ",".join([f"{a:04x}" for a in sig_algs])
    if sig_algs:
        raw = hex_string + "_" + hex_algorithms
    else:
        raw = hex_string
    if ext_for_hash:
        ext_hash = hashlib.sha256(raw.encode()).hexdigest()[:12]
    else:
        ext_hash = "000000000000"
    ja4_str = prefix + "_" + cipher_hash + "_" + ext_hash
    _last_tls_details.clear()
    _last_tls_details.update({
        "tls_version": "TLS 1.3" if versions == "13" else ("TLS 1.2" if versions == "12" else "TLS Unknown"),
        "alpn": alpn if alpn != "00" else "None",
        "cipher_count": len(clean_ciphers),
        "extension_count": len(clean_extensions),
        "cipher_suites": [f"0x{c:04x}" for c in clean_ciphers[:8]],
        "signature_algorithms": [f"0x{a:04x}" for a in sig_algs[:8]],
    })
    return ja4_str, sni_hostname


_last_tls_details = {}
_HTTP_METHODS = ("GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ")
_SENSITIVE_QUERY_KEYS = ("token", "pass", "pwd", "key", "auth", "secret", "session", "code")


def parse_http_request(packet):
    """Safely extract readable HTTP method, host, path, and User-Agent without logging secrets."""
    if not packet.haslayer(TCP):
        return None
    payload = bytes(packet[TCP].payload)
    if len(payload) < 12:
        return None
    try:
        header_block = payload.split(b"\r\n\r\n", 1)[0].decode("utf-8", errors="ignore")
    except Exception:
        return None
    lines = header_block.split("\r\n")
    if not lines or not any(lines[0].startswith(m) for m in _HTTP_METHODS):
        return None

    parts = lines[0].split(" ", 2)
    if len(parts) < 2:
        return None
    method = parts[0].strip().upper()
    raw_target = parts[1].strip()
    parsed = urlsplit(raw_target)
    safe_path = parsed.path or "/"
    if parsed.query:
        low_q = parsed.query.lower()
        if any(k in low_q for k in _SENSITIVE_QUERY_KEYS):
            safe_path = f"{safe_path}?[redacted]"
        else:
            safe_path = f"{safe_path}?{parsed.query[:80]}"

    host = None
    user_agent = None
    content_type = None
    for line in lines[1:30]:
        if ":" not in line:
            continue
        name, val = line.split(":", 1)
        lname = name.strip().lower()
        clean_val = val.strip()[:240]
        if lname == "host":
            host = clean_val
        elif lname == "user-agent":
            user_agent = clean_val
        elif lname == "content-type":
            content_type = clean_val

    return {
        "http_method": method,
        "http_path": safe_path[:200],
        "http_host": host,
        "user_agent": user_agent,
        "content_type": content_type,
    }


def parse_http_response(packet):
    """Safely extract HTTP status, Server, and Content-Type from cleartext HTTP responses."""
    if not packet.haslayer(TCP):
        return None
    payload = bytes(packet[TCP].payload)
    if len(payload) < 12 or not payload.startswith(b"HTTP/"):
        return None
    try:
        header_block = payload.split(b"\r\n\r\n", 1)[0].decode("utf-8", errors="ignore")
    except Exception:
        return None
    lines = header_block.split("\r\n")
    if not lines or not lines[0].startswith("HTTP/"):
        return None
    parts = lines[0].split(" ", 2)
    if len(parts) < 2:
        return None
    try:
        status_code = int(parts[1].strip())
    except ValueError:
        return None
    reason = parts[2].strip()[:60] if len(parts) > 2 else ""

    server_hdr = None
    content_type = None
    for line in lines[1:30]:
        if ":" not in line:
            continue
        name, val = line.split(":", 1)
        lname = name.strip().lower()
        clean_val = val.strip()[:200]
        if lname == "server":
            server_hdr = clean_val
        elif lname == "content-type":
            content_type = clean_val

    return {
        "res_status": f"{status_code} {reason}".strip(),
        "res_status_code": status_code,
        "res_server": server_hdr,
        "res_content_type": content_type,
    }


def parse_tls_server_hello(packet):
    """Parse TLS ServerHello (0x16 ... 0x02) and compute JA4S response fingerprint."""
    if not packet.haslayer(TCP):
        return None
    payload = bytes(packet[TCP].payload)
    # 5-byte TLS record header + 4-byte handshake header + 2-byte version + 32-byte random + 1-byte sid_len
    if len(payload) < 44 or payload[0] != 0x16 or payload[5] != 0x02:
        return None
    try:
        legacy_ver = int.from_bytes(payload[9:11], "big")
        sid_len = payload[43]
        pos = 44 + sid_len
        if pos + 3 > len(payload):
            return None
        cipher_val = int.from_bytes(payload[pos:pos + 2], "big")
        pos += 3  # 2-byte cipher + 1-byte compression

        ext_types = []
        versions_found = []
        alpn = "00"
        if pos + 2 <= len(payload):
            ext_total_len = int.from_bytes(payload[pos:pos + 2], "big")
            pos += 2
            end_pos = min(pos + ext_total_len, len(payload))
            while pos + 4 <= end_pos:
                etype = int.from_bytes(payload[pos:pos + 2], "big")
                elen = int.from_bytes(payload[pos + 2:pos + 4], "big")
                edata = payload[pos + 4:pos + 4 + elen]
                ext_types.append(etype)
                if etype == 43 and len(edata) >= 2:
                    versions_found.append(int.from_bytes(edata[0:2], "big"))
                elif etype == 16 and len(edata) >= 3:
                    plen = edata[2]
                    proto = edata[3:3 + plen].decode("utf-8", errors="ignore")
                    if proto:
                        alpn = proto[0] + proto[-1]
                pos += 4 + elen

        ver = "00"
        if 0x0304 in versions_found:
            ver = "13"
        elif 0x0303 in versions_found or legacy_ver == 0x0303:
            ver = "12"
        elif legacy_ver == 0x0302:
            ver = "11"
        elif legacy_ver == 0x0301:
            ver = "10"

        clean_exts = [e for e in ext_types if e not in GREASE_TABLE]
        e_count = f"{min(len(clean_exts), 99):02d}"
        cipher_hex = f"{cipher_val:04x}"
        ext_list = ",".join([f"{e:04x}" for e in clean_exts])
        ext_hash = hashlib.sha256(ext_list.encode()).hexdigest()[:12] if clean_exts else "000000000000"
        ja4s = f"t{ver}{e_count}{alpn}_{cipher_hex}_{ext_hash}"

        return {
            "ja4s": ja4s,
            "res_tls_version": "TLS 1.3" if ver == "13" else ("TLS 1.2" if ver == "12" else f"TLS {ver}"),
            "res_cipher": f"0x{cipher_hex}",
            "res_status": "TLS ServerHello",
            "res_alpn": alpn if alpn != "00" else "None",
        }
    except Exception:
        return None


def parse_quic_handshake(packet):
    """Detect QUIC/HTTP3 Long Header handshakes on UDP port 443."""
    if not packet.haslayer(UDP):
        return None
    if packet[UDP].dport != 443 and packet[UDP].sport != 443:
        return None
    payload = bytes(packet[UDP].payload)
    if len(payload) < 12:
        return None
    # Long Header requires MSB set (0x80) and non-zero version
    if (payload[0] & 0x80) == 0:
        return None
    version = int.from_bytes(payload[1:5], "big")
    if version not in (0x00000001, 0x6B3343CF) and (version >> 8) != 0xFF0000:
        return None
    dcid_len = payload[5]
    if dcid_len > 20 or 6 + dcid_len > len(payload):
        return None
    dcid = payload[6:6 + dcid_len].hex() if dcid_len > 0 else "None"
    ver_label = "QUIC v1 (HTTP/3)" if version == 0x00000001 else ("QUIC v2 (HTTP/3)" if version == 0x6B3343CF else f"QUIC 0x{version:08x}")
    is_server_resp = packet[UDP].sport == 443 and packet[UDP].dport != 443
    return {
        "quic_version": ver_label,
        "quic_dcid": dcid,
        "is_response": is_server_resp,
    }


def process_packet(packet):
    # Station 1 gatekeeper filter
    cap = capture(packet)
    if cap is None:
        return None
    meta = metadata(packet)
    if meta is None:
        return None

    endpoint_a = (meta["source_ip"], meta["source_port"])
    endpoint_b = (meta["dest_ip"], meta["dest_port"])
    session_key = tuple(sorted([endpoint_a, endpoint_b]))

    if packet.haslayer(TCP):
        # 1. Inspect cleartext HTTP requests & responses on standard web ports
        http_info = parse_http_request(packet)
        if http_info is not None:
            meta["event_type"] = "HTTP_REQUEST"
            meta["metadata"].update(http_info)
            if http_info.get("http_host"):
                meta["metadata"]["sni"] = http_info["http_host"]
            return meta

        http_res = parse_http_response(packet)
        if http_res is not None:
            meta["event_type"] = "HTTP_RESPONSE"
            meta["metadata"].update(http_res)
            return meta

        # 2. First try: let Scapy parse TLS ClientHello directly
        ja4_data, sni_hostname = ja4(packet)
        # 3. Fallback: raw TCP ClientHello reassembly
        if ja4_data is None:
            raw = try_get_hello_bytes(packet, session_key)
            if raw is not None:
                ja4_data, sni_hostname = ja4_from_raw(raw)

        if ja4_data is not None:
            if len(session_table) >= MAX_SESSION_CACHE and session_key not in session_table:
                oldest_key = next(iter(session_table))
                del session_table[oldest_key]
            details = dict(_last_tls_details)
            session_table[session_key] = (ja4_data, sni_hostname, details)
            meta["event_type"] = "TLS_CLIENT_HELLO"
            meta["ja4"] = ja4_data
            meta["metadata"]["sni"] = sni_hostname
            meta["metadata"].update(details)
        else:
            # 4. Inspect TLS ServerHello response packets
            server_hello = parse_tls_server_hello(packet)
            if server_hello is not None:
                meta["event_type"] = "TLS_SERVER_HELLO"
                meta["metadata"].update(server_hello)
            cached = session_table.get(session_key)
            if cached:
                meta["ja4"] = cached[0]
                meta["metadata"]["sni"] = cached[1]
                if len(cached) > 2 and isinstance(cached[2], dict):
                    meta["metadata"].update(cached[2])
    elif packet.haslayer(UDP):
        quic_info = parse_quic_handshake(packet)
        if quic_info is not None:
            meta["event_type"] = "QUIC_RESPONSE" if quic_info.get("is_response") else "QUIC_HANDSHAKE"
            meta["metadata"].update(quic_info)
            return meta

    return meta

if __name__ == "__main__":
    # Start live packet sniffing on eth0 for TLS traffic on port 443
    sniff(iface="eth0", filter="tcp port 443", prn=process_packet, store=0)
