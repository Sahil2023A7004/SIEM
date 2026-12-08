from scapy.all import sniff, IP, TCP, UDP, IPv6

_LOOPBACK_IPS = {"127.0.0.1", "::1"}


def capture(packet):
    """Gatekeeper filter allowing dual-stack IPv4/IPv6 TCP and UDP packets while skipping loopback noise."""
    has_ip = packet.haslayer(IP) or packet.haslayer(IPv6)
    has_transport = packet.haslayer(TCP) or packet.haslayer(UDP)
    if not (has_ip and has_transport):
        return None

    ip_layer = packet[IP] if packet.haslayer(IP) else packet[IPv6]
    if ip_layer.src in _LOOPBACK_IPS and ip_layer.dst in _LOOPBACK_IPS:
        return None
    return packet


if __name__ == "__main__":
    sniff(iface="any", filter="tcp port 443 or udp port 443 or tcp port 80", prn=capture, store=0)
