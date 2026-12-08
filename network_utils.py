"""
network_utils.py - Cross-Platform Network Adapter Auto-Detection

Automatically identifies the active internet-facing network interface across
Windows, macOS, and Linux using Scapy's OS routing table, avoiding hardcoded
interface names like eth0 or en0.
"""

import os
import sys
from typing import Optional
from scapy.all import conf, get_if_list

try:
    from scapy.all import get_working_ifaces
except ImportError:  # pragma: no cover
    get_working_ifaces = None


_LOOPBACK_MARKERS = ("loopback", "lo0", "\\device\\npf_loopback")


def _is_loopback_name(name: Optional[str]) -> bool:
    if not name:
        return True
    low = str(name).strip().lower()
    return low in ("lo", "lo0") or any(marker in low for marker in _LOOPBACK_MARKERS)


def _valid_iface(name: Optional[str]) -> Optional[str]:
    if not name or _is_loopback_name(name):
        return None
    return str(name)


def detect_active_interface() -> str:
    """
    Detect the active non-loopback network adapter for packet capture.
    Honors MONITOR_INTERFACE when explicitly set (unless set to 'auto').
    """
    env_iface = os.getenv("MONITOR_INTERFACE", "").strip()
    if env_iface and env_iface.lower() != "auto":
        return env_iface

    # 1. Default IPv4 route interface
    try:
        route_iface = _valid_iface(conf.route.route("8.8.8.8")[0])
        if route_iface:
            return route_iface
    except Exception:
        pass

    # 2. Default IPv6 route interface
    try:
        route6_iface = _valid_iface(conf.route6.route("2001:4860:4860::8888")[0])
        if route6_iface:
            return route6_iface
    except Exception:
        pass

    # 3. Scapy default interface
    try:
        default_name = getattr(conf.iface, "network_name", None) or getattr(conf.iface, "name", None) or str(conf.iface)
        valid = _valid_iface(default_name)
        if valid:
            return valid
    except Exception:
        pass

    # 4. First non-loopback working interface
    if get_working_ifaces is not None:
        try:
            for iface_obj in get_working_ifaces():
                candidate = getattr(iface_obj, "network_name", None) or getattr(iface_obj, "name", None)
                valid = _valid_iface(candidate)
                if valid:
                    return valid
        except Exception:
            pass

    for candidate in get_if_list():
        valid = _valid_iface(candidate)
        if valid:
            return valid

    return "en0" if sys.platform == "darwin" else "eth0"


def describe_interface(iface_id: str) -> str:
    """Return a clean human-readable label for a detected interface."""
    if get_working_ifaces is not None:
        try:
            for iface_obj in get_working_ifaces():
                net_name = getattr(iface_obj, "network_name", None)
                short_name = getattr(iface_obj, "name", None)
                desc = getattr(iface_obj, "description", None)
                if iface_id in (net_name, short_name):
                    label = short_name or iface_id
                    if desc and desc != label:
                        return f"{label} ({desc})"
                    return str(label)
        except Exception:
            pass
    return iface_id


def get_local_ip_addresses() -> set[str]:
    """Return IPv4 and IPv6 addresses assigned to local host interfaces."""
    local_ips: set[str] = {"127.0.0.1", "::1"}
    try:
        route_ip = conf.route.route("8.8.8.8")[1]
        if route_ip and route_ip != "0.0.0.0":
            local_ips.add(route_ip)
    except Exception:
        pass
    try:
        route6_ip = conf.route6.route("2001:4860:4860::8888")[1]
        if route6_ip and route6_ip != "::":
            local_ips.add(route6_ip)
    except Exception:
        pass
    if get_working_ifaces is not None:
        try:
            for iface_obj in get_working_ifaces():
                for ip_val in getattr(iface_obj, "ips", {}).values():
                    if isinstance(ip_val, list):
                        for addr in ip_val:
                            local_ips.add(str(addr))
        except Exception:
            pass
    return local_ips

