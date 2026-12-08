"""
launcher.py - Cross-Platform One-Click SIEM Launcher

Handles:
1. Automatic OS-native administrator / root privilege elevation
2. Active network adapter auto-detection via Scapy routing tables
3. Ordered startup of local storage backend (server.py), JA4 sensor (main.py),
   and flow/DNS collector (flow_dns_collector.py)
4. Automatic browser launch to the local React analyst dashboard
5. Clean process teardown on exit
"""

import ctypes
import os
import shlex
import shutil
import signal
import subprocess
import sys
import time
import webbrowser
from pathlib import Path
from typing import List

import requests

BASE_DIR = Path(__file__).resolve().parent
SERVER_URL = "http://127.0.0.1:8431"
HEALTH_URL = f"{SERVER_URL}/api/v1/health"


def is_admin() -> bool:
    if sys.platform == "win32":
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return hasattr(os, "geteuid") and os.geteuid() == 0


def elevate_privileges() -> None:
    """Re-launch this script with administrator/root privileges."""
    script_path = str(Path(__file__).resolve())
    args = [script_path, *sys.argv[1:]]

    if sys.platform == "win32":
        params = subprocess.list2cmdline(args)
        rc = ctypes.windll.shell32.ShellExecuteW(
            None, "runas", sys.executable, params, str(BASE_DIR), 1
        )
        if rc <= 32:
            print("[ERROR] Administrator permission was declined or failed to start.")
            input("Press Enter to exit...")
            sys.exit(1)
        sys.exit(0)

    if sys.platform == "darwin":
        if sys.stdin.isatty():
            os.execvp("sudo", ["sudo", sys.executable, *args])
        quoted_cmd = " ".join(shlex.quote(p) for p in [sys.executable, *args])
        osa_script = (
            f'do shell script {shlex.quote(quoted_cmd)} with administrator privileges'
        )
        os.execvp("osascript", ["osascript", "-e", osa_script])

    # Linux / BSD
    if sys.stdin.isatty():
        os.execvp("sudo", ["sudo", "-E", sys.executable, *args])
    pkexec = shutil.which("pkexec")
    if pkexec:
        os.execvp(pkexec, [pkexec, sys.executable, *args])
    os.execvp("sudo", ["sudo", sys.executable, *args])


def check_os_prerequisites() -> bool:
    if sys.platform == "win32":
        npcap_dll = Path(r"C:\Windows\System32\Npcap\wpcap.dll")
        if not npcap_dll.exists():
            print("[ERROR] Npcap packet capture driver is not installed.")
            print("        Please install Npcap from https://npcap.com/ (with WinPcap API mode)")
            print("        or re-run setup_siem.py to open the official installer.")
            return False
    return True


def wait_for_backend(proc: subprocess.Popen, timeout_seconds: int = 20) -> bool:
    deadline = time.time() + timeout_seconds
    while time.time() < deadline:
        if proc.poll() is not None:
            return False
        try:
            res = requests.get(HEALTH_URL, timeout=1.5)
            if res.status_code == 200:
                return True
        except requests.RequestException:
            pass
        time.sleep(0.4)
    return False


def terminate_processes(procs: List[subprocess.Popen]) -> None:
    for proc in reversed(procs):
        if proc.poll() is None:
            try:
                proc.terminate()
            except Exception:
                pass
    deadline = time.time() + 4
    for proc in reversed(procs):
        if proc.poll() is None:
            remaining = max(0.1, deadline - time.time())
            try:
                proc.wait(timeout=remaining)
            except subprocess.TimeoutExpired:
                try:
                    proc.kill()
                except Exception:
                    pass


def main() -> int:
    os.chdir(BASE_DIR)

    if not is_admin():
        print("[INFO] Packet capture requires administrator/root permission. Requesting elevation...")
        elevate_privileges()
        return 0

    if not check_os_prerequisites():
        input("Press Enter to exit...")
        return 1

    # Auto-detect active network adapter once and share with collectors
    from network_utils import detect_active_interface, describe_interface

    iface = detect_active_interface()
    iface_label = describe_interface(iface)

    print("============================================================")
    print("  TLS MITRE ATT&CK SIEM - Autonomous Launcher")
    print("============================================================")
    print(f"[INFO] Active Network Adapter : {iface_label}")
    print("[INFO] Storage Mode           : Local Persistent SQLite (data/siem_local.db)")
    print(f"[INFO] Dashboard URL          : {SERVER_URL}/")
    print("------------------------------------------------------------")

    child_env = os.environ.copy()
    child_env["MONITOR_INTERFACE"] = iface
    child_env["SIEM_STORAGE_MODE"] = child_env.get("SIEM_STORAGE_MODE", "local")
    child_env["HOST"] = child_env.get("HOST", "127.0.0.1")
    child_env["SIEM_INGEST_URL"] = child_env.get(
        "SIEM_INGEST_URL", f"{SERVER_URL}/api/v1/logs/ingest"
    )
    child_env["SIEM_BACKEND_URL"] = child_env.get("SIEM_BACKEND_URL", SERVER_URL)
    child_env["PYTHONUNBUFFERED"] = "1"

    processes: List[subprocess.Popen] = []

    def handle_signal(_signum, _frame):
        print("\n[INFO] Shutting down SIEM services...")
        terminate_processes(processes)
        sys.exit(0)

    signal.signal(signal.SIGINT, handle_signal)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, handle_signal)

    try:
        print("[1/3] Starting local backend API & storage engine...")
        server_proc = subprocess.Popen(
            [sys.executable, str(BASE_DIR / "server.py")],
            cwd=str(BASE_DIR),
            env=child_env,
        )
        processes.append(server_proc)

        if not wait_for_backend(server_proc):
            print("[ERROR] Backend server failed to start cleanly.")
            terminate_processes(processes)
            input("Press Enter to exit...")
            return 1

        print("[2/3] Starting JA4 TLS network sensing layer...")
        ja4_proc = subprocess.Popen(
            [sys.executable, str(BASE_DIR / "main.py")],
            cwd=str(BASE_DIR),
            env=child_env,
        )
        processes.append(ja4_proc)

        print("[3/3] Starting DNS & TCP flow collector...")
        flow_proc = subprocess.Popen(
            [sys.executable, str(BASE_DIR / "flow_dns_collector.py")],
            cwd=str(BASE_DIR),
            env=child_env,
        )
        processes.append(flow_proc)

        print(f"[READY] Opening Analyst Dashboard at {SERVER_URL}/")
        print("[INFO] Leave this window open while monitoring. Press Ctrl+C to stop safely.")
        webbrowser.open(f"{SERVER_URL}/")

        while True:
            if server_proc.poll() is not None:
                print("[WARN] Backend server exited unexpectedly. Stopping collectors...")
                break
            time.sleep(1.0)
    except KeyboardInterrupt:
        print("\n[INFO] Stop requested by user.")
    finally:
        terminate_processes(processes)
        print("[INFO] All SIEM processes stopped.")

    return 0


if __name__ == "__main__":
    sys.exit(main())
