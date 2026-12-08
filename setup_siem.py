"""
setup_siem.py - Cross-Platform Permission-First Setup & Desktop Icon Installer

Sets up an OS-native virtual environment, installs dependencies from
requirements.txt after explicit user consent, checks OS capture prerequisites,
initializes local persistent storage, and places a clickable SIEM icon on
the user's Desktop (Windows, macOS, or Linux).
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import venv
import webbrowser
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
VENV_DIR = BASE_DIR / ".venv"
REQ_FILE = BASE_DIR / "requirements.txt"
DATA_DIR = BASE_DIR / "data"
ASSETS_DIR = BASE_DIR / "assets"


def get_venv_python() -> Path:
    if sys.platform == "win32":
        return VENV_DIR / "Scripts" / "python.exe"
    return VENV_DIR / "bin" / "python3"


def ask_permission(prompt_text: str, auto_yes: bool = False) -> bool:
    if auto_yes:
        print(f"{prompt_text} [auto-yes]")
        return True
    reply = input(f"{prompt_text} [y/N]: ").strip().lower()
    return reply in ("y", "yes")


def ensure_venv() -> Path:
    venv_python = get_venv_python()
    if venv_python.exists():
        print(f"[INFO] Using existing OS virtual environment at {VENV_DIR}")
        return venv_python

    print(f"[INFO] Creating OS-native Python virtual environment at {VENV_DIR}...")
    venv.create(VENV_DIR, with_pip=True)
    return venv_python


def install_requirements(venv_python: Path) -> bool:
    if not REQ_FILE.exists():
        print(f"[ERROR] Missing {REQ_FILE}")
        return False

    print("[INFO] Upgrading pip inside .venv...")
    subprocess.run(
        [str(venv_python), "-m", "pip", "install", "--upgrade", "pip"],
        check=False,
    )
    print(f"[INFO] Installing dependencies from {REQ_FILE.name}...")
    res = subprocess.run(
        [str(venv_python), "-m", "pip", "install", "-r", str(REQ_FILE)],
        cwd=str(BASE_DIR),
    )
    return res.returncode == 0


def check_capture_driver(auto_yes: bool = False) -> None:
    if sys.platform == "win32":
        npcap_dll = Path(r"C:\Windows\System32\Npcap\wpcap.dll")
        if npcap_dll.exists():
            print("[OK] Npcap packet capture driver detected.")
        else:
            print("[WARN] Npcap packet capture driver is required on Windows for Scapy sniffing.")
            if ask_permission("Open official Npcap download page (https://npcap.com/#download)?", auto_yes):
                webbrowser.open("https://npcap.com/#download")
    elif sys.platform == "darwin":
        print("[INFO] macOS detected: Desktop launcher will prompt for administrator password via sudo.")
    else:
        print("[INFO] Linux detected: Desktop launcher will request root privileges via sudo/pkexec.")


def prepare_local_storage() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        try:
            os.chmod(DATA_DIR, 0o700)
        except OSError:
            pass
    print(f"[OK] Local persistent storage directory ready: {DATA_DIR}")


def generate_app_icons() -> tuple[Path | None, Path | None]:
    """Generate clean PNG and ICO icons if Pillow is available."""
    ASSETS_DIR.mkdir(parents=True, exist_ok=True)
    png_path = ASSETS_DIR / "siem_icon.png"
    ico_path = ASSETS_DIR / "siem_icon.ico"
    try:
        from PIL import Image, ImageDraw
    except ImportError:
        return None, None

    size = 256
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    # Dark navy shield background
    shield = [(128, 16), (228, 52), (216, 154), (128, 240), (40, 154), (28, 52)]
    draw.polygon(shield, fill="#0F2942", outline="#0D9488")
    inner = [(128, 34), (208, 64), (198, 148), (128, 218), (58, 148), (48, 64)]
    draw.polygon(inner, fill="#13385B", outline="#14B8A6")
    # Stylized network pulse nodes inside shield
    nodes = [(82, 132), (112, 96), (144, 150), (176, 108)]
    draw.line(nodes, fill="#2DD4BF", width=10)
    for nx, ny in nodes:
        draw.ellipse([nx - 10, ny - 10, nx + 10, ny + 10], fill="#F59E0B")

    img.save(png_path, format="PNG")
    img.save(ico_path, format="ICO", sizes=[(256, 256), (128, 128), (64, 64), (32, 32)])
    return ico_path, png_path


def resolve_desktop_dir() -> Path:
    if sys.platform == "win32":
        res = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                "[Environment]::GetFolderPath('Desktop')",
            ],
            capture_output=True,
            text=True,
        )
        desktop_str = res.stdout.strip()
        if desktop_str:
            return Path(desktop_str)
    return Path.home() / "Desktop"


def create_desktop_icon(venv_python: Path, ico_path: Path | None, png_path: Path | None) -> Path:
    desktop = resolve_desktop_dir()
    desktop.mkdir(parents=True, exist_ok=True)
    launcher_script = BASE_DIR / "launcher.py"

    if sys.platform == "win32":
        shortcut_path = desktop / "SIEM Monitor.lnk"
        target_exe = str(venv_python).replace("'", "''")
        arguments = f'"{launcher_script}"'.replace("'", "''")
        workdir = str(BASE_DIR).replace("'", "''")
        icon_line = ""
        if ico_path and ico_path.exists():
            icon_line = f"$sc.IconLocation = '{str(ico_path).replace(chr(39), chr(39)*2)}';"
        ps_script = (
            "$ws = New-Object -ComObject WScript.Shell; "
            f"$sc = $ws.CreateShortcut('{str(shortcut_path).replace(chr(39), chr(39)*2)}'); "
            f"$sc.TargetPath = '{target_exe}'; "
            f"$sc.Arguments = '{arguments}'; "
            f"$sc.WorkingDirectory = '{workdir}'; "
            "$sc.Description = 'Launch TLS MITRE JA4 SIEM (Admin + Auto Adapter)'; "
            f"{icon_line} "
            "$sc.Save()"
        )
        subprocess.run(["powershell", "-NoProfile", "-Command", ps_script], check=True)
        return shortcut_path

    if sys.platform == "darwin":
        cmd_path = desktop / "SIEM Monitor.command"
        content = (
            "#!/bin/bash\n"
            f'cd "{BASE_DIR}" || exit 1\n'
            f'exec "{venv_python}" "{launcher_script}"\n'
        )
        cmd_path.write_text(content, encoding="utf-8")
        os.chmod(cmd_path, 0o755)
        return cmd_path

    # Linux Desktop Entry
    desktop_file = desktop / "SIEM-Monitor.desktop"
    icon_entry = f"Icon={png_path}\n" if png_path and png_path.exists() else "Icon=utilities-system-monitor\n"
    content = (
        "[Desktop Entry]\n"
        "Version=1.0\n"
        "Type=Application\n"
        "Name=SIEM Monitor (JA4)\n"
        "Comment=Launch TLS MITRE JA4 SIEM with automatic adapter detection\n"
        f'Exec="{venv_python}" "{launcher_script}"\n'
        f"Path={BASE_DIR}\n"
        f"{icon_entry}"
        "Terminal=true\n"
        "Categories=System;Security;Network;\n"
    )
    desktop_file.write_text(content, encoding="utf-8")
    os.chmod(desktop_file, 0o755)
    return desktop_file


def verify_environment(venv_python: Path) -> bool:
    check_code = (
        "import flask, flask_cors, requests, scapy, pymongo, mongomock; "
        "import database, ja4, shipper, network_utils; "
        "print('[OK] All SIEM dependencies and modules verified.')"
    )
    res = subprocess.run(
        [str(venv_python), "-c", check_code],
        cwd=str(BASE_DIR),
    )
    return res.returncode == 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Setup TLS MITRE JA4 SIEM")
    parser.add_argument("--yes", action="store_true", help="Confirm installation prompts automatically")
    args = parser.parse_args()

    print("============================================================")
    print("  TLS MITRE ATT&CK SIEM - Cross-Platform Setup")
    print("============================================================")
    print(f"Operating System : {sys.platform}")
    print(f"Project Folder   : {BASE_DIR}")
    print("Planned Actions  :")
    print("  1. Create an OS-native Python virtual environment (.venv)")
    print("  2. Install dependencies from requirements.txt")
    print("  3. Prepare local persistent storage (data/)")
    print("  4. Verify OS packet capture prerequisites")
    print("  5. Create the clickable 'SIEM Monitor' Desktop icon")
    print("------------------------------------------------------------")

    if not ask_permission("Do you permit downloading and installing dependencies from requirements.txt?", args.yes):
        print("[CANCELLED] Setup aborted by user. No packages were installed.")
        return 0

    venv_python = ensure_venv()
    if not install_requirements(venv_python):
        print("[ERROR] Package installation failed.")
        return 1

    prepare_local_storage()
    check_capture_driver(args.yes)
    ico_path, png_path = generate_app_icons()
    icon_target = create_desktop_icon(venv_python, ico_path, png_path)

    if not verify_environment(venv_python):
        print("[WARN] Verification reported missing imports. Inspect output above.")
        return 1

    print("============================================================")
    print("[SUCCESS] Setup Complete!")
    print(f"[DESKTOP ICON] {icon_target}")
    print("Double-click the Desktop icon anytime to start the SIEM.")
    print("It will request Admin privileges, auto-detect your adapter,")
    print("use local persistent storage, and open the dashboard.")
    print("============================================================")
    return 0


if __name__ == "__main__":
    sys.exit(main())
