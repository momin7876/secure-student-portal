"""Checks that every tool is installed and ready:  python scripts/check_tools.py"""
import re
import shutil
import subprocess
import sys

TOOLS = [
    ("Python 3.10+", ["python3" if shutil.which("python3") and sys.platform != "win32" else sys.executable, "--version"], True),
    ("Git", ["git", "--version"], True),
    ("Docker", ["docker", "--version"], True),
    ("Docker Compose v2", ["docker", "compose", "version"], True),
    ("Docker engine running", ["docker", "info", "--format", "{{.MemTotal}}"], True),
    ("Minikube", ["minikube", "version", "--short"], True),
    ("kubectl", ["kubectl", "version", "--client"], True),
    ("Helm", ["helm", "version", "--short"], True),
    ("Terraform", ["terraform", "version"], True),
]
missing = 0
for name, command, required in TOOLS:
    try:
        done = subprocess.run(command, capture_output=True, text=True, timeout=30)
        text = (done.stdout.strip() or done.stderr.strip()).splitlines()
        ok, text = done.returncode == 0, text[0] if text else ""
    except (OSError, subprocess.TimeoutExpired):
        ok, text = False, "not found"
    if name == "Docker engine running" and ok and re.fullmatch(r"\d+", text):
        gb = int(text) / 1024**3
        text = f"{gb:.1f} GB available to Docker" + ("" if gb >= 5.5 else "  <- low: give Docker 6 GB or more")
    missing += required and not ok
    print(f"{'OK     ' if ok else 'MISSING' if required else 'skip   '} {name:40} {text}")
print("\nAll set." if not missing else f"\n{missing} thing(s) to fix.")
sys.exit(bool(missing))
