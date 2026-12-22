"""Sends the same bad inputs to both programs and compares.
    python check.py            test the web lab on http://localhost:5001
    python check.py --local    test the compiled programs directly (used in CI)
"""
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

HERE = Path(__file__).parent
CASES = [("Normal name", "Amtul Momin", "2"), ("Too long name (CWE-121)", "A" * 200, "1"),
         ("Format characters in name (CWE-134)", "%x.%x.%x", "1"), ("Huge number (CWE-190)", "Amtul", "600000")]


def local(program, name, copies):
    done = subprocess.run([HERE / program, name, copies], capture_output=True, check=False)
    out = " / ".join((done.stdout + done.stderr).decode("utf-8", "replace").split("\n")).strip(" /")
    return f"CRASHED (signal {-done.returncode})" if done.returncode < 0 else out


def web(program, name, copies):
    data = urllib.parse.urlencode({"name": name, "copies": copies}).encode()
    try:
        return urllib.request.urlopen(f"http://localhost:5001/{program}", data).read().decode().strip()  # nosec B310
    except urllib.error.HTTPError as error:
        return error.read().decode().strip()


ask = local if "--local" in sys.argv else web
good = True
print("| Input | Vulnerable program | Hardened program |\n|---|---|---|")
for title, name, copies in CASES:
    bad, fixed = ask("vulnerable", name, copies), ask("hardened", name, copies)
    print(f"| {title} | {bad} | {fixed} |")
    good &= ("rejected" in fixed) == (title != "Normal name")
sys.exit(not good)
