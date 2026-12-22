"""Puts the C program behind a web form, so the bug is reachable from a browser.
/vulnerable runs the old program, /hardened checks input and runs the fixed one."""
import os
import subprocess  # nosec B404 - the point of this lab
from pathlib import Path

from flask import Flask, jsonify, request

BIN = Path(os.environ.get("BIN_DIR", Path(__file__).parent))
app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 4096


def run(program):
    name, copies = request.form.get("name", ""), request.form.get("copies", "1")
    if "\0" in name or "\0" in copies:
        return jsonify(error="rejected"), 400
    # A list, not a shell string: command injection is not possible here.
    done = subprocess.run([str(BIN / program), name, copies], capture_output=True,  # nosec B603
                          timeout=2, check=False)
    text = (done.stdout + done.stderr).decode("utf-8", "replace")
    if done.returncode < 0:
        return jsonify(result="PROGRAM CRASHED", signal=-done.returncode), 500
    return jsonify(result=text.strip()), 200 if done.returncode == 0 else 400


@app.get("/")
def home():
    form = '<h2>{0}</h2><form method="post" action="/{0}"><input name="name" placeholder="Name"> <input name="copies" value="1"> <button>Create</button></form>'
    return "<h1>Memory safety lab (local only)</h1>" + form.format("vulnerable") + form.format("hardened")


@app.post("/vulnerable")
def vulnerable():
    return run("vulnerable")


@app.post("/hardened")
def hardened():
    return run("hardened")
