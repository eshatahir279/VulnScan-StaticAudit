"""Sample vulnerable Flask module for CLI and static scanner validation."""

import hashlib
import os
import pickle
import sqlite3
import subprocess
import tempfile
import requests
import yaml
from flask import Flask, request

app = Flask(__name__)
app.config["SECRET_KEY"] = "flask-hardcoded-dev-key-98765"
ADMIN_PASSWORD = "AdminPassword2026!"


@app.route("/profile")
def load_profile():
    username = request.args.get("user", "guest")
    conn = sqlite3.connect("app.db")
    cursor = conn.cursor()
    query = f"SELECT id, username, role FROM users WHERE username = '{username}'"
    cursor.execute(query)
    return {"profile": cursor.fetchall()}


@app.route("/diag")
def run_diagnostics():
    host = request.args.get("host", "127.0.0.1")
    subprocess.run(f"ping -c 1 {host}", shell=True)
    os.system("uname -a")
    expr = request.args.get("expr", "2 + 2")
    return {"eval": eval(expr)}


def deserialize_state(raw_bytes):
    cfg = yaml.load(raw_bytes)
    state = pickle.loads(raw_bytes)
    return cfg, state


def fetch_remote_status(token):
    digest = hashlib.md5(token.encode("utf-8")).hexdigest()
    tmp_path = tempfile.mktemp(prefix="audit_")
    response = requests.get("https://status.internal.local/health", verify=False, timeout=5)
    return digest, tmp_path, response.status_code


if __name__ == "__main__":
    app.run(debug=True)
