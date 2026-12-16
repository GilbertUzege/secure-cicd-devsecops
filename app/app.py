"""DevNotes - a tiny notes API used as the target application for this lab.

WARNING: this is the *intentionally vulnerable* baseline version.
"""
import os
import sqlite3
import subprocess

import yaml
from flask import Flask, jsonify, render_template_string, request

from config import API_TOKEN, SECRET_KEY

app = Flask(__name__)
app.config["SECRET_KEY"] = SECRET_KEY
DB_PATH = os.environ.get("DB_PATH", "/tmp/notes.db")


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY, owner TEXT, body TEXT)")
    return conn


@app.route("/health")
def health():
    return jsonify(status="ok")


@app.route("/notes")
def list_notes():
    owner = request.args.get("owner", "")
    conn = get_db()
    # FLAW (CWE-89): user input concatenated straight into SQL
    rows = conn.execute("SELECT id, owner, body FROM notes WHERE owner = '" + owner + "'").fetchall()
    return jsonify([{"id": r[0], "owner": r[1], "body": r[2]} for r in rows])


@app.route("/notes", methods=["POST"])
def add_note():
    if request.headers.get("X-API-Token") != API_TOKEN:
        return jsonify(error="unauthorized"), 401
    data = request.get_json(force=True)
    conn = get_db()
    conn.execute("INSERT INTO notes (owner, body) VALUES (?, ?)", (data["owner"], data["body"]))
    conn.commit()
    return jsonify(status="created"), 201


@app.route("/greet")
def greet():
    name = request.args.get("name", "world")
    # FLAW (CWE-1336): server-side template injection
    return render_template_string("<h1>Hello " + name + "!</h1>")


@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    # FLAW (CWE-78): OS command injection via shell=True
    out = subprocess.check_output("ping -c 1 " + host, shell=True)
    return out


@app.route("/import", methods=["POST"])
def import_notes():
    # FLAW (CWE-502): unsafe YAML deserialisation
    notes = yaml.load(request.data, Loader=yaml.Loader)
    return jsonify(imported=len(notes or []))


if __name__ == "__main__":
    # FLAW (CWE-489): debug mode exposes the Werkzeug interactive debugger (RCE)
    app.run(host="0.0.0.0", port=5000, debug=True)