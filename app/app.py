"""DevNotes - a tiny notes API (remediated version)."""
import hmac
import os
import sqlite3
from contextlib import closing

import yaml
from flask import Flask, jsonify, request

from config import API_TOKEN, SECRET_KEY

app = Flask(__name__)
app.config["SECRET_KEY"] = SECRET_KEY
DB_PATH = os.environ.get("DB_PATH", "/tmp/notes.db")
MAX_FIELD_LEN = 200
MAX_IMPORT_NOTES = 100


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY, owner TEXT, body TEXT)")
    return conn


def is_authorised():
    supplied = request.headers.get("X-API-Token", "")
    # FIX: constant-time comparison, so response timing can't leak the token
    return hmac.compare_digest(supplied.encode(), API_TOKEN.encode())


def valid_note(note):
    # FIX: validate type and length of every field before it reaches the database
    return (
        isinstance(note, dict)
        and isinstance(note.get("owner"), str)
        and isinstance(note.get("body"), str)
        and 0 < len(note["owner"]) <= MAX_FIELD_LEN
        and 0 < len(note["body"]) <= MAX_FIELD_LEN
    )


@app.route("/health")
def health():
    return jsonify(status="ok")


@app.route("/notes")
def list_notes():
    owner = request.args.get("owner", "")
    with closing(get_db()) as conn:
        # FIX (CWE-89): parameterised query - input is always treated as data, never as SQL
        rows = conn.execute("SELECT id, owner, body FROM notes WHERE owner = ?", (owner,)).fetchall()
    return jsonify([{"id": r[0], "owner": r[1], "body": r[2]} for r in rows])


@app.route("/notes", methods=["POST"])
def add_note():
    if not is_authorised():
        return jsonify(error="unauthorized"), 401
    data = request.get_json(silent=True)
    if not valid_note(data):
        return jsonify(error="invalid note"), 400
    with closing(get_db()) as conn:
        conn.execute("INSERT INTO notes (owner, body) VALUES (?, ?)", (data["owner"], data["body"]))
        conn.commit()
    return jsonify(status="created"), 201


@app.route("/greet")
def greet():
    name = request.args.get("name", "world")[:MAX_FIELD_LEN]
    # FIX (CWE-1336): no template is built from user input; JSON is data, never rendered as a template
    return jsonify(greeting=f"Hello {name}!")


# FIX (CWE-78): the /ping endpoint was removed. It existed only to shell out to the OS,
# the API does not need it, and code that isn't there can't be exploited.


@app.route("/import", methods=["POST"])
def import_notes():
    # FIX: importing data now requires authentication (it previously had none)
    if not is_authorised():
        return jsonify(error="unauthorized"), 401
    try:
        # FIX (CWE-502): safe_load only builds plain data (lists, dicts, strings, numbers)
        notes = yaml.safe_load(request.get_data(as_text=True))
    except yaml.YAMLError:
        return jsonify(error="invalid YAML"), 400
    if not isinstance(notes, list) or len(notes) > MAX_IMPORT_NOTES or not all(valid_note(n) for n in notes):
        return jsonify(error="expected a list of {owner, body} notes"), 400
    with closing(get_db()) as conn:
        conn.executemany("INSERT INTO notes (owner, body) VALUES (?, ?)", [(n["owner"], n["body"]) for n in notes])
        conn.commit()
    return jsonify(imported=len(notes)), 201


if __name__ == "__main__":
    # FIX (CWE-489): local development only - loopback interface, debugger off.
    # Production runs under gunicorn (see Dockerfile).
    app.run(host="127.0.0.1", port=5000, debug=False)
    