import base64
import os
import pickle
import sqlite3
import subprocess
import threading
import urllib.error
import urllib.request

from flask import Flask, render_template, request, redirect, session, jsonify
from werkzeug.serving import make_server

import seed

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "lab.db")
MATERIALS_DIR = os.path.join(BASE_DIR, "labfiles")

app = Flask(__name__)
app.secret_key = "lab-only-not-a-real-secret"


def get_db():
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    return db


def init_db():
    if not os.path.exists(DB_PATH):
        seed.seed()
    db = get_db()
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS notes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            portal_id INTEGER NOT NULL,
            author TEXT NOT NULL,
            body TEXT NOT NULL,
            created TEXT DEFAULT CURRENT_TIMESTAMP
        )
        """
    )
    db.commit()
    db.close()


@app.context_processor
def inject_lab_context():
    pid = session.get("portal_id")
    name = ""
    if session.get("username"):
        db = get_db()
        row = db.execute("SELECT name FROM portals WHERE id = ?", (pid,)).fetchone()
        db.close()
        name = row["name"] if row else "unknown"
    return {
        "username": session.get("username", ""),
        "role": session.get("role", ""),
        "portal_id": pid,
        "portal_name": name,
    }


@app.route("/")
@app.route("/login")
def login_page():
    return render_template("login.html")


@app.route("/verifylogin", methods=["POST"])
def verifylogin():
    username = request.form.get("username", "")
    password = request.form.get("password", "")

    # VULN 1: source=form['username'], sink=DB lookup, missing=server-side format check
    # The 6-digit rule only exists in the HTML's jQuery Validate. No server check.
    # VULN 3: source=form['username']+form['password'], sink=cursor.execute(), missing=parameterized query
    # Both fields are concatenated straight into the SQL string.
    db = get_db()
    q = ("SELECT * FROM users WHERE username = '" + username +
         "' AND password_hash = '" + password + "'")
    row = db.execute(q).fetchone()
    db.close()

    if row is None:
        return render_template("login.html", error="Invalid credentials"), 401

    session["username"] = row["username"]
    session["role"] = row["role"]
    session["portal_id"] = row["portal_id"]

    # VULN 5: source=form['cid'] (populated by HTML from ?cid=), sink=session['portal_id'], missing=membership check
    # Whatever tenant the client asks for wins. No check that the user belongs to it.
    cid = request.form.get("cid")
    if cid:
        session["portal_id"] = cid

    # VULN 4: source=form['csrf'] (from lab_csrf cookie via JS), sink=ignored, missing=server-issued token + comparison
    # request.form.get("csrf") is never read or compared. Omitting it changes nothing.

    # VULN 2: source=form['redirect'] (populated by HTML from ?redirect=), sink=redirect(), missing=allowlist
    target = request.form.get("redirect") or "/dashboard"
    return redirect(target)


@app.route("/dashboard")
def dashboard():
    if not session.get("username"):
        return redirect("/login")

    db = get_db()
    portal = db.execute(
        "SELECT name FROM portals WHERE id = ?", (session.get("portal_id"),)
    ).fetchone()
    db.close()

    portal_name = portal["name"] if portal else "unknown"
    return render_template(
        "dashboard.html",
        username=session["username"],
        role=session.get("role", ""),
        portal_name=portal_name,
        portal_id=session.get("portal_id"),
    )


# VULN 6: source=form['body'], sink=notes template |safe, missing=HTML encoding
# Stored XSS. Notes are scoped by portal, so cid switching also shows other tenants' notes.
@app.route("/notes", methods=["GET", "POST"])
def notes():
    if not session.get("username"):
        return redirect("/login")

    db = get_db()
    if request.method == "POST":
        body = request.form.get("body", "")
        db.execute(
            "INSERT INTO notes (portal_id, author, body) VALUES (?, ?, ?)",
            (session.get("portal_id"), session.get("username"), body),
        )
        db.commit()

    rows = db.execute(
        "SELECT * FROM notes WHERE portal_id = ? ORDER BY id DESC",
        (session.get("portal_id"),),
    ).fetchall()
    db.close()
    return render_template("notes.html", notes=rows)


# VULN 7: source=query['file'], sink=open()/urlopen(), missing=path normalization + allowlist
# Path traversal / LFI (local files) and RFI (http/https URLs fetched server-side).
@app.route("/materials")
def materials():
    if not session.get("username"):
        return redirect("/login")

    name = request.args.get("file", "syllabus.txt")
    content = ""

    if name.startswith("http://") or name.startswith("https://"):
        try:
            with urllib.request.urlopen(name, timeout=5) as resp:
                content = resp.read().decode("utf-8", "replace")[:20000]
        except urllib.error.HTTPError as exc:
            content = "HTTP %s: %s" % (
                exc.code,
                exc.read().decode("utf-8", "replace")[:2000],
            )
        except Exception as exc:
            content = "Error: %s" % exc
    else:
        path = os.path.join(MATERIALS_DIR, name)
        try:
            with open(path, "r", errors="replace") as fh:
                content = fh.read()[:20000]
        except Exception as exc:
            content = "Error: %s" % exc

    return render_template("materials.html", name=name, content=content)


# VULN 8: source=form['host'], sink=subprocess.run(shell=True), missing=input sanitization
# OS command injection. Real RCE -- run this lab in a container/VM.
@app.route("/tools/ping", methods=["GET", "POST"])
def tools_ping():
    if not session.get("username"):
        return redirect("/login")

    host = ""
    output = ""
    if request.method == "POST":
        host = request.form.get("host", "")
        try:
            proc = subprocess.run(
                "ping -c 1 " + host,
                shell=True,
                capture_output=True,
                text=True,
                timeout=8,
            )
            output = (proc.stdout or "") + (proc.stderr or "")
        except Exception as exc:
            output = "Error: %s" % exc

    return render_template("tools_ping.html", host=host, output=output)


# VULN 9: source=form['url'], sink=urlopen(), missing=allowlist/network segmentation
# SSRF. The internal metadata service listens on 127.0.0.1:5001 and is not tunneled.
@app.route("/tools/fetch", methods=["GET", "POST"])
def tools_fetch():
    if not session.get("username"):
        return redirect("/login")

    url = ""
    status = None
    body = ""
    if request.method == "POST":
        url = request.form.get("url", "")
        if not (url.startswith("http://") or url.startswith("https://")):
            body = "Only http:// and https:// URLs are supported."
        else:
            try:
                with urllib.request.urlopen(url, timeout=5) as resp:
                    status = getattr(resp, "status", None)
                    body = resp.read().decode("utf-8", "replace")[:5000]
            except urllib.error.HTTPError as exc:
                status = exc.code
                body = exc.read().decode("utf-8", "replace")[:5000]
            except Exception as exc:
                body = "Error: %s" % exc

    return render_template("tools_fetch.html", url=url, status=status, body=body)


# VULN 10: source=cookie['prefs'], sink=pickle.loads(), missing=safe serialization
# Insecure deserialization. Real RCE -- run this lab in a container/VM.
@app.route("/preferences", methods=["GET", "POST"])
def preferences():
    if not session.get("username"):
        return redirect("/login")

    message = ""
    prefs = None

    if request.method == "POST":
        data = {
            "theme": request.form.get("theme", "light"),
            "layout": request.form.get("layout", "grid"),
        }
        raw = base64.b64encode(pickle.dumps(data)).decode()
        resp = redirect("/preferences")
        resp.set_cookie("prefs", raw, httponly=False)
        return resp

    raw = request.cookies.get("prefs")
    if raw:
        try:
            prefs = pickle.loads(base64.b64decode(raw))
            message = "Loaded preferences: %r" % (prefs,)
        except Exception as exc:
            message = "Could not load preferences: %s" % exc

    return render_template("preferences.html", prefs=prefs, message=message)


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/login")


@app.route("/forgotpassword")
def forgotpassword():
    return render_template("forgotpassword.html")


@app.route("/signup")
def signup():
    return render_template("signup.html")


@app.route("/health")
def health():
    return jsonify(ok=True)


# Internal service for the SSRF exercise. Bound to loopback and never tunneled.
internal_app = Flask("internal")


@internal_app.route("/metadata")
def internal_metadata():
    return jsonify(
        service="internal-metadata",
        environment="production",
        role="admin",
        access_key="AKIA-LAB-FAKE-0001",
        secret_key="lab/fake/not-a-real-secret",
        flag="LAB{ssrf_internal_metadata}",
    )


@internal_app.route("/flag")
def internal_flag():
    return "LAB{rfi_remote_include}"


@internal_app.route("/admin")
def internal_admin():
    return jsonify(
        users=["alice", "bob", "admin"],
        note="internal admin API",
        flag="LAB{ssrf_internal_admin}",
    )


@internal_app.route("/health")
def internal_health():
    return jsonify(ok=True)


def start_internal():
    server = make_server("127.0.0.1", 5001, internal_app)
    server.serve_forever()


init_db()

if __name__ == "__main__":
    print("LAB ONLY: real RCE is enabled (command injection, pickle).")
    print("Run in a container/VM and never expose this publicly without isolation.")
    threading.Thread(target=start_internal, daemon=True).start()
    app.run(host="0.0.0.0", port=5000, debug=False)
