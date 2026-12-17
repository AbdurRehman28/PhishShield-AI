import csv
import io
import json
import os
import secrets
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from functools import wraps

from flask import (Flask, Response, abort, flash, g, redirect, render_template, request,
                   send_file, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

import detector
import linkfinder
import pdf_report

BASE = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("PHISHSHIELD_DB", os.path.join(BASE, "phishshield.db"))

app = Flask(__name__)
key_file = os.path.join(BASE, ".secret_key")
if not os.path.exists(key_file):
    with open(key_file, "w") as f:
        f.write(secrets.token_hex(32))
app.secret_key = open(key_file).read()


# ---------- database ----------
def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys=ON")
    return g.db


@app.teardown_appcontext
def close_db(_):
    d = g.pop("db", None)
    if d:
        d.close()


NEW_COLUMNS = {
    "label": "TEXT DEFAULT ''",
    "confidence": "REAL DEFAULT 0",
    "phish_prob": "REAL DEFAULT 0",
    "legit_prob": "REAL DEFAULT 0",
    "ml_result": "TEXT DEFAULT ''",
    "rule_result": "TEXT DEFAULT ''",
    "features": "TEXT DEFAULT '{}'",
}


def init_db():
    con = sqlite3.connect(DB_PATH)
    con.executescript("""
    CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        email TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP);
    CREATE TABLE IF NOT EXISTS scans(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        url TEXT NOT NULL,
        verdict TEXT NOT NULL,
        score INTEGER NOT NULL,
        reasons TEXT NOT NULL,
        reported_wrong INTEGER DEFAULT 0,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP);
    """)
    # Migration: older databases (from the first version) miss the newer columns
    have = {r[1] for r in con.execute("PRAGMA table_info(scans)")}
    for name, ddl in NEW_COLUMNS.items():
        if name not in have:
            con.execute("ALTER TABLE scans ADD COLUMN {} {}".format(name, ddl))
    con.commit()
    con.close()


init_db()


# ---------- helpers ----------
def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def check_csrf():
    if request.method == "POST":
        sent, expected = request.form.get("csrf"), session.get("csrf")
        if not sent or not expected or not secrets.compare_digest(sent, expected):
            abort(400, "Your session expired. Please go back and try again.")


def login_required(view):
    @wraps(view)
    def wrapped(*a, **kw):
        if "user_id" not in session:
            flash("Please log in first.", "info")
            return redirect(url_for("login"))
        if not db().execute("SELECT 1 FROM users WHERE id=?", (session["user_id"],)).fetchone():
            session.clear()  # account was deleted (for example on another device)
            flash("Please log in again.", "info")
            return redirect(url_for("login"))
        return view(*a, **kw)
    return wrapped


@app.context_processor
def inject_user():
    return {"current_name": session.get("user_name")}


# ---------- auth ----------
@app.route("/")
def index():
    return redirect(url_for("dashboard" if "user_id" in session else "login"))


@app.route("/signup", methods=["GET", "POST"])
def signup():
    errors, form = {}, {"name": "", "email": ""}
    if request.method == "POST":
        form["name"] = request.form.get("name", "").strip()
        form["email"] = request.form.get("email", "").strip().lower()
        pw = request.form.get("password", "")
        pw2 = request.form.get("confirm", "")
        if not form["name"]:
            errors["name"] = "Please enter your name."
        if "@" not in form["email"] or "." not in form["email"].split("@")[-1]:
            errors["email"] = "Enter a valid email, like name@example.com."
        if len(pw) < 8:
            errors["password"] = "Password must be at least 8 characters."
        elif pw != pw2:
            errors["confirm"] = "The two passwords do not match."
        if not errors:
            try:
                db().execute("INSERT INTO users(name,email,password_hash) VALUES(?,?,?)",
                             (form["name"], form["email"], generate_password_hash(pw)))
                db().commit()
                flash("Account created. You can log in now.", "success")
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                errors["email"] = "An account with this email already exists. Try logging in."
    return render_template("signup.html", errors=errors, form=form)


@app.route("/login", methods=["GET", "POST"])
def login():
    error, email = None, ""
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        user = db().execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        if user and check_password_hash(user["password_hash"], request.form.get("password", "")):
            session.clear()
            session["user_id"], session["user_name"] = user["id"], user["name"]
            return redirect(url_for("dashboard"))
        error = "Email or password is incorrect."
    return render_template("login.html", error=error, email=email)


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("login"))


# ---------- scanning ----------
def save_scan(url, r):
    cur = db().execute(
        "INSERT INTO scans(user_id,url,verdict,score,reasons,label,confidence,phish_prob,"
        "legit_prob,ml_result,rule_result,features) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
        (session["user_id"], url, r["verdict"], r["score"], json.dumps(r["reasons"]),
         r["label"], r["confidence"], r["phish_prob"], r["legit_prob"],
         r["ml_result"], r["rule_result"], json.dumps(r["features"])))
    return cur.lastrowid


def safe_analyze(url):
    try:
        return detector.analyze(url)
    except Exception:
        return None


@app.route("/scan", methods=["GET", "POST"])
@login_required
def scan():
    error, value = None, ""
    if request.method == "POST":
        value = request.form.get("url", "").strip()
        if not value:
            error = "Please paste a link to check."
        elif not detector.is_valid_url(value):
            error = "That does not look like a web address. Example: example.com/login"
        else:
            r = detector.analyze(value)
            scan_id = save_scan(value, r)
            db().commit()
            return redirect(url_for("result", scan_id=scan_id))
    return render_template("scan.html", error=error, value=value, tab="link",
                           msg_error=None, msg_value="")


@app.route("/scan/message", methods=["POST"])
@login_required
def scan_message():
    text = request.form.get("message", "").strip()[:linkfinder.MAX_TEXT]
    error, links, total = None, [], 0
    if not text:
        error = "Please paste the message you received."
    else:
        links, total = linkfinder.extract_links(text)
        links = [l for l in links if detector.is_valid_url(l)]
        if not links:
            error = "We could not find any web links in that message."
    results = []
    if not error:
        with ThreadPoolExecutor(max_workers=linkfinder.MAX_LINKS) as pool:  # links are checked at the same time
            results = [(l, r) for l, r in zip(links, pool.map(safe_analyze, links)) if r]
        if not results:
            error = "Sorry, we could not check those links. Please try again."
    if error:
        return render_template("scan.html", error=None, value="", tab="message",
                               msg_error=error, msg_value=text)
    ids = [save_scan(l, r) for l, r in results]
    db().commit()
    if total > linkfinder.MAX_LINKS:
        flash("We found {} links and checked the first {}.".format(total, linkfinder.MAX_LINKS), "info")
    return redirect(url_for("message_result", ids=",".join(str(i) for i in ids)))


@app.route("/message-result")
@login_required
def message_result():
    ids = [int(x) for x in request.args.get("ids", "").split(",") if x.isdigit()][:linkfinder.MAX_LINKS]
    if not ids:
        abort(404)
    marks = ",".join("?" * len(ids))
    rows = db().execute("SELECT * FROM scans WHERE user_id=? AND id IN (%s) ORDER BY id" % marks,
                        [session["user_id"]] + ids).fetchall()
    if not rows:
        abort(404)
    order = {"phishing": 0, "suspicious": 1, "safe": 2}
    scans = sorted((scan_dict(r) for r in rows), key=lambda d: (order[d["verdict"]], d["id"]))
    worst = scans[0]["verdict"]
    bad = sum(1 for d in scans if d["verdict"] != "safe")
    return render_template("message_result.html", scans=scans, worst=worst, bad=bad)


def scan_dict(row):
    """A scan row as a plain dict with parsed JSON fields (safe for templates, JSON and PDF)."""
    d = dict(row)
    reasons = []
    for r in json.loads(d.get("reasons") or "[]"):
        reasons.append(r if isinstance(r, dict) else {"feature": "Warning", "detail": str(r)})
    d["reasons"] = reasons
    d["detected_features"] = json.loads(d.get("features") or "{}")
    d["label"] = d.get("label") or detector.LABEL[d["verdict"]]
    d["risk_score"] = d["score"]
    d["phishing_prob"] = d.get("phish_prob") or 0
    d["legit_prob"] = d.get("legit_prob") or 0
    if not d.get("confidence"):
        d["confidence"] = max(d["phishing_prob"], d["legit_prob"]) or d["score"]
    created = d.get("created_at") or ""
    d["scanned_at"] = created[:16] + " UTC"
    d["created_iso"] = created.replace(" ", "T") + "Z" if created else ""
    d["source"] = "Web Platform"
    d["ml_result"] = d.get("ml_result") or ""
    d["rule_result"] = d.get("rule_result") or ""
    return d


def get_own_scan(scan_id):
    row = db().execute("SELECT * FROM scans WHERE id=? AND user_id=?",
                       (scan_id, session["user_id"])).fetchone()
    if not row:
        abort(404)
    return row


@app.route("/result/<int:scan_id>")
@login_required
def result(scan_id):
    s = scan_dict(get_own_scan(scan_id))
    return render_template("result.html", s=s, advice=detector.ADVICE[s["verdict"]])


@app.route("/result/<int:scan_id>/pdf")
@login_required
def pdf(scan_id):
    s = scan_dict(get_own_scan(scan_id))
    return send_file(pdf_report.generate_pdf(s), mimetype="application/pdf", as_attachment=True,
                     download_name="PhishShield_Report_{}.pdf".format(scan_id))


@app.route("/result/<int:scan_id>/report", methods=["POST"])
@login_required
def report(scan_id):
    get_own_scan(scan_id)
    db().execute("UPDATE scans SET reported_wrong=1 WHERE id=?", (scan_id,))
    db().commit()
    flash("Thanks. We marked this result as possibly wrong.", "success")
    return redirect(url_for("result", scan_id=scan_id))


@app.route("/history")
@login_required
def history():
    q = request.args.get("q", "").strip()[:200]
    flt = request.args.get("filter", "all")
    sort = request.args.get("sort", "desc")
    if flt not in ("all", "safe", "suspicious", "phishing"):
        flt = "all"
    sql, args = "SELECT * FROM scans WHERE user_id=?", [session["user_id"]]
    total = db().execute("SELECT COUNT(*) FROM scans WHERE user_id=?", (session["user_id"],)).fetchone()[0]
    if q:
        like = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        sql += " AND url LIKE ? ESCAPE '\\'"
        args.append("%" + like + "%")
    if flt != "all":
        sql += " AND verdict=?"
        args.append(flt)
    sql += " ORDER BY id ASC" if sort == "asc" else " ORDER BY id DESC"
    rows = [scan_dict(r) for r in db().execute(sql, args).fetchall()]
    return render_template("history.html", rows=rows, total=total, q=q, flt=flt, sort=sort)


@app.route("/history/<int:scan_id>/delete", methods=["POST"])
@login_required
def delete_scan(scan_id):
    get_own_scan(scan_id)
    db().execute("DELETE FROM scans WHERE id=?", (scan_id,))
    db().commit()
    flash("Scan deleted.", "success")
    return redirect(url_for("history"))


@app.route("/history/clear", methods=["POST"])
@login_required
def clear_history():
    db().execute("DELETE FROM scans WHERE user_id=?", (session["user_id"],))
    db().commit()
    flash("All your history was cleared.", "success")
    return redirect(url_for("history"))


# ---------- dashboard ----------
TIPS = [
    "Banks and delivery companies never ask for your password by SMS or chat.",
    "Hover over or long-press a link first. If the address looks odd, do not open it.",
    "A link that creates panic (\"account blocked in 1 hour\") is a classic phishing trick.",
    "Type the address of your bank yourself instead of using a link from a message.",
    "Short links hide the real destination. Check them here before you open them.",
    "If a message has spelling mistakes and a strange sender, treat its links with care.",
]


@app.route("/dashboard")
@login_required
def dashboard():
    uid = session["user_id"]
    counts = {"safe": 0, "suspicious": 0, "phishing": 0}
    for r in db().execute("SELECT verdict, COUNT(*) n FROM scans WHERE user_id=? GROUP BY verdict", (uid,)):
        if r["verdict"] in counts:
            counts[r["verdict"]] = r["n"]
    total = sum(counts.values())
    today = datetime.now(timezone.utc).date()
    start = today - timedelta(days=6)
    per_day = {r["d"]: r["n"] for r in db().execute(
        "SELECT date(created_at) d, COUNT(*) n FROM scans WHERE user_id=? AND date(created_at)>=? GROUP BY d",
        (uid, start.isoformat()))}
    days = []
    for i in range(7):
        d = start + timedelta(days=i)
        days.append({"label": d.strftime("%a"), "full": d.strftime("%d %b"), "n": per_day.get(d.isoformat(), 0)})
    peak = max([d["n"] for d in days] + [1])
    for d in days:
        d["pct"] = round(d["n"] * 100 / peak)
    recent = [scan_dict(r) for r in db().execute(
        "SELECT * FROM scans WHERE user_id=? ORDER BY id DESC LIMIT 5", (uid,))]
    reported = db().execute("SELECT COUNT(*) FROM scans WHERE user_id=? AND reported_wrong=1", (uid,)).fetchone()[0]
    pct = {k: (round(v * 100 / total) if total else 0) for k, v in counts.items()}
    return render_template("dashboard.html", counts=counts, total=total, pct=pct, days=days,
                           week_total=sum(d["n"] for d in days), recent=recent, reported=reported,
                           tip=TIPS[today.toordinal() % len(TIPS)])


# ---------- account ----------
def current_user():
    return db().execute("SELECT * FROM users WHERE id=?", (session["user_id"],)).fetchone()


def scan_count():
    return db().execute("SELECT COUNT(*) FROM scans WHERE user_id=?", (session["user_id"],)).fetchone()[0]


def account_page(errors=None):
    u = current_user()
    return render_template("account.html", user=u, total=scan_count(), errors=errors or {})


@app.route("/account")
@login_required
def account():
    return account_page()


@app.route("/account/password", methods=["POST"])
@login_required
def change_password():
    u = current_user()
    cur, new, conf = (request.form.get(k, "") for k in ("current", "new", "confirm"))
    errors = {}
    if not check_password_hash(u["password_hash"], cur):
        errors["current"] = "Your current password is not correct."
    if len(new) < 8:
        errors["new"] = "The new password must be at least 8 characters."
    elif new == cur:
        errors["new"] = "Choose a password different from the current one."
    elif new != conf:
        errors["confirm"] = "The two new passwords do not match."
    if errors:
        return account_page(errors)
    db().execute("UPDATE users SET password_hash=? WHERE id=?", (generate_password_hash(new), u["id"]))
    db().commit()
    session["csrf"] = secrets.token_hex(16)
    flash("Password changed.", "success")
    return redirect(url_for("account"))


def csv_safe(value):
    """Stop spreadsheet programs from running cells that start like formulas."""
    value = "" if value is None else str(value)
    return "'" + value if value[:1] in ("=", "+", "-", "@", "\t", "\r") else value


@app.route("/account/export.csv")
@login_required
def export_csv():
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["id", "scanned_at_utc", "link", "result", "model_risk_percent", "confidence_percent",
                "legitimate_percent", "phishing_percent", "warning_signs", "marked_wrong"])
    for r in db().execute("SELECT * FROM scans WHERE user_id=? ORDER BY id", (session["user_id"],)):
        d = scan_dict(r)
        w.writerow([d["id"], csv_safe(d["created_at"]), csv_safe(d["url"]), d["verdict"], d["risk_score"],
                    d["confidence"], d["legit_prob"], d["phishing_prob"],
                    csv_safe("; ".join(x["detail"] for x in d["reasons"])), "yes" if d["reported_wrong"] else "no"])
    data = "\ufeff" + buf.getvalue()  # BOM so Excel shows the text correctly
    return Response(data, mimetype="text/csv; charset=utf-8",
                    headers={"Content-Disposition": "attachment; filename=phishshield_history.csv"})


@app.route("/account/delete", methods=["POST"])
@login_required
def delete_account():
    u = current_user()
    if not check_password_hash(u["password_hash"], request.form.get("password", "")):
        return account_page({"delete": "That password is not correct, so nothing was deleted."})
    db().execute("DELETE FROM scans WHERE user_id=?", (u["id"],))
    db().execute("DELETE FROM users WHERE id=?", (u["id"],))
    db().commit()
    session.clear()
    flash("Your account and all your data were deleted.", "info")
    return redirect(url_for("login"))


if __name__ == "__main__":
    app.run(debug=True)
