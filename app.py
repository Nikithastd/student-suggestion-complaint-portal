import os, sqlite3
from getpass import getpass
from flask import Flask, request, session, jsonify, send_file
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.urandom(32)  # restarting the app logs everyone out

def query(sql, args=()):
    """Run one SQL statement and return the rows."""
    conn = sqlite3.connect("portal.db")
    conn.row_factory = sqlite3.Row
    with conn:
        rows = conn.execute(sql, args).fetchall()
    conn.close()
    return rows

def init_db():
    query("""CREATE TABLE IF NOT EXISTS users (
        username TEXT PRIMARY KEY COLLATE NOCASE,
        password_hash TEXT NOT NULL, role TEXT NOT NULL)""")
    query("""CREATE TABLE IF NOT EXISTS issues (
        id INTEGER PRIMARY KEY, student TEXT NOT NULL, category TEXT NOT NULL,
        item TEXT, teacher TEXT, message TEXT,
        status TEXT NOT NULL DEFAULT 'Pending',
        timestamp TEXT DEFAULT CURRENT_TIMESTAMP)""")
    if not query("SELECT 1 FROM users WHERE role = 'principal'"):
        password = getpass("Create a principal password: ")
        query("INSERT INTO users VALUES ('principal', ?, 'principal')",
              (generate_password_hash(password),))

@app.route("/")
def home():
    return send_file("studentportal.html")

def log_in(username, role):
    session["username"], session["role"] = username, role
    return jsonify(username=username, role=role)

@app.post("/api/signup")
def signup():
    data = request.get_json()
    name, password = data["username"].strip(), data["password"]
    if len(name) < 3 or len(password) < 6:
        return jsonify(error="Username or password is too short."), 400
    try:
        query("INSERT INTO users VALUES (?, ?, 'student')",
              (name, generate_password_hash(password)))
    except sqlite3.IntegrityError:
        return jsonify(error="That username is already taken."), 409
    return log_in(name, "student")

@app.post("/api/login")
def login():
    data = request.get_json()
    rows = query("SELECT * FROM users WHERE username = ?", (data["username"],))
    if not rows or not check_password_hash(rows[0]["password_hash"], data["password"]):
        return jsonify(error="Wrong username or password."), 401
    return log_in(rows[0]["username"], rows[0]["role"])

@app.post("/api/logout")
def logout():
    session.clear()
    return jsonify(ok=True)

@app.post("/api/issues")
def add_issue():
    if "username" not in session:
        return jsonify(error="Please log in again."), 401
    data = request.get_json()
    if data.get("category") not in ("Private", "Property", "Faculty"):
        return jsonify(error="Unknown category."), 400
    query("INSERT INTO issues (student, category, item, teacher, message) VALUES (?,?,?,?,?)",
          (session["username"], data["category"], data.get("item"),
           data.get("teacher"), data.get("message")))
    return jsonify(ok=True)

@app.get("/api/issues")
def list_issues():
    if session.get("role") != "principal":
        return jsonify(error="Principal only."), 403
    return jsonify([dict(r) for r in query("SELECT * FROM issues ORDER BY id DESC")])

@app.post("/api/issues/<int:issue_id>/toggle")
def toggle(issue_id):
    if session.get("role") != "principal":
        return jsonify(error="Principal only."), 403
    query("""UPDATE issues SET status = CASE status WHEN 'Resolved'
             THEN 'Pending' ELSE 'Resolved' END WHERE id = ?""", (issue_id,))
    return jsonify(ok=True)

if __name__ == "__main__":
    init_db()
    app.run()
