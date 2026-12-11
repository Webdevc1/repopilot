import os
import sqlite3

from flask import Flask, request

app = Flask(__name__)
db = sqlite3.connect("x.db", check_same_thread=False)


@app.route("/user")
def user():
    params = {"user": request.form["user"], "limit": 10}
    sql = "SELECT * FROM users WHERE name = '%s'" % params["user"]
    return str(db.execute(sql).fetchall())  # expect: CWE-89


@app.route("/archive")
def archive():
    files = [request.args["a"], request.args["b"]]
    os.system("zip out.zip " + " ".join(files))  # expect: CWE-78
    return "ok"


@app.route("/count")
def count():
    params = {"user": request.form["user"]}
    return str(db.execute("SELECT count(*) FROM users WHERE name = ?", (params["user"],)).fetchone())
