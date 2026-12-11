import os
import shlex
import sqlite3
import subprocess

import yaml
from flask import Flask, request

app = Flask(__name__)
BASE = "/srv/files"


def parameterized(cursor):
    name = request.args["name"]
    cursor.execute("SELECT * FROM users WHERE name = ?", (name,))


def no_shell():
    folder = request.args.get("dir")
    subprocess.run(["ls", "-la", folder], capture_output=True)


def quoted():
    folder = request.args.get("dir")
    os.system("ls " + shlex.quote(folder))


def numeric(cursor):
    uid = int(request.args["id"])
    cursor.execute(f"SELECT * FROM users WHERE id = {uid}")


def safe_yaml():
    yaml.load(request.data, Loader=yaml.SafeLoader)
    return yaml.safe_load(request.data)


def basename_only():
    name = os.path.basename(request.args["file"])
    return open(os.path.join(BASE, name)).read()


def constants():
    os.system("ls -la")
    return eval("1 + 2")


def overwritten(cursor):
    q = request.args["q"]
    q = "SELECT 1"
    cursor.execute(q)


def boolean_check():
    token = request.args.get("token", "")
    if token.isdigit():
        os.system("echo checked")


@app.route("/user/<int:uid>")
def typed_route(uid):
    db = sqlite3.connect("app.db")
    return db.execute(f"SELECT * FROM users WHERE id = {uid}").fetchall()
