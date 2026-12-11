import ast
import os
import shlex
import sqlite3

from flask import Flask, request
from markupsafe import escape

app = Flask(__name__)
db = sqlite3.connect("x.db", check_same_thread=False)


@app.route("/by-id")
def by_id():
    item = int(request.args["id"])
    return str(db.execute(f"SELECT * FROM items WHERE id = {item}").fetchall())


@app.route("/greet")
def greet():
    return f"<p>Hello {escape(request.args['name'])}</p>"


@app.route("/calc")
def calc():
    return str(ast.literal_eval(request.args["expr"]))


@app.route("/touch")
def touch():
    os.system("touch " + shlex.quote(request.args["f"]))
    return "ok"
