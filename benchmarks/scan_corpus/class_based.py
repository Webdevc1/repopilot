import sqlite3

from flask import Flask, request

app = Flask(__name__)


class Search:
    def __init__(self, db):
        self.db = db
        self.term = request.args.get("q", "")

    def run(self):
        return self.db.execute("SELECT * FROM items WHERE name = '" + self.term + "'").fetchall()  # expect: CWE-89


@app.route("/items")
def items():
    return str(Search(sqlite3.connect("x.db")).run())
