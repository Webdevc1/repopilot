from flask import Flask, request

from db_helpers import report_by_name, report_by_id

app = Flask(__name__)


@app.route("/report")
def report():
    return str(report_by_name(request.args["name"]))


@app.route("/report2")
def report2():
    return str(report_by_id(request.args["id"]))
