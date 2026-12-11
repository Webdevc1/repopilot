import base64
import json
import pickle

import yaml
from flask import Flask, request

app = Flask(__name__)


@app.route("/restore")
def restore():
    blob = base64.b64decode(request.cookies.get("session", ""))
    state = pickle.loads(blob)  # expect: CWE-502
    return str(state)


@app.route("/config", methods=["POST"])
def config():
    return str(yaml.load(request.data, Loader=yaml.Loader))  # expect: CWE-502


@app.route("/config2", methods=["POST"])
def config_safe():
    return str(yaml.safe_load(request.data))


@app.route("/data", methods=["POST"])
def data():
    return str(json.loads(request.data))
