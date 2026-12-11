import urllib.request

import requests
from flask import Flask, abort, request

app = Flask(__name__)
ALLOWED_HOOKS = {"https://hooks.example.com/a", "https://hooks.example.com/b"}


@app.route("/notify", methods=["POST"])
def notify():
    url = request.json["callback_url"]
    requests.post(url, json={"status": "done"})  # expect: CWE-918
    return "sent"


@app.route("/preview")
def preview():
    return urllib.request.urlopen(request.args["url"]).read()  # expect: CWE-918


@app.route("/notify2", methods=["POST"])
def notify_allowlisted():
    url = request.json["callback_url"]
    if url not in ALLOWED_HOOKS:
        abort(400)
    requests.post(url, json={"status": "done"})
    return "sent"
