import os
import shlex
import subprocess

from flask import Flask, request

app = Flask(__name__)


@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    return os.popen("ping -c 1 " + host).read()  # expect: CWE-78


@app.route("/ping2")
def ping_safe():
    host = request.args.get("host", "127.0.0.1")
    return subprocess.run(["ping", "-c", "1", host], capture_output=True, text=True).stdout


@app.route("/dns")
def dns():
    domain = request.form["domain"]
    cmd = f"nslookup {domain}"
    return subprocess.check_output(cmd, shell=True)  # expect: CWE-78


@app.route("/dns2")
def dns_quoted():
    domain = request.form["domain"]
    return subprocess.check_output("nslookup " + shlex.quote(domain), shell=True)
