import os

from flask import Flask, request, send_from_directory
from werkzeug.utils import secure_filename

app = Flask(__name__)
UPLOADS = "/srv/uploads"


@app.route("/download")
def download():
    name = request.args["name"]
    with open(os.path.join(UPLOADS, name), "rb") as f:  # expect: CWE-22
        return f.read()


@app.route("/upload", methods=["POST"])
def upload():
    f = request.files["file"]
    f.save(os.path.join(UPLOADS, secure_filename(f.filename)))
    return "ok"


@app.route("/static/<path:filename>")
def static_file(filename):
    return send_from_directory(UPLOADS, filename)


@app.route("/logs/<int:day>")
def logs(day):
    with open(f"/var/log/app/{day}.log") as f:
        return f.read()
