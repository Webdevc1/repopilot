import os
from flask import request

BASE = "/srv/files"


def download():
    name = request.args["file"]
    with open(os.path.join(BASE, name)) as f:  # expect: CWE-22
        return f.read()
