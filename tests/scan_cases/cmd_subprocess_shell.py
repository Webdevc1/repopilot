import subprocess as sp
from flask import request


def list_dir():
    folder = request.args.get("dir")
    return sp.run(f"ls -la {folder}", shell=True, capture_output=True)  # expect: CWE-78
