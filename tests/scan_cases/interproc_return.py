import os
from flask import request


def build_command(target):
    parts = ["nslookup", target]
    return " ".join(parts)


def lookup():
    os.system(build_command(request.args["domain"]))  # expect: CWE-78
