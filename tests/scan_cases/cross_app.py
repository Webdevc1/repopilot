from flask import request

from cross_utils import archive


def backup():
    archive(request.form["folder"])
