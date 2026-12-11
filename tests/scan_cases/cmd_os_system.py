import os
from flask import request


def ping():
    host = request.values.get("host")
    os.system("ping -c 1 " + host)  # expect: CWE-78
