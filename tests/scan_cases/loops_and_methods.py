import os
from flask import request


class Deployer:
    def __init__(self):
        self.last = None

    def deploy(self, services):
        for svc in services:
            os.system("systemctl restart " + svc)  # expect: CWE-78


def handle():
    names = request.args.get("services").split(",")
    cleaned = [n.strip() for n in names]
    Deployer().deploy(cleaned)
