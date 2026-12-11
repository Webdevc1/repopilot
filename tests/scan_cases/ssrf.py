import requests
from flask import request


def fetch_preview():
    url = request.json["url"]
    return requests.get(url, timeout=5).text[:200]  # expect: CWE-918
