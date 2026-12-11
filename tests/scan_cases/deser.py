import pickle
import yaml
from flask import request


def load_session():
    return pickle.loads(request.data)  # expect: CWE-502


def load_config():
    return yaml.load(request.get_data())  # expect: CWE-502
