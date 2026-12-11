"""What counts as untrusted input (sources), dangerous calls (sinks) and cleaning (sanitizers).

Names are fully qualified after resolving imports, so `from subprocess import run as r; r(...)`
is recognized as subprocess.run.
"""

# request.<attr> is user input (Flask, Django, FastAPI/Starlette naming)
REQUEST_NAMES = {"request", "req", "flask.request"}
REQUEST_ATTRS = {"args", "form", "values", "json", "data", "cookies", "headers", "files", "GET", "POST",
                 "body", "query_params", "path_params", "COOKIES", "META"}
SOURCE_ATTRS = {"sys.argv"}
SOURCE_CALLS = {"input", "flask.request.get_json", "request.get_json", "req.get_json", "sys.stdin.read",
                "sys.stdin.readline", "request.get_data", "flask.request.get_data"}

# full name -> (CWE, title, argument positions, keyword names, condition)
_CMD = ("CWE-78", "OS command injection")
_SQL = ("CWE-89", "SQL injection")
_PATH = ("CWE-22", "Path traversal")
_SSRF = ("CWE-918", "Server-side request forgery")
_DESER = ("CWE-502", "Unsafe deserialization")
_CODE = ("CWE-95", "Code injection")
SINKS = {
    "os.system": (*_CMD, [0], ["command"], None),
    "os.popen": (*_CMD, [0], ["cmd"], None),
    "subprocess.getoutput": (*_CMD, [0], ["cmd"], None),
    "subprocess.getstatusoutput": (*_CMD, [0], ["cmd"], None),
    **{f"subprocess.{f}": (*_CMD, [0], ["args"], "shell") for f in ("run", "call", "check_call", "check_output", "Popen")},
    "eval": (*_CODE, [0], [], None),
    "exec": (*_CODE, [0], [], None),
    "pickle.loads": (*_DESER, [0], ["data"], None),
    "pickle.load": (*_DESER, [0], ["file"], None),
    "marshal.loads": (*_DESER, [0], [], None),
    "dill.loads": (*_DESER, [0], [], None),
    "jsonpickle.decode": (*_DESER, [0], [], None),
    "yaml.load": (*_DESER, [0], ["stream"], "yaml_unsafe"),
    "yaml.unsafe_load": (*_DESER, [0], ["stream"], None),
    "open": (*_PATH, [0], ["file"], None),
    "flask.send_file": (*_PATH, [0], ["path_or_file"], None),
    "flask.send_from_directory": (*_PATH, [1], ["path", "filename"], None),
    "os.remove": (*_PATH, [0], ["path"], None),
    "os.unlink": (*_PATH, [0], ["path"], None),
    "shutil.rmtree": (*_PATH, [0], ["path"], None),
    **{f"requests.{f}": (*_SSRF, [0], ["url"], None) for f in ("get", "post", "put", "delete", "patch", "head")},
    "requests.request": (*_SSRF, [1], ["url"], None),
    "urllib.request.urlopen": (*_SSRF, [0], ["url"], None),
    **{f"httpx.{f}": (*_SSRF, [0], ["url"], None) for f in ("get", "post", "put", "delete")},
    "flask.render_template_string": ("CWE-1336", "Server-side template injection", [0], ["source"], None),
    "jinja2.Template": ("CWE-1336", "Server-side template injection", [0], ["source"], None),
    "flask.redirect": ("CWE-601", "Open redirect", [0], ["location"], None),
    "django.shortcuts.redirect": ("CWE-601", "Open redirect", [0], ["to"], None),
    "markupsafe.Markup": ("CWE-79", "Cross-site scripting", [0], [], None),
    "flask.Markup": ("CWE-79", "Cross-site scripting", [0], [], None),
}
# any object's .execute(...) etc.: database cursors and ORMs
METHOD_SINKS = {
    "execute": (*_SQL, [0], ["sql", "query"], None),
    "executemany": (*_SQL, [0], ["sql", "query"], None),
    "executescript": (*_SQL, [0], ["sql_script"], None),
    "raw": (*_SQL, [0], ["raw_query"], None),
}

# Calls whose result is safe whatever goes in
SANITIZERS = {"shlex.quote", "int", "float", "bool", "len", "abs", "round", "hash", "os.path.basename",
              "werkzeug.utils.secure_filename", "secure_filename", "html.escape", "markupsafe.escape",
              "flask.escape", "bleach.clean", "urllib.parse.quote", "urllib.parse.quote_plus", "re.escape",
              "uuid.UUID", "hashlib.sha256", "hashlib.md5", "hashlib.sha1", "isinstance", "id", "type"}
# str methods that return a bool or a number, not the text itself
SAFE_METHODS = {"isdigit", "isalnum", "isalpha", "isnumeric", "isdecimal", "startswith", "endswith",
                "count", "find", "index", "__len__"}

ROUTE_DECORATORS = {"route", "get", "post", "put", "delete", "patch", "api_route", "websocket"}
FRAMEWORK_PARAMS = {"request", "req", "db", "session", "background_tasks", "response", "self", "cls"}
SAFE_ANNOTATIONS = {"int", "float", "bool", "UUID", "uuid.UUID", "date", "datetime"}
