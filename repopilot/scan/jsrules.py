"""Sources, sinks and sanitizers for JavaScript and TypeScript (Node, Express/Koa, Electron, browser).

Module functions are named by module and function after resolving imports, so
`const { exec } = require('child_process'); exec(x)` and `import cp from 'node:child_process';
cp.exec(x)` are both child_process.exec. `node:` prefixes and `fs/promises` are normalized.
"""
import re

# -- sources --------------------------------------------------------------------------------------
# <request>.<prop> is user input. A request is a parameter named like one, or the first parameter
# of a route handler (app.get('/x', (req, res) => ...)).
REQUEST_NAMES = {"req", "request", "ctx", "context"}
REQUEST_PROPS = {"query", "params", "body", "headers", "cookies", "signedCookies", "files", "file",
                 "url", "originalUrl", "path", "baseUrl", "rawBody"}
REQUEST_METHODS = {"get", "header", "param", "cookies"}           # req.get('X-Name'), req.param('id')
# upload fields the server sets itself (multer): req.file.path is a temp path, not the user's text
SERVER_SET_FILE_FIELDS = {"path", "filename", "destination", "size"}
KOA_REQUEST = {"request"}                                         # ctx.request.body
ROUTE_METHODS = {"get", "post", "put", "patch", "delete", "del", "all", "use", "options", "head", "route"}
# browser globals an attacker controls through the URL, the referrer, a cookie or window.name
BROWSER_SOURCES = {"location.search", "location.hash", "location.href", "location.pathname",
                   "document.location.search", "document.location.hash", "document.location.href",
                   "window.location.search", "window.location.hash", "window.location.href",
                   "window.location.pathname", "document.URL", "document.documentURI", "document.baseURI",
                   "document.referrer", "document.cookie", "window.name"}
SOURCE_GLOBALS = {"process.argv"}
# callbacks whose parameters carry data from outside: ws.on('message', data => ...),
# socket.on('chat', msg => ...), ipcMain.handle('x', (event, arg) => ...), window message events
EVENT_SOURCES = {"message", "data"}                               # .on('message' | 'data', ...)
# ...except messages from this program's own parent or worker: process.on('message') in a forked
# child, parentPort in a worker thread, an Electron utility process's process.parentPort
INTERNAL_MESSENGERS = {"process", "process.parentPort", "parentPort", "worker_threads.parentPort", "self.parentPort"}
IPC_RECEIVERS = {"ipcMain"}

# -- sinks ----------------------------------------------------------------------------------------
_CMD = ("CWE-78", "OS command injection")
_CODE = ("CWE-95", "Code injection")
_SQL = ("CWE-89", "SQL injection")
_PATH = ("CWE-22", "Path traversal")
_XSS = ("CWE-79", "Cross-site scripting")
_REDIRECT = ("CWE-601", "Open redirect")
_SSRF = ("CWE-918", "Server-side request forgery")
_REDOS = ("CWE-1333", "Regular expression built from user input (ReDoS)")
_DESER = ("CWE-502", "Unsafe deserialization")

# qualified function -> (cwe, title, argument positions, condition)
#   condition "start": only when the tainted value is at the start of the argument (a URL whose
#   host is fixed, like `https://api.x.com/?q=${q}`, can't be redirected anywhere)
SINKS = {
    **{f"child_process.{f}": (*_CMD, [0], None) for f in ("exec", "execSync")},
    **{f"child_process.{f}": (*_CMD, [0], "program") for f in ("spawn", "spawnSync", "execFile", "execFileSync", "fork")},
    "shelljs.exec": (*_CMD, [0], None),
    "execa.execaCommand": (*_CMD, [0], None),
    "execa.execaCommandSync": (*_CMD, [0], None),
    "electron.shell.openExternal": ("CWE-78", "Untrusted URL opened by the operating system", [0], "url"),
    "eval": (*_CODE, [0], None),
    "Function": (*_CODE, [-1], None),
    "setTimeout": (*_CODE, [0], "string"),
    "setInterval": (*_CODE, [0], "string"),
    "vm.runInThisContext": (*_CODE, [0], None),
    "vm.runInNewContext": (*_CODE, [0], None),
    "vm.runInContext": (*_CODE, [0], None),
    "vm.Script": (*_CODE, [0], None),
    "vm.compileFunction": (*_CODE, [0], None),
    "require": ("CWE-95", "Module loaded from user input", [0], None),
    "node-serialize.unserialize": (*_DESER, [0], None),
    "serialize-javascript.deserialize": (*_DESER, [0], None),
    "js-yaml.load": (*_DESER, [0], "yaml"),
    "RegExp": (*_REDOS, [0], None),
    **{f"fs.{f}": (*_PATH, [0], None) for f in (
        "readFile", "readFileSync", "writeFile", "writeFileSync", "appendFile", "appendFileSync",
        "createReadStream", "createWriteStream", "unlink", "unlinkSync", "rm", "rmSync", "rmdir",
        "rmdirSync", "readdir", "readdirSync", "open", "openSync", "mkdir", "mkdirSync", "truncate",
        "truncateSync", "chmod", "chmodSync", "readlink", "readlinkSync")},
    **{f"fs.{f}": (*_PATH, [0, 1], None) for f in ("copyFile", "copyFileSync", "rename", "renameSync",
                                                   "cp", "cpSync", "symlink", "symlinkSync", "link", "linkSync")},
    **{f"{m}.{f}": (*_SSRF, [0], "start") for m in ("http", "https") for f in ("get", "request")},
    "fetch": (*_SSRF, [0], "start"),
    "axios": (*_SSRF, [0], "start"),
    **{f"axios.{f}": (*_SSRF, [0], "start") for f in ("get", "post", "put", "patch", "delete", "head", "request")},
    "got": (*_SSRF, [0], "start"),
    **{f"got.{f}": (*_SSRF, [0], "start") for f in ("get", "post", "put", "patch", "delete")},
    "request": (*_SSRF, [0], "start"),
    **{f"needle.{f}": (*_SSRF, [0], "start") for f in ("get", "post", "put", "delete", "request")},
    "node-fetch": (*_SSRF, [0], "start"),
    "document.write": (*_XSS, [0], None),
    "document.writeln": (*_XSS, [0], None),
    "location.assign": (*_REDIRECT, [0], "start"),
    "location.replace": (*_REDIRECT, [0], "start"),
    "window.location.assign": (*_REDIRECT, [0], "start"),
    "window.location.replace": (*_REDIRECT, [0], "start"),
    "window.open": (*_REDIRECT, [0], "start"),
}

# XML parsed with external entities on (libxmljs noent: true) -> XXE
XML_PARSERS = {"libxmljs.parseXml", "libxmljs.parseXmlString", "libxmljs2.parseXml", "libxmljs2.parseXmlString"}
# MongoDB queries: a $where clause is JavaScript run by the database
MONGO_METHODS = {"find", "findOne", "findOneAndUpdate", "findOneAndDelete", "findOneAndReplace", "updateOne",
                 "updateMany", "deleteOne", "deleteMany", "count", "countDocuments", "aggregate", "where", "distinct"}
# a regex whose repeated group repeats again ((a+)+, (a*)*, (a|aa)+): catastrophic backtracking on
# crafted input, when it is run on user input
NESTED_QUANTIFIER = r"\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)[+*{]"
_REPEATED = r"(\[(?:\\.|[^\]\\])*\]|\\[^\d]|\.)[+*{]"


def catastrophic(pattern):
    r"""Does the regex have a repeated group whose own repetition can match its start? (a+)+ can,
    so one input splits many ways; (\.[a-z]+)+ can't, since each repeat must start with a dot."""
    for m in re.finditer(NESTED_QUANTIFIER, pattern):
        body = m.group(0)[1:m.group(0).rindex(")")]
        body = body[2:] if body.startswith("?:") else body
        lit = re.match(r"\\([^dDwWsSbB\d])|([^\\\[\](){}.^$|?*+])", body)
        if lit is None:
            return True                                     # starts with a class or a group: may overlap
        ch = lit.group(1) or lit.group(2)
        if body[lit.end():lit.end() + 1] in ("+", "*", "?", "{"):
            return True                                     # (a+)+: the first character repeats too
        for rep in re.finditer(_REPEATED, body[lit.end():]):
            try:
                if re.fullmatch(rep.group(1), ch):
                    return True
            except re.error:
                return True
        if re.search(r"[|]", body):
            return True                                     # (a|aa)+
    return False


# an escaping helper of the project's own: function escapeHtml(s) { return s.replace(/</g, '&lt;')... }
ESCAPER_NAME = re.compile(r"^(esc|escape|h)$|^(esc|escape|encode|sanitize)_?(html|xml|attr|text|string|str|for_?html)$"
                          r"|^html_?(esc|escape|encode)$|^escape\w*$", re.I)
ESCAPES_LT = re.compile(r"&lt;|&#0*60;|&#x0*3c;", re.I)
ESCAPES_QUOTE = re.compile(r"&quot;|&#0*34;|&#x0*22;|&#0*39;|&#x0*27;|&apos;", re.I)

# <response>.<method>(...) in a route handler
RESPONSE_NAMES = {"res", "response", "reply"}
RESPONSE_SINKS = {
    "send": (*_XSS, [0], "html"),
    "write": (*_XSS, [0], "markup"),                  # Node's res.write/end set no content type: only
    "end": (*_XSS, [0], "markup"),                    # when the text is built as HTML (contains a tag)
    "redirect": (*_REDIRECT, [-1], "start"),
    "location": (*_REDIRECT, [0], "start"),
    "sendFile": (*_PATH, [0], "sendfile"),
    "download": (*_PATH, [0], "sendfile"),
    "render": ("CWE-1336", "Template name from user input", [0], None),
}
# <anything>.<method>(...) on an object that looks like a database
DB_METHODS = {"query", "execute", "exec", "run", "all", "get", "each", "prepare", "raw", "queryRaw",
              "$queryRawUnsafe", "$executeRawUnsafe", "queryRawUnsafe", "executeRawUnsafe", "whereRaw",
              "unsafe", "none", "one", "many", "any", "oneOrNone", "manyOrNone", "result"}
DB_RECEIVER_HINTS = ("db", "pool", "conn", "client", "sql", "knex", "sequelize", "database", "mysql", "pg",
                     "sqlite", "prisma", "stmt", "trx", "tx", "query", "connection", "repo", "manager", "pgp")
DB_ALWAYS = {"$queryRawUnsafe", "$executeRawUnsafe", "queryRawUnsafe", "executeRawUnsafe", "whereRaw"}
# <element>.<property> = ... and <element>.<method>(...) in the DOM
DOM_PROPERTY_SINKS = {"innerHTML": _XSS, "outerHTML": _XSS}
DOM_LOCATION_SINKS = {"location", "location.href", "window.location", "window.location.href",
                      "document.location", "document.location.href"}
DOM_METHOD_SINKS = {"insertAdjacentHTML": (*_XSS, [1], None), "html": (*_XSS, [0], None),
                    "setHTMLUnsafe": (*_XSS, [0], None)}

# -- cleaning -------------------------------------------------------------------------------------
# calls whose result carries no taint at all
SANITIZERS = {"parseInt", "parseFloat", "Number", "Boolean", "Number.parseInt", "Number.parseFloat",
              "Math.floor", "Math.ceil", "Math.round", "Math.abs", "Math.min", "Math.max", "isNaN",
              "Number.isInteger", "Number.isFinite", "Array.isArray", "crypto.randomUUID",
              "uuid.v4", "validator.isEmail", "validator.isInt", "validator.isUUID", "validator.isAlphanumeric"}
SAFE_METHODS = {"length", "includes", "startsWith", "endsWith", "test", "indexOf", "lastIndexOf", "has",
                "digest", "localeCompare", "every", "some", "valueOf", "getTime", "toFixed", "isInteger"}
# calls that make a value safe for some sinks only
SANITIZE_FOR = {
    "escape": {"CWE-79"}, "escapeHtml": {"CWE-79"}, "escapeHTML": {"CWE-79"}, "htmlEscape": {"CWE-79"},
    "he.encode": {"CWE-79"}, "he.escape": {"CWE-79"}, "validator.escape": {"CWE-79"}, "lodash.escape": {"CWE-79"},
    "_.escape": {"CWE-79"}, "sanitizeHtml": {"CWE-79"}, "sanitize-html": {"CWE-79"}, "xss": {"CWE-79"},
    "DOMPurify.sanitize": {"CWE-79"}, "dompurify.sanitize": {"CWE-79"}, "purify.sanitize": {"CWE-79"},
    "escape-html": {"CWE-79"},
    "encodeURIComponent": {"CWE-79", "CWE-22", "CWE-78", "CWE-601"},
    "encodeURI": {"CWE-79"},
    "path.basename": {"CWE-22"},
    "shell-quote.quote": {"CWE-78"}, "shellQuote.quote": {"CWE-78"}, "shellescape": {"CWE-78"},
    "shell-escape": {"CWE-78"},
    "mysql.escape": {"CWE-89"}, "mysql2.escape": {"CWE-89"}, "sqlstring.escape": {"CWE-89"},
    "SqlString.escape": {"CWE-89"}, "pg-format": {"CWE-89"}, "escapeLiteral": {"CWE-89"},
    "escapeId": {"CWE-89"}, "escapeIdentifier": {"CWE-89"},
    "escapeRegExp": {"CWE-1333"}, "_.escapeRegExp": {"CWE-1333"}, "lodash.escapeRegExp": {"CWE-1333"},
    "escape-string-regexp": {"CWE-1333"},
}
# string and array methods: which arguments end up in the result (the receiver always does).
# names.slice(from, to) is the receiver's data, picked by numbers; s.replace(a, b) puts b in.
METHOD_ARGS = {**{m: () for m in ("slice", "substring", "substr", "at", "charAt", "trim", "trimStart", "trimEnd",
                                   "toLowerCase", "toUpperCase", "toLocaleLowerCase", "toLocaleUpperCase", "split",
                                   "normalize", "repeat", "reverse", "flat", "keys", "values", "entries", "toString",
                                   "toJSON", "filter", "find", "findLast", "sort", "splice")},
               "replace": (1,), "replaceAll": (1,), "padStart": (1,), "padEnd": (1,)}
# results that come from somewhere else, not from what was passed in: a database's rows, a
# network response, a file's contents
RESULT_FROM_ELSEWHERE_HINTS = ("db", "pool", "client", "redis", "knex", "sequelize", "prisma", "mongo",
                               "collection", "model", "repo", "dao", "store", "cache", "conn")

# names of a project's own validation helpers: if (!isSafeName(x)) return  ->  x is clean
VALIDATOR_PREFIXES = ("isValid", "isSafe", "validate", "isAllowed", "check", "assertValid", "isAlnum",
                      "isAlphanumeric", "isNumeric", "isUuid", "isUUID", "isInteger", "isEmail", "isUrl",
                      "isHost", "isHostname", "isIp", "isPath", "isFilename")

# Electron windows: settings that turn a protection off (not taint: a finding wherever they appear)
ELECTRON_UNSAFE = {
    "nodeIntegration": (True, "CWE-693", "Electron window gives web content Node.js access (nodeIntegration: true)"),
    "nodeIntegrationInSubFrames": (True, "CWE-693", "Electron frames get Node.js access (nodeIntegrationInSubFrames: true)"),
    "contextIsolation": (False, "CWE-693", "Electron window shares its JavaScript context with the preload script (contextIsolation: false)"),
    "webSecurity": (False, "CWE-693", "Electron window turns off the same-origin policy (webSecurity: false)"),
    "allowRunningInsecureContent": (True, "CWE-693", "Electron window runs HTTP content on HTTPS pages (allowRunningInsecureContent: true)"),
}
