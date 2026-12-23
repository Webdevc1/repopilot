"""What counts as untrusted input, a dangerous call and memory management in C and C++.

Positions are argument indexes; "2+" means argument 2 and everything after it. Names are matched
after resolving `#define SYSTEM system`-style macros and stripping `std::` / `::`.
"""

# -- untrusted input ------------------------------------------------------------------------------
# The return value is untrusted
RETURN_SOURCES = {"getenv", "secure_getenv", "_wgetenv", "readline", "GetCommandLineA", "GetCommandLineW",
                  "getpass", "fgetc", "getc", "getchar", "fgetwc", "getwc", "getwchar"}
# These write untrusted data into an argument
OUT_SOURCES = {
    "fgets": [0], "fgetws": [0], "gets": [0], "_getws": [0], "gets_s": [0], "fread": [0],
    "read": [1], "_read": [1], "recv": [1], "recvfrom": [1], "ReadFile": [1], "ReadConsoleA": [1],
    "ReadConsoleW": [1], "getdelim": [0], "scanf": "1+", "wscanf": "1+", "fscanf": "2+", "fwscanf": "2+",
    "vscanf": "1+", "vfscanf": "2+",
}
STREAM_INPUTS = {"cin", "wcin"}               # std::cin >> x
NUMERIC_FORMATS = {"%d", "%i", "%u", "%ld", "%lu", "%lld", "%llu", "%f", "%lf", "%x", "%hd", "%hu", "%zu"}

# -- data flow ------------------------------------------------------------------------------------
# name -> (destination positions, source positions): the destination gets the sources' taint
PROPAGATORS = {
    **{f: ([0], [1]) for f in ("strcpy", "strncpy", "strcat", "strncat", "wcscpy", "wcsncpy", "wcscat", "wcsncat",
                               "memcpy", "memmove", "wmemcpy", "wmemmove", "lstrcpyA", "lstrcpyW", "lstrcatA",
                               "lstrcatW", "_mbscpy", "_mbscat", "stpcpy", "stpncpy", "strlcpy", "strlcat")},
    **{f: ([0], [2]) for f in ("strcpy_s", "strcat_s", "wcscpy_s", "wcscat_s", "memcpy_s", "memmove_s")},
    **{f: ([0], [2, 3]) for f in ("strncpy_s", "strncat_s", "wcsncpy_s", "wcsncat_s")},
    **{f: ([0], "1+") for f in ("sprintf", "vsprintf", "wsprintfA", "wsprintfW")},
    **{f: ([0], "2+") for f in ("snprintf", "_snprintf", "vsnprintf", "swprintf", "_snwprintf", "vswprintf",
                                "_vsnprintf", "_vsnwprintf")},
    **{f: ("2+", [0]) for f in ("sscanf", "swscanf", "vsscanf")},
    "getline": ([0], [2]),                    # C getline(&line, &n, stream); std::getline is handled apart
}
# The result is a number derived from the argument: still attacker-controlled, but it can't carry
# a command, a path or a format string
NUMERIC = {"atoi", "atol", "atoll", "atof", "strtol", "strtoul", "strtoll", "strtoull", "strtod", "strtof",
           "strtold", "wcstol", "wcstoul", "wcstoll", "wcstoull", "wcstod", "_wtoi", "_wtol", "_wtof", "stoi",
           "stol", "stoll", "stoul", "stoull", "stof", "stod", "abs", "labs", "llabs"}
# The result is safe whatever goes in
SANITIZERS = {"strcmp", "strncmp", "strcasecmp", "strncasecmp", "wcscmp", "wcsncmp", "memcmp", "isalnum",
              "isalpha", "isdigit", "isxdigit", "isspace", "basename", "PathFindFileNameA", "PathFindFileNameW",
              "sizeof", "printLine", "printWLine", "printIntLine", "printHexCharLine", "puts", "perror",
              "strlen", "wcslen", "strnlen", "wcsnlen"}       # a length is bounded by its buffer
# C++ methods that put their arguments into the object they are called on
MUTATORS = {"push_back", "push_front", "emplace_back", "emplace_front", "insert", "emplace", "append", "assign",
            "push", "add", "set", "replace", "swap"}
# C++ methods that hand back an element of the container they are called on
ACCESSORS = {"back", "front", "at", "top", "get", "operator[]", "value", "first", "second"}
STREAM_TYPES = {"ifstream", "ofstream", "fstream", "wifstream", "wofstream", "wfstream", "basic_ifstream",
                "basic_ofstream", "basic_fstream"}

# -- dangerous calls ------------------------------------------------------------------------------
_CMD = ("CWE-78", "OS command injection")
_FMT = ("CWE-134", "Uncontrolled format string")
_SQL = ("CWE-89", "SQL injection")
_PATH = ("CWE-22", "Path traversal")
_COPY = ("CWE-120", "Buffer overflow: unbounded copy of untrusted data")
_ALLOC = ("CWE-789", "Memory allocation with an untrusted size")
# name -> (CWE, title, positions, kind). kind "str": only text reaches it (a number from atoi() can't);
# "any": a number counts too (sizes)
SINKS = {
    **{f: (*_CMD, [0], "str") for f in ("system", "_wsystem", "popen", "_popen", "_wpopen", "WinExec")},
    **{f: (*_CMD, "0+", "str") for f in ("execl", "execlp", "execle", "_execl", "_execlp", "_wexecl", "_wexeclp")},
    **{f: (*_CMD, "1+", "str") for f in ("_spawnl", "_spawnlp", "_wspawnl", "_wspawnlp")},
    **{f: (*_CMD, [0, 1], "str") for f in ("execv", "execvp", "execve", "_execv", "_execvp", "_wexecv",
                                           "_wexecvp", "CreateProcessA", "CreateProcessW")},
    **{f: (*_CMD, "1+", "str") for f in ("_spawnv", "_spawnvp", "_wspawnv", "_wspawnvp", "_spawnve", "_wspawnve")},
    **{f: (*_CMD, [2, 3], "str") for f in ("ShellExecuteA", "ShellExecuteW")},
    **{f: (*_FMT, [0], "str") for f in ("printf", "wprintf", "vprintf", "vwprintf")},
    **{f: (*_FMT, [1], "str") for f in ("fprintf", "fwprintf", "vfprintf", "vfwprintf", "sprintf", "vsprintf",
                                        "syslog", "vsyslog", "dprintf", "wsprintfA", "wsprintfW")},
    **{f: (*_FMT, [2], "str") for f in ("snprintf", "_snprintf", "vsnprintf", "swprintf", "_snwprintf",
                                        "vswprintf", "_vsnprintf", "_vsnwprintf")},
    **{f: (*_SQL, [1], "str") for f in ("sqlite3_exec", "sqlite3_prepare", "sqlite3_prepare_v2", "sqlite3_prepare_v3",
                                        "sqlite3_prepare16", "sqlite3_prepare16_v2", "mysql_query",
                                        "mysql_real_query", "PQexec", "PQsendQuery", "PQexecParams", "PQprepare")},
    **{f: (*_PATH, [0], "str") for f in ("fopen", "_wfopen", "freopen", "_wfreopen", "open", "_open", "_wopen",
                                         "creat", "opendir", "remove", "_wremove", "unlink", "_unlink", "rmdir",
                                         "_rmdir", "mkdir", "_mkdir", "chmod", "chown", "truncate", "CreateFileA",
                                         "CreateFileW", "DeleteFileA", "DeleteFileW", "LoadLibraryA",
                                         "LoadLibraryW", "dlopen")},
    "fopen_s": (*_PATH, [1], "str"), "_wfopen_s": (*_PATH, [1], "str"), "rename": (*_PATH, [0, 1], "str"),
    **{f: (*_COPY, [1], "str") for f in ("strcpy", "strcat", "wcscpy", "wcscat", "lstrcpyA", "lstrcpyW",
                                         "lstrcatA", "lstrcatW", "_mbscpy", "_mbscat", "stpcpy")},
    **{f: (*_ALLOC, [0], "any") for f in ("malloc", "alloca", "_alloca", "valloc")},
    "calloc": (*_ALLOC, [0, 1], "any"), "realloc": (*_ALLOC, [1], "any"),
}
# Formatting calls whose "%s" arguments are copied without a bound: name -> position of the format
UNBOUNDED_FORMAT = {"sprintf": 1, "vsprintf": 1, "swprintf": None, "wsprintfA": 1, "wsprintfW": 1}
# Method calls that run a query string on a database object (libpqxx, Qt, SOCI, ...)
METHOD_SINKS = {m: (*_SQL, [0], "str") for m in ("exec", "exec0", "exec1", "exec_params", "execute", "executeQuery")}

# Always dangerous, whatever the data
ALWAYS = {"gets": ("CWE-242", "Use of gets(): it cannot limit the input to the buffer size"),
          "_getws": ("CWE-242", "Use of _getws(): it cannot limit the input to the buffer size")}
SCANF_FORMAT = {"scanf": 0, "wscanf": 0, "fscanf": 1, "fwscanf": 1, "sscanf": 1, "swscanf": 1}

# -- memory ---------------------------------------------------------------------------------------
ALLOCATORS = {"malloc": "malloc", "calloc": "malloc", "realloc": "malloc", "strdup": "malloc", "strndup": "malloc",
              "_strdup": "malloc", "wcsdup": "malloc", "_wcsdup": "malloc", "aligned_alloc": "malloc",
              "alloca": "stack", "_alloca": "stack"}
FREES = {"free": "free", "_aligned_free": "free"}
RIGHT_RELEASE = {"malloc": "free", "new": "delete", "new[]": "delete[]"}
