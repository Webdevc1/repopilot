"""The agent's tools. Each takes keyword arguments and returns text the model reads next.

`edit` is the important one. Small models often quote the code they want to replace
imperfectly, so if the exact text isn't found we try, in order: the same text ignoring all
whitespace differences (lines joined or split, spaces), then the closest block of lines
(similarity >= 0.9). Line-number prefixes copied from read_file are dropped. Every edit to a
Python, C or C++ file is syntax-checked and refused if it would break the file; for Python, a
replacement with the wrong indentation is first re-indented to fit where it goes.
"""
import ast
import difflib
import re
import textwrap

from ..repo import cfamily
from ..repo.files import DISPLAY, is_cfamily, is_jsfamily, iter_files, language, treesitter_module
from ..repo.symbols import RepoMap
from ..search.index import RepoIndex, SearchConfig
from .workspace import CommandRefused

SPECS = {
    "list_files": ("List files in the repository (optionally under a folder).", {"path": "folder, default '.'"}),
    "read_file": ("Read a file with line numbers.", {"path": "file", "start": "first line (optional)", "end": "last line (optional)"}),
    "search": ("Find code relevant to a description (hybrid keyword + vector search).", {"query": "what you're looking for"}),
    "grep": ("Regex search over all files.", {"pattern": "Python regex", "path": "folder (optional)"}),
    "repo_map": ("Overview: the most important files and their classes/functions.", {}),
    "edit": ("Replace a block of text in a file. 'old' must match the current text (copy it exactly).", {"path": "file", "old": "text to replace", "new": "replacement"}),
    "write_file": ("Create or overwrite a whole file.", {"path": "file", "content": "full new content"}),
    "run": ("Run a command in the repo, e.g. 'pytest -q', 'python run_tests.py' or 'make test'. Steps can be joined with &&; there are no pipes or redirection.", {"command": "the command"}),
    "finish": ("Stop: you're done. Summarize what you changed and why.", {"summary": "what you did"}),
}


def describe_tools():
    lines = []
    for name, (doc, args) in SPECS.items():
        a = ", ".join(f'"{k}": {v}' for k, v in args.items())
        lines.append(f"- {name}: {doc}  args: {{{a}}}")
    return "\n".join(lines)


def _syntax_error(path, text, before=None):
    """Why `text` isn't valid code for `path`, or None. Python must parse. C and C++ are judged
    against the file as it was (`before`): tree-sitter can't run the preprocessor, so real files
    may already have a few parse errors, and an edit is refused only if it adds new ones."""
    lang = language(path)
    if lang == "python":
        try:
            ast.parse(text)
            return None
        except SyntaxError as e:
            return f"invalid Python, line {e.lineno}: {e.msg}"
    mod = treesitter_module(lang)
    if mod and mod.available():
        after = mod.parse(path, text).error_lines()
        old = mod.parse(path, before).error_lines() if before else []
        if len(after) > len(old):
            new = sorted(set(after) - set(old)) or after
            return f"invalid {DISPLAY[lang]}, syntax error near line {new[0]}"
    return None


def fuzzy_find(text, old, threshold=0.9):
    """Best block of lines in `text` resembling `old`. -> (start_line_idx, end_line_idx, ratio) or None."""
    lines, want = text.splitlines(True), old.strip("\n").splitlines()
    n = len(want)
    if n == 0 or len(lines) < n:
        return None
    norm = lambda ls: "\n".join(" ".join(l.split()) for l in ls)   # ignore all whitespace differences
    target, best = norm(want), None
    for size in {n - 1, n, n + 1} - {0}:
        for i in range(0, len(lines) - size + 1):
            r = difflib.SequenceMatcher(None, norm(lines[i:i + size]), target).ratio()
            if best is None or r > best[2]:
                best = (i, i + size, r)
    return best if best and best[2] >= threshold else None


def _reindent(new, old_block, given_old):
    """If the model's 'old' had different indentation than the file, shift 'new' the same way."""
    def indent(s):
        for l in s.splitlines():
            if l.strip():
                return len(l) - len(l.lstrip())
        return 0
    delta = indent(old_block) - indent(given_old)
    if delta <= 0:
        return new
    return "".join((" " * delta + l) if l.strip() else l for l in new.splitlines(True))


_NUMBERED = re.compile(r"^\s*\d+\| ?")


def strip_line_numbers(old, new):
    """'   12| x = 1' lines copied from read_file -> 'x = 1', when every line of `old` has them."""
    lines = [l for l in old.splitlines() if l.strip()]
    if lines and all(_NUMBERED.match(l) for l in lines):
        drop = lambda t: "\n".join(_NUMBERED.sub("", l, count=1) for l in t.split("\n"))
        return drop(old), drop(new)
    return old, new


def loose_find(text, old):
    """Spans of `text` equal to `old` apart from whitespace (spaces, indentation, line breaks)."""
    tokens = re.findall(r"\w+|[^\w\s]", old)
    if len(tokens) < 3:                                  # too short to place safely
        return []
    word = lambda t: t[0].isalnum() or t[0] == "_"
    pattern = re.escape(tokens[0]) + "".join(
        (r"\s+" if word(a) and word(b) else r"\s*") + re.escape(b) for a, b in zip(tokens, tokens[1:]))
    return [m.span() for m in re.finditer(pattern, text)]


def _ws(line):
    return line[:len(line) - len(line.lstrip())]


def python_reindents(text, start, end, new):
    """Other indentations of `new` (replacing text[start:end]) to try when the edit as given
    breaks a Python file. Models often write the replacement relative to column 0, or with the
    first line unindented and the rest absolute."""
    line_start = text.rfind("\n", 0, start) + 1
    prefix = text[line_start:start]
    if prefix.strip():                                   # starts mid-line: nothing sensible to try
        return []
    base = _ws(text[line_start:text.find("\n", line_start) if "\n" in text[line_start:] else len(text)])
    lines = new.split("\n")
    first_ws = _ws(lines[0])
    out = []
    # 1. keep each line's indentation relative to the first line, anchored where the first line goes
    rel = [lines[0]] + [(prefix + first_ws + l[len(first_ws):]) if l.startswith(first_ws) and l.strip() else
                        ((prefix + first_ws + l.lstrip()) if l.strip() else l) for l in lines[1:]]
    out.append("\n".join(rel))
    # 2. dedent the whole block, then indent it like the line it replaces
    ded = textwrap.dedent(new).split("\n")
    out.append("\n".join([ded[0].lstrip() if prefix else base + ded[0]] +
                         [(base + l) if l.strip() else l for l in ded[1:]]))
    return [c for c in out if c != new]


def _unescape(s):
    """Text whose line breaks were typed as \\n (escaped twice in the JSON) -> real line breaks."""
    if "\\n" not in s or "\n" in s:
        return s
    return s.replace("\\r\\n", "\n").replace("\\n", "\n").replace("\\t", "\t").replace('\\"', '"')


def _line_of(text, offset):
    return text.count("\n", 0, offset) + 1


def whole_function(path, text, span, old, new):
    """When `old` is just a function's first line and `new` is a complete function with that name,
    the model means to replace the whole function: return (span of it, name), else None. Without
    this the old body stays below the new one. Only when nothing else makes sense: in C/C++ the new
    text closes the function's brace, and in Python its body ends with return or raise."""
    if "\n" in old.strip() or new.count("\n") < 1:
        return None
    first = _line_of(text, span[0])
    lang = language(path)
    if lang == "python":
        try:
            tree, mine = ast.parse(text), ast.parse(textwrap.dedent(new))
        except SyntaxError:
            return None
        if len(mine.body) != 1 or not isinstance(mine.body[0], (ast.FunctionDef, ast.AsyncFunctionDef)):
            return None
        if not isinstance(mine.body[0].body[-1], (ast.Return, ast.Raise)):
            return None             # it may be meant as lines added at the top of the body; only a body
                                    # that ends in return makes the old body below it dead code
        found = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
                 and n.lineno == first and n.name == mine.body[0].name]
        if not found:
            return None
        last = found[0].end_lineno
        name = found[0].name
    elif (mod := treesitter_module(lang)) and mod.available():
        if new.count("{") != new.count("}") or "{" not in new:
            return None
        defs = [d for d in mod.definitions(mod.parse(path, text))
                if d.kind in ("function", "method") and d.has_body and d.line == first
                and re.split(r"::|\.", d.name)[-1] + "(" in new.replace(" (", "(")]
        if not defs:
            return None
        last, name = defs[0].end, defs[0].name
    else:
        return None
    lines = text.split("\n")
    stop = sum(len(l) + 1 for l in lines[:last]) - 1           # end of the function's last line
    return (span[0], max(stop, span[1])), name


def _is_test_file(path):
    name = path.replace("\\", "/").rsplit("/", 1)[-1]
    stem = name.rsplit(".", 1)[0]
    return name.startswith("test_") or stem.endswith(("_test", "_tests", "_unittest")) or \
        "/tests/" in "/" + path.replace("\\", "/") or "/test/" in "/" + path.replace("\\", "/")


class Tools:
    def __init__(self, ws):
        self.ws = ws
        self._index = None

    def call(self, name, args):
        if name not in SPECS:
            return f"error: unknown tool '{name}'. Tools: {', '.join(SPECS)}"
        try:
            return getattr(self, "t_" + name)(**(args or {}))
        except TypeError as e:
            return f"error: bad arguments for {name}: {e}"
        except FileNotFoundError:
            return self._no_such_file((args or {}).get("path", ""))
        except (ValueError, IsADirectoryError, CommandRefused, re.error) as e:
            return f"error: {e}"

    def _no_such_file(self, path):
        """Not the raw OSError (which shows a temp folder path): say which files look similar."""
        files = list(iter_files(self.ws.root))
        name = str(path).replace("\\", "/").rsplit("/", 1)[-1]
        similar = [f for f in files if f.rsplit("/", 1)[-1] == name]
        similar += [f for f in difflib.get_close_matches(str(path), files, n=3, cutoff=0.5) if f not in similar]
        hint = f" Did you mean: {', '.join(similar[:3])}?" if similar else ""
        return f"error: there is no file '{path}'.{hint} Use repo_map, list_files or search to find the right file."

    def t_list_files(self, path="."):
        base = self.ws.path(path)
        files = [f for f in iter_files(base)]
        prefix = "" if path in (".", "") else path.rstrip("/") + "/"
        return "\n".join(prefix + f for f in files[:300]) + ("\n... (truncated)" if len(files) > 300 else "")

    def t_read_file(self, path, start=1, end=None):
        lines = self.ws.read(path).splitlines()
        start = max(1, int(start))
        end = min(len(lines), int(end) if end else start + 399)
        body = "\n".join(f"{i:5d}| {lines[i - 1]}" for i in range(start, end + 1))
        more = f"\n... ({len(lines) - end} more lines; read with start={end + 1})" if end < len(lines) else ""
        return f"{path} (lines {start}-{end} of {len(lines)})\n{body}{more}"

    def t_search(self, query):
        if self._index is None:
            self._index = RepoIndex.build(self.ws.root)
        chunks = self._index.search(query, SearchConfig(top_k=6))
        return "\n\n".join(f"{c.header()}\n{c.text[:800]}" for c in chunks) or "no results"

    def t_grep(self, pattern, path="."):
        rx, hits = re.compile(pattern), []
        base = self.ws.path(path)
        prefix = "" if path in (".", "") else path.rstrip("/") + "/"
        for f in iter_files(base):
            try:
                text = (base / f).read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                continue
            for i, line in enumerate(text.splitlines(), 1):
                if rx.search(line):
                    hits.append(f"{prefix}{f}:{i}: {line.strip()[:200]}")
                    if len(hits) >= 60:
                        return "\n".join(hits) + "\n... (more matches; narrow the pattern)"
        return "\n".join(hits) or "no matches"

    def t_repo_map(self):
        return RepoMap(self.ws.root).render(max_files=25, max_lines=150)

    def t_edit(self, path, old, new):
        text = self.ws.read(path)
        old, new = strip_line_numbers(old, new)
        if text.count(new) and old in new and new != old and not text.count(old) > text.count(new):
            # e.g. old = a function's first line, new = that line plus a body: applying it again
            # would stack a second copy of the body (seen 4 times in a row in a real run)
            return (f"error: {path} already contains your new text, so this edit was already applied; doing it again "
                    "would duplicate code. Read the file to see what it looks like now.")
        result = self._apply_edit(path, text, old, new)
        if isinstance(result, str):
            plain_old, plain_new = _unescape(old), _unescape(new)
            if (plain_old, plain_new) != (old, new):        # "\\n" typed instead of line breaks
                retry = self._apply_edit(path, text, plain_old, plain_new)
                if not isinstance(retry, str):
                    retry = (retry[0], retry[1] + " (turned the \\n in your text into line breaks)")
                    result = retry
        if isinstance(result, str):
            return result
        updated, note = result
        self.ws.write(path, updated)
        self._index = None
        return f"edited {path}{note}" + self._test_note(path)

    def _apply_edit(self, path, text, old, new):
        """(new file text, note), or an error message."""
        count = text.count(old) if old else 0
        note, span = "", None
        if count == 1:
            span = (text.index(old), text.index(old) + len(old))
        elif count > 1:
            return f"error: that text appears {count} times in {path}; include more surrounding lines so it is unique"
        else:
            spans = loose_find(text, old)
            if len(spans) > 1:
                return f"error: that text appears {len(spans)} times in {path}; include more surrounding lines so it is unique"
            if spans:
                span, note = spans[0], " (matched ignoring whitespace)"
        if span:
            whole = whole_function(path, text, span, old, new)
            if whole:
                span, name = whole
                note += f" (your new text is a whole function, so it replaced all of {name})"
            updated = text[:span[0]] + new + text[span[1]:]
        else:
            m = fuzzy_find(text, old)
            if m is None:
                return (f"error: couldn't find that text in {path}. Read the file again and copy the lines exactly "
                        "(or edit a smaller part, a line or two).")
            lines = text.splitlines(True)
            block = "".join(lines[m[0]:m[1]])
            repl = _reindent(new, block, old)
            if repl and not repl.endswith("\n"):
                repl += "\n"
            updated = "".join(lines[:m[0]]) + repl + "".join(lines[m[1]:])
            note = f" (matched approximately at lines {m[0] + 1}-{m[1]}, similarity {m[2]:.2f})"
        err = _syntax_error(path, updated, text)
        if err and span and language(path) == "python":
            for cand in python_reindents(text, span[0], span[1], new):
                attempt = text[:span[0]] + cand + text[span[1]:]
                if not _syntax_error(path, attempt, text):
                    updated, err, note = attempt, None, note + " (re-indented your new text to fit)"
                    break
        if err:
            return f"error: edit not applied, it would make {path} {err}"
        return updated, note

    def _test_note(self, path):
        return (f"\nnote: {path} is a test file. The task is to fix the code; changing tests doesn't count."
                if _is_test_file(path) else "")

    def t_write_file(self, path, content):
        try:
            before = self.ws.read(path)
        except (OSError, ValueError):
            before = None
        err = _syntax_error(path, content, before)
        if err:
            return f"error: not written, {err}"
        self.ws.write(path, content)
        self._index = None
        return f"wrote {path} ({len(content.splitlines())} lines)" + (self._test_note(path) if before is not None else "")

    def t_run(self, command):
        code, out = self.ws.run(command)
        if code == 5 and "pytest" in command:
            out += ("\n(pytest found no tests to run. Check your fix another way: run a short "
                    "python -c \"...\" snippet that tries the example from the task, or write a small test file and run it.)")
        return f"exit code {code}\n{out}"

    def t_finish(self, summary=""):
        return "finished"
