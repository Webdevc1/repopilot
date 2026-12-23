"""The agent's tools. Each takes keyword arguments and returns text the model reads next.

`edit` is the important one. Models often get whitespace slightly wrong when quoting the code
they want to replace, so if the exact text isn't found we look for the closest block of lines
(similarity >= 0.9 ignoring whitespace) and say which lines were replaced. Every edit to a
Python, C or C++ file is syntax-checked and refused if it would break the file.
"""
import ast
import difflib
import re

from ..repo import cfamily
from ..repo.files import DISPLAY, is_cfamily, iter_files, language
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
    "run": ("Run ONE command in the repo, e.g. 'pytest -q', 'python run_tests.py', 'make test' or 'ctest'. No pipes or &&.", {"command": "the command"}),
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
    if is_cfamily(lang) and cfamily.available():
        after = cfamily.parse(path, text).error_lines()
        old = cfamily.parse(path, before).error_lines() if before else []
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
        except (ValueError, FileNotFoundError, IsADirectoryError, CommandRefused, re.error) as e:
            return f"error: {e}"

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
        count = text.count(old) if old else 0
        note = ""
        if count == 1:
            updated = text.replace(old, new, 1)
        elif count > 1:
            return f"error: that text appears {count} times in {path}; include more surrounding lines so it is unique"
        else:
            m = fuzzy_find(text, old)
            if m is None:
                return f"error: couldn't find that text in {path}. Read the file again and copy the lines exactly."
            lines = text.splitlines(True)
            block = "".join(lines[m[0]:m[1]])
            repl = _reindent(new, block, old)
            if repl and not repl.endswith("\n"):
                repl += "\n"
            updated = "".join(lines[:m[0]]) + repl + "".join(lines[m[1]:])
            note = f" (matched approximately at lines {m[0] + 1}-{m[1]}, similarity {m[2]:.2f})"
        err = _syntax_error(path, updated, text)
        if err:
            return f"error: edit not applied, it would make {path} {err}"
        self.ws.write(path, updated)
        self._index = None
        return f"edited {path}{note}"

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
        return f"wrote {path} ({len(content.splitlines())} lines)"

    def t_run(self, command):
        code, out = self.ws.run(command)
        return f"exit code {code}\n{out}"

    def t_finish(self, summary=""):
        return "finished"
