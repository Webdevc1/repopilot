"""Splits files into chunks that make sense as search results.

Python is split along its syntax tree: one chunk per function, per method (named
Class.method), per small class, plus the module-level code between them. A search result is
then a whole function, never half of one.

C, C++, JavaScript and TypeScript are split the same way through tree-sitter (see cfamily.py
and jsfamily.py): functions, methods (Class::method in C++, Class.method in JS, whether written
inside the class or out of line), small classes, structs and interfaces, and the code between
them (includes, imports, macros, globals, route handlers). A doc comment right above a
definition belongs to its chunk. Other files are split into overlapping line windows.
"""
import ast
import re
from dataclasses import asdict, dataclass

from pathlib import Path

from . import cfamily
from .files import language, read_text, treesitter_module


@dataclass
class Chunk:
    path: str
    start: int            # 1-based, inclusive
    end: int
    kind: str             # function | method | class | module | text
    name: str
    text: str
    doc: str = ""         # first line of the docstring, if any

    @property
    def id(self) -> str:
        return f"{self.path}:{self.start}-{self.end}"

    def header(self) -> str:
        label = f" ({self.kind} {self.name})" if self.name else ""
        return f"{self.path}:{self.start}-{self.end}{label}"

    def overlaps(self, path, start, end) -> bool:
        return self.path == path and self.start <= end and start <= self.end

    def to_dict(self):
        return asdict(self)


def _doc(node) -> str:
    d = ast.get_docstring(node)
    return d.strip().splitlines()[0] if d else ""


def _span(node):
    start = min([node.lineno] + [d.lineno for d in getattr(node, "decorator_list", [])])
    return start, node.end_lineno


def _windows(path, lines, start, end, kind, name, max_lines, doc=""):
    """One chunk, or several overlapping pieces if the code is long."""
    if end - start + 1 <= max_lines:
        return [Chunk(path, start, end, kind, name, "\n".join(lines[start - 1:end]), doc)]
    out, step = [], max(max_lines - 10, 10)
    for s in range(start, end + 1, step):
        e = min(s + max_lines - 1, end)
        out.append(Chunk(path, s, e, kind, name, "\n".join(lines[s - 1:e]), doc))
        if e == end:
            break
    return out


def chunk_python(path, source, max_lines=120):
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return chunk_text(path, source)
    lines = source.splitlines()
    chunks, covered = [], set()
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            s, e = _span(node)
            chunks += _windows(path, lines, s, e, "function", node.name, max_lines, _doc(node))
            covered.update(range(s, e + 1))
        elif isinstance(node, ast.ClassDef):
            s, e = _span(node)
            covered.update(range(s, e + 1))
            if e - s + 1 <= max_lines:
                chunks.append(Chunk(path, s, e, "class", node.name, "\n".join(lines[s - 1:e]), _doc(node)))
                continue
            methods = [n for n in node.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
            head_end = (_span(methods[0])[0] - 1) if methods else e
            chunks.append(Chunk(path, s, max(s, head_end), "class", node.name, "\n".join(lines[s - 1:max(s, head_end)]), _doc(node)))
            for m in methods:
                ms, me = _span(m)
                chunks += _windows(path, lines, ms, me, "method", f"{node.name}.{m.name}", max_lines, _doc(m))
    # module-level code between definitions (imports, constants, main blocks)
    run = []
    for i in range(1, len(lines) + 2):
        if i <= len(lines) and i not in covered:
            run.append(i)
            continue
        if run:
            body = [lines[j - 1] for j in run]
            if any(b.strip() for b in body):
                chunks += _windows(path, lines, run[0], run[-1], "module", "", max_lines)
            run = []
    return sorted(chunks, key=lambda c: c.start)


_TRIVIAL = re.compile(r"^\s*(#\s*(if|ifdef|ifndef|else|elif|elifdef|endif)\b.*|[{}();,\s]*|}\s*//.*|"
                      r"(public|private|protected)\s*:|namespace\s*[\w:]*\s*\{?|extern\s+\"C\"\s*\{?)\s*$")


def _runs(lines, covered, owner_of):
    """Maximal runs of uncovered, non-blank-only lines that share an owner."""
    run, out = [], []
    for i in range(1, len(lines) + 2):
        if i <= len(lines) and i not in covered and (not run or owner_of(i) == owner_of(run[0])):
            run.append(i)
            continue
        if run and any(not _TRIVIAL.match(lines[j - 1]) for j in run):
            out.append((run[0], run[-1], owner_of(run[0])))
        run = [i] if i <= len(lines) and i not in covered else []
    return out


RECORDS = ("class", "struct", "union", "enum", "interface", "type")


def chunk_cfamily(path, source, max_lines=120, defs=None, mod=None):
    """Chunks for a file in any tree-sitter language (C, C++, JavaScript, TypeScript)."""
    mod = mod or treesitter_module(language(path)) or cfamily
    if defs is None:
        try:
            defs = mod.definitions(mod.parse(path, source))
        except cfamily.Unavailable:
            return chunk_text(path, source)
    lines = source.splitlines()
    chunks, covered = [], set()
    records = [d for d in defs if d.kind in RECORDS]
    big = []
    for d in records:
        if any(d.start >= o.start and d.end <= o.end for o in records if o is not d and o.end - o.start + 1 <= max_lines):
            continue                                  # nested inside a small record: already part of it
        if d.end - d.start + 1 <= max_lines:
            if not covered & set(range(d.start, d.end + 1)):
                chunks.append(Chunk(path, d.start, d.end, "class", d.name, "\n".join(lines[d.start - 1:d.end]), d.doc))
                covered.update(range(d.start, d.end + 1))
        else:
            big.append(d)
    for d in defs:
        if d.kind in ("function", "method") and d.has_body and d.start not in covered:
            chunks += _windows(path, lines, d.start, d.end, d.kind, d.name, max_lines, d.doc)
            covered.update(range(d.start, d.end + 1))

    def owner_of(i):                                  # the innermost big class around line i, if any
        inside = [d for d in big if d.start <= i <= d.end]
        return min(inside, key=lambda d: d.end - d.start) if inside else None

    for s, e, owner in _runs(lines, covered, owner_of):
        if owner is None:
            chunks += _windows(path, lines, s, e, "module", "", max_lines)
        else:
            chunks += _windows(path, lines, s, e, "class", owner.name, max_lines, owner.doc if s == owner.start else "")
    return sorted(chunks, key=lambda c: c.start)


def chunk_text(path, text, window=60, overlap=10):
    lines = text.splitlines()
    out, step = [], window - overlap
    for s in range(1, max(len(lines), 1) + 1, step):
        e = min(s + window - 1, len(lines))
        body = "\n".join(lines[s - 1:e])
        if body.strip():
            out.append(Chunk(path, s, e, "text", "", body))
        if e >= len(lines):
            break
    return out


def chunk_file(path, text, max_lines=120):
    lang = language(path)
    if lang == "python":
        return chunk_python(path, text, max_lines)
    if treesitter_module(lang):
        return chunk_cfamily(path, text, max_lines)
    return chunk_text(path, text)


def chunk_repo(root, paths, max_lines=120):
    """Chunks for every file. In C and C++ the documentation usually sits on the declaration in the
    header while the code is in the .cc file, so a definition without a doc comment of its own
    gets the one from its declaration (matched by qualified name), as an IDE would show it."""
    chunks, declared = [], {}
    for path in paths:
        text = read_text(Path(root) / path)
        mod = treesitter_module(language(path))
        if mod:
            try:
                defs = mod.definitions(mod.parse(path, text))
            except cfamily.Unavailable:
                defs = None
            if defs is not None:
                for d in defs:
                    if d.doc and not d.has_body:
                        declared.setdefault(d.name, d.doc)
                chunks += chunk_cfamily(path, text, max_lines, defs, mod)
                continue
        chunks += chunk_file(path, text, max_lines)
    for c in chunks:
        if not c.doc and c.kind in ("function", "method") and c.name in declared:
            c.doc = declared[c.name]
    return chunks
