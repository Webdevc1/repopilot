"""Splits files into chunks that make sense as search results.

Python is split along its syntax tree: one chunk per function, per method (named
Class.method), per small class, plus the module-level code between them. A search result is
then a whole function, never half of one. Other files are split into overlapping line windows.
"""
import ast
from dataclasses import asdict, dataclass

from .files import language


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
    return chunk_python(path, text, max_lines) if language(path) == "python" else chunk_text(path, text)
