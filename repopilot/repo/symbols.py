"""A ranked map of the repository: the most important files and what they define.

Files are ranked with PageRank over "file A uses a name defined in file B" links: code that
many other files depend on rises to the top. In C and C++ a file can only use what its #includes
declare, so its links go only to included headers and their implementation files. The
agent reads this map first, the way a new engineer skims a codebase before diving in.
"""
import ast
import re
from collections import defaultdict
from dataclasses import dataclass

from . import cfamily
from .files import is_cfamily, iter_files, language, read_text


@dataclass
class Definition:
    path: str
    name: str
    kind: str
    line: int
    signature: str


def _signature(node) -> str:
    if isinstance(node, ast.ClassDef):
        return f"class {node.name}"
    args = [a.arg for a in node.args.posonlyargs + node.args.args]
    if node.args.vararg:
        args.append("*" + node.args.vararg.arg)
    args += [a.arg for a in node.args.kwonlyargs]
    if node.args.kwarg:
        args.append("**" + node.args.kwarg.arg)
    prefix = "async def" if isinstance(node, ast.AsyncFunctionDef) else "def"
    return f"{prefix} {node.name}({', '.join(args)})"


def analyze(path, source):
    """(definitions, names used) for one Python file."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return [], set()
    defs = []
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            defs.append(Definition(path, node.name, type(node).__name__, node.lineno, _signature(node)))
            if isinstance(node, ast.ClassDef):
                for m in node.body:
                    if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        defs.append(Definition(path, f"{node.name}.{m.name}", "method", m.lineno, "    " + _signature(m)))
    used = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
    used |= {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
    return defs, used


def analyze_cfamily(path, source):
    """(definitions, names used, #include "..." names) for one C or C++ file."""
    try:
        parsed = cfamily.parse(path, source)
    except cfamily.Unavailable:
        return [], set(), []
    defs = []
    for d in cfamily.definitions(parsed):
        sig = d.signature + ("" if d.has_body or d.kind == "macro" else ";")
        defs.append(Definition(path, d.name, d.kind, d.line, sig))
    local = [i for i, system in cfamily.includes(parsed) if not system]
    return defs, cfamily.names_used(parsed), local


def _short(name: str) -> str:
    return re.split(r"\.|::", name)[-1]


class RepoMap:
    def __init__(self, root):
        self.root = root
        self.defs = defaultdict(list)
        used_by, included = {}, {}
        files = iter_files(root)
        for path in files:
            lang = language(path)
            if lang == "python":
                d, used = analyze(path, read_text(f"{root}/{path}"))
            elif is_cfamily(lang):
                d, used, incs = analyze_cfamily(path, read_text(f"{root}/{path}"))
                included[path] = {r for i in incs if (r := cfamily.resolve_include(i, path, files))}
            else:
                continue
            self.defs[path] = d
            used_by[path] = used
        owner = {}
        for path, ds in self.defs.items():
            for d in ds:
                owner.setdefault(_short(d.name), set()).add(path)
        # A C/C++ file can only use names declared in headers it includes, so its name links are
        # limited to those headers and the files that implement them: a file with the header's
        # name (store.h -> store.cc) that includes it, wherever it lives (include/ vs src/).
        def stem(path):
            return path.rsplit("/", 1)[-1].rsplit(".", 1)[0]
        impls = defaultdict(set)
        for f, incs in included.items():
            for h in incs:
                if stem(h) == stem(f) and h != f:
                    impls[h].add(f)
        allowed = {p: incs | {impl for h in incs for impl in impls[h]} for p, incs in included.items()}
        self.links = {}
        for p, used in used_by.items():
            ok = allowed.get(p)
            self.links[p] = {o for name in used if name in owner for o in owner[name]
                             if o != p and (ok is None or o in ok)}
        self.rank = self._pagerank()

    def _pagerank(self, damping=0.85, iters=30):
        nodes = list(self.defs)
        if not nodes:
            return {}
        r = {n: 1 / len(nodes) for n in nodes}
        for _ in range(iters):
            new = {n: (1 - damping) / len(nodes) for n in nodes}
            for n in nodes:
                outs = self.links.get(n) or set(nodes)
                for o in outs:
                    new[o] += damping * r[n] / len(outs)
            r = new
        return r

    def render(self, max_files=30, max_lines=200) -> str:
        out = []
        for path in sorted(self.rank, key=lambda p: -self.rank[p])[:max_files]:
            out.append(f"{path}:")
            classes = {d.name for d in self.defs[path] if d.kind in ("class", "struct", "union")}
            for d in self.defs[path]:
                member = "::" in d.name and d.name.rsplit("::", 1)[0] in classes
                out.append(f"  {d.line:>4}: {'    ' if member else ''}{d.signature}")
            if len(out) >= max_lines:
                break
        return "\n".join(out[:max_lines])
