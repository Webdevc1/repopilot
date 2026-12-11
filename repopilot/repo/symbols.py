"""A ranked map of the repository: the most important files and what they define.

Files are ranked with PageRank over "file A uses a name defined in file B" links: code that
many other files depend on rises to the top. The agent reads this map first, the way a new
engineer skims a codebase before diving in.
"""
import ast
from collections import defaultdict
from dataclasses import dataclass

from .files import iter_files, language, read_text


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


class RepoMap:
    def __init__(self, root):
        self.root = root
        self.defs = defaultdict(list)
        used_by = {}
        for path in iter_files(root):
            if language(path) == "python":
                d, used = analyze(path, read_text(f"{root}/{path}"))
                self.defs[path] = d
                used_by[path] = used
        owner = {}
        for path, ds in self.defs.items():
            for d in ds:
                owner.setdefault(d.name.split(".")[-1], set()).add(path)
        self.links = {p: {o for name in used if name in owner for o in owner[name] if o != p} for p, used in used_by.items()}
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
            out += [f"  {d.line:>4}: {d.signature}" for d in self.defs[path]]
            if len(out) >= max_lines:
                break
        return "\n".join(out[:max_lines])
