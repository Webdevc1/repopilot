"""Taint analysis for Python: does untrusted input reach a dangerous call? (C/C++: ctaint.py, JS/TS: jstaint.py)

For every function, we walk its statements in order and track which variables carry data that
came from user input. Taint spreads through assignments, string building (+, %, f-strings,
.format, .join), containers, loops and calls; a sanitizer (int(), shlex.quote(), ...) removes
it. Branches are analyzed separately and merged, so a variable is tainted if it is on SOME path.

Across functions and files, each function gets a SUMMARY: which parameters flow to its return
value and which reach a sink inside it. Summaries are recomputed until nothing changes (a
fixpoint), so taint can cross any number of helper functions. Calls are matched by function
name across the scanned files: simple and good enough for most projects, but documented as an
approximation (no type inference).
"""
import ast
from dataclasses import dataclass, field
from pathlib import Path

from ..repo.files import iter_files, language, read_text
from . import rules


@dataclass(frozen=True)
class Step:
    file: str
    line: int
    note: str


@dataclass(frozen=True)
class Taint:
    labels: frozenset          # "source" and/or "p0", "p1", ... (parameter i)
    path: tuple                # Steps, from where it entered to here

    def extend(self, file, line, note):
        return Taint(self.labels, self.path + (Step(file, line, note),))


def union(*ts):
    ts = [t for t in ts if t is not None]
    if not ts:
        return None
    best = next((t for t in ts if "source" in t.labels), ts[0])   # keep the most useful path
    return Taint(frozenset().union(*(t.labels for t in ts)), best.path)


@dataclass
class Finding:
    cwe: str
    title: str
    file: str
    line: int
    col: int
    function: str
    sink: str
    path: list

    def key(self):
        return (self.file, self.line, self.cwe)

    def to_dict(self):
        return {"cwe": self.cwe, "title": self.title, "file": self.file, "line": self.line, "col": self.col,
                "function": self.function, "sink": self.sink,
                "path": [{"file": s.file, "line": s.line, "note": s.note} for s in self.path]}


@dataclass
class SinkHit:
    param: int
    cwe: str
    title: str
    sink: str
    file: str
    line: int
    col: int
    function: str
    inner: tuple


@dataclass
class Summary:
    returns_from: set = field(default_factory=set)
    sinks: list = field(default_factory=list)          # SinkHit
    is_method: bool = False

    def signature(self):
        return (frozenset(self.returns_from), frozenset((h.param, h.file, h.line, h.cwe) for h in self.sinks))


# ---------------------------------------------------------------- imports and names
def import_aliases(tree):
    aliases = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.asname:
                    aliases[a.asname] = a.name
                else:
                    aliases[a.name.split(".")[0]] = a.name.split(".")[0]
        elif isinstance(node, ast.ImportFrom) and node.module:
            for a in node.names:
                aliases[a.asname or a.name] = f"{node.module}.{a.name}"
    return aliases


def dotted(node, aliases):
    if isinstance(node, ast.Name):
        return aliases.get(node.id, node.id)
    if isinstance(node, ast.Attribute):
        base = dotted(node.value, aliases)
        return f"{base}.{node.attr}" if base else None
    return None


def _local_key(node):
    """'x' or 'self.x' for things we track as variables."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
        return f"{node.value.id}.{node.attr}"
    return None


# ---------------------------------------------------------------- one function
class FunctionAnalysis:
    def __init__(self, module, name, body, env, summaries):
        self.m, self.name, self.body = module, name, body
        self.env = dict(env)
        self.summaries = summaries
        self.returns = []
        self.hits = []                    # (Taint, cwe, title, sink, line, col)

    def run(self):
        self.block(self.body)
        return self

    # ---- statements
    def block(self, stmts):
        for s in stmts:
            self.stmt(s)

    def _branch(self, *blocks):
        before = dict(self.env)
        merged = {}
        for b in blocks:
            self.env = dict(before)
            self.block(b)
            for k, v in self.env.items():
                merged[k] = union(merged.get(k), v)
        self.env = merged

    def stmt(self, s):
        f = self.m.file
        if isinstance(s, ast.Assign):
            t = self.expr(s.value)
            for target in s.targets:
                self.assign(target, t, s.lineno)
        elif isinstance(s, ast.AnnAssign) and s.value is not None:
            self.assign(s.target, self.expr(s.value), s.lineno)
        elif isinstance(s, ast.AugAssign):
            self.assign(s.target, union(self.expr(s.value), self.expr_load(s.target)), s.lineno, weak=True)
        elif isinstance(s, ast.Return):
            if s.value is not None and (t := self.expr(s.value)):
                self.returns.append(t.extend(f, s.lineno, "returned"))
        elif isinstance(s, ast.If):
            self.expr(s.test)
            self._branch(s.body, s.orelse)
        elif isinstance(s, (ast.For, ast.AsyncFor)):
            self.assign(s.target, self.expr(s.iter), s.lineno)
            self._branch(s.body + s.body, [])          # twice: values flowing around the loop
            self._branch(s.orelse, [])
        elif isinstance(s, ast.While):
            self.expr(s.test)
            self._branch(s.body + s.body, [])
            self._branch(s.orelse, [])
        elif isinstance(s, (ast.With, ast.AsyncWith)):
            for item in s.items:
                t = self.expr(item.context_expr)
                if item.optional_vars is not None:
                    self.assign(item.optional_vars, t, s.lineno)
            self.block(s.body)
        elif isinstance(s, ast.Try):
            self._branch(s.body + s.orelse, *[h.body for h in s.handlers])
            self.block(s.finalbody)
        elif isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            pass                                       # analyzed on their own
        else:
            for child in ast.iter_child_nodes(s):
                if isinstance(child, ast.expr):
                    self.expr(child)

    def assign(self, target, t, line, weak=False):
        if isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                self.assign(elt, t, line, weak)
            return
        if isinstance(target, ast.Starred):
            return self.assign(target.value, t, line, weak)
        if isinstance(target, ast.Subscript):          # d[k] = tainted  ->  d is tainted (never untainted)
            key = _local_key(target.value)
            if key and t:
                self.env[key] = union(self.env.get(key), t.extend(self.m.file, line, f"stored in {key}[...]"))
            return
        key = _local_key(target)
        if key is None:
            return
        if t is not None:
            self.env[key] = t.extend(self.m.file, line, f"assigned to {key}")
        elif not weak:
            self.env.pop(key, None)                    # overwritten with clean data

    # ---- expressions
    def expr_load(self, e):
        key = _local_key(e)
        return self.env.get(key) if key else self.expr(e)

    def _source(self, line, what):
        return Taint(frozenset({"source"}), (Step(self.m.file, line, f"untrusted input: {what}"),))

    def expr(self, e):
        if e is None or isinstance(e, ast.Constant):
            return None
        if isinstance(e, ast.Name):
            return self.env.get(e.id)
        if isinstance(e, ast.Attribute):
            full = dotted(e, self.m.aliases)
            if full in rules.SOURCE_ATTRS:
                return self._source(e.lineno, full)
            if e.attr in rules.REQUEST_ATTRS and dotted(e.value, self.m.aliases) in rules.REQUEST_NAMES:
                return self._source(e.lineno, f"request.{e.attr}")
            key = _local_key(e)
            if key in self.env:
                return self.env[key]
            return self.expr(e.value)
        if isinstance(e, ast.Subscript):
            self.expr(e.slice)
            return self.expr(e.value)
        if isinstance(e, ast.Call):
            return self.call(e)
        if isinstance(e, ast.Compare):
            self.expr(e.left)
            for c in e.comparators:
                self.expr(c)
            return None                                # a comparison gives a bool
        if isinstance(e, ast.NamedExpr):
            t = self.expr(e.value)
            self.assign(e.target, t, e.lineno)
            return t
        if isinstance(e, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            for g in e.generators:
                self.assign(g.target, self.expr(g.iter), e.lineno)
                for cond in g.ifs:
                    self.expr(cond)
            parts = [e.key, e.value] if isinstance(e, ast.DictComp) else [e.elt]
            return union(*(self.expr(p) for p in parts))
        if isinstance(e, ast.Lambda):
            return None
        # BinOp, BoolOp, JoinedStr, FormattedValue, IfExp, containers, Await, Starred, UnaryOp ...
        return union(*(self.expr(c) for c in ast.iter_child_nodes(e) if isinstance(c, ast.expr)))

    def call(self, c):
        aliases, line = self.m.aliases, c.lineno
        name = dotted(c.func, aliases)
        recv = self.expr(c.func.value) if isinstance(c.func, ast.Attribute) else None
        args = [self.expr(a) for a in c.args]
        kwargs = {k.arg: self.expr(k.value) for k in c.keywords}

        self.check_sink(c, name, args, kwargs, recv)

        if name in rules.SOURCE_CALLS:
            return self._source(line, f"{name}()")
        short = name.split(".")[-1] if name else (c.func.attr if isinstance(c.func, ast.Attribute) else None)
        if name in rules.SANITIZERS or (isinstance(c.func, ast.Attribute) and c.func.attr in rules.SAFE_METHODS):
            return None
        summary = self.summaries.get(short) if short else None
        if summary is not None:
            offset = 1 if summary.is_method and isinstance(c.func, ast.Attribute) else 0
            for i, t in enumerate(args):
                if t is None:
                    continue
                for hit in summary.sinks:                 # a sink inside the callee, reached by this argument
                    if hit.param == i + offset:
                        path = t.path + (Step(self.m.file, line, f"passed to {short}()"),) + hit.inner
                        self.hits.append((Taint(t.labels, path), hit.cwe, hit.title, hit.sink,
                                          hit.line, hit.col, hit.file, hit.function))
            ret = union(*(args[i - offset] for i in summary.returns_from if 0 <= i - offset < len(args)))
            if isinstance(c.func, ast.Attribute) and not (isinstance(c.func.value, ast.Name) and c.func.value.id == "self"):
                ret = union(ret, recv)                    # x.get() on tainted x stays tainted, whatever "get" is
            return ret.extend(self.m.file, line, f"returned by {short}()") if ret else None
        t = union(recv, *args, *kwargs.values())       # unknown call: assume data flows through
        return t.extend(self.m.file, line, f"through {short or 'call'}()") if t else None

    def check_sink(self, c, name, args, kwargs, recv):
        spec = rules.SINKS.get(name)
        sink_name = name
        if spec is None and isinstance(c.func, ast.Attribute) and c.func.attr in rules.METHOD_SINKS:
            spec, sink_name = rules.METHOD_SINKS[c.func.attr], f".{c.func.attr}()"
        if spec is None:
            return
        cwe, title, positions, kw_names, condition = spec
        if condition == "shell":
            shell = next((k.value for k in c.keywords if k.arg == "shell"), None)
            if not (isinstance(shell, ast.Constant) and shell.value is True):
                return                                  # no shell: arguments can't inject commands
        if condition == "yaml_unsafe":
            loader = next((k.value for k in c.keywords if k.arg == "Loader"), c.args[1] if len(c.args) > 1 else None)
            if loader is not None and "Safe" in (dotted(loader, self.m.aliases) or ""):
                return
        tainted = [args[p] for p in positions if p < len(args)] + [kwargs.get(k) for k in kw_names]
        t = union(*tainted)
        if t is not None:
            self.hits.append((t, cwe, title, sink_name, c.lineno, c.col_offset, self.m.file, self.name))


# ---------------------------------------------------------------- modules and projects
@dataclass
class Module:
    file: str
    tree: ast.AST
    aliases: dict


def _functions(tree):
    """(qualified name, node, is_method) for every function, plus the module body."""
    out = [("<module>", tree, False)]
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            out.append((node.name, node, False))
        elif isinstance(node, ast.ClassDef):
            for m in node.body:
                if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    out.append((f"{node.name}.{m.name}", m, True))
    return out


def _route_params(fn, aliases):
    """Parameters a web framework fills from the URL or query string: untrusted."""
    tainted = set()
    for d in fn.decorator_list:
        if not (isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and d.func.attr in rules.ROUTE_DECORATORS):
            continue
        params = [a for a in fn.args.args]
        if d.func.attr == "route":                     # Flask: only <name> parts of the URL; <int:x> is safe
            path = d.args[0].value if d.args and isinstance(d.args[0], ast.Constant) else ""
            import re
            for conv, pname in re.findall(r"<(?:(\w+):)?(\w+)>", str(path)):
                if conv not in ("int", "float", "uuid"):
                    tainted.add(pname)
        else:                                          # FastAPI style: every plain parameter
            for a in params:
                ann = dotted(a.annotation, aliases) if a.annotation is not None else None
                if a.arg not in rules.FRAMEWORK_PARAMS and ann not in rules.SAFE_ANNOTATIONS:
                    tainted.add(a.arg)
    return tainted


def _initial_env(file, fn, aliases):
    env = {}
    if isinstance(fn, ast.Module):
        return env
    route = _route_params(fn, aliases)
    for i, a in enumerate(fn.args.posonlyargs + fn.args.args + fn.args.kwonlyargs):
        labels = {f"p{i}"} | ({"source"} if a.arg in route else set())
        note = f"untrusted input: URL/query parameter {a.arg}" if a.arg in route else f"parameter {a.arg}"
        env[a.arg] = Taint(frozenset(labels), (Step(file, fn.lineno, note),))
    return env


class Scanner:
    def __init__(self, modules):
        self.modules = modules
        self.summaries = {}

    @classmethod
    def from_path(cls, path):
        path = Path(path)
        if path.is_file() and language(path) != "python":
            return cls([])
        files = [path] if path.is_file() else [path / p for p in iter_files(path) if language(p) == "python"]
        base = path.parent if path.is_file() else path
        mods = []
        for f in files:
            try:
                tree = ast.parse(read_text(f))
            except SyntaxError:
                continue
            mods.append(Module(Path(f).relative_to(base).as_posix(), tree, import_aliases(tree)))
        return cls(mods)

    def _analyze_all(self):
        results = []
        for m in self.modules:
            for name, fn, is_method in _functions(m.tree):
                body = fn.body
                a = FunctionAnalysis(m, name, body, _initial_env(m.file, fn, m.aliases), self.summaries).run()
                results.append((m, name, fn, is_method, a))
        return results

    def run(self, max_rounds: int = 6):
        for _ in range(max_rounds):                    # summaries to a fixpoint
            before = {k: v.signature() for k, v in self.summaries.items()}
            new = {}
            for m, name, fn, is_method, a in self._analyze_all():
                if name == "<module>":
                    continue
                s = Summary(is_method=is_method)
                for t in a.returns:
                    s.returns_from |= {int(l[1:]) for l in t.labels if l.startswith("p")}
                for t, cwe, title, sink, line, col, file, func in a.hits:
                    for l in t.labels:
                        if l.startswith("p"):
                            s.sinks.append(SinkHit(int(l[1:]), cwe, title, sink, file, line, col, func, t.path[1:]))
                for key in {name, name.split(".")[-1]}:
                    old = new.get(key)
                    if old:
                        old.returns_from |= s.returns_from
                        old.sinks += s.sinks
                    else:
                        new[key] = Summary(set(s.returns_from), list(s.sinks), is_method)
            self.summaries.clear()
            self.summaries.update(new)
            if {k: v.signature() for k, v in self.summaries.items()} == before:
                break
        findings = {}
        for m, name, fn, is_method, a in self._analyze_all():
            for t, cwe, title, sink, line, col, file, func in a.hits:
                if "source" in t.labels:
                    f = Finding(cwe, title, file, line, col, func, sink,
                                list(t.path) + [Step(file, line, f"reaches {sink}")])
                    findings.setdefault(f.key(), f)
        return sorted(findings.values(), key=lambda f: (f.file, f.line))


def scan(path, include_tests=False):
    """Findings for Python, C/C++ and JavaScript/TypeScript files under path (JS/TS test files
    are skipped unless include_tests)."""
    from .ctaint import scan_path as scan_c
    from .jstaint import scan_path as scan_js
    findings = Scanner.from_path(path).run() + scan_c(path) + scan_js(path, include_tests=include_tests)
    return sorted(findings, key=lambda f: (f.file, f.line, f.cwe))
