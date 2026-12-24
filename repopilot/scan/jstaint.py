"""Taint analysis for JavaScript and TypeScript: does untrusted input reach a dangerous call?

The same design as the Python scanner (taint.py), on tree-sitter trees:
- Every named function (function f, const f = () =>, class methods, exports.f = ...) gets a
  SUMMARY: which parameters reach its return value and which reach a sink inside it. Summaries
  are recomputed until nothing changes, so taint crosses helpers and files. Calls are matched
  by function name, as in the Python scanner.
- Callbacks are analyzed where they are written, seeing the variables around them (closures).
  Their parameters get taint from where they are passed: a route handler's first parameter is
  the request, an `ipcMain.handle` or `ws.on('message')` handler's data comes from outside, and
  `.then(x => ...)` or `.map(x => ...)` hands on the taint of the value it was called on.
- A value can be cleaned for some sinks only: escapeHtml() makes text safe in HTML but not in a
  shell command. Allowlist checks (`if (!ALLOWED.includes(x)) return`), anchored regex tests and
  the project's own isValid*/isSafe* helpers clean a variable after the check.
- Branches are analyzed separately and merged; code after return or throw is dead.

Plus one check that isn't taint: Electron windows created with protections turned off.
"""
import re
from dataclasses import dataclass, field

from ..repo import jsfamily
from . import jsrules as R
from .taint import Finding, Step


@dataclass(frozen=True)
class T:
    labels: frozenset                       # "source" and/or "p0", "p1", ...
    path: tuple                             # Steps
    safe: frozenset = frozenset()           # CWEs this value has been cleaned for
    kinds: frozenset = frozenset()          # "sql" when it was built into SQL text

    def extend(self, file, line, note):
        return T(self.labels, _cap(self.path + (Step(file, line, note),)), self.safe, self.kinds)

    def clean_for(self, cwes):
        return T(self.labels, self.path, self.safe | frozenset(cwes), self.kinds)

    def kind(self, k):
        return T(self.labels, self.path, self.safe, self.kinds | {k})


def _cap(path, keep=24):
    """Paths through recursive helpers can grow without end: keep the start and the end."""
    return path if len(path) <= keep else path[:6] + path[-(keep - 6):]


def union(*ts):
    ts = [t for t in ts if t is not None]
    if not ts:
        return None
    if len(ts) == 1:
        return ts[0]
    best = next((t for t in ts if "source" in t.labels), ts[0])
    safe = ts[0].safe
    for t in ts[1:]:
        safe &= t.safe
    return T(frozenset().union(*(t.labels for t in ts)), best.path, safe, frozenset().union(*(t.kinds for t in ts)))


def source(file, line, note):
    return T(frozenset({"source"}), (Step(file, line, note),))


def _in_attribute(t, before):
    """A value escaped only for text between tags, placed inside a tag (an attribute), isn't safe."""
    if t is not None and "html-text" in t.safe and before.rfind("<") > before.rfind(">"):
        return T(t.labels, t.path, t.safe - {"CWE-79", "html-text"}, t.kinds)
    return t


def argv_source(file, line, note):
    """process.argv comes from whoever runs the program. A command-line tool that reads or writes
    the files it's given, or loads the module it's told to, is doing its job; the same text in a
    shell command or eval still counts."""
    return T(frozenset({"source"}), (Step(file, line, note),), frozenset({"CWE-22", "argv-module"}))


_SCHEME = r"[a-z][a-z0-9.+-]*(?:s\?)?:(?:\\/\\/)?"
_SCHEME_NAME = r"[a-z][a-z0-9.+-]*(?:s\?)?"
_SCHEME_CHECK = re.compile(rf"^/\^(?:\((?:\?:)?{_SCHEME}(?:\|{_SCHEME})*\)|{_SCHEME}"
                           rf"|\((?:\?:)?{_SCHEME_NAME}(?:\|{_SCHEME_NAME})*\):)", re.I)
_SQL_WORDS = re.compile(r"\b(select|insert|update|delete|where|from|into|values|order\s+by|drop|create|alter)\b", re.I)
_HTML = re.compile(r"<\s*/?\s*[a-zA-Z][a-zA-Z0-9-]*[\s>/]")
_SHELLS = {"sh", "bash", "zsh", "cmd", "cmd.exe", "powershell", "pwsh", "/bin/sh", "/bin/bash"}
_EXIT = {"return_statement", "throw_statement", "break_statement", "continue_statement"}
_WRAPPERS = {"parenthesized_expression", "await_expression", "as_expression", "non_null_expression",
             "satisfies_expression", "type_assertion"}
_FUNCS = {"arrow_function", "function_expression", "function", "generator_function"}
_ITERATING = {"forEach", "map", "filter", "find", "findLast", "some", "every", "flatMap", "sort"}


def normalize_module(spec):
    spec = spec[5:] if spec.startswith("node:") else spec
    if spec in ("fs/promises", "fs-extra", "graceful-fs", "original-fs"):
        return "fs"
    return spec.split("/")[0] if not spec.startswith("@") else spec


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
    sinks: list = field(default_factory=list)

    def signature(self):
        return (frozenset(self.returns_from), frozenset((h.param, h.file, h.line, h.cwe) for h in self.sinks))


@dataclass
class Unit:
    name: str
    node: object                            # the function node (has parameters and body)
    file: str


class FileContext:
    """Per file: the parsed tree and what imported names stand for (exec -> child_process.exec)."""

    def __init__(self, path, parsed):
        self.path, self.p = path, parsed
        self.aliases = {}
        self._collect_aliases(parsed.root)

    def text(self, node):
        return self.p.text(node)

    def _module_of(self, node):
        """'child_process' for require('child_process') / import(...), else None."""
        while node is not None and node.type in _WRAPPERS:
            node = node.named_children[0] if node.named_children else None
        if node is None or node.type != "call_expression":
            return None
        fn, args = node.child_by_field_name("function"), node.child_by_field_name("arguments")
        if fn is None or self.text(fn) != "require" or args is None or not args.named_children:
            return None
        a = args.named_children[0]
        return normalize_module(self.text(a)[1:-1]) if a.type == "string" else None

    def _collect_aliases(self, root):
        stack = [root]
        while stack:
            node = stack.pop()
            if node.type == "import_statement":
                src = node.child_by_field_name("source")
                mod = normalize_module(self.text(src)[1:-1]) if src is not None else None
                clause = next((c for c in node.named_children if c.type == "import_clause"), None)
                if mod and clause is not None:
                    for c in clause.named_children:
                        if c.type == "identifier":                       # import cp from 'x'
                            self.aliases[self.text(c)] = mod
                        elif c.type == "namespace_import":               # import * as cp from 'x'
                            ids = [x for x in c.named_children if x.type == "identifier"]
                            if ids:
                                self.aliases[self.text(ids[0])] = mod
                        elif c.type == "named_imports":                  # import { exec as run } from 'x'
                            for spec in c.named_children:
                                name, alias = spec.child_by_field_name("name"), spec.child_by_field_name("alias")
                                if name is not None:
                                    self.aliases[self.text(alias or name)] = f"{mod}.{self.text(name)}"
            elif node.type == "variable_declarator":
                name, value = node.child_by_field_name("name"), node.child_by_field_name("value")
                if name is not None and value is not None:
                    mod = self._module_of(value)
                    if mod is None and value.type == "member_expression":   # const exec = require('cp').exec
                        obj = value.child_by_field_name("object")
                        m2 = self._module_of(obj) if obj is not None else None
                        if m2:
                            mod = f"{m2}.{self.text(value.child_by_field_name('property'))}"
                    if mod is None and value.type == "call_expression":     # promisify(exec)
                        fn, args = value.child_by_field_name("function"), value.child_by_field_name("arguments")
                        if fn is not None and self.text(fn).split(".")[-1] == "promisify" and args is not None \
                                and args.named_children:
                            mod = self.qualify(args.named_children[0])
                            if mod == self.text(args.named_children[0]) and mod not in self.aliases:
                                mod = None
                    if mod:
                        if name.type == "identifier":
                            self.aliases[self.text(name)] = mod
                        elif name.type == "object_pattern":               # const { exec } = require('cp')
                            for prop in name.named_children:
                                if prop.type == "shorthand_property_identifier_pattern":
                                    self.aliases[self.text(prop)] = f"{mod}.{self.text(prop)}"
                                elif prop.type == "pair_pattern":
                                    k, v = prop.child_by_field_name("key"), prop.child_by_field_name("value")
                                    if k is not None and v is not None and v.type == "identifier":
                                        self.aliases[self.text(v)] = f"{mod}.{self.text(k)}"
            stack.extend(reversed(node.named_children))

    def qualify(self, node):
        """The name a callee stands for: exec -> child_process.exec, cp.exec -> child_process.exec,
        require('fs').readFileSync -> fs.readFileSync, window.location.href -> window.location.href."""
        while node is not None and node.type in _WRAPPERS:
            node = node.named_children[0] if node.named_children else None
        if node is None:
            return ""
        if node.type == "identifier":
            name = self.text(node)
            return self.aliases.get(name, name)
        if node.type == "member_expression":
            obj, prop = node.child_by_field_name("object"), node.child_by_field_name("property")
            mod = self._module_of(obj)
            base = mod if mod else self.qualify(obj)
            return f"{base}.{self.text(prop)}" if base and prop is not None else ""
        if node.type == "call_expression":
            mod = self._module_of(node)
            return mod or ""
        return ""


def _unwrap(node):
    while node is not None and node.type in _WRAPPERS:
        node = node.named_children[0] if node.named_children else None
    return node


def _params(fn):
    """[(index, pattern node)] of a function's parameters."""
    ps = fn.child_by_field_name("parameters")
    if ps is None:
        single = fn.child_by_field_name("parameter")          # x => ...
        return [(0, single)] if single is not None else []
    out = []
    for i, c in enumerate([c for c in ps.named_children if c.type != "comment"]):
        if c.type in ("required_parameter", "optional_parameter"):
            c = c.child_by_field_name("pattern") or c
        out.append((i, c))
    return out


def _exits(node):
    """True if this statement (or block) always leaves: return, throw, break or continue."""
    if node is None:
        return False
    if node.type in _EXIT:
        return True
    if node.type == "statement_block":
        stmts = [c for c in node.named_children if c.type != "comment"]
        return bool(stmts) and any(_exits(s) for s in stmts)
    if node.type == "if_statement":
        alt = node.child_by_field_name("alternative")
        return _exits(node.child_by_field_name("consequence")) and alt is not None and _exits(alt)
    if node.type == "else_clause":
        return any(_exits(c) for c in node.named_children)
    return False


class Analysis:
    """One function body (or a file's top level, or a callback), statement by statement."""

    def __init__(self, scanner, ctx, name, env=None, kinds=None):
        self.s, self.ctx, self.name = scanner, ctx, name
        self.file = ctx.path
        self.env = dict(env or {})
        self.kinds = dict(kinds or {})                   # name -> "request" | "response"
        self.returns = []
        self.hits = []                                   # (T, cwe, title, sink, file, line, col, func)
        self.dead = False
        self.local_funcs = {}                            # closures declared in this body: name -> node
        self.depth = 0
        self.loops = 0

    # ---- helpers
    def text(self, node):
        return self.ctx.text(node)

    def line(self, node):
        return node.start_point[0] + 1

    def hit(self, t, cwe, title, sink, node, at=None):
        """Record a sink reached by t; `at` = (file, line) to report it somewhere else than the call."""
        if t is None or cwe in t.safe or (sink == "require" and "argv-module" in t.safe):
            return
        file, line = at or (self.file, self.line(node))
        self.hits.append((t, cwe, title, sink, file, line, node.start_point[1] + 1 if at is None else 1, self.name))

    def read(self, key):
        """A variable, including fields written to it (o.cmd = x; f(o))."""
        t = self.env.get(key)
        prefix = key + "."
        return union(t, *(v for k, v in self.env.items() if k.startswith(prefix)))

    def write(self, key, t):
        for k in [k for k in self.env if k == key or k.startswith(key + ".")]:
            del self.env[k]
        if t is not None:
            self.env[key] = t

    def is_request(self, node):
        node = _unwrap(node)
        if node is None:
            return False
        if node.type == "identifier":
            name = self.text(node)
            return self.kinds.get(name) == "request" or (name in R.REQUEST_NAMES and name not in self.kinds)
        if node.type == "member_expression":                # ctx.request
            obj, prop = node.child_by_field_name("object"), node.child_by_field_name("property")
            return prop is not None and self.text(prop) in R.KOA_REQUEST and self.is_request(obj)
        return False

    def internal_messenger(self, node):
        """process.on('message') in a forked child, a worker's parentPort, worker.on('message')."""
        node = _unwrap(node)
        if node is None:
            return False
        q, text = self.ctx.qualify(node), self.text(node)
        last = text.split(".")[-1].lower()
        return q in R.INTERNAL_MESSENGERS or text in R.INTERNAL_MESSENGERS or last.endswith("worker")

    def is_response(self, node):
        node = _unwrap(node)
        if node is None:
            return False
        if node.type == "identifier":
            name = self.text(node)
            return self.kinds.get(name) == "response" or (name in R.RESPONSE_NAMES and name not in self.kinds)
        if node.type == "call_expression":                 # res.status(500).send(...)
            fn = node.child_by_field_name("function")
            return fn is not None and fn.type == "member_expression" and self.is_response(fn.child_by_field_name("object"))
        return False

    # ---- statements
    def block(self, node):
        for c in node.named_children:
            if self.dead:
                return
            self.stmt(c)

    def branch(self, *runs):
        """Run each callable on a copy of the state; merge the results of those that didn't exit."""
        before_env, before_kinds = dict(self.env), dict(self.kinds)
        merged, live = {}, 0
        for run in runs:
            self.env, self.kinds, self.dead = dict(before_env), dict(before_kinds), False
            run()
            if not self.dead:
                live += 1
                for k, v in self.env.items():
                    merged[k] = union(merged.get(k), v)
                for k in before_env:
                    if k not in self.env:
                        merged.setdefault(k, None)
        self.env = {k: v for k, v in merged.items() if v is not None}
        self.kinds = before_kinds
        self.dead = live == 0

    def stmt(self, node):
        t = node.type
        if t in ("function_declaration", "generator_function_declaration", "class_declaration",
                 "abstract_class_declaration", "interface_declaration", "type_alias_declaration",
                 "enum_declaration", "comment", "empty_statement", "import_statement"):
            return                                          # named functions and classes are units of their own
        if t == "export_statement":
            decl = node.child_by_field_name("declaration")
            if decl is not None:
                self.stmt(decl)
            return
        if t in ("lexical_declaration", "variable_declaration"):
            for d in node.named_children:
                if d.type == "variable_declarator":
                    value = d.child_by_field_name("value")
                    if value is not None and _unwrap(value) is not None and _unwrap(value).type in _FUNCS:
                        name = d.child_by_field_name("name")
                        if name is not None and self.name != "<module>":
                            self.local_funcs[self.text(name)] = _unwrap(value)
                        continue                            # const f = () => {}: a unit (and a closure here)
                    self.assign(d.child_by_field_name("name"), value)
        elif t == "expression_statement":
            for c in node.named_children:
                self.expr(c)
        elif t == "statement_block":
            self.block(node)
        elif t == "if_statement":
            self.if_stmt(node)
        elif t in ("for_statement",):
            for f in ("initializer", "condition", "increment"):
                c = node.child_by_field_name(f)
                if c is not None:
                    self.stmt(c) if c.type.endswith("declaration") else self.expr(c)
            body = node.child_by_field_name("body")
            self.loop(body)
        elif t == "for_in_statement":
            right = node.child_by_field_name("right")
            rt = self.expr(right)
            left = node.child_by_field_name("left")
            if left is not None:
                if left.type in ("lexical_declaration", "variable_declaration"):
                    ds = [d for d in left.named_children if d.type == "variable_declarator"]
                    left = ds[0].child_by_field_name("name") if ds else None
                self.bind(left, rt, from_request=False)
            self.loop(node.child_by_field_name("body"))
        elif t in ("while_statement", "do_statement"):
            self.expr(node.child_by_field_name("condition"))
            self.loop(node.child_by_field_name("body"))
        elif t == "try_statement":
            body, handler, fin = (node.child_by_field_name(f) for f in ("body", "handler", "finalizer"))
            runs = [lambda: self.block(body)]
            if handler is not None:
                hb = handler.child_by_field_name("body")
                runs.append(lambda: self.block(hb))
            self.branch(*runs)
            if fin is not None:
                was_dead, self.dead = self.dead, False
                self.block(fin.child_by_field_name("body"))
                self.dead = self.dead or was_dead
        elif t == "switch_statement":
            self.expr(node.child_by_field_name("value"))
            body = node.child_by_field_name("body")
            cases = [c for c in body.named_children if c.type in ("switch_case", "switch_default")] if body else []

            def case_run(c):
                def run():
                    for s in c.children_by_field_name("body"):
                        if self.dead or s.type == "break_statement":
                            return
                        self.stmt(s)
                return run
            if cases:
                self.branch(*[case_run(c) for c in cases], lambda: None)
        elif t == "return_statement":
            vals = [c for c in node.named_children if c.type != "comment"]
            if vals:
                rt = self.expr(vals[0])
                if rt is not None:
                    self.returns.append(rt.extend(self.file, self.line(node), "returned"))
            self.dead = True
        elif t == "throw_statement":
            for c in node.named_children:
                self.expr(c)
            self.dead = True
        elif t in ("break_statement", "continue_statement"):
            self.dead = True
        elif t == "labeled_statement":
            body = node.child_by_field_name("body")
            if body is not None:
                self.stmt(body)
        else:
            for c in node.named_children:
                if c.type.endswith("statement") or c.type == "statement_block":
                    self.stmt(c)
                else:
                    self.expr(c)

    def loop(self, body):
        """Twice, so values can flow around the loop; loops inside loops once (2^depth otherwise)."""
        if body is None:
            return
        self.loops += 1

        def run():
            for _ in range(2 if self.loops == 1 else 1):
                if self.dead:
                    return
                self.stmt(body)
        try:
            self.branch(run, lambda: None)
        finally:
            self.loops -= 1

    def if_stmt(self, node):
        cond = node.child_by_field_name("condition")
        self.expr(cond)
        when_true, when_false = self.validated(cond)
        cons, alt = node.child_by_field_name("consequence"), node.child_by_field_name("alternative")

        def run_with(clean, body):
            def run():
                self.apply_clean(clean)
                if body is not None:
                    self.stmt(body) if body.type != "else_clause" else [self.stmt(c) for c in body.named_children]
            return run
        self.branch(run_with(when_true, cons), run_with(when_false, alt))
        if not self.dead and _exits(cons) and (alt is None):
            self.apply_clean(when_false)                    # if (!ok(x)) return;  ->  x is clean below

    def apply_clean(self, clean):
        for key, cwes in clean.items():
            t = self.env.get(key)
            if t is not None:
                self.env[key] = None if cwes is None else t.clean_for(cwes)
                if self.env[key] is None:
                    del self.env[key]
            for k in [k for k in self.env if k.startswith(key + ".")]:
                if cwes is None:
                    del self.env[k]

    # ---- validation checks in conditions: {variable: CWEs it's clean for (None = everything)}
    def validated(self, cond):
        cond = _unwrap(cond)
        if cond is None:
            return {}, {}
        t = cond.type
        if t == "unary_expression" and self.text(cond).startswith("!"):
            a, b = self.validated(cond.named_children[0])
            return b, a
        if t == "binary_expression":
            op = cond.child_by_field_name("operator")
            op = self.text(op) if op is not None else ""
            left, right = cond.child_by_field_name("left"), cond.child_by_field_name("right")
            if op == "&&":
                (a1, _), (a2, _) = self.validated(left), self.validated(right)
                return {**a1, **a2}, {}
            if op == "||":
                (_, b1), (_, b2) = self.validated(left), self.validated(right)
                return {}, {**b1, **b2}
            if op in ("===", "==", "!==", "!="):
                lit = {"string", "number", "true", "false"}
                var = left if right is not None and right.type in lit else right if left is not None and left.type in lit else None
                # typeof x === 'number'
                if var is not None and var.type == "unary_expression" and self.text(var).startswith("typeof"):
                    other = right if var is left else left
                    if self.text(other).strip("'\"") in ("number", "boolean"):
                        key = self.key(var.named_children[0])
                        clean = {key: None} if key else {}
                        return (clean, {}) if op in ("===", "==") else ({}, clean)
                    return {}, {}
                key = self.key(var) if var is not None else None
                if key:
                    clean = {key: None}
                    return (clean, {}) if op in ("===", "==") else ({}, clean)
            return {}, {}
        if t == "call_expression":
            fn, args = cond.child_by_field_name("function"), cond.child_by_field_name("arguments")
            argv = [a for a in args.named_children if a.type != "comment"] if args is not None else []
            if fn is None:
                return {}, {}
            name = self.text(fn)
            short = name.split(".")[-1]
            if fn.type == "member_expression" and short in ("includes", "has") and argv:
                key = self.key(argv[0])                     # ALLOWED.includes(x)
                return ({key: None}, {}) if key else ({}, {})
            if fn.type == "member_expression" and short == "test" and argv:
                rx = _unwrap(fn.child_by_field_name("object"))
                pattern = self.text(rx) if rx is not None and rx.type == "regex" else self.s.regex_of(self, rx)
                if pattern and pattern.startswith("/^") and re.search(r"\$/[a-z]*$", pattern):
                    key = self.key(argv[0])
                    return ({key: None}, {}) if key else ({}, {})
                if pattern and _SCHEME_CHECK.match(pattern):     # /^(https?:|ms-settings:)/i.test(u)
                    key = self.key(argv[0])
                    return ({key: {"url-scheme"}}, {}) if key else ({}, {})
            if fn.type == "member_expression" and short == "startsWith" and argv:
                key = self.key(fn.child_by_field_name("object"))   # resolved.startsWith(root)
                cwes = {"CWE-22", "CWE-601"}
                if re.match(r"^['\"`](https?://|/)", self.text(argv[0])):  # url.startsWith('https://')
                    cwes |= {"CWE-918", "url-scheme"}
                return ({key: cwes}, {}) if key else ({}, {})
            if short.startswith(R.VALIDATOR_PREFIXES) or name in R.SANITIZERS or name.startswith("validator.is"):
                keys = [k for a in argv if (k := self.key(a))]
                return ({k: None for k in keys}, {})
        return {}, {}

    def key(self, node):
        """The variable name or a.b path an expression reads, or None."""
        node = _unwrap(node)
        if node is None:
            return None
        if node.type == "identifier":
            return self.text(node)
        if node.type == "member_expression":
            obj, prop = node.child_by_field_name("object"), node.child_by_field_name("property")
            base = self.key(obj)
            return f"{base}.{self.text(prop)}" if base and prop is not None else None
        return None

    # ---- binding names
    def assign(self, target, value_node):
        if target is None:
            return
        if value_node is None:
            self.bind(target, None, False)
            return
        v = _unwrap(value_node)
        req = v is not None and self.is_request(v)
        resp = v is not None and v.type == "identifier" and self.is_response(v)
        t = self.expr(value_node)
        if target.type == "identifier":
            name = self.text(target)
            if req:
                self.kinds[name] = "request"
            elif resp:
                self.kinds[name] = "response"
            else:
                self.kinds.pop(name, None)
            self.write(name, t)
        else:
            self.bind(target, t, req)

    def bind(self, pattern, t, from_request):
        if pattern is None:
            return
        pt = pattern.type
        if pt == "identifier":
            self.write(self.text(pattern), t)
        elif pt == "object_pattern":
            for prop in pattern.named_children:
                if prop.type == "shorthand_property_identifier_pattern":
                    name = self.text(prop)
                    pv = source(self.file, self.line(prop), f"user input: request.{name}") \
                        if from_request and name in R.REQUEST_PROPS else t
                    self.write(name, pv)
                elif prop.type == "pair_pattern":
                    k, v = prop.child_by_field_name("key"), prop.child_by_field_name("value")
                    kname = self.text(k) if k is not None else ""
                    pv = source(self.file, self.line(prop), f"user input: request.{kname}") \
                        if from_request and kname in R.REQUEST_PROPS else t
                    self.bind(v, pv, False)
                elif prop.type == "object_assignment_pattern":
                    left = prop.child_by_field_name("left")
                    self.bind(left, t, from_request)
                elif prop.type == "rest_pattern":
                    for c in prop.named_children:
                        self.bind(c, t, False)
        elif pt in ("array_pattern",):
            for c in pattern.named_children:
                self.bind(c, t, False)
        elif pt in ("assignment_pattern", "object_assignment_pattern"):
            self.bind(pattern.child_by_field_name("left"), t, from_request)
        elif pt == "rest_pattern":
            for c in pattern.named_children:
                self.bind(c, t, False)
        elif pt == "member_expression":
            key = self.key(pattern)
            if key:
                self.write(key, t)

    # ---- expressions -> taint of the value (or None)
    def expr(self, node):
        if node is None or self.dead:
            return None
        t = node.type
        if t in _WRAPPERS or t in ("spread_element", "jsx_expression", "template_substitution"):
            return union(*(self.expr(c) for c in node.named_children))
        if t == "identifier":
            return self.read(self.text(node))
        if t == "member_expression":
            return self.member(node)
        if t == "subscript_expression":
            obj, idx = node.child_by_field_name("object"), node.child_by_field_name("index")
            self.expr(idx)
            q = self.ctx.qualify(obj)
            if q in R.SOURCE_GLOBALS:
                return argv_source(self.file, self.line(node), f"user input: {q}")
            return self.expr(obj)
        if t in ("call_expression",):
            return self.call(node)
        if t == "new_expression":
            return self.new(node)
        if t == "binary_expression":
            op = node.child_by_field_name("operator")
            op = self.text(op) if op is not None else ""
            l, r = self.expr(node.child_by_field_name("left")), self.expr(node.child_by_field_name("right"))
            if op == "+" and r is not None:                  # '<a title="' + esc(name) + '">'
                r = _in_attribute(r, "".join(self.text(x).strip("'\"`") for x in
                                             reversed(_strings(node.child_by_field_name("left")))))
            if op in ("+", "&&", "||", "??"):
                out = union(l, r)
                if out is not None and op == "+":
                    literal = " ".join(self.text(x) for x in _strings(node))
                    if _SQL_WORDS.search(literal):
                        out = out.kind("sql")
                    if _HTML.search(literal):
                        out = out.kind("html")
                return out
            return None                                      # comparisons, arithmetic: not text
        if t == "template_string":
            parts, before = [], ""
            for c in node.children:
                if c.type == "template_substitution":
                    parts.append(_in_attribute(self.expr(c), before))
                elif c.type in ("string_fragment", "escape_sequence"):
                    before += self.text(c)
            out = union(*parts)
            if out is not None and _SQL_WORDS.search(self.text(node)):
                out = out.kind("sql")
            if out is not None and _HTML.search(self.text(node)):
                out = out.kind("html")
            return out
        if t == "ternary_expression":
            self.expr(node.child_by_field_name("condition"))
            return union(self.expr(node.child_by_field_name("consequence")),
                         self.expr(node.child_by_field_name("alternative")))
        if t == "assignment_expression":
            left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
            ur = _unwrap(right)
            if ur is not None and ur.type in _FUNCS and left is not None and left.type == "member_expression":
                return None                                 # this.handler = (req, res) => ...: a unit of its own
            rt = self.expr(right)
            self.dom_assign(left, right, rt)
            if left is not None and left.type == "identifier":
                self.kinds.pop(self.text(left), None)
                self.write(self.text(left), rt)
            elif left is not None:
                self.bind(left, rt, False)
            return rt
        if t == "augmented_assignment_expression":
            left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
            rt = union(self.expr(left), self.expr(right))
            self.dom_assign(left, right, rt)
            key = self.key(left)
            if key:
                self.write(key, rt)
            return rt
        if t in ("array", "object", "arguments", "sequence_expression"):
            parts = []
            for c in node.named_children:
                if c.type == "pair":
                    v = self.expr(c.child_by_field_name("value"))
                    k = c.child_by_field_name("key")
                    if v is not None and k is not None and self.text(k).strip("'\"") == "$where":
                        v = v.kind("where").extend(self.file, self.line(c), "$where clause")   # JS the database runs
                    parts.append(v)
                elif c.type == "shorthand_property_identifier":
                    parts.append(self.read(self.text(c)))
                else:
                    parts.append(self.expr(c))
            return union(*parts)
        if t in _FUNCS:
            self.callback(node, {})
            return None
        if t in ("unary_expression", "update_expression"):
            for c in node.named_children:
                self.expr(c)
            return None
        if t in ("jsx_element", "jsx_self_closing_element", "jsx_opening_element", "jsx_fragment"):
            self.jsx(node)
            return None
        if t in ("string", "number", "true", "false", "null", "undefined", "regex", "this", "super",
                 "template_literal_type", "comment"):
            return None
        out = None
        for c in node.named_children:
            out = union(out, self.expr(c))
        return out

    def looks_sql(self, node):
        return bool(_SQL_WORDS.search(" ".join(self.text(s) for s in _strings(node))))

    def member(self, node):
        obj, prop = node.child_by_field_name("object"), node.child_by_field_name("property")
        pname = self.text(prop) if prop is not None else ""
        q = self.ctx.qualify(node)
        if q in R.SOURCE_GLOBALS:
            return argv_source(self.file, self.line(node), f"user input: {q}")
        if q in R.BROWSER_SOURCES:
            return source(self.file, self.line(node), f"user input: {q}")
        if self.is_request(obj) and pname in R.REQUEST_PROPS:
            return source(self.file, self.line(node), f"user input: {self.text(node)}")
        if pname in R.SERVER_SET_FILE_FIELDS:                # req.file.path, req.files[0].path
            base = _unwrap(obj)
            while base is not None and base.type == "subscript_expression":
                base = _unwrap(base.child_by_field_name("object"))
            if base is not None and base.type == "member_expression":
                bp = base.child_by_field_name("property")
                if bp is not None and self.text(bp) in ("file", "files") and self.is_request(base.child_by_field_name("object")):
                    return None
        if pname in ("length",):
            self.expr(obj)
            return None
        key = self.key(node)
        if key and key in self.env:
            return self.env[key]
        return self.expr(obj)

    def dom_assign(self, left, right, rt):
        if left is None or rt is None:
            return
        if left.type == "member_expression":
            prop = left.child_by_field_name("property")
            pname = self.text(prop) if prop is not None else ""
            if pname in R.DOM_PROPERTY_SINKS:
                cwe, title = R.DOM_PROPERTY_SINKS[pname]
                self.hit(rt.extend(self.file, self.line(left), f"assigned to .{pname}"), cwe, title, f".{pname} =", left)
        q = self.ctx.qualify(left)
        if q in R.DOM_LOCATION_SINKS and self.taint_at_start(right):
            self.hit(rt.extend(self.file, self.line(left), f"assigned to {q}"), "CWE-601", "Open redirect", f"{q} =", left)

    def jsx(self, node):
        for c in node.named_children:
            if c.type == "jsx_attribute":
                kids = c.named_children
                if kids and self.text(kids[0]) == "dangerouslySetInnerHTML" and len(kids) > 1:
                    t = self.expr(kids[1])
                    self.hit(t, "CWE-79", "Cross-site scripting", "dangerouslySetInnerHTML", c)
                else:
                    for k in kids[1:]:
                        self.expr(k)
            elif c.type in ("jsx_expression", "jsx_element", "jsx_self_closing_element", "jsx_opening_element"):
                self.expr(c)

    def taint_at_start(self, node):
        """Is the untrusted part at the start? `https://api.x.com/v1?q=${q}` -> no (the host is fixed)."""
        node = _unwrap(node)
        if node is None:
            return False
        if node.type == "template_string":
            first = next((c for c in node.children if c.type in ("string_fragment", "template_substitution")), None)
            if first is None:
                return False
            if first.type == "template_substitution":
                return self.expr(first) is not None
            text = self.text(first)
            return not re.match(r"^(https?:)?//[^/?#]+[/?#]|^/(?!/)|^\./|^[a-z0-9.-]+\.[a-z]{2,}/", text, re.I) \
                and self.expr(node) is not None
        if node.type == "binary_expression":
            return self.taint_at_start(node.child_by_field_name("left"))
        if node.type == "string":
            return False
        if node.type == "identifier":
            fixed = self.s.fixed_prefix(self, node)
            if fixed:
                return False
        return self.expr(node) is not None

    # ---- calls
    def args_of(self, node):
        args = node.child_by_field_name("arguments")
        if args is None:
            return []
        if args.type == "template_string":                  # tagged template: sql`...${x}`
            return [args]
        return [a for a in args.named_children if a.type != "comment"]

    def callback(self, fn, param_taints, kinds=None, name=None):
        """Analyze a function written inline, with the variables around it and given parameter taints."""
        sub = Analysis(self.s, self.ctx, name or self.name, self.env, self.kinds)
        sub.local_funcs, sub.depth, sub.loops = dict(self.local_funcs), self.depth + 1, self.loops
        for i, pat in _params(fn):
            k = (kinds or {}).get(i)
            if pat is not None and pat.type == "identifier":
                name = self.text(pat)
                if k:
                    sub.kinds[name] = k
                else:
                    sub.kinds.pop(name, None)
                sub.write(name, param_taints.get(i))
            elif pat is not None:
                sub.bind(pat, param_taints.get(i), k == "request")
        body = fn.child_by_field_name("body")
        if body is not None:
            if body.type == "statement_block":
                sub.block(body)
            else:
                rt = sub.expr(body)
                if rt is not None:
                    sub.returns.append(rt)
        self.hits += sub.hits
        return union(*sub.returns)

    def call(self, node):
        fn = node.child_by_field_name("function")
        argv = self.args_of(node)
        q = self.ctx.qualify(fn) if fn is not None else ""
        method = self.text(fn.child_by_field_name("property")) if fn is not None and fn.type == "member_expression" \
            and fn.child_by_field_name("property") is not None else None
        receiver = fn.child_by_field_name("object") if method else None
        short = q.split(".")[-1] if q else (method or "")
        line = self.line(node)

        # callbacks: what their parameters carry
        rtaint = self.expr(receiver) if receiver is not None else None      # once: chains a().b().c() are common
        cb_taints, cb_kinds = self.callback_context(fn, method, receiver, argv, rtaint)
        label = None
        if argv and argv[0].type == "string" and (cb_kinds or cb_taints):
            what = self.text(argv[0]).strip("'\"`")
            label = f"{method.upper()} {what} handler" if cb_kinds and method else f"'{what}' handler"
        taints, cb_returns = [], []
        for i, a in enumerate(argv):
            ua = _unwrap(a)
            if ua is not None and ua.type in _FUNCS:
                cb_returns.append(self.callback(ua, cb_taints.get(i, {}), cb_kinds.get(i),
                                                label if (i in cb_kinds or i in cb_taints) else None))
                taints.append(None)
            else:
                taints.append(self.expr(a))

        # a closure declared in this function: analyze it here, with the variables it sees
        if fn is not None and fn.type == "identifier" and self.text(fn) in self.local_funcs and self.depth < 4:
            local = self.local_funcs[self.text(fn)]
            return self.callback(local, {i: t for i, t in enumerate(taints) if t is not None})

        # sources called as functions: req.get('X-Name'), req.param('id')
        if method in R.REQUEST_METHODS and self.is_request(receiver):
            return source(self.file, line, f"user input: {self.text(node)}")

        # sinks (before cleaning: regex.test(input) is a sink even though its result is just a boolean)
        self.sinks(node, fn, q, method, receiver, argv, taints, rtaint)

        # cleaning
        if q in R.SANITIZERS or method in R.SAFE_METHODS or short in R.SAFE_METHODS:
            return None
        esc = self.s.escaper(short, self.file)
        if esc:
            t = union(*taints)
            return t.clean_for({"CWE-79"} if esc == "full" else {"CWE-79", "html-text"}) if t is not None else None
        for name in (q, short):
            if name in R.SANITIZE_FOR:
                t = union(*taints)
                return t.clean_for(R.SANITIZE_FOR[name]) if t is not None else None

        if q.startswith(("fs.", "child_process.")) or (R.SINKS.get(q) or (None, None))[0] == "CWE-918":
            return None                                     # files, processes, network responses: not the user's text
        summary = self.s.summary_for(q, short, self.file)
        if summary is None and method is not None and receiver is not None and rtaint is None and \
                any(h in self.text(receiver).lower() for h in R.RESULT_FROM_ELSEWHERE_HINTS):
            return None                                     # db.sMembers(key): rows from the database
        if method in R.METHOD_ARGS and (rtaint is not None or summary is None):
            return union(rtaint, *(taints[i] for i in R.METHOD_ARGS[method] if i < len(taints)))

        # the project's own functions
        summary = self.s.summary_for(q, short, self.file)
        if summary is not None:
            return self.apply_summary(summary, node, short, taints)

        # promise and array helpers hand on the receiver's taint
        if method in ("then", "catch", "finally") or method in _ITERATING or method in ("reduce", "join", "concat"):
            return union(rtaint, *cb_returns, *taints) if method not in ("forEach",) else None
        if q in ("JSON.stringify", "JSON.parse", "String", "Buffer.from", "decodeURIComponent", "decodeURI",
                 "path.join", "path.resolve", "path.normalize", "url.parse", "querystring.parse", "Object.assign",
                 "Object.values", "Object.entries", "Object.keys", "Array.from", "util.format", "format") \
                or q.startswith(("path.", "url.")):
            return union(*taints)
        # unknown functions and methods: the result carries what went in (strings in, string out)
        return union(rtaint, *taints)

    def callback_context(self, fn, method, receiver, argv, rtaint=None):
        """{arg index: {param index: taint}}, {arg index: {param index: kind}} for callbacks in argv."""
        taints, kinds = {}, {}
        funcs = [i for i, a in enumerate(argv) if _unwrap(a) is not None and _unwrap(a).type in _FUNCS]
        if not funcs or fn is None:
            return taints, kinds
        q = self.ctx.qualify(fn)
        rname = self.ctx.qualify(receiver) if receiver is not None else ""
        first_str = self.text(argv[0]).strip("'\"`") if argv and argv[0].type in ("string", "template_string") else None
        line = self.line(fn)
        if method in R.ROUTE_METHODS and (first_str is not None or len(funcs) >= 1):
            for i in funcs:
                ps = _params(_unwrap(argv[i]))
                if len(ps) >= 2 or (ps and ps[0][1] is not None and ps[0][1].type == "object_pattern" and first_str):
                    kinds[i] = {0: "request", 1: "response"}
        elif q.endswith(("createServer",)) and q.split(".")[0] in ("http", "https", "http2"):
            for i in funcs:
                kinds[i] = {0: "request", 1: "response"}
        elif method in ("on", "once", "handle", "handleOnce", "addEventListener", "addListener"):
            ipc = rname.split(".")[-1] in R.IPC_RECEIVERS or rname.endswith("ipcMain")
            socketish = receiver is not None and "socket" in self.text(receiver).lower() and first_str not in (
                "connect", "connection", "disconnect", "error", "close", "end", "open")
            if ipc:
                for i in funcs:
                    n = len(_params(_unwrap(argv[i])))
                    taints[i] = {j: source(self.file, line, f"data from the renderer: ipcMain '{first_str}' argument {j}")
                                 for j in range(1, max(n, 2))}
            elif (first_str in R.EVENT_SOURCES or socketish) and not self.internal_messenger(receiver):
                for i in funcs:
                    n = len(_params(_unwrap(argv[i])))
                    taints[i] = {j: source(self.file, line, f"data from a '{first_str}' event") for j in range(max(n, 1))}
        elif method in ("then", "finally") or method in _ITERATING or method == "reduce":
            rt = rtaint
            if rt is not None:
                for i in funcs:
                    taints[i] = {1: rt} if method == "reduce" else {0: rt}
        return taints, kinds

    def sinks(self, node, fn, q, method, receiver, argv, taints, rtaint=None):
        def at(i):
            if not argv:
                return None, None
            i = len(argv) - 1 if i == -1 else i
            return (argv[i], taints[i]) if i < len(argv) else (None, None)

        spec = R.SINKS.get(q.replace("fs.promises.", "fs."))
        if spec is not None:
            cwe, title, positions, cond = spec
            if cond == "program":
                a0, t0 = at(0)
                if t0 is not None:
                    self.hit(t0.extend(self.file, self.line(node), f"runs {q}"), cwe, title, q, node)
                elif a0 is not None and self.text(a0).strip("'\"`") in _SHELLS:     # spawn('sh', ['-c', x])
                    _, t1 = at(1)
                    self.hit(t1.extend(self.file, self.line(node), f"runs a shell through {q}") if t1 else None,
                             cwe, title, q, node)
                elif any("shell" in self.text(a) and "true" in self.text(a) for a in argv[1:] if a.type == "object"):
                    t = union(*taints[1:])
                    self.hit(t.extend(self.file, self.line(node), f"{q} with shell: true") if t else None, cwe, title, q, node)
                return
            for i in positions:
                a, t = at(i)
                if t is None:
                    continue
                if cond == "string" and _unwrap(a) is not None and _unwrap(a).type in _FUNCS:
                    continue
                if cond in ("start", "url") and not self.taint_at_start(a):
                    continue
                if cond == "url" and "url-scheme" in t.safe:
                    continue                                # checked to be an https:// (or /...) URL
                self.hit(t.extend(self.file, self.line(node), f"reaches {q}"), cwe, title, q, node)
            return
        if q in R.XML_PARSERS and len(argv) > 1 and re.search(r"\bnoent\s*:\s*true", self.text(argv[1])):
            _, t = at(0)
            if t is not None:
                self.hit(t.extend(self.file, self.line(node), f"parsed by {q} with external entities on"),
                         "CWE-611", "XML external entities (XXE)", q, node)
            return
        if method is None:
            return
        if method in R.MONGO_METHODS:
            for a, t in zip(argv, taints):
                if t is not None and "where" in t.kinds:
                    where = next((st for st in reversed(t.path) if st.note == "$where clause"), None)
                    self.hit(t.extend(self.file, self.line(node), f"queried with .{method}()"),
                             "CWE-943", "NoSQL injection ($where)", f".{method}", node,
                             at=(where.file, where.line) if where else None)
        if method in ("test", "exec", "match", "matchAll", "replace", "replaceAll", "search", "split"):
            rx = _unwrap(receiver) if method in ("test", "exec") else (_unwrap(argv[0]) if argv else None)
            subject = (taints[0] if argv else None) if method in ("test", "exec") else rtaint
            pattern = self.text(rx) if rx is not None and rx.type == "regex" else self.s.regex_literal(self, rx)
            if subject is not None and pattern and R.catastrophic(pattern):
                self.hit(subject.extend(self.file, self.line(node), f"matched against {pattern}"),
                         "CWE-1333", "Regular expression with catastrophic backtracking run on user input",
                         f".{method}", node)
        if self.is_response(receiver) and method in R.RESPONSE_SINKS:
            cwe, title, positions, cond = R.RESPONSE_SINKS[method]
            for i in positions:
                a, t = at(i)
                if t is None:
                    continue
                if cond == "start" and not self.taint_at_start(a):
                    continue
                if cond == "sendfile" and any(x.type == "object" and re.search(r"\broot\b", self.text(x)) for x in argv[1:]):
                    continue                                # res.sendFile(name, { root }) refuses ../
                if cond in ("html", "markup") and _unwrap(a) is not None and _unwrap(a).type in ("object", "array"):
                    continue                                # objects are sent as JSON
                if cond == "markup" and "html" not in t.kinds:
                    continue
                if cond == "html" and re.search(r"\.(type|contentType)\(\s*['\"`](text|txt|json|text/plain|"
                                                r"application/json)['\"`]|\.set\(\s*['\"`]content-type['\"`]\s*,\s*['\"`]"
                                                r"(text/plain|application/json)", self.text(receiver), re.I):
                    continue                                # res.type('text').send(...): not HTML
                self.hit(t.extend(self.file, self.line(node), f"reaches res.{method}()"), cwe, title, f"res.{method}", node)
            return
        if method in R.DOM_METHOD_SINKS:
            cwe, title, positions, _ = R.DOM_METHOD_SINKS[method]
            if method == "html" and not re.match(r"^(\$|jQuery)\b", self.text(receiver) if receiver is not None else ""):
                return
            for i in positions:
                a, t = at(i)
                if t is not None:
                    self.hit(t.extend(self.file, self.line(node), f"reaches .{method}()"), cwe, title, f".{method}", node)
            return
        if method in R.DB_METHODS and receiver is not None and not self.is_request(receiver):
            rtext = self.text(receiver).lower()
            strong = method in R.DB_ALWAYS or method in ("query", "raw", "execute", "unsafe")
            if not (method in R.DB_ALWAYS or any(h in rtext for h in R.DB_RECEIVER_HINTS)):
                return
            if any(w in rtext for w in ("params", "headers", "map", "cache", "session", "store", "searchparams")):
                return
            a, t = at(0)
            if t is None:
                return
            if not strong and "sql" not in t.kinds:
                return                                       # db.get(key) on a key-value store isn't SQL
            self.hit(t.extend(self.file, self.line(node), f"reaches {self.text(receiver)}.{method}()"),
                     "CWE-89", "SQL injection", f"{self.text(receiver)}.{method}", node)

    def new(self, node):
        ctor = node.child_by_field_name("constructor")
        q = self.ctx.qualify(ctor) if ctor is not None else ""
        argv = self.args_of(node)
        if q.split(".")[-1] == "BrowserWindow" and argv and argv[0].type == "object":
            self.s.electron_settings(self, argv[0])
        taints = [self.expr(a) for a in argv]
        spec = R.SINKS.get(q) or (R.SINKS.get(q.split(".")[-1]) if q.split(".")[-1] in ("Function", "RegExp") else None)
        if spec is not None:
            cwe, title, positions, _ = spec
            for i in positions:
                i = len(argv) - 1 if i == -1 else i
                if 0 <= i < len(taints) and taints[i] is not None:
                    self.hit(taints[i].extend(self.file, self.line(node), f"reaches new {q}"), cwe, title, f"new {q}", node)
        return union(*taints)

    def apply_summary(self, summary, node, short, taints):
        line = self.line(node)
        for h in summary.sinks:
            if h.param < len(taints) and (t := taints[h.param]) is not None and h.cwe not in t.safe:
                inner = _cap(t.path + (Step(self.file, line, f"passed to {short}()"),) + h.inner)
                self.hits.append((T(t.labels, inner, t.safe, t.kinds), h.cwe, h.title, h.sink, h.file, h.line, h.col,
                                  h.function))
        out = None
        for label in summary.returns_from:
            if label == "source":
                out = union(out, source(self.file, line, f"user input returned by {short}()"))
            elif label.startswith("p") and int(label[1:]) < len(taints) and taints[int(label[1:])] is not None:
                out = union(out, taints[int(label[1:])].extend(self.file, line, f"returned by {short}()"))
        return out


def rtaint_of(analysis, receiver):
    return analysis.expr(receiver) if receiver is not None else None


def _strings(node):
    out, stack = [], [node]
    while stack:
        n = stack.pop()
        if n.type in ("string", "template_string"):
            out.append(n)
        else:
            stack.extend(n.named_children)
    return out


class JSScanner:
    def __init__(self, parsed_files):
        self.files = [FileContext(path, p) for path, p in parsed_files]
        self.units = []
        for ctx in self.files:
            self.units += [(ctx, u) for u in self._units(ctx)]
        self.by_name, self._escapers = {}, {}
        for ctx, u in self.units:
            self.by_name.setdefault(u.name.split(".")[-1], []).append(u)
        self.summaries = {}
        self.config_findings = {}

    def _units(self, ctx):
        """Named functions: function f, const f = () =>, class methods, exports.f = ..., { f() {} }."""
        out, p = [], ctx.p
        stack = [(p.root, None)]
        while stack:
            node, cls = stack.pop()
            t = node.type
            if t in ("function_declaration", "generator_function_declaration"):
                name = node.child_by_field_name("name")
                out.append(Unit(ctx.text(name) if name is not None else "default", node, ctx.path))
            elif t == "method_definition":
                name = node.child_by_field_name("name")
                out.append(Unit(f"{cls}.{ctx.text(name)}" if cls else ctx.text(name), node, ctx.path))
            elif t == "variable_declarator":
                name, value = node.child_by_field_name("name"), _unwrap(node.child_by_field_name("value"))
                if name is not None and value is not None and value.type in _FUNCS and name.type == "identifier":
                    out.append(Unit(ctx.text(name), value, ctx.path))
                    stack.append((value, cls))
                    continue
            elif t in ("field_definition", "public_field_definition"):
                name = node.child_by_field_name("property") or node.child_by_field_name("name")
                value = _unwrap(node.child_by_field_name("value"))
                if name is not None and value is not None and value.type in _FUNCS:
                    out.append(Unit(f"{cls}.{ctx.text(name)}" if cls else ctx.text(name), value, ctx.path))
                    stack.append((value, cls))
                    continue
            elif t == "assignment_expression":
                left, right = node.child_by_field_name("left"), _unwrap(node.child_by_field_name("right"))
                if left is not None and left.type == "member_expression" and right is not None and right.type in _FUNCS:
                    out.append(Unit(jsfamily._member_name(left, p) or "default", right, ctx.path))
                    stack.append((right, cls))
                    continue
            elif t == "pair":
                k, v = node.child_by_field_name("key"), _unwrap(node.child_by_field_name("value"))
                if k is not None and v is not None and v.type in _FUNCS:
                    out.append(Unit(ctx.text(k).strip("'\""), v, ctx.path))
                    stack.append((v, cls))
                    continue
            if t in ("class_declaration", "abstract_class_declaration", "class"):
                name = node.child_by_field_name("name")
                cls = ctx.text(name) if name is not None else cls
            stack.extend((c, cls) for c in node.named_children)
        return out

    def escaper(self, short, file):
        """'full' or 'text' if short names the project's own HTML escaper ('text': it doesn't
        escape quotes, so it's safe between tags but not inside an attribute), else None."""
        if short in self._escapers:
            return self._escapers[short]
        out = None
        cands = self.by_name.get(short) or []
        if cands and R.ESCAPER_NAME.match(short):
            u = ([c for c in cands if c.file == file] or cands)[0]
            body = u.node.text.decode("utf-8", "replace") if u.node.text else ""
            if R.ESCAPES_LT.search(body):
                out = "full" if R.ESCAPES_QUOTE.search(body) else "text"
        self._escapers[short] = out
        return out

    def summary_for(self, q, short, file):
        cands = self.by_name.get(short) or []
        if not cands:
            return None
        same = [u for u in cands if u.file == file]
        u = (same or cands)[0]
        return self.summaries.get(id(u.node))

    def regex_of(self, analysis, node):
        return self.regex_literal(analysis, node)

    def regex_literal(self, analysis, node):
        """The regex literal a variable was set to (const re = /^a+$/), or None."""
        if node is None or node.type != "identifier":
            return None
        return self._regexes.get((analysis.file, analysis.text(node)))

    def fixed_prefix(self, analysis, ident):
        """For `const url = 'https://api.x.com/' + q; fetch(url)`: was url built from a fixed host?"""
        return analysis.s._prefixes.get((analysis.file, analysis.text(ident)), False)

    def electron_settings(self, analysis, obj):
        prefs = None
        for c in obj.named_children:
            if c.type == "pair" and analysis.text(c.child_by_field_name("key")) == "webPreferences":
                prefs = _unwrap(c.child_by_field_name("value"))
        if prefs is None or prefs.type != "object":
            return
        for c in prefs.named_children:
            if c.type != "pair":
                continue
            key = analysis.text(c.child_by_field_name("key")).strip("'\"")
            value = analysis.text(c.child_by_field_name("value"))
            if key in R.ELECTRON_UNSAFE:
                bad, cwe, title = R.ELECTRON_UNSAFE[key]
                if value == ("true" if bad else "false"):
                    line = c.start_point[0] + 1
                    f = Finding(cwe, title, analysis.file, line, c.start_point[1] + 1, analysis.name,
                                f"webPreferences.{key}", [Step(analysis.file, line, f"{key}: {value}")])
                    self.config_findings[f.key()] = f

    def _prefix_table(self):
        """(file, variable) -> True when the variable is a string that starts with a fixed URL host
        (and, on the side, which variables are regex literals)."""
        out = {}
        self._regexes = {}
        for ctx in self.files:
            stack = [ctx.p.root]
            while stack:
                n = stack.pop()
                if n.type == "variable_declarator":
                    name, value = n.child_by_field_name("name"), _unwrap(n.child_by_field_name("value"))
                    if name is not None and value is not None and name.type == "identifier":
                        first = value
                        while first is not None and first.type == "binary_expression":
                            first = first.child_by_field_name("left")
                        text = ctx.text(first) if first is not None else ""
                        if first is not None and first.type in ("string", "template_string") and \
                                re.match(r"^['\"`](https?:)?//[^/?#'\"`$]+[/?#]|^['\"`]/(?!/)", text, re.I):
                            out[(ctx.path, ctx.text(name))] = True
                        if value.type == "regex":
                            self._regexes[(ctx.path, ctx.text(name))] = ctx.text(value)
                stack.extend(n.named_children)
        return out

    def analyze_unit(self, ctx, u, final=False):
        a = Analysis(self, ctx, u.name, self.module_env.get(ctx.path), self.module_kinds.get(ctx.path))
        for i, pat in _params(u.node):
            label = T(frozenset({f"p{i}"}), (Step(ctx.path, u.node.start_point[0] + 1, f"parameter {i} of {u.name}()"),))
            if pat is None:
                continue
            if pat.type == "identifier":
                name = ctx.text(pat)
                if name in R.REQUEST_NAMES:
                    a.kinds[name] = "request"
                elif name in R.RESPONSE_NAMES:
                    a.kinds[name] = "response"
                a.write(name, label if name not in R.REQUEST_NAMES else None)
            else:
                a.bind(pat, label, False)
        body = u.node.child_by_field_name("body")
        if body is not None:
            if body.type == "statement_block":
                a.block(body)
            else:
                rt = a.expr(body)
                if rt is not None:
                    a.returns.append(rt)
        return a

    def module_level(self, ctx):
        top = Analysis(self, ctx, "<module>")
        top.block(ctx.p.root)
        return top

    def run(self):
        self._prefixes = self._prefix_table()
        self.module_env, self.module_kinds = {}, {}
        for _ in range(10):
            changed = False
            for ctx in self.files:                          # module-level variables, seen by the functions
                top = self.module_level(ctx)
                if top.env != self.module_env.get(ctx.path):
                    changed = True
                self.module_env[ctx.path], self.module_kinds[ctx.path] = top.env, top.kinds
            for ctx, u in self.units:
                a = self.analyze_unit(ctx, u)
                s = Summary()
                for t in a.returns:
                    s.returns_from |= {l for l in t.labels}
                seen = set()
                for t, cwe, title, sink, file, line, col, func in a.hits:
                    for l in t.labels:
                        if l.startswith("p") and (l, file, line, cwe) not in seen:
                            seen.add((l, file, line, cwe))
                            s.sinks.append(SinkHit(int(l[1:]), cwe, title, sink, file, line, col, func, t.path))
                old = self.summaries.get(id(u.node))
                if old is None or old.signature() != s.signature():
                    changed = True
                self.summaries[id(u.node)] = s
            if not changed:
                break
        findings = {}
        analyses = [(ctx, self.analyze_unit(ctx, u)) for ctx, u in self.units]
        for ctx in self.files:                              # top-level code
            analyses.append((ctx, self.module_level(ctx)))
        for ctx, a in analyses:
            for t, cwe, title, sink, file, line, col, func in a.hits:
                if "source" in t.labels:
                    f = Finding(cwe, title, file, line, col, func, sink, list(t.path))
                    findings.setdefault(f.key(), f)
        for k, f in self.config_findings.items():
            findings.setdefault(k, f)
        return sorted(findings.values(), key=lambda f: (f.file, f.line, f.cwe))


def scan_files(files):
    """files: [(relative path, source text)] -> findings."""
    parsed = []
    for path, text in files:
        try:
            parsed.append((path, jsfamily.parse(path, text)))
        except jsfamily.Unavailable:
            return []
    return JSScanner(parsed).run()


_TEST_DIRS = {"test", "tests", "__tests__", "__mocks__", "spec", "e2e", "fixtures", "__fixtures__"}
_TEST_FILE = re.compile(r"\.(test|spec|e2e-spec)\.[cm]?[jt]sx?$")


def is_test_code(path) -> bool:
    """Test files and folders: a test server that echoes req.params isn't something users can reach."""
    parts = str(path).replace("\\", "/").split("/")
    return bool(_TEST_FILE.search(parts[-1])) or any(p in _TEST_DIRS for p in parts[:-1])


def scan_path(path, include_tests=False):
    """Findings for every JavaScript/TypeScript file under path (or path itself). Test code is
    skipped unless include_tests (a single file given directly is always scanned)."""
    from pathlib import Path
    from ..repo.files import is_jsfamily, iter_files, language, read_text
    path = Path(path)
    if path.is_file():
        return scan_files([(path.name, read_text(path))]) if is_jsfamily(language(path)) else []
    return scan_files([(p, read_text(path / p)) for p in iter_files(path)
                       if is_jsfamily(language(p)) and (include_tests or not is_test_code(p))])
